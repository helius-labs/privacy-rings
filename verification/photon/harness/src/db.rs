//! Real database setup for isolated SQLite (WAL) and isolated PostgreSQL runs.
//! Never mocks the database layer.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context as _, Result};
use photon_indexer::common::rings_tree::RingsTreeKind;
use photon_indexer::migration::{
    sea_orm::{DatabaseConnection, SqlxPostgresConnector, SqlxSqliteConnector},
    MigratorTrait, RingsMigrator,
};
use photon_indexer::monitor::tree_metadata_sync::{upsert_tree_metadata, TreeAccountData};
use sea_orm::{ConnectionTrait, Statement};
use solana_pubkey::Pubkey;
use spr_interface::state::NULLIFIER_TREE_INPUT_QUEUE_ZKP_BATCH_SIZE;
use sqlx::postgres::PgPoolOptions;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};

use crate::trace::{hex_bytes, TreeMetaJson};

static DB_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub enum BackendConfig {
    Sqlite,
    Postgres { base_url: String },
}

impl BackendConfig {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Sqlite => "sqlite",
            Self::Postgres { .. } => "postgres",
        }
    }
}

pub struct IsolatedDb {
    pub conn: DatabaseConnection,
    pub sqlite_path: Option<PathBuf>,
    pub pg_schema: Option<String>,
    pub backend: BackendConfig,
}

impl IsolatedDb {
    pub async fn create(backend: &BackendConfig, label: &str) -> Result<Self> {
        let id = DB_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        match backend {
            BackendConfig::Sqlite => {
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                let dir = std::env::temp_dir().join(format!("photon-verify-sqlite-{pid}-{nanos}"));
                fs::create_dir_all(&dir)?;
                let path = dir.join(format!("{label}-{id}.db"));
                remove_sqlite_files(&path)?;
                File::create(&path)?;
                // Run DDL migrations on a single SQLite connection first so every
                // pooled WAL connection opened afterward observes the final schema.
                {
                    let migrate_conn = open_sqlite_wal_with_conns(&path, 1).await?;
                    RingsMigrator::up(&migrate_conn, None)
                        .await
                        .context("run sqlite migrations")?;
                }
                let conn = open_sqlite_wal(&path).await?;
                Ok(Self {
                    conn,
                    sqlite_path: Some(path),
                    pg_schema: None,
                    backend: backend.clone(),
                })
            }
            BackendConfig::Postgres { base_url } => {
                let schema = format!("photon_verify_{}_{}_{}", sanitize_ident(label), pid, id);
                // Create an isolated schema in the local test Postgres instance.
                let admin_pool = PgPoolOptions::new()
                    .max_connections(2)
                    .connect(base_url)
                    .await
                    .context("connect postgres admin")?;
                let admin_conn = SqlxPostgresConnector::from_sqlx_postgres_pool(admin_pool);
                admin_conn
                    .execute(Statement::from_string(
                        sea_orm::DatabaseBackend::Postgres,
                        format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE;"),
                    ))
                    .await?;
                admin_conn
                    .execute(Statement::from_string(
                        sea_orm::DatabaseBackend::Postgres,
                        format!("CREATE SCHEMA \"{schema}\";"),
                    ))
                    .await?;
                drop(admin_conn);

                let conn = open_postgres_with_schema(base_url, &schema).await?;
                RingsMigrator::up(&conn, None)
                    .await
                    .context("run postgres migrations")?;
                Ok(Self {
                    conn,
                    sqlite_path: None,
                    pg_schema: Some(schema),
                    backend: backend.clone(),
                })
            }
        }
    }

    /// Reopen a fresh connection pool against the SAME persisted database
    /// (models an indexer restart after commit).
    pub async fn reopen(&mut self) -> Result<()> {
        match (&self.backend, &self.sqlite_path, &self.pg_schema) {
            (BackendConfig::Sqlite, Some(path), _) => {
                self.conn = open_sqlite_wal(path).await?;
                Ok(())
            }
            (BackendConfig::Postgres { base_url }, _, Some(schema)) => {
                self.conn = open_postgres_with_schema(base_url, schema).await?;
                Ok(())
            }
            _ => anyhow::bail!("cannot reopen database without backing path/schema"),
        }
    }

    pub async fn seed_trees(&self, trees: &[(Pubkey, u16, bool)]) -> Result<Vec<TreeMetaJson>> {
        let mut out = Vec::with_capacity(trees.len());
        for &(pk, tree_id, paused) in trees {
            let data = TreeAccountData {
                tree_id,
                paused,
                queue_pubkey: pk,
                root_history_capacity: RingsTreeKind::Nullifier.root_history_capacity(),
                input_queue_zkp_batch_size: NULLIFIER_TREE_INPUT_QUEUE_ZKP_BATCH_SIZE,
                height: RingsTreeKind::Nullifier.tree_height(),
                sequence_number: 0,
                next_index: 0,
            };
            upsert_tree_metadata(&self.conn, pk, &data, 0)
                .await
                .context("upsert tree metadata")?;
            out.push(TreeMetaJson {
                pubkey: hex_bytes(pk.as_ref()),
                tree_id,
                paused,
            });
        }
        Ok(out)
    }

    pub async fn cleanup(self) {
        drop(self.conn);
        if let Some(path) = self.sqlite_path {
            let parent = path.parent().map(Path::to_path_buf);
            let _ = remove_sqlite_files(&path);
            if let Some(dir) = parent {
                let _ = fs::remove_dir(&dir);
            }
        }
        if let (BackendConfig::Postgres { base_url }, Some(schema)) = (self.backend, self.pg_schema)
        {
            if let Ok(pool) = PgPoolOptions::new()
                .max_connections(1)
                .connect(&base_url)
                .await
            {
                let admin = SqlxPostgresConnector::from_sqlx_postgres_pool(pool);
                let _ = admin
                    .execute(Statement::from_string(
                        sea_orm::DatabaseBackend::Postgres,
                        format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE;"),
                    ))
                    .await;
            }
        }
    }
}

async fn open_sqlite_wal(path: &Path) -> Result<DatabaseConnection> {
    open_sqlite_wal_with_conns(path, 8).await
}

async fn open_sqlite_wal_with_conns(
    path: &Path,
    max_connections: u32,
) -> Result<DatabaseConnection> {
    let url = format!("sqlite:////{}", path.to_string_lossy());
    let options = url
        .parse::<SqliteConnectOptions>()?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .busy_timeout(Duration::from_secs(10));
    let pool = SqlitePoolOptions::new()
        .max_connections(max_connections)
        .min_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .connect_with(options)
        .await?;
    Ok(SqlxSqliteConnector::from_sqlx_sqlite_pool(pool))
}

async fn open_postgres_with_schema(base_url: &str, schema: &str) -> Result<DatabaseConnection> {
    let schema_owned = schema.to_string();
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .min_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .after_connect(move |conn, _meta| {
            let schema_name = schema_owned.clone();
            Box::pin(async move {
                sqlx::query(&format!("SET search_path TO \"{schema_name}\""))
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .connect(base_url)
        .await
        .with_context(|| format!("connect postgres schema={schema}"))?;
    Ok(SqlxPostgresConnector::from_sqlx_postgres_pool(pool))
}

fn remove_sqlite_files(path: &Path) -> Result<()> {
    let s = path.to_string_lossy();
    for p in [
        path.to_path_buf(),
        PathBuf::from(format!("{s}-wal")),
        PathBuf::from(format!("{s}-shm")),
    ] {
        if p.exists() {
            fs::remove_file(&p)?;
        }
    }
    Ok(())
}

fn sanitize_ident(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .take(28)
        .collect()
}
