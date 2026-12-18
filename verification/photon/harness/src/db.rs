//! Real database setup for isolated SQLite (WAL) and isolated PostgreSQL runs.
//!
//! Safety guarantees (Finding #23 + PR #743 review fixes):
//! - Rejects inherited `PHOTON_SKIP_ISOLATION_LEVEL` so PostgreSQL tests always
//!   enforce real `REPEATABLE READ` isolation.
//! - PostgreSQL schemas use a random 128-bit suffix and plain `CREATE SCHEMA`
//!   (never `DROP SCHEMA IF EXISTS` before creation), preventing cross-run
//!   interference when two containers share an external test database.
//! - Records every created schema name to `PHOTON_VERIFY_SCHEMA_LOG` when set,
//!   so external leak checks inspect ONLY schemas created by this run.
//! - On setup failure after `CREATE SCHEMA`, awaits `DROP SCHEMA` immediately
//!   before returning the error. If an `IsolatedDb` drops early along another
//!   error path, its `(base_url, schema)` is queued into `PENDING_PG_CLEANUPS`
//!   and awaited via `drain_pending_pg_cleanups()` before `main` exits—never
//!   relying on detached `tokio::spawn` tasks that runtime shutdown can cancel.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{bail, Context as _, Result};
use photon_indexer::common::rings_tree::RingsTreeKind;
use photon_indexer::migration::{
    sea_orm::{DatabaseConnection, SqlxPostgresConnector, SqlxSqliteConnector},
    MigratorTrait, RingsMigrator,
};
use photon_indexer::monitor::tree_metadata_sync::{upsert_tree_metadata, TreeAccountData};
use sea_orm::{ConnectionTrait, Statement};
use solana_pubkey::Pubkey;
use sqlx::postgres::PgPoolOptions;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};

use crate::trace::{hex_bytes, TreeMetaJson};

/// Synchronous queue of owned PostgreSQL schemas whose `IsolatedDb` was dropped
/// on an early-return error path without calling `.cleanup().await`. Drained
/// and awaited before `main()` exits so runtime shutdown never cancels drops.
static PENDING_PG_CLEANUPS: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());
static CLEANUP_ERRORS: Mutex<Vec<String>> = Mutex::new(Vec::new());

pub fn record_cleanup_error(msg: String) {
    CLEANUP_ERRORS.lock().expect("cleanup error lock").push(msg);
}

pub async fn drain_pending_pg_cleanups() -> Result<()> {
    let items: Vec<(String, String)> = {
        let mut q = PENDING_PG_CLEANUPS.lock().expect("cleanup queue lock");
        std::mem::take(&mut *q)
    };
    let mut errors: Vec<String> = {
        let mut e = CLEANUP_ERRORS.lock().expect("cleanup error lock");
        std::mem::take(&mut *e)
    };
    for (base_url, schema) in items {
        if let Err(err) = drop_pg_schema(&base_url, &schema).await {
            errors.push(format!("schema '{schema}': {err}"));
        }
    }
    if !errors.is_empty() {
        bail!(
            "failed to drop {} PostgreSQL schema(s) during cleanup: {}",
            errors.len(),
            errors.join("; ")
        );
    }
    Ok(())
}

fn record_created_schema(schema: &str) -> Result<()> {
    if let Some(log_path) = std::env::var_os("PHOTON_VERIFY_SCHEMA_LOG") {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .with_context(|| {
                format!(
                    "open PHOTON_VERIFY_SCHEMA_LOG ({})",
                    Path::new(&log_path).display()
                )
            })?;
        writeln!(f, "{schema}")?;
    }
    Ok(())
}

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

pub fn ensure_isolation_not_bypassed() -> Result<()> {
    if std::env::var_os("PHOTON_SKIP_ISOLATION_LEVEL").is_some() {
        bail!(
            "PHOTON_SKIP_ISOLATION_LEVEL is set in the environment; unset it before running Photon verification so PostgreSQL enforces REPEATABLE READ"
        );
    }
    Ok(())
}

pub struct IsolatedDb {
    pub conn: Option<DatabaseConnection>,
    pub sqlite_path: Option<PathBuf>,
    pub pg_schema: Option<String>,
    pub created_pg_schema: bool,
    pub backend: BackendConfig,
    cleaned_up: bool,
}

impl IsolatedDb {
    pub async fn create(backend: &BackendConfig, label: &str) -> Result<Self> {
        ensure_isolation_not_bypassed()?;
        let nonce: u128 = rand::random();
        match backend {
            BackendConfig::Sqlite => {
                let dir = std::env::temp_dir().join(format!(
                    "photon-verify-sqlite-{}-{nonce:032x}",
                    sanitize_ident(label)
                ));
                fs::create_dir_all(&dir)?;
                let path = dir.join("photon.db");
                File::create(&path)?;
                let mut guard = Self {
                    conn: None,
                    sqlite_path: Some(path.clone()),
                    pg_schema: None,
                    created_pg_schema: false,
                    backend: backend.clone(),
                    cleaned_up: false,
                };
                // Run DDL migrations on a single SQLite connection first so every
                // pooled WAL connection opened afterward observes the final schema.
                {
                    let migrate_conn = open_sqlite_wal_with_conns(&path, 1).await?;
                    RingsMigrator::up(&migrate_conn, None)
                        .await
                        .context("run sqlite migrations")?;
                }
                guard.conn = Some(open_sqlite_wal(&path).await?);
                Ok(guard)
            }
            BackendConfig::Postgres { base_url } => {
                let prefix = sanitize_ident(label);
                let schema = format!("pv_{prefix}_{nonce:016x}");
                let admin_pool = PgPoolOptions::new()
                    .max_connections(2)
                    .connect(base_url)
                    .await
                    .context("connect postgres admin")?;
                let admin_conn = SqlxPostgresConnector::from_sqlx_postgres_pool(admin_pool);
                // Never DROP before CREATE: a collision must fail loudly rather
                // than destroying another concurrent run's schema.
                admin_conn
                    .execute(Statement::from_string(
                        sea_orm::DatabaseBackend::Postgres,
                        format!("CREATE SCHEMA \"{schema}\";"),
                    ))
                    .await
                    .with_context(|| format!("create isolated postgres schema '{schema}'"))?;
                drop(admin_conn);

                if let Err(err) = record_created_schema(&schema) {
                    let drop_res = drop_pg_schema(base_url, &schema).await;
                    return match drop_res {
                        Ok(()) => Err(err),
                        Err(drop_err) => Err(err.context(format!(
                            "and failed to clean up schema '{schema}': {drop_err}"
                        ))),
                    };
                }

                let init_res: Result<DatabaseConnection> = async {
                    let conn = open_postgres_with_schema(base_url, &schema).await?;
                    RingsMigrator::up(&conn, None)
                        .await
                        .context("run postgres migrations")?;
                    Ok(conn)
                }
                .await;

                match init_res {
                    Ok(conn) => Ok(Self {
                        conn: Some(conn),
                        sqlite_path: None,
                        pg_schema: Some(schema),
                        created_pg_schema: true,
                        backend: backend.clone(),
                        cleaned_up: false,
                    }),
                    Err(err) => {
                        // Await schema drop immediately on setup failure so nothing
                        // leaks and runtime shutdown cannot cancel cleanup.
                        match drop_pg_schema(base_url, &schema).await {
                            Ok(()) => Err(err),
                            Err(drop_err) => Err(err.context(format!(
                                "and failed to drop schema '{schema}' during rollback: {drop_err}"
                            ))),
                        }
                    }
                }
            }
        }
    }

    pub fn conn(&self) -> &DatabaseConnection {
        self.conn
            .as_ref()
            .expect("IsolatedDb connection available before cleanup")
    }

    /// Reopen a fresh connection pool against the SAME persisted database
    /// (models an indexer restart after commit).
    pub async fn reopen(&mut self) -> Result<()> {
        match (&self.backend, &self.sqlite_path, &self.pg_schema) {
            (BackendConfig::Sqlite, Some(path), _) => {
                self.conn = Some(open_sqlite_wal(path).await?);
                Ok(())
            }
            (BackendConfig::Postgres { base_url }, _, Some(schema)) => {
                self.conn = Some(open_postgres_with_schema(base_url, schema).await?);
                Ok(())
            }
            _ => bail!("cannot reopen database without backing path/schema"),
        }
    }

    pub async fn seed_trees_with_batch_size(
        &self,
        trees: &[(Pubkey, u16, bool)],
        zkp_batch_size: u64,
    ) -> Result<Vec<TreeMetaJson>> {
        let mut out = Vec::with_capacity(trees.len());
        for &(pk, tree_id, paused) in trees {
            let data = TreeAccountData {
                tree_id,
                paused,
                queue_pubkey: pk,
                root_history_capacity: RingsTreeKind::Nullifier.root_history_capacity(),
                input_queue_zkp_batch_size: zkp_batch_size,
                height: RingsTreeKind::Nullifier.tree_height(),
                sequence_number: 0,
                next_index: 0,
            };
            upsert_tree_metadata(self.conn(), pk, &data, 0)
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

    pub async fn pause_tree(
        &self,
        tree: Pubkey,
        tree_id: u16,
        paused: bool,
        zkp_batch_size: u64,
    ) -> Result<()> {
        let data = TreeAccountData {
            tree_id,
            paused,
            queue_pubkey: tree,
            root_history_capacity: RingsTreeKind::Nullifier.root_history_capacity(),
            input_queue_zkp_batch_size: zkp_batch_size,
            height: RingsTreeKind::Nullifier.tree_height(),
            sequence_number: 0,
            next_index: 0,
        };
        upsert_tree_metadata(self.conn(), tree, &data, 0)
            .await
            .context("update tree paused flag")?;
        Ok(())
    }

    pub async fn cleanup(mut self) -> Result<()> {
        self.cleaned_up = true;
        self.conn.take();
        if let Some(path) = self.sqlite_path.take() {
            cleanup_sqlite_dir(&path);
        }
        if self.created_pg_schema {
            if let (BackendConfig::Postgres { base_url }, Some(schema)) =
                (&self.backend, self.pg_schema.take())
            {
                drop_pg_schema(base_url, &schema).await?;
            }
        }
        Ok(())
    }
}

impl Drop for IsolatedDb {
    fn drop(&mut self) {
        if self.cleaned_up {
            return;
        }
        self.cleaned_up = true;
        self.conn.take();
        if let Some(path) = self.sqlite_path.take() {
            cleanup_sqlite_dir(&path);
        }
        if self.created_pg_schema {
            if let (BackendConfig::Postgres { base_url }, Some(schema)) =
                (&self.backend, self.pg_schema.take())
            {
                // Synchronously queue for awaited draining in `main()` before runtime exit.
                PENDING_PG_CLEANUPS
                    .lock()
                    .expect("cleanup queue lock")
                    .push((base_url.clone(), schema));
            }
        }
    }
}

async fn drop_pg_schema(base_url: &str, schema: &str) -> Result<()> {
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .connect(base_url)
        .await
        .with_context(|| format!("connect postgres for cleanup of schema '{schema}'"))?;
    let admin = SqlxPostgresConnector::from_sqlx_postgres_pool(pool);
    admin
        .execute(Statement::from_string(
            sea_orm::DatabaseBackend::Postgres,
            format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE;"),
        ))
        .await
        .with_context(|| format!("drop postgres schema '{schema}'"))?;
    Ok(())
}

fn cleanup_sqlite_dir(path: &Path) {
    let parent = path.parent().map(Path::to_path_buf);
    let _ = remove_sqlite_files(path);
    if let Some(dir) = parent {
        let _ = fs::remove_dir_all(&dir);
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
        .take(24)
        .collect()
}

#[cfg(test)]
pub(crate) fn test_cleanup_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    &LOCK
}

#[cfg(test)]
pub(crate) fn pending_cleanup_count() -> usize {
    PENDING_PG_CLEANUPS
        .lock()
        .expect("cleanup queue lock")
        .len()
}

#[cfg(test)]
pub(crate) fn mock_pg_guard(schema: &str) -> IsolatedDb {
    IsolatedDb {
        conn: None,
        sqlite_path: None,
        pg_schema: Some(schema.to_string()),
        created_pg_schema: true,
        backend: BackendConfig::Postgres {
            base_url: "postgres://postgres@127.0.0.1:1/postgres".to_string(),
        },
        cleaned_up: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dropped_pg_db_queues_cleanup_and_surfaces_drop_failure() {
        let _lock = test_cleanup_lock().lock().await;
        let guard = mock_pg_guard("pv_unit_test_leak");
        drop(guard);

        let err = drain_pending_pg_cleanups().await.expect_err(
            "unreachable postgres cleanup must surface error instead of silently dropping",
        );
        let msg = err.to_string();
        assert!(
            msg.contains("pv_unit_test_leak"),
            "cleanup failure must name schema: {msg}"
        );
        // Queue must now be empty.
        drain_pending_pg_cleanups().await.unwrap();
    }
}
