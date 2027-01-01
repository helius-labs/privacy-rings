use clap::{Parser, Subcommand};
use photon_indexer::migration::{MigratorTrait, RingsMigrator};
use sea_orm_migration::sea_orm::{ConnectOptions, Database, DbConn};

#[derive(Parser, Debug)]
#[command(version)]
struct Args {
    #[arg(short = 'v', long, global = true)]
    verbose: bool,

    #[arg(short = 's', long, global = true)]
    database_schema: Option<String>,

    #[arg(short = 'u', long, global = true)]
    database_url: Option<String>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    Up {
        #[arg(short = 'n', long)]
        num: Option<u32>,
    },
    Down {
        #[arg(short = 'n', long, default_value_t = 1)]
        num: u32,
    },
    Fresh,
    Refresh,
    Reset,
    Status,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    init_logging(args.verbose);

    let Some(url) = args
        .database_url
        .or_else(|| std::env::var("DATABASE_URL").ok())
    else {
        eprintln!("Environment variable 'DATABASE_URL' not set");
        std::process::exit(1);
    };
    let schema = args
        .database_schema
        .or_else(|| std::env::var("DATABASE_SCHEMA").ok())
        .unwrap_or_else(|| "public".to_owned());
    let connect_options = build_connect_options(url, schema);
    let db = match Database::connect(connect_options).await {
        Ok(db) => db,
        Err(err) => {
            eprintln!("Fail to acquire database connection: {err}");
            std::process::exit(1);
        }
    };

    let result = run::<RingsMigrator>(&db, args.command).await;

    if let Err(err) = result {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

fn build_connect_options(url: String, schema: String) -> ConnectOptions {
    let is_sqlite = url.starts_with("sqlite:");
    let mut connect_options = ConnectOptions::new(url);
    connect_options.set_schema_search_path(schema);
    if is_sqlite {
        // Pin SQLite migrations to a single connection so DDL statements
        // (e.g. ADD COLUMN followed by DROP COLUMN) cannot interleave across
        // pooled connections with stale per-connection schema caches.
        connect_options.max_connections(1);
    }
    connect_options
}

async fn run<M>(db: &DbConn, command: Option<Command>) -> Result<(), Box<dyn std::error::Error>>
where
    M: MigratorTrait,
{
    match command {
        Some(Command::Fresh) => M::fresh(db).await?,
        Some(Command::Refresh) => M::refresh(db).await?,
        Some(Command::Reset) => M::reset(db).await?,
        Some(Command::Status) => M::status(db).await?,
        Some(Command::Up { num }) => M::up(db, num).await?,
        Some(Command::Down { num }) => M::down(db, Some(num)).await?,
        None => M::up(db, None).await?,
    }
    Ok(())
}

fn init_logging(verbose: bool) {
    use tracing_subscriber::{prelude::*, EnvFilter};

    let filter = if verbose {
        "debug"
    } else {
        "sea_orm_migration=info"
    };
    let filter_layer = EnvFilter::try_new(filter).unwrap_or_else(|_| EnvFilter::new("info"));

    if verbose {
        let fmt_layer = tracing_subscriber::fmt::layer();
        tracing_subscriber::registry()
            .with(filter_layer)
            .with(fmt_layer)
            .init()
    } else {
        let fmt_layer = tracing_subscriber::fmt::layer()
            .with_target(false)
            .with_level(false)
            .without_time();
        tracing_subscriber::registry()
            .with(filter_layer)
            .with(fmt_layer)
            .init()
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm_migration::sea_orm::{ConnectionTrait, Statement};

    #[test]
    fn sqlite_connect_options_pin_single_connection() {
        let sqlite_file = build_connect_options(
            "sqlite:///tmp/photon_migration_test.db".to_owned(),
            "public".to_owned(),
        );
        assert_eq!(sqlite_file.get_max_connections(), Some(1));

        let sqlite_mem = build_connect_options("sqlite::memory:".to_owned(), "public".to_owned());
        assert_eq!(sqlite_mem.get_max_connections(), Some(1));

        let postgres = build_connect_options(
            "postgres://localhost/photon".to_owned(),
            "public".to_owned(),
        );
        assert_eq!(postgres.get_max_connections(), None);
    }

    #[tokio::test]
    async fn sqlite_migration_runner_applies_all_migrations_on_file_db() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "photon_migration_cli_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_file = dir.join("photon_migration.db");
        std::fs::File::create(&db_file).unwrap();
        let url = format!("sqlite:////{}", db_file.to_str().unwrap());

        let connect_options = build_connect_options(url, "public".to_owned());
        assert_eq!(connect_options.get_max_connections(), Some(1));
        let db = Database::connect(connect_options).await.unwrap();

        run::<RingsMigrator>(&db, None).await.unwrap();

        let row = db
            .query_one(Statement::from_string(
                db.get_database_backend(),
                "SELECT COUNT(*) AS count FROM seaql_migrations",
            ))
            .await
            .unwrap()
            .unwrap();
        let applied_count: i64 = row.try_get("", "count").unwrap();
        assert_eq!(applied_count, RingsMigrator::migrations().len() as i64);

        let col_row = db
            .query_one(Statement::from_string(
                db.get_database_backend(),
                "SELECT COUNT(*) AS count FROM pragma_table_info('rings_transactions') WHERE name = 'merge_view_tag'",
            ))
            .await
            .unwrap()
            .unwrap();
        let merge_view_tag_count: i64 = col_row.try_get("", "count").unwrap();
        assert_eq!(merge_view_tag_count, 0);

        db.close().await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
