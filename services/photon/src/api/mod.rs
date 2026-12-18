pub mod error;
pub mod method;
pub mod root_index_cache;
pub mod rpc_server;
pub mod service;

use sea_orm::{ConnectionTrait, DatabaseBackend, DatabaseTransaction, Statement};

/// Helper function to set transaction isolation level for Postgres.
/// In test environments, this can be disabled by setting PHOTON_SKIP_ISOLATION_LEVEL=true
/// to avoid read-after-write visibility issues in tests.
pub async fn set_transaction_isolation_if_needed(
    tx: &DatabaseTransaction,
) -> Result<(), sea_orm::DbErr> {
    if tx.get_database_backend() == DatabaseBackend::Postgres {
        // Skip isolation level setting in test environments
        if std::env::var("PHOTON_SKIP_ISOLATION_LEVEL").is_ok() {
            return Ok(());
        }

        tx.execute(Statement::from_string(
            tx.get_database_backend(),
            "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ;".to_string(),
        ))
        .await?;
    }
    #[cfg(test)]
    test_hooks::run_after_begin().await;
    Ok(())
}

#[cfg(test)]
pub(crate) mod test_hooks {
    use std::cell::RefCell;
    use std::future::Future;
    use std::pin::Pin;

    type AsyncHook = Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

    tokio::task_local! {
        static AFTER_BEGIN: RefCell<Option<AsyncHook>>;
        static AFTER_CONTEXT: RefCell<Option<AsyncHook>>;
    }

    pub(crate) async fn with_after_begin<F, Fut, R>(hook: F, body: impl Future<Output = R>) -> R
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        AFTER_BEGIN
            .scope(RefCell::new(Some(Box::new(move || Box::pin(hook())))), body)
            .await
    }

    pub(crate) async fn with_after_context<F, Fut, R>(hook: F, body: impl Future<Output = R>) -> R
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        AFTER_CONTEXT
            .scope(RefCell::new(Some(Box::new(move || Box::pin(hook())))), body)
            .await
    }

    pub(crate) async fn run_after_begin() {
        let hook = AFTER_BEGIN
            .try_with(|cell| cell.borrow_mut().take())
            .ok()
            .flatten();
        if let Some(f) = hook {
            f().await;
        }
    }

    pub(crate) async fn run_after_context() {
        let hook = AFTER_CONTEXT
            .try_with(|cell| cell.borrow_mut().take())
            .ok()
            .flatten();
        if let Some(f) = hook {
            f().await;
        }
    }
}
