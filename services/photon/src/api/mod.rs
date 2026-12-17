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
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Mutex;

    type AsyncHook = Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

    static AFTER_BEGIN: Mutex<Option<AsyncHook>> = Mutex::new(None);
    static AFTER_CONTEXT: Mutex<Option<AsyncHook>> = Mutex::new(None);
    static SERIALIZE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    pub(crate) struct HookGuard {
        _lock: tokio::sync::MutexGuard<'static, ()>,
    }

    impl Drop for HookGuard {
        fn drop(&mut self) {
            *AFTER_BEGIN.lock().unwrap() = None;
            *AFTER_CONTEXT.lock().unwrap() = None;
        }
    }

    pub(crate) async fn install_after_begin<F, Fut>(f: F) -> HookGuard
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let lock = SERIALIZE.lock().await;
        *AFTER_CONTEXT.lock().unwrap() = None;
        *AFTER_BEGIN.lock().unwrap() = Some(Box::new(move || Box::pin(f())));
        HookGuard { _lock: lock }
    }

    pub(crate) async fn install_after_context<F, Fut>(f: F) -> HookGuard
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let lock = SERIALIZE.lock().await;
        *AFTER_BEGIN.lock().unwrap() = None;
        *AFTER_CONTEXT.lock().unwrap() = Some(Box::new(move || Box::pin(f())));
        HookGuard { _lock: lock }
    }

    pub(crate) async fn run_after_begin() {
        let hook = AFTER_BEGIN.lock().unwrap().take();
        if let Some(f) = hook {
            f().await;
        }
    }

    pub(crate) async fn run_after_context() {
        let hook = AFTER_CONTEXT.lock().unwrap().take();
        if let Some(f) = hook {
            f().await;
        }
    }
}
