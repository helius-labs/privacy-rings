//! Every wallet call runs on a thread of its own.
//!
//! The SDK's blocking calls are used here: they read the indexer and decrypt
//! UTXOs, for seconds at a time, and they wait for the application's
//! transport to answer each request. The bindings export them as `async`
//! (`async` in Swift, `suspend` in Kotlin) and run the blocking call on a
//! thread of this library's, so the caller's thread, a UI thread included, is
//! never held, and the application can answer the transport on any thread it
//! likes without deadlocking against the wallet.
//!
//! A call cannot be stopped once it has started. When the application stops
//! waiting for one (a cancelled Kotlin coroutine frees the Rust future;
//! Swift's generated `await` runs to the end regardless), the call still
//! finishes here and its answer is dropped.

use futures::channel::oneshot;

use crate::error::{failed, WalletError};

/// Runs `work` on a new thread and resolves with what it returned. A panic
/// in `work` is reported as [`WalletError::Client`], never propagated into
/// the application.
pub(crate) async fn run<T, F>(work: F) -> Result<T, WalletError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, WalletError> + Send + 'static,
{
    let (done, result) = oneshot::channel();
    std::thread::Builder::new()
        .name("spr-wallet".into())
        .spawn(move || {
            // The receiver is gone when the application dropped the call.
            let _ = done.send(work());
        })
        .map_err(|failure| failed(format!("could not start a wallet thread: {failure}")))?;
    match result.await {
        Ok(outcome) => outcome,
        Err(oneshot::Canceled) => Err(failed("the wallet call stopped unexpectedly")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_answers_from_its_own_thread() {
        let caller = std::thread::current().id();
        let ran_on = futures::executor::block_on(run(|| Ok(std::thread::current().id())));
        assert_ne!(ran_on, Ok(caller));
    }

    #[test]
    fn an_answer_nobody_waits_for_is_dropped() {
        use std::future::Future;

        struct Answer(std::sync::mpsc::Sender<()>);
        impl Drop for Answer {
            fn drop(&mut self) {
                let _ = self.0.send(());
            }
        }
        let (dropped, seen) = std::sync::mpsc::channel();
        let (start, started) = std::sync::mpsc::channel::<()>();
        let mut call = Box::pin(run(move || {
            let _ = started.recv();
            Ok(Answer(dropped))
        }));
        let waker = futures::task::noop_waker();
        let mut context = std::task::Context::from_waker(&waker);
        assert!(call.as_mut().poll(&mut context).is_pending());
        drop(call);
        drop(start);
        assert_eq!(seen.recv(), Ok(()));
    }

    #[test]
    fn a_panic_in_the_call_is_a_failure_of_the_call() {
        let outcome = futures::executor::block_on(run::<u8, _>(|| panic!("in the wallet")));
        assert!(matches!(outcome, Err(WalletError::Client { .. })));
    }
}
