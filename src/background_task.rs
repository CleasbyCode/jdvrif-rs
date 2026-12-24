//! One piece of work that runs on a thread of its own, when there is a CPU to
//! spare for it, while the caller gets on with something else. Mirrors C++
//! `worker_team::BackgroundTask`.
//!
//! With a single CPU available, or when the thread is refused, `finish` runs
//! the work on the calling thread: the work is late then, never lost. Dropping
//! an unfinished task waits for its thread, so secrets the work holds are wiped
//! before the caller carries on.

use crate::conceal_helpers::available_parallelism_cached;
use std::sync::Arc;
use std::thread::JoinHandle;

pub(crate) struct BackgroundTask<T> {
    work: Arc<dyn Fn() -> T + Send + Sync>,
    thread: Option<JoinHandle<T>>,
}

impl<T: Send + 'static> BackgroundTask<T> {
    pub(crate) fn start(work: impl Fn() -> T + Send + Sync + 'static) -> Self {
        Self::start_with(available_parallelism_cached(), work)
    }

    pub(crate) fn start_with(cpus: usize, work: impl Fn() -> T + Send + Sync + 'static) -> Self {
        let work: Arc<dyn Fn() -> T + Send + Sync> = Arc::new(work);
        let thread = if cpus >= 2 {
            let on_thread = Arc::clone(&work);
            std::thread::Builder::new().spawn(move || on_thread()).ok()
        } else {
            None
        };
        Self { work, thread }
    }

    pub(crate) fn is_running_on_thread(&self) -> bool {
        self.thread.is_some()
    }

    /// Returns the work's result once it is done. A panic in it carries on here.
    pub(crate) fn finish(mut self) -> T {
        match self.thread.take() {
            Some(thread) => thread
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
            None => (self.work)(),
        }
    }
}

impl<T> Drop for BackgroundTask<T> {
    fn drop(&mut self) {
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread::ThreadId;
    use std::time::Duration;

    #[test]
    fn runs_once_on_its_own_thread_or_inline() {
        for (cpus, inline) in [(1, true), (2, false)] {
            let runs = Arc::new(AtomicUsize::new(0));
            let counted = Arc::clone(&runs);
            let task: BackgroundTask<ThreadId> = BackgroundTask::start_with(cpus, move || {
                counted.fetch_add(1, Ordering::SeqCst);
                std::thread::current().id()
            });
            assert_eq!(task.is_running_on_thread(), !inline);
            assert_eq!(task.finish() == std::thread::current().id(), inline);
            assert_eq!(runs.load(Ordering::SeqCst), 1);
            assert_eq!(Arc::strong_count(&runs), 1, "the work was not released");
        }
    }

    #[test]
    fn dropping_waits_for_the_thread() {
        let runs = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&runs);
        drop(BackgroundTask::start_with(2, move || {
            std::thread::sleep(Duration::from_millis(30));
            counted.fetch_add(1, Ordering::SeqCst);
        }));
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert_eq!(Arc::strong_count(&runs), 1);
    }
}
