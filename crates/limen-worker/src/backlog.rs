//! Bytes waiting for a client that reads slower than its target answers.

use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::Notify;

/// With this much waiting for the client, stop reading from the target until
/// some of it is written. The target then sees a slow reader, as it would if
/// the client were connected to it directly, instead of the worker holding
/// everything the target can send.
pub(crate) const PAUSE_AT: usize = 4 * 1024 * 1024;

/// What is queued for one client and not yet written.
#[derive(Debug, Default)]
pub(crate) struct Backlog {
    bytes: AtomicUsize,
    /// Woken when bytes were written. One waiter: the reader of the target.
    written: Notify,
}

impl Backlog {
    /// Count `n` more bytes queued. Returns the new total.
    pub(crate) fn queued(&self, n: usize) -> usize {
        self.bytes.fetch_add(n, Ordering::SeqCst) + n
    }

    /// `n` queued bytes were written to the client.
    pub(crate) fn wrote(&self, n: usize) {
        self.bytes.fetch_sub(n, Ordering::SeqCst);
        self.written.notify_one();
    }

    pub(crate) fn bytes(&self) -> usize {
        self.bytes.load(Ordering::SeqCst)
    }

    /// Whether [`room`](Self::room) would wait now.
    pub(crate) fn is_paused(&self) -> bool {
        self.bytes() >= PAUSE_AT
    }

    /// Wait until less than [`PAUSE_AT`] is queued.
    pub(crate) async fn room(&self) {
        // `notify_one` leaves a permit when nobody waits yet, so a write
        // between the check and the wait is not missed.
        while self.is_paused() {
            self.written.notified().await;
        }
    }
}
