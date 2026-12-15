//! Stamp work as it happens, for an activity view. Process-wide, as the
//! stamp policy and the stamp workers it reports on are.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, PoisonError};

pub use rns_transport::stamps::StampEvent;
use tokio::sync::broadcast;

const CAPACITY: usize = 256;

/// The receiver opened with the channel holds events until the first
/// subscriber takes it, so stamp work begun at start-up is not lost.
struct Events {
    tx: broadcast::Sender<StampEvent>,
    first: Mutex<Option<broadcast::Receiver<StampEvent>>>,
}

static EVENTS: LazyLock<Events> = LazyLock::new(|| {
    let (tx, first) = broadcast::channel(CAPACITY);
    Events {
        tx,
        first: Mutex::new(Some(first)),
    }
});

static LINK_REQUESTS_REFUSED_LOW_STAMP: AtomicU64 = AtomicU64::new(0);

/// This process's stamp events; the first subscriber also gets those made
/// before it, up to 256. A subscriber that falls behind misses the oldest.
pub fn subscribe() -> broadcast::Receiver<StampEvent> {
    EVENTS
        .first
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
        .unwrap_or_else(|| EVENTS.tx.subscribe())
}

pub(crate) fn publish(event: StampEvent) {
    let _ = EVENTS.tx.send(event);
}

pub(crate) fn sender() -> broadcast::Sender<StampEvent> {
    EVENTS.tx.clone()
}

pub(crate) fn count_link_request_refused() {
    LINK_REQUESTS_REFUSED_LOW_STAMP.fetch_add(1, Ordering::Relaxed);
}

/// Link requests this process's link managers refused for a low stamp.
pub(crate) fn link_requests_refused_low_stamp() -> u64 {
    LINK_REQUESTS_REFUSED_LOW_STAMP.load(Ordering::Relaxed)
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::time::{Duration, Instant};

    use tokio::sync::broadcast::{Receiver, error::TryRecvError};

    use super::StampEvent;

    /// The events for `destination_hash` already published.
    pub(crate) fn drain(
        rx: &mut Receiver<StampEvent>,
        destination_hash: [u8; 16],
    ) -> Vec<StampEvent> {
        let mut events = Vec::new();
        loop {
            match rx.try_recv() {
                Ok(event) if event.destination_hash() == destination_hash => events.push(event),
                Ok(_) | Err(TryRecvError::Lagged(_)) => {}
                Err(_) => return events,
            }
        }
    }

    /// Wait on this thread for the first event for `destination_hash` that `matches`.
    pub(crate) fn wait_for(
        rx: &mut Receiver<StampEvent>,
        destination_hash: [u8; 16],
        matches: impl Fn(&StampEvent) -> bool,
    ) -> StampEvent {
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            match rx.try_recv() {
                Ok(event) if event.destination_hash() == destination_hash && matches(&event) => {
                    return event;
                }
                Ok(_) | Err(TryRecvError::Lagged(_)) => {}
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
        panic!("no matching stamp event");
    }
}
