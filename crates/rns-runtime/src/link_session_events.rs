//! A Link session's events, in order, without ever blocking the session.
//!
//! Python 1.6.2 hands a Link's packets to one callback thread through a
//! `deque(maxlen=2048)` and counts what falls off its front (`Link.py`,
//! `PACKET_MAX_PENDING`, `inbound_dropped`). Here the session queues every event
//! and a forwarder feeds the consumer's channel: past [`PACKET_MAX_PENDING`]
//! queued packets the oldest packet is dropped and counted; other events are
//! never dropped.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{Notify, mpsc};

use crate::link_session::LinkSessionEvent;

/// Python `Link.PACKET_MAX_PENDING`.
pub const PACKET_MAX_PENDING: usize = 2048;

#[derive(Default)]
struct Queue {
    events: VecDeque<LinkSessionEvent>,
    packets: usize,
    closed: bool,
}

struct Shared {
    queue: Mutex<Queue>,
    wake: Notify,
    dropped: Arc<AtomicU64>,
}

/// The session's side of its event channel.
pub(crate) struct SessionEvents {
    shared: Arc<Shared>,
}

impl SessionEvents {
    /// Queue for `tx`, forwarded by a task that ends once this is dropped and
    /// the queue is empty, or the consumer is gone.
    pub(crate) fn spawn(tx: mpsc::Sender<LinkSessionEvent>) -> Self {
        let shared = Arc::new(Shared {
            queue: Mutex::new(Queue::default()),
            wake: Notify::new(),
            dropped: Arc::new(AtomicU64::new(0)),
        });
        tokio::spawn(forward(shared.clone(), tx));
        Self { shared }
    }

    /// Python `Link.inbound_dropped`.
    pub(crate) fn dropped(&self) -> Arc<AtomicU64> {
        self.shared.dropped.clone()
    }

    fn push(&self, event: LinkSessionEvent) -> Result<(), LinkSessionEvent> {
        let mut queue = self.shared.queue.lock().unwrap_or_else(|e| e.into_inner());
        if queue.closed {
            return Err(event);
        }
        if matches!(event, LinkSessionEvent::Packet { .. }) {
            if queue.packets >= PACKET_MAX_PENDING
                && let Some(oldest) = queue
                    .events
                    .iter()
                    .position(|e| matches!(e, LinkSessionEvent::Packet { .. }))
            {
                queue.events.remove(oldest);
                queue.packets -= 1;
                self.shared.dropped.fetch_add(1, Ordering::Relaxed);
            }
            queue.packets += 1;
        }
        queue.events.push_back(event);
        drop(queue);
        self.shared.wake.notify_one();
        Ok(())
    }

    pub(crate) async fn send(
        &self,
        event: LinkSessionEvent,
    ) -> Result<(), mpsc::error::SendError<LinkSessionEvent>> {
        self.push(event).map_err(mpsc::error::SendError)
    }

    pub(crate) fn try_send(
        &self,
        event: LinkSessionEvent,
    ) -> Result<(), mpsc::error::TrySendError<LinkSessionEvent>> {
        self.push(event).map_err(mpsc::error::TrySendError::Closed)
    }
}

impl Drop for SessionEvents {
    fn drop(&mut self) {
        self.shared
            .queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .closed = true;
        self.shared.wake.notify_one();
    }
}

async fn forward(shared: Arc<Shared>, tx: mpsc::Sender<LinkSessionEvent>) {
    loop {
        let next = {
            let mut queue = shared.queue.lock().unwrap_or_else(|e| e.into_inner());
            match queue.events.pop_front() {
                Some(event) => {
                    if matches!(event, LinkSessionEvent::Packet { .. }) {
                        queue.packets -= 1;
                    }
                    Some(event)
                }
                None if queue.closed => return,
                None => None,
            }
        };
        match next {
            Some(event) => {
                if tx.send(event).await.is_err() {
                    shared
                        .queue
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .closed = true;
                    return;
                }
            }
            None => shared.wake.notified().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(n: u32) -> LinkSessionEvent {
        LinkSessionEvent::Packet {
            data: n.to_be_bytes().to_vec(),
            packet_hash: [0; 32],
        }
    }

    fn sequence(event: &LinkSessionEvent) -> Option<u32> {
        match event {
            LinkSessionEvent::Packet { data, .. } => {
                Some(u32::from_be_bytes(data[..4].try_into().unwrap()))
            }
            _ => None,
        }
    }

    /// Python `tests/link.py` `test_15_packet_callback_overflow`: a consumer that
    /// falls behind loses the oldest packets, keeps the newest, and the loss is counted.
    #[tokio::test]
    async fn overflow_drops_the_oldest_packets_and_counts_them() {
        let (tx, mut rx) = mpsc::channel(1);
        let events = SessionEvents::spawn(tx);
        let dropped = events.dropped();
        let total = PACKET_MAX_PENDING as u32 + 500;
        for n in 0..total {
            events.try_send(packet(n)).unwrap();
        }
        events.try_send(LinkSessionEvent::Stale).unwrap();
        drop(events);
        let mut got = Vec::new();
        let mut stale_after_packets = false;
        while let Some(event) = rx.recv().await {
            match sequence(&event) {
                Some(n) => got.push(n),
                None => {
                    stale_after_packets =
                        got.len() as u32 + dropped.load(Ordering::Relaxed) as u32 >= total
                }
            }
        }
        assert_eq!(*got.last().unwrap(), total - 1, "the newest packet arrives");
        assert!(got.windows(2).all(|w| w[0] < w[1]), "in order");
        assert_eq!(
            got.len() as u64 + dropped.load(Ordering::Relaxed),
            u64::from(total)
        );
        assert!(dropped.load(Ordering::Relaxed) >= 500);
        assert!(
            stale_after_packets,
            "other events keep their place and are never dropped"
        );
    }

    #[tokio::test]
    async fn queued_events_are_delivered_after_the_session_ends() {
        let (tx, mut rx) = mpsc::channel(4);
        let events = SessionEvents::spawn(tx);
        for n in 0..3 {
            events.try_send(packet(n)).unwrap();
        }
        drop(events);
        let mut got = Vec::new();
        while let Some(event) = rx.recv().await {
            got.extend(sequence(&event));
        }
        assert_eq!(got, vec![0, 1, 2]);
    }
}
