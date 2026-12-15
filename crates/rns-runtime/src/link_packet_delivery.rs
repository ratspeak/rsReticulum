//! A Link's packet callback, run off the link manager.
//!
//! Python 1.6.2 runs `Link.callbacks.packet` on one thread per Link, fed in order
//! through a `deque(maxlen=2048)`: when the callback falls behind the oldest
//! packet is dropped and counted (`inbound_dropped`), and an exception in the
//! callback does not stop later packets (`Link.py`, `__callback_loop`). The
//! thread ends when the Link closes, leaving anything still queued undelivered.

use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use rns_link::link::PacketCallback;

use crate::link_session_events::PACKET_MAX_PENDING;

#[derive(Default)]
struct Queue {
    packets: VecDeque<Vec<u8>>,
    closed: bool,
}

#[derive(Default)]
struct Shared {
    queue: Mutex<Queue>,
    ready: Condvar,
    dropped: AtomicU64,
}

/// The manager's side of one Link's callback thread. Dropping it ends the thread.
pub(crate) struct PacketDelivery {
    shared: Arc<Shared>,
}

impl PacketDelivery {
    pub(crate) fn spawn(callback: PacketCallback) -> std::io::Result<Self> {
        let shared = Arc::new(Shared::default());
        let worker = shared.clone();
        std::thread::Builder::new()
            .name("rns-link-packets".into())
            .spawn(move || deliver(&worker, &callback))?;
        Ok(Self { shared })
    }

    pub(crate) fn push(&self, plaintext: Vec<u8>) {
        let mut queue = self.shared.queue.lock().unwrap_or_else(|e| e.into_inner());
        if queue.packets.len() >= PACKET_MAX_PENDING {
            queue.packets.pop_front();
            self.shared.dropped.fetch_add(1, Ordering::Relaxed);
        }
        queue.packets.push_back(plaintext);
        drop(queue);
        self.shared.ready.notify_one();
    }

    /// Python `Link.inbound_dropped`.
    pub(crate) fn dropped(&self) -> u64 {
        self.shared.dropped.load(Ordering::Relaxed)
    }
}

impl Drop for PacketDelivery {
    fn drop(&mut self) {
        self.shared
            .queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .closed = true;
        self.shared.ready.notify_one();
    }
}

fn deliver(shared: &Shared, callback: &PacketCallback) {
    loop {
        let batch: Vec<Vec<u8>> = {
            let mut queue = shared.queue.lock().unwrap_or_else(|e| e.into_inner());
            while queue.packets.is_empty() && !queue.closed {
                queue = shared.ready.wait(queue).unwrap_or_else(|e| e.into_inner());
            }
            if queue.closed {
                return;
            }
            queue.packets.drain(..).collect()
        };
        for plaintext in batch {
            if catch_unwind(AssertUnwindSafe(|| callback(&plaintext))).is_err() {
                tracing::error!("link packet callback panicked");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    /// Python `tests/link.py` `test_14_packet_callback`: a callback that fails
    /// does not stop the packets after it.
    #[test]
    fn a_panicking_callback_keeps_receiving() {
        let (tx, rx) = mpsc::channel();
        let delivery = PacketDelivery::spawn(Box::new(move |data: &[u8]| {
            assert_ne!(data, b"boom");
            tx.send(data.to_vec()).unwrap();
        }))
        .unwrap();
        for packet in [&b"one"[..], b"boom", b"two"] {
            delivery.push(packet.to_vec());
        }
        let got: Vec<_> = (0..2)
            .map(|_| rx.recv_timeout(Duration::from_secs(5)).unwrap())
            .collect();
        assert_eq!(got, vec![b"one".to_vec(), b"two".to_vec()]);
    }

    /// `test_15_packet_callback_overflow`: a stalled callback loses the oldest
    /// packets, keeps the newest, and the loss is counted.
    #[test]
    fn a_stalled_callback_loses_the_oldest_packets() {
        let (gate_tx, gate_rx) = mpsc::channel::<()>();
        let gate_rx = Mutex::new(gate_rx);
        let (tx, rx) = mpsc::channel();
        let delivery = PacketDelivery::spawn(Box::new(move |data: &[u8]| {
            let _ = gate_rx.lock().unwrap().recv();
            tx.send(u32::from_be_bytes(data.try_into().unwrap()))
                .unwrap();
        }))
        .unwrap();
        delivery.push(0u32.to_be_bytes().to_vec());
        std::thread::sleep(Duration::from_millis(100));
        let total = PACKET_MAX_PENDING as u32 + 300;
        for n in 1..total {
            delivery.push(n.to_be_bytes().to_vec());
        }
        assert_eq!(delivery.dropped(), 299);
        for _ in 0..total {
            let _ = gate_tx.send(());
        }
        let got: Vec<u32> = (0..=PACKET_MAX_PENDING)
            .map(|_| rx.recv_timeout(Duration::from_secs(5)).unwrap())
            .collect();
        assert_eq!(got[0], 0);
        assert_eq!(
            got[1], 300,
            "the oldest queued packets are the ones dropped"
        );
        assert_eq!(*got.last().unwrap(), total - 1, "the newest packet arrives");
    }
}
