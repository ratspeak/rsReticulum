//! Stamped link requests for initiators (RNS/Link.py): the cost
//! is the one the destination announced, recalled from Transport, and keys are
//! ground off the async runtime under `lr_stamp_timeout`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use rns_link::handshake::EphemeralKeys;
use rns_link::link::Link;
use rns_link::stamp::{
    LinkRequestStamper, LinkStampError, LinkStampPolicy, generate_stamped_ephemeral_keys,
};
use rns_transport::messages::{TransportMessage, TransportQuery, TransportQueryResponse};
use tokio::sync::{Semaphore, mpsc, oneshot};

use crate::stamp_events::{self, StampEvent};

const RECALL_TIMEOUT: Duration = Duration::from_secs(5);

/// The link request switches of the process stamp policy.
pub fn link_stamp_policy() -> LinkStampPolicy {
    let policy = crate::destination_stamper::policy();
    LinkStampPolicy {
        stamp_lrs: policy.stamp_lrs,
        always_stamp_lrs: policy.always_stamp_lrs,
        lr_cost: policy.lr_cost,
        timeout: Duration::try_from_secs_f64(policy.lr_stamp_timeout).unwrap_or(Duration::MAX),
    }
}

/// Python `Identity.recall_link_cost` through Transport; `None` when the
/// destination is unknown, announced no cost, or Transport does not answer.
pub async fn recall_link_cost(
    transport_tx: &mpsc::Sender<TransportMessage>,
    destination_hash: [u8; 16],
) -> Option<f64> {
    let (response_tx, response_rx) = oneshot::channel();
    let query = async {
        transport_tx
            .send(TransportMessage::Rpc {
                query: TransportQuery::RecallLinkCost {
                    dest: destination_hash,
                },
                response_tx,
            })
            .await
            .ok()?;
        match response_rx.await {
            Ok(TransportQueryResponse::FloatResult(cost)) => cost,
            _ => None,
        }
    };
    tokio::time::timeout(RECALL_TIMEOUT, query)
        .await
        .ok()
        .flatten()
}

// Python grinds on an unbounded thread per link; grind threads, across concurrent grinds, stay within the CPUs.
fn grind_permits() -> Arc<Semaphore> {
    static PERMITS: OnceLock<Arc<Semaphore>> = OnceLock::new();
    PERMITS
        .get_or_init(|| {
            let cpus = std::thread::available_parallelism().map_or(1, usize::from);
            Arc::new(Semaphore::new(cpus))
        })
        .clone()
}

/// Cancels the grind and reports it when the request is abandoned first.
struct Grind {
    cancel: Arc<AtomicBool>,
    destination_hash: [u8; 16],
    cost: f64,
    started: Instant,
    done: bool,
}

impl Grind {
    fn finish(&mut self, result: &Result<EphemeralKeys, LinkStampError>) {
        self.done = true;
        let (destination_hash, cost, elapsed) =
            (self.destination_hash, self.cost, self.started.elapsed());
        stamp_events::publish(match result {
            Ok(_) => StampEvent::LinkRequestStampFinished {
                destination_hash,
                cost,
                elapsed,
            },
            Err(LinkStampError::Stopped) => StampEvent::LinkRequestStampTimedOut {
                destination_hash,
                cost,
                elapsed,
            },
            Err(_) => StampEvent::LinkRequestStampFailed {
                destination_hash,
                cost,
                elapsed,
            },
        });
    }
}

impl Drop for Grind {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        if !self.done {
            stamp_events::publish(StampEvent::LinkRequestStampCancelled {
                destination_hash: self.destination_hash,
                cost: self.cost,
                elapsed: self.started.elapsed(),
            });
        }
    }
}

/// Python `Reticulum.link_mtu_discovery()`: the running instance's setting,
/// on by default.
pub fn link_mtu_discovery() -> bool {
    crate::reticulum::get_instance().is_none_or(|handle| handle.link_mtu_discovery())
}

/// The MTU a new link request to `destination_hash` signals (Link.py):
/// the next-hop interface's hardware MTU when discovery is on and that interface
/// autoconfigures or fixes its MTU, otherwise the base MTU.
pub async fn signalled_link_mtu(
    transport_tx: &mpsc::Sender<TransportMessage>,
    destination_hash: [u8; 16],
) -> u32 {
    let base = rns_wire::constants::MTU as u32;
    if !link_mtu_discovery() {
        return base;
    }
    let (response_tx, response_rx) = oneshot::channel();
    let query = async {
        transport_tx
            .send(TransportMessage::Rpc {
                query: TransportQuery::GetNextHopHardwareMtu {
                    dest: destination_hash,
                },
                response_tx,
            })
            .await
            .ok()?;
        match response_rx.await {
            Ok(TransportQueryResponse::IntResult(mtu)) => u32::try_from(mtu).ok(),
            _ => None,
        }
    };
    tokio::time::timeout(RECALL_TIMEOUT, query)
        .await
        .ok()
        .flatten()
        .filter(|mtu| *mtu != 0)
        .unwrap_or(base)
}

/// The request keys upstream would use for a link to `destination_hash`:
/// stamped at the destination's announced cost (Link.py), with
/// the grind on the blocking pool. Synchronous owners hand the result to
/// their `provide_link_request_keys`. Dropping the future cancels the grind.
pub async fn link_request_keys(
    transport_tx: &mpsc::Sender<TransportMessage>,
    destination_hash: [u8; 16],
) -> Result<EphemeralKeys, LinkStampError> {
    let policy = link_stamp_policy();
    let recalled = if policy.stamp_lrs {
        recall_link_cost(transport_tx, destination_hash).await
    } else {
        None
    };
    let Some(cost) = policy.request_cost(recalled) else {
        return Ok(EphemeralKeys::generate());
    };
    let threads = u32::try_from(policy.control(cost).threads.get()).unwrap_or(u32::MAX);
    let announced = recalled.is_some();
    stamp_events::publish(StampEvent::LinkRequestStampStarted {
        destination_hash,
        cost,
        announced,
    });
    let mut grind = Grind {
        cancel: Arc::new(AtomicBool::new(false)),
        destination_hash,
        cost,
        started: Instant::now(),
        done: false,
    };
    let _permit = grind_permits().acquire_many_owned(threads).await.ok();
    let ctl = policy.control(cost);
    grind.cancel = ctl.cancel.clone();
    let result = tokio::task::spawn_blocking(move || {
        generate_stamped_ephemeral_keys(&destination_hash, cost, &ctl)
    })
    .await
    .unwrap_or(Err(LinkStampError::Stopped));
    grind.finish(&result);
    match &result {
        Ok(_) => tracing::debug!(
            destination = %hex::encode(destination_hash),
            cost,
            elapsed_ms = grind.started.elapsed().as_millis() as u64,
            "generated link request stamp"
        ),
        Err(error) => tracing::info!(
            destination = %hex::encode(destination_hash),
            cost,
            %error,
            "link request stamp generation failed"
        ),
    }
    result
}

/// Create an initiator Link whose request carries the stamp upstream would
/// send to `destination_hash` and the MTU it would signal. Dropping the future
/// cancels the grind.
pub async fn new_initiator(
    transport_tx: &mpsc::Sender<TransportMessage>,
    destination_hash: [u8; 16],
    hops: u8,
) -> Result<(Link, Vec<u8>), LinkStampError> {
    let keys = link_request_keys(transport_tx, destination_hash).await?;
    let mtu = signalled_link_mtu(transport_tx, destination_hash).await;
    Ok(Link::new_initiator_with_keys(
        destination_hash,
        hops,
        keys,
        mtu,
    ))
}

/// A stamper for synchronous Link owners on a multi-threaded runtime: link
/// costs are recalled from Transport by blocking in place, and MTU discovery
/// follows the running instance. Elsewhere no cost is recalled and requests
/// are stamped only under `always_stamp_lrs`; such owners take keys from
/// [`link_request_keys`] instead.
pub fn blocking_stamper(transport_tx: mpsc::Sender<TransportMessage>) -> LinkRequestStamper {
    let mut stamper = LinkRequestStamper::new(
        link_stamp_policy(),
        Arc::new(move |destination_hash: &[u8; 16]| {
            let handle = tokio::runtime::Handle::try_current().ok()?;
            if handle.runtime_flavor() != tokio::runtime::RuntimeFlavor::MultiThread {
                return None;
            }
            let destination_hash = *destination_hash;
            tokio::task::block_in_place(|| {
                handle.block_on(recall_link_cost(&transport_tx, destination_hash))
            })
        }),
    );
    stamper.link_mtu_discovery = link_mtu_discovery();
    stamper
}

#[cfg(test)]
mod tests {
    use super::*;
    use rns_link::handshake::LinkRequestData;
    use rns_link::mtu_discovery::SignallingData;
    use rns_link::stamp::link_request_stamp_valid;

    use crate::destination_stamper::test_settings;
    use rns_transport::stamps::StampPolicy;
    use tokio::sync::broadcast;

    /// Grind request keys for `dest`, answering the cost recall with `announced`.
    fn grind(
        dest: [u8; 16],
        announced: Option<f64>,
    ) -> tokio::task::JoinHandle<Result<EphemeralKeys, LinkStampError>> {
        let (tx, mut rx) = mpsc::channel(4);
        tokio::spawn(async move {
            let grind = link_request_keys(&tx, dest);
            tokio::pin!(grind);
            loop {
                tokio::select! {
                    keys = &mut grind => return keys,
                    Some(message) = rx.recv() => match message {
                        TransportMessage::Rpc {
                            query: TransportQuery::RecallLinkCost { dest: asked },
                            response_tx,
                        } => {
                            assert_eq!(asked, dest);
                            let _ = response_tx.send(TransportQueryResponse::FloatResult(announced));
                        }
                        other => panic!("expected link cost recall, got {other:?}"),
                    },
                }
            }
        })
    }

    async fn next_for(events: &mut broadcast::Receiver<StampEvent>, dest: [u8; 16]) -> StampEvent {
        let next = async {
            loop {
                match events.recv().await {
                    Ok(event) if event.destination_hash() == dest => return event,
                    Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => panic!("stamp events closed"),
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(20), next)
            .await
            .expect("a stamp event")
    }

    #[tokio::test(flavor = "current_thread")]
    async fn request_keys_meet_the_announced_cost_on_a_current_thread_runtime() {
        let _settings = test_settings::exclusive(StampPolicy::default()).await;
        let mut events = stamp_events::subscribe();
        let dest = [0x3C; 16];
        let keys = grind(dest, Some(6.0)).await.unwrap().unwrap();
        let request = LinkRequestData::pack(&keys, SignallingData::new(1, 500));
        assert!(link_request_stamp_valid(&dest, &request, 6.0));
        assert_eq!(
            next_for(&mut events, dest).await,
            StampEvent::LinkRequestStampStarted {
                destination_hash: dest,
                cost: 6.0,
                announced: true
            }
        );
        assert!(matches!(
            next_for(&mut events, dest).await,
            StampEvent::LinkRequestStampFinished { cost: 6.0, .. }
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_destination_without_an_announced_cost_is_stamped_at_lr_cost() {
        let _settings = test_settings::exclusive(StampPolicy::default()).await;
        let mut events = stamp_events::subscribe();
        let dest = [0x3D; 16];
        let keys = grind(dest, None).await.unwrap().unwrap();
        let request = LinkRequestData::pack(&keys, SignallingData::new(1, 500));
        assert!(link_request_stamp_valid(&dest, &request, 12.5));
        assert_eq!(
            next_for(&mut events, dest).await,
            StampEvent::LinkRequestStampStarted {
                destination_hash: dest,
                cost: 12.5,
                announced: false
            }
        );
        assert!(matches!(
            next_for(&mut events, dest).await,
            StampEvent::LinkRequestStampFinished { cost: 12.5, .. }
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_stamp_past_lr_stamp_timeout_is_reported_timed_out() {
        let _settings = test_settings::exclusive(StampPolicy {
            lr_stamp_timeout: 0.02,
            ..StampPolicy::default()
        })
        .await;
        let mut events = stamp_events::subscribe();
        let dest = [0x3E; 16];
        assert_eq!(
            grind(dest, Some(40.0)).await.unwrap().err(),
            Some(LinkStampError::Stopped)
        );
        assert!(matches!(
            next_for(&mut events, dest).await,
            StampEvent::LinkRequestStampStarted { cost: 40.0, .. }
        ));
        assert!(matches!(
            next_for(&mut events, dest).await,
            StampEvent::LinkRequestStampTimedOut { cost: 40.0, .. }
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn an_abandoned_link_request_reports_its_stamp_cancelled() {
        let _settings = test_settings::exclusive(StampPolicy::default()).await;
        let mut events = stamp_events::subscribe();
        let dest = [0x3F; 16];
        let grinding = grind(dest, Some(40.0));
        assert!(matches!(
            next_for(&mut events, dest).await,
            StampEvent::LinkRequestStampStarted { .. }
        ));
        grinding.abort();
        assert!(matches!(grinding.await, Err(error) if error.is_cancelled()));
        assert!(matches!(
            next_for(&mut events, dest).await,
            StampEvent::LinkRequestStampCancelled { cost: 40.0, .. }
        ));
    }
}
