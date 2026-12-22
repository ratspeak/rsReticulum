//! Destination stamps for announces, generated off the async runtime.
//!
//! Python reference (1.6.0): `Destination.announce`, `_await_stamp` and
//! `_announce` (`RNS/Destination.py`), the stamper queue
//! (`RNS/Transport.py`) and stamp persistence
//! (`RNS/Stamps.py`). One worker thread serves every destination of
//! the process, one job at a time. An announce requested while its stamp is
//! missing or below target is parked and sent when the stamp is ready.

use std::collections::VecDeque;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::time::Instant;

use rns_identity::announce::AnnounceStampExt;
use rns_identity::destination::{
    Destination, DestinationError, Direction, load_destination_stamp, store_destination_stamp,
};
use rns_identity::identity::Identity;
use rns_identity::stamps::{NETWORK_STAMP_SIZE, StampControl, generate_stamp};
use rns_transport::stamps::{STAMPER_AN_QUEUE_LENGTH, STAMPER_PR_QUEUE_LENGTH, StampPolicy};
use tokio::sync::mpsc;

use crate::stamp_events::{self, StampEvent};

/// A destination stamp and its value.
pub type DestinationStamp = ([u8; NETWORK_STAMP_SIZE], f64);

#[derive(Clone, Default)]
struct Settings {
    policy: StampPolicy,
    storage_dir: Option<PathBuf>,
}

static SETTINGS: RwLock<Option<Settings>> = RwLock::new(None);

/// Set the process stamp policy and storage root, as Python keeps them on
/// `Transport` and `Reticulum.storagepath`. `init` calls this; embedders that
/// run without `init` call it themselves before creating destinations.
pub fn configure(policy: StampPolicy, storage_dir: Option<PathBuf>) {
    let mut settings = SETTINGS.write().unwrap_or_else(|e| e.into_inner());
    *settings = Some(Settings {
        policy,
        storage_dir,
    });
}

fn settings() -> Settings {
    SETTINGS
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or_default()
}

/// The configured process stamp policy, or the defaults.
pub fn policy() -> StampPolicy {
    settings().policy
}

/// Python constructor behaviour: an inbound destination whose identity holds
/// a private key loads a stored stamp of at least `DESTINATION_COST`.
pub fn load_stored_stamp(destination: &mut Destination, identity: &Identity) {
    let Settings {
        policy,
        storage_dir,
    } = settings();
    if destination.direction != Direction::In
        || !identity.has_private_key()
        || !policy.stamp_destinations
    {
        return;
    }
    let Some(storage_dir) = storage_dir else {
        return;
    };
    let material = destination.stamp_material(&identity.get_public_key());
    if let Some((stamp, value)) = load_destination_stamp(
        &storage_dir,
        &destination.hash,
        &material,
        policy.destination_cost,
    ) {
        destination.set_destination_stamp(stamp, value);
        tracing::debug!(value, dest = %destination, "loaded destination stamp");
    }
}

/// Result of one generation job.
#[derive(Debug, Clone, Copy)]
pub struct StampOutcome {
    pub stamp: Option<DestinationStamp>,
}

struct Job {
    owner: u64,
    destination_hash: [u8; 16],
    material: Vec<u8>,
    target: f64,
    storage_dir: Option<PathBuf>,
    cancel: Arc<AtomicBool>,
    reply: mpsc::UnboundedSender<StampOutcome>,
}

#[derive(Default)]
struct Queues {
    path_responses: VecDeque<Job>,
    announces: VecDeque<Job>,
}

struct Worker {
    queues: Mutex<Queues>,
    ready: Condvar,
}

static WORKER: OnceLock<Arc<Worker>> = OnceLock::new();
static NEXT_OWNER: AtomicU64 = AtomicU64::new(1);

fn worker() -> &'static Arc<Worker> {
    WORKER.get_or_init(|| {
        let worker = Arc::new(Worker {
            queues: Mutex::new(Queues::default()),
            ready: Condvar::new(),
        });
        let shared = worker.clone();
        if let Err(error) = std::thread::Builder::new()
            .name("rns-destination-stamper".into())
            .spawn(move || run_worker(&shared))
        {
            tracing::error!(%error, "could not start the destination stamp worker");
        }
        worker
    })
}

enum Priority {
    PathResponse,
    Announce,
}

/// Python `WorkerQueues.put`: drop a queued job with the same key, then
/// refuse when the priority's queue is full.
fn submit(job: Job, priority: Priority) -> bool {
    let worker = worker();
    let mut queues = worker.queues.lock().unwrap_or_else(|e| e.into_inner());
    queues
        .path_responses
        .retain(|queued| queued.owner != job.owner);
    queues.announces.retain(|queued| queued.owner != job.owner);
    let (queue, capacity) = match priority {
        Priority::PathResponse => (&mut queues.path_responses, STAMPER_PR_QUEUE_LENGTH),
        Priority::Announce => (&mut queues.announces, STAMPER_AN_QUEUE_LENGTH),
    };
    if queue.len() >= capacity {
        return false;
    }
    queue.push_back(job);
    worker.ready.notify_one();
    true
}

/// Move a queued announce job to the path-response queue, if it is still queued.
fn promote(owner: u64) {
    let worker = worker();
    let mut queues = worker.queues.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(index) = queues.announces.iter().position(|job| job.owner == owner)
        && queues.path_responses.len() < STAMPER_PR_QUEUE_LENGTH
        && let Some(job) = queues.announces.remove(index)
    {
        queues.path_responses.push_back(job);
    }
}

fn run_worker(worker: &Worker) {
    loop {
        let job = {
            let mut queues = worker.queues.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if let Some(job) = queues.path_responses.pop_front() {
                    break job;
                }
                if let Some(job) = queues.announces.pop_front() {
                    break job;
                }
                queues = worker.ready.wait(queues).unwrap_or_else(|e| e.into_inner());
            }
        };
        if job.cancel.load(Ordering::Relaxed) || job.reply.is_closed() {
            continue;
        }
        let stamp = stamp_for(&job);
        let _ = job.reply.send(StampOutcome { stamp });
    }
}

/// The load-or-generate step of `Destination._await_stamp`.
fn stamp_for(job: &Job) -> Option<DestinationStamp> {
    let dest = hex::encode(job.destination_hash);
    if let Some(dir) = job.storage_dir.as_deref()
        && let Some(stamp) =
            load_destination_stamp(dir, &job.destination_hash, &job.material, job.target)
    {
        return Some(stamp);
    }
    let ctl = StampControl {
        cancel: job.cancel.clone(),
        deadline: None,
        threads: std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN),
    };
    let destination_hash = job.destination_hash;
    stamp_events::publish(StampEvent::DestinationStampStarted {
        destination_hash,
        target: job.target,
    });
    let started = Instant::now();
    let result = generate_stamp(&job.material, job.target, 0, NETWORK_STAMP_SIZE, &ctl);
    let elapsed = started.elapsed();
    let generated = match result {
        Ok(Some((stamp, value))) => {
            let stamp: [u8; NETWORK_STAMP_SIZE] = stamp
                .try_into()
                .expect("generated with the network stamp size");
            (stamp, value)
        }
        Ok(None) => {
            tracing::debug!(%dest, "destination stamp generation failed or was aborted");
            stamp_events::publish(if job.cancel.load(Ordering::Relaxed) {
                StampEvent::DestinationStampCancelled {
                    destination_hash,
                    elapsed,
                }
            } else {
                StampEvent::DestinationStampFailed {
                    destination_hash,
                    elapsed,
                }
            });
            return None;
        }
        Err(error) => {
            tracing::debug!(%dest, %error, "destination stamp generation failed");
            stamp_events::publish(StampEvent::DestinationStampFailed {
                destination_hash,
                elapsed,
            });
            return None;
        }
    };
    stamp_events::publish(StampEvent::DestinationStampFinished {
        destination_hash,
        value: generated.1,
        elapsed,
    });
    match job.storage_dir.as_deref() {
        Some(dir) => {
            if let Err(error) =
                store_destination_stamp(dir, &job.destination_hash, &generated.0, generated.1)
            {
                tracing::warn!(%dest, %error, "an error occurred while persisting destination stamp");
            }
        }
        None => tracing::warn!("no storage path available, destination stamp not persisted"),
    }
    tracing::debug!(%dest, value = generated.1, "generated and persisted destination stamp");
    Some(generated)
}

/// A destination stamp being made ahead of the destination's first announce.
/// Dropping it cancels a job that has not finished.
pub struct PreparedStamp {
    rx: mpsc::UnboundedReceiver<StampOutcome>,
    cancel: Arc<AtomicBool>,
}

impl PreparedStamp {
    /// The stamp once made and saved; `None` when generation failed or was cancelled.
    pub async fn ready(mut self) -> Option<DestinationStamp> {
        self.rx.recv().await.and_then(|outcome| outcome.stamp)
    }
}

impl Drop for PreparedStamp {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

/// Make and save `destination`'s stamp on the stamper worker without
/// announcing, so its first announce loads it instead of waiting. `None` when
/// the policy does not stamp, the destination already holds a stamp at its
/// target, or the queue is full.
pub fn prepare(destination: &Destination, identity: &Identity) -> Option<PreparedStamp> {
    let Settings {
        policy,
        storage_dir,
    } = settings();
    if !policy.stamp_destinations {
        return None;
    }
    let target = destination.target_value(policy.destination_value);
    if destination.destination_stamp_meets(target) {
        return None;
    }
    let (reply, rx) = mpsc::unbounded_channel();
    let cancel = Arc::new(AtomicBool::new(false));
    let job = Job {
        owner: NEXT_OWNER.fetch_add(1, Ordering::Relaxed),
        destination_hash: destination.hash,
        material: destination
            .stamp_material(&identity.get_public_key())
            .to_vec(),
        target,
        storage_dir,
        cancel: cancel.clone(),
        reply,
    };
    submit(job, Priority::Announce).then_some(PreparedStamp { rx, cancel })
}

/// What to do with a requested announce.
pub enum Admission<T> {
    /// Build and send now, with this extension when stamping is on.
    Ready(T, Option<AnnounceStampExt>),
    /// Parked until the stamp is ready.
    Queued,
    /// The stamper queue is full; Python drops the announce.
    Dropped(T),
}

/// Per-destination stamp state for an owner's event loop, shaped like
/// Python's stamp queue: the announce that started the job is in progress and
/// leaves first; parked path responses follow in order, then the parked
/// announce, which coalesces to the latest.
pub struct DestinationStamps<T> {
    owner: u64,
    tx: mpsc::UnboundedSender<StampOutcome>,
    rx: mpsc::UnboundedReceiver<StampOutcome>,
    in_progress: Option<(T, bool)>,
    parked_path_responses: VecDeque<T>,
    parked_announce: Option<T>,
    job: Option<Arc<AtomicBool>>,
}

impl<T> Default for DestinationStamps<T> {
    fn default() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self {
            owner: NEXT_OWNER.fetch_add(1, Ordering::Relaxed),
            tx,
            rx,
            in_progress: None,
            parked_path_responses: VecDeque::new(),
            parked_announce: None,
            job: None,
        }
    }
}

impl<T> DestinationStamps<T> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Python `Destination.announce` dispatch, without blocking the caller.
    pub fn admit(
        &mut self,
        destination: &Destination,
        identity: &Identity,
        path_response: bool,
        item: T,
    ) -> Admission<T> {
        let Settings {
            policy,
            storage_dir,
        } = settings();
        if !policy.stamp_destinations {
            return Admission::Ready(item, None);
        }
        let target = destination.target_value(policy.destination_value);
        if destination.destination_stamp_meets(target) {
            return Admission::Ready(item, destination.announce_stamp_ext(policy.lr_cost));
        }
        if self.job.is_some() {
            if path_response {
                if self.parked_path_responses.len() >= STAMPER_PR_QUEUE_LENGTH {
                    tracing::debug!(dest = %destination, "stamp queue full, dropping announce");
                    return Admission::Dropped(item);
                }
                self.parked_path_responses.push_back(item);
                promote(self.owner);
                announce_held(destination, true);
            } else if self.parked_announce.replace(item).is_none() {
                // One replacing a parked announce was already reported held.
                announce_held(destination, false);
            }
            return Admission::Queued;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let job = Job {
            owner: self.owner,
            destination_hash: destination.hash,
            material: destination
                .stamp_material(&identity.get_public_key())
                .to_vec(),
            target,
            storage_dir,
            cancel: cancel.clone(),
            reply: self.tx.clone(),
        };
        let priority = if path_response {
            Priority::PathResponse
        } else {
            Priority::Announce
        };
        if submit(job, priority) {
            self.job = Some(cancel);
            self.in_progress = Some((item, path_response));
            announce_held(destination, path_response);
            return Admission::Queued;
        }
        tracing::debug!(dest = %destination, "stamp queue full, dropping announce");
        Admission::Dropped(item)
    }

    /// Wait for the in-flight job. Cancellation safe.
    pub async fn recv(&mut self) -> StampOutcome {
        match self.rx.recv().await {
            Some(outcome) => outcome,
            // This value holds a sender, so the channel cannot close.
            None => std::future::pending().await,
        }
    }

    pub fn try_recv(&mut self) -> Option<StampOutcome> {
        self.rx.try_recv().ok()
    }

    /// Install a finished stamp and release the announce in progress, then the
    /// parked path responses, then the parked announce. A failed job cancels
    /// them, as `_announce` does.
    pub fn complete(
        &mut self,
        destination: &mut Destination,
        identity: &Identity,
        outcome: StampOutcome,
    ) -> Vec<(T, Option<AnnounceStampExt>)> {
        self.job = None;
        let in_progress = self.in_progress.take();
        let Some((stamp, value)) = outcome.stamp else {
            let cancelled = usize::from(in_progress.is_some())
                + self.parked_path_responses.len()
                + usize::from(self.parked_announce.is_some());
            self.parked_path_responses.clear();
            self.parked_announce = None;
            if cancelled > 0 {
                tracing::warn!(dest = %destination,
                    "could not generate destination stamp, announce emission cancelled");
            }
            return Vec::new();
        };
        destination.set_destination_stamp(stamp, value);
        let mut parked: Vec<(T, bool)> = in_progress.into_iter().collect();
        parked.extend(
            self.parked_path_responses
                .drain(..)
                .map(|item| (item, true)),
        );
        parked.extend(self.parked_announce.take().map(|item| (item, false)));
        let mut ready = Vec::new();
        for (item, path_response) in parked {
            match self.admit(destination, identity, path_response, item) {
                Admission::Ready(item, ext) => {
                    stamp_events::publish(StampEvent::AnnounceReleased {
                        destination_hash: destination.hash,
                        path_response,
                    });
                    ready.push((item, ext));
                }
                Admission::Queued | Admission::Dropped(_) => {}
            }
        }
        ready
    }
}

fn announce_held(destination: &Destination, path_response: bool) {
    stamp_events::publish(StampEvent::AnnounceHeld {
        destination_hash: destination.hash,
        path_response,
    });
}

impl<T> Drop for DestinationStamps<T> {
    fn drop(&mut self) {
        if let Some(cancel) = self.job.take() {
            cancel.store(true, Ordering::Relaxed);
        }
    }
}

/// Build an announce packet for an owner without an event loop, waiting for
/// the destination stamp when the policy stamps destinations. `Ok(None)`
/// means emission was cancelled or dropped, as Python's `_announce` returns.
pub async fn announce_packet(
    destination: &mut Destination,
    identity: &Identity,
    app_data: Option<&[u8]>,
    ratchet: Option<&[u8; 32]>,
    path_response: bool,
    tag: Option<&[u8]>,
) -> Result<Option<Vec<u8>>, DestinationError> {
    let mut stamps = DestinationStamps::new();
    let ext = match stamps.admit(destination, identity, path_response, ()) {
        Admission::Ready((), ext) => ext,
        Admission::Dropped(()) => return Ok(None),
        Admission::Queued => {
            let outcome = stamps.recv().await;
            match stamps.complete(destination, identity, outcome).pop() {
                Some(((), ext)) => ext,
                None => return Ok(None),
            }
        }
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    let time = rns_identity::destination::AnnounceTime::new(now as u64, now)?;
    destination
        .announce_packet_with_ext_at(
            identity,
            app_data,
            ratchet,
            path_response,
            tag,
            time,
            ext.as_ref(),
        )
        .map(Some)
}

/// Tests share the process stamp settings. Each `init` writes them, so starts
/// run alongside each other but never alongside a test that holds a guard, and
/// leave destination stamping off.
#[cfg(test)]
pub(crate) mod test_settings {
    use std::future::Future;
    use std::path::PathBuf;

    use rns_transport::stamps::StampPolicy;
    use tokio::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

    /// Tests that stamp hold this shared; tests that change the process
    /// settings hold it exclusively. The worker and settings are process-wide.
    static LOCK: RwLock<()> = RwLock::const_new(());

    /// Exclusive settings; on release destination stamping goes off again, so a
    /// shared holder never stamps at another test's policy.
    pub(crate) struct Exclusive {
        _guard: RwLockWriteGuard<'static, ()>,
    }

    impl Drop for Exclusive {
        fn drop(&mut self) {
            super::configure(unstamped_policy(), None);
        }
    }

    /// Destination stamping off, with no test changing it while held.
    pub(crate) async fn shared() -> RwLockReadGuard<'static, ()> {
        resting(LOCK.read().await)
    }

    pub(crate) fn blocking_shared() -> RwLockReadGuard<'static, ()> {
        resting(LOCK.blocking_read())
    }

    fn resting(guard: RwLockReadGuard<'static, ()>) -> RwLockReadGuard<'static, ()> {
        if super::SETTINGS
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_none()
        {
            super::configure(unstamped_policy(), None);
        }
        guard
    }

    /// Upstream 1.6.1's switches with destination stamping off: 1.6.2 also
    /// enforces stamps and always stamps link requests, which such tests opt out of.
    pub(crate) fn unstamped_policy() -> StampPolicy {
        StampPolicy {
            stamp_destinations: false,
            stamps_enforced: false,
            lr_stamps_enforced: false,
            always_stamp_lrs: false,
            ..StampPolicy::default()
        }
    }

    /// Destination stamping and enforcement off while held.
    pub(crate) async fn unstamped() -> Exclusive {
        exclusive(unstamped_policy()).await
    }

    /// This policy, without a storage root, while held.
    pub(crate) async fn exclusive(policy: StampPolicy) -> Exclusive {
        let guard = LOCK.write().await;
        super::configure(policy, None);
        Exclusive { _guard: guard }
    }

    pub(crate) fn blocking_unstamped() -> Exclusive {
        blocking_exclusive(unstamped_policy(), None)
    }

    /// These settings while held.
    pub(crate) fn blocking_exclusive(
        policy: StampPolicy,
        storage_dir: Option<PathBuf>,
    ) -> Exclusive {
        let guard = LOCK.blocking_write();
        super::configure(policy, storage_dir);
        Exclusive { _guard: guard }
    }

    /// Held exclusively across a start, which configures the process policy;
    /// dropping it leaves destination stamping off.
    pub(crate) struct Starting {
        _guard: RwLockWriteGuard<'static, ()>,
    }

    impl Drop for Starting {
        fn drop(&mut self) {
            super::configure(unstamped_policy(), None);
        }
    }

    pub(crate) async fn starting() -> Starting {
        Starting {
            _guard: LOCK.write().await,
        }
    }

    pub(crate) async fn around_init<F: Future>(init: F) -> F::Output {
        let _starting = starting().await;
        init.await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rns_identity::destination::DestType;

    #[test]
    fn default_policy_holds_announces_until_a_stamp_meets_the_target() {
        let _settings = test_settings::blocking_exclusive(StampPolicy::default(), None);
        let identity = Identity::new();
        let mut destination = Destination::new(
            Some(&identity),
            Direction::In,
            DestType::Single,
            "test.default.stamping",
        )
        .unwrap();
        let mut stamps = DestinationStamps::new();
        assert!(matches!(
            stamps.admit(&destination, &identity, false, 1u8),
            Admission::Queued
        ));
        drop(stamps);

        destination.set_destination_stamp([7; NETWORK_STAMP_SIZE], 24.5);
        let mut stamps = DestinationStamps::new();
        assert!(matches!(
            stamps.admit(&destination, &identity, false, 2u8),
            Admission::Queued
        ));
        drop(stamps);

        destination.set_destination_stamp([7; NETWORK_STAMP_SIZE], 25.0);
        let mut stamps = DestinationStamps::new();
        let Admission::Ready(3u8, Some(ext)) = stamps.admit(&destination, &identity, false, 3u8)
        else {
            panic!("a held stamp at the target announces at once");
        };
        assert_eq!(ext.stamp, [7; NETWORK_STAMP_SIZE]);
        assert_eq!(ext.lr_cost, 12.5);
    }

    fn quick_policy() -> StampPolicy {
        StampPolicy {
            destination_cost: 6.0,
            destination_value: 8.0,
            ..StampPolicy::default()
        }
    }

    fn scratch_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rns-prepare-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Python's stamper finishes the announce it is generating for before it
    /// takes a queued path response, so a registration path response cannot
    /// overtake the application's own first announce.
    #[test]
    fn the_announce_that_started_a_stamp_leaves_first() {
        let _settings = test_settings::blocking_exclusive(quick_policy(), None);
        let identity = Identity::new();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        for (first, second) in [
            ((false, "announce"), (true, "path response")),
            ((true, "path response"), (false, "announce")),
        ] {
            let mut destination = Destination::new(
                Some(&identity),
                Direction::In,
                DestType::Single,
                "test.stamp.order",
            )
            .unwrap();
            let mut stamps = DestinationStamps::new();
            for (path_response, name) in [first, second] {
                assert!(matches!(
                    stamps.admit(&destination, &identity, path_response, name),
                    Admission::Queued
                ));
            }
            let outcome = runtime.block_on(stamps.recv());
            let order: Vec<_> = stamps
                .complete(&mut destination, &identity, outcome)
                .into_iter()
                .map(|(name, _)| name)
                .collect();
            assert_eq!(order, [first.1, second.1]);
        }
    }

    #[test]
    fn held_announces_and_the_stamp_made_for_them_are_reported() {
        let _settings = test_settings::blocking_exclusive(quick_policy(), None);
        let mut events = stamp_events::subscribe();
        let identity = Identity::new();
        let mut destination = Destination::new(
            Some(&identity),
            Direction::In,
            DestType::Single,
            "test.stamp.events",
        )
        .unwrap();
        let hash = destination.hash;
        let mut stamps = DestinationStamps::new();
        for path_response in [false, true] {
            assert!(matches!(
                stamps.admit(&destination, &identity, path_response, ()),
                Admission::Queued
            ));
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let outcome = runtime.block_on(stamps.recv());
        assert_eq!(
            stamps.complete(&mut destination, &identity, outcome).len(),
            2
        );

        let events = stamp_events::test_support::drain(&mut events, hash);
        let held = |path_response| StampEvent::AnnounceHeld {
            destination_hash: hash,
            path_response,
        };
        let released = |path_response| StampEvent::AnnounceReleased {
            destination_hash: hash,
            path_response,
        };
        // The worker can start before the announce that queued it is reported held.
        let position = |wanted: &StampEvent| events.iter().position(|event| event == wanted);
        let started = StampEvent::DestinationStampStarted {
            destination_hash: hash,
            target: 8.0,
        };
        let finished = events
            .iter()
            .position(|event| matches!(event, StampEvent::DestinationStampFinished { value, .. } if *value >= 8.0))
            .expect("finished");
        assert!(position(&held(false)) < position(&held(true)));
        assert!(position(&started).expect("started") < finished);
        assert_eq!(events[finished + 1..], [released(false), released(true)]);
        assert_eq!(events.len(), 6);
    }

    #[test]
    fn a_stamp_abandoned_while_generating_is_reported_cancelled() {
        let policy = StampPolicy {
            destination_value: 64.0,
            ..quick_policy()
        };
        let _settings = test_settings::blocking_exclusive(policy, None);
        let mut events = stamp_events::subscribe();
        let identity = Identity::new();
        let destination = Destination::new(
            Some(&identity),
            Direction::In,
            DestType::Single,
            "test.stamp.cancelled",
        )
        .unwrap();
        let mut stamps = DestinationStamps::new();
        assert!(matches!(
            stamps.admit(&destination, &identity, false, ()),
            Admission::Queued
        ));
        stamp_events::test_support::wait_for(&mut events, destination.hash, |event| {
            matches!(event, StampEvent::DestinationStampStarted { .. })
        });
        drop(stamps);
        stamp_events::test_support::wait_for(&mut events, destination.hash, |event| {
            matches!(event, StampEvent::DestinationStampCancelled { .. })
        });
    }

    #[test]
    fn prepare_saves_a_stamp_the_first_announce_loads_without_waiting() {
        let dir = scratch_dir("saves");
        let _settings = test_settings::blocking_exclusive(quick_policy(), Some(dir.clone()));
        let identity = Identity::new();
        let app = "test.prepare.saves";
        let destination =
            Destination::new(Some(&identity), Direction::In, DestType::Single, app).unwrap();
        let prepared = prepare(&destination, &identity).expect("a stamp to make");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let (_, value) = runtime.block_on(prepared.ready()).expect("made");
        assert!(value >= 8.0);

        // A destination built after it loads the saved stamp and announces at once.
        let mut later =
            Destination::new(Some(&identity), Direction::In, DestType::Single, app).unwrap();
        load_stored_stamp(&mut later, &identity);
        assert!(matches!(
            DestinationStamps::new().admit(&later, &identity, false, ()),
            Admission::Ready((), Some(_))
        ));
        assert!(prepare(&later, &identity).is_none(), "nothing left to make");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_stamp_made_before_the_network_starts_is_saved_where_init_loads_it() {
        let _settings = test_settings::blocking_unstamped();
        let dir = scratch_dir("early");
        std::fs::write(
            dir.join("config"),
            "[stamps]\n  destination_value = 8\n  destination_cost = 6\n",
        )
        .unwrap();
        let configdir = dir.to_str().unwrap();
        crate::reticulum::configure_destination_stamper(
            Some(configdir),
            &crate::reticulum::InitOptions::default(),
        )
        .unwrap();
        assert_eq!(policy().destination_value, 8.0);
        let identity = Identity::new();
        let app = "test.prepare.early";
        let destination =
            Destination::new(Some(&identity), Direction::In, DestType::Single, app).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime
            .block_on(prepare(&destination, &identity).unwrap().ready())
            .unwrap();
        let material = destination.stamp_material(&identity.get_public_key());
        assert!(
            load_destination_stamp(&dir.join("storage"), &destination.hash, &material, 6.0)
                .is_some()
        );

        // Without a config the defaults apply, and none is written.
        let bare = scratch_dir("bare");
        crate::reticulum::configure_destination_stamper(
            bare.to_str(),
            &crate::reticulum::InitOptions::default(),
        )
        .unwrap();
        assert_eq!(policy().destination_value, 25.0);
        assert!(!bare.join("config").exists());

        // A config the host keeps its own way is read its way.
        std::fs::write(bare.join("config"), b"sealed").unwrap();
        let mut options = crate::reticulum::InitOptions::default();
        assert!(crate::reticulum::configure_destination_stamper(bare.to_str(), &options).is_err());
        options.read_config = crate::reticulum::ReadConfig(|path| {
            assert_eq!(std::fs::read(path)?, b"sealed");
            Ok("[stamps]\n  destination_value = 9\n".into())
        });
        crate::reticulum::configure_destination_stamper(bare.to_str(), &options).unwrap();
        assert_eq!(policy().destination_value, 9.0);
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(bare);
    }

    #[test]
    fn prepare_does_nothing_when_destinations_are_not_stamped() {
        let _settings = test_settings::blocking_unstamped();
        let identity = Identity::new();
        let destination = Destination::new(
            Some(&identity),
            Direction::In,
            DestType::Single,
            "test.prepare.unstamped",
        )
        .unwrap();
        assert!(prepare(&destination, &identity).is_none());
    }
}
