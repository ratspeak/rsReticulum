use crate::now_f64;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::mpsc;
use tracing::{debug, error, trace, warn};

use crate::announce::AnnounceTable;
use crate::blackhole::BlackholeTable;
use crate::constants::*;
use crate::hashlist::PacketHashlist;
use crate::link_messages::PacketMetrics;
use crate::link_table::LinkTable;
use crate::messages::{
    InterfaceEntry, InterfaceId, InterfaceRole, TransportMessage, msg_variant_name,
};
pub use crate::path_discovery::DiscoveryPathRequest;
use crate::path_table::PathTable;
use crate::rate_limit::RateTable;
use crate::reverse_table::ReverseTable;
use crate::tunnel::TunnelTable;
use rns_wire::receipt::{PacketReceipt, ReceiptStatus};

mod announce_admission;
mod inbound;
mod link_endpoint;
mod maintenance;
mod options;
mod outbound;
mod path_recovery;
mod path_request_admission;
mod persistence;
mod recursive_discovery;
mod rpc;
mod store_worker;
mod tunnel_synthesis;
pub use options::{StorageRole, TransportActorOptions};
use rpc::InterfaceEvent;

// In-process Links need two distinguishable ingress edges even though both
// endpoints are owned by this actor. Real interface ids are allocated upward
// from one by the runtime, so reserve the top two values for this private
// duplex route. They never appear on the wire or in the interface registry.
const LOCAL_LINK_INITIATOR_INTERFACE: InterfaceId = InterfaceId::MAX;
const LOCAL_LINK_RESPONDER_INTERFACE: InterfaceId = InterfaceId::MAX - 1;
/// `Transport.register_destination`'s wait before a shared-instance client's
/// registration path-response announce.
const REGISTRATION_ANNOUNCE_DELAY: Duration = Duration::from_millis(250);

#[derive(Clone)]
struct LocalLinkRoute {
    initiator_tx: mpsc::Sender<crate::link_messages::DestinationEvent>,
    responder_tx: mpsc::Sender<crate::link_messages::DestinationEvent>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InterfaceSendOutcome {
    Sent,
    Full,
    Missing,
    Closed,
    Offline,
    NotOutbound,
    TooLarge,
}

struct LinkEndpointEntry {
    binding: crate::messages::LinkEndpointBinding,
    generation: Arc<()>,
    publication: Option<Arc<std::sync::atomic::AtomicU8>>,
    lifecycle_tx: mpsc::UnboundedSender<crate::messages::LinkEndpointLifecycleEvent>,
    egress: VecDeque<LinkEndpointQueuedPacket>,
    unbind_after_drain: bool,
}

struct LinkEndpointQueuedPacket {
    raw: Bytes,
    completion: Option<crate::link_endpoint_dispatch::LinkEndpointDispatchCompletion>,
}

/// Owns transport routing tables and processes mailbox/control-channel work
/// on one task. Configure it before calling `run`; use commands and replies
/// for running operations.
///
/// Driver counters, the blackhole snapshot and background persistence state
/// use shared atomics or locks. Sequential command handling is not a claim
/// that the entire transport has no shared state or locking.
pub struct TransportActor {
    rx: mpsc::Receiver<TransportMessage>,
    inbound_queues: Arc<crate::inbound_queues::InboundQueues>,
    inbound_rx: crate::inbound_queues::InboundReceivers,
    mailbox: mpsc::WeakSender<TransportMessage>,
    announce_dispatch_tx: mpsc::Sender<crate::announce_dispatch::AnnounceDispatchRequest>,
    announce_dispatch_rx: mpsc::Receiver<crate::announce_dispatch::AnnounceDispatchRequest>,
    pending_announce_admissions: VecDeque<announce_admission::PendingAnnounce>,
    announce_pressure: announce_admission::AnnouncePressure,
    offered_announces: HashMap<InterfaceId, announce_admission::OfferedAnnounce>,
    /// When the next queued announce may leave. The actor wakes then, as
    /// Python arms a timer for each wait (Interface.py, `process_announce_queue`).
    announce_drain_at: Option<f64>,
    persistence_tx: mpsc::Sender<()>,
    persistence_rx: mpsc::Receiver<()>,
    path_recovery_tx: mpsc::Sender<crate::path_recovery::PathRecoveryRequest>,
    path_recovery_rx: mpsc::Receiver<crate::path_recovery::PathRecoveryRequest>,
    link_endpoint_dispatch_tx:
        mpsc::Sender<crate::link_endpoint_dispatch::LinkEndpointDispatchRequest>,
    link_endpoint_dispatch_rx:
        mpsc::Receiver<crate::link_endpoint_dispatch::LinkEndpointDispatchRequest>,
    observe_local_link_routes: bool,
    local_link_route_attempts:
        HashMap<crate::path_recovery::FailedRouteAttempt, path_recovery::LocalLinkRouteAttempt>,

    path_table: PathTable,
    link_table: LinkTable,
    pub(crate) announce_table: AnnounceTable,
    /// Queued announces temporarily displaced while a known-path response
    /// occupies `announce_table`.
    pub(crate) held_announces: HashMap<[u8; 16], crate::announce::AnnounceEntry>,
    pub(crate) reverse_table: ReverseTable,
    pub(crate) tunnel_table: TunnelTable,
    pub(crate) packet_hashlist: PacketHashlist,
    pub(crate) rate_table: RateTable,
    rate_table_retain: f64,
    pub(crate) blackhole_table: BlackholeTable,
    /// Python's interface traffic count and top-level stats counters.
    traffic_count: rpc::TrafficCount,
    /// Python `preprocess_inbound`'s verdict on the frame being processed.
    inbound_verdict: inbound::InboundVerdict,
    /// Python `Transport.identity`, which signs tunnel syntheses.
    tunnel_identity: Option<Arc<rns_identity::identity::Identity>>,
    /// Where detach requests go; without one the actor deregisters itself.
    interface_control: Option<mpsc::UnboundedSender<crate::messages::InterfaceControl>>,
    /// Interfaces asked to detach; their frames are dropped until they go.
    detaching: HashSet<InterfaceId>,
    /// Python's `local_client_rssi_cache`, `_snr_cache` and `_q_cache`: one
    /// 512-entry list per metric, first match wins (Transport.py).
    pub(crate) packet_rssi_cache: VecDeque<([u8; 32], f32)>,
    pub(crate) packet_snr_cache: VecDeque<([u8; 32], f32)>,
    pub(crate) packet_q_cache: VecDeque<([u8; 32], f32)>,

    pub(crate) receipt_table: HashMap<[u8; 16], PacketReceipt>,
    /// Truncated packet hash to caller-supplied message ID for proof notifications.
    pub(crate) receipt_msg_ids: HashMap<[u8; 16], String>,
    /// Unbounded direct application proof sinks. They avoid bounded destination
    /// mailbox pressure, but a closed receiver still loses its notification.
    pub(crate) receipt_proof_txs:
        HashMap<[u8; 16], mpsc::UnboundedSender<crate::link_messages::DestinationEvent>>,
    /// Latest per-send receipt state for runtime observers. Watch receivers can
    /// skip intermediate updates; this is not an event log.
    pub(crate) receipt_updates:
        HashMap<[u8; 16], tokio::sync::watch::Sender<crate::messages::ReceiptUpdate>>,

    pub(crate) interfaces: HashMap<InterfaceId, InterfaceEntry>,

    pub(crate) local_destinations: HashSet<[u8; 16]>,
    /// Public keys of registered local destinations, for recall.
    pub(crate) local_destination_keys: HashMap<[u8; 16], [u8; 64]>,
    pub(crate) destination_channels:
        HashMap<[u8; 16], mpsc::Sender<crate::link_messages::DestinationEvent>>,
    /// App names of registered destinations; link-id channel aliases are not here.
    registered_destination_names: HashMap<[u8; 16], String>,
    /// RESOURCE_PRF packets this instance sent, which Python force-caches
    /// (Resource.py), with the time each was stored.
    proof_cache: HashMap<[u8; 32], (Bytes, f64)>,
    proof_cache_order: VecDeque<[u8; 32]>,
    /// Duplex routes for Links whose initiator and responder are registered
    /// on this same transport actor. Keeping both endpoints here avoids the
    /// single `destination_channels[link_id]` slot aliasing one side over the
    /// other after the responder registers the Link.
    local_link_routes: HashMap<[u8; 16], LocalLinkRoute>,
    // Only active caller-owned temporary destinations can allocate an attempt.
    pending_local_link_requests: HashMap<[u8; 16], HashMap<InterfaceId, crate::InterfaceOwnerId>>,
    /// Destination and path hops of each pending local Link request, Python's
    /// `link.expected_hops` (Link.py), until a proof re-balances it.
    pending_local_link_hops: HashMap<[u8; 16], ([u8; 16], Option<u8>)>,
    /// Destination of each sent local Link request, with the route it was
    /// sent on, until the Link is bound (established) or abandoned; Python's
    /// `pending_links`.
    pending_local_link_destinations:
        HashMap<[u8; 16], ([u8; 16], Option<path_recovery::RouteVersion>)>,
    /// Locally-owned established-Link endpoints. This is intentionally not
    /// the transit `link_table`: transit forwarding and local session
    /// ownership have different lifetimes and authority.
    link_endpoints: HashMap<([u8; 16], crate::messages::LinkEndpointRole), LinkEndpointEntry>,
    path_requests: HashMap<[u8; 16], f64>,
    // One canonical owner; detached public snapshots cannot mutate registrations.
    discovery_path_requests: HashMap<[u8; 16], recursive_discovery::DiscoveryOperation>,
    /// Destination hash plus request tag, current generation.
    discovery_pr_tags: HashSet<[u8; 32]>,
    /// Previous tag generation; a tag in either generation is a duplicate.
    discovery_pr_tags_prev: HashSet<[u8; 32]>,
    /// Failed-Link rediscovery requests awaiting throttled emission.
    pub(crate) pending_discovery_prs: VecDeque<PendingDiscoveryPathRequest>,
    // Only rejected driver admissions live here; successfully admitted targets
    // are never replayed by this owner. The public discovery records stay ABI/API
    // compatible and continue to describe operation scheduling, not radio TX.
    pending_path_request_admissions: VecDeque<path_request_admission::PendingAdmission>,
    /// Destination/interface pairs barred from new path installation until their
    /// Unix-seconds deadline. Suppression does not remove an existing path or
    /// guarantee discovery of an alternative.
    pub(crate) path_interface_suppressions: HashMap<([u8; 16], InterfaceId), f64>,
    last_discovery_pr_tx: f64,
    /// External interface waiting for a path response from a local shared client.
    pending_local_path_requests: HashMap<[u8; 16], InterfaceId>,
    /// Legacy separate path-state map, cleared on shared-connection reset.
    /// Current path-state queries use `PathTable`'s state instead.
    pub(crate) path_states: HashMap<[u8; 16], PathState>,

    /// AwaitPath reply channels and registration times in Unix seconds.
    /// Maintenance expires pending waiters after 15 seconds; callers needing a
    /// strict deadline must bound mailbox admission and reply waiting themselves.
    pub(crate) path_waiters: HashMap<[u8; 16], Vec<(tokio::sync::oneshot::Sender<bool>, f64)>>,

    last_tables_cull: f64,
    /// Last never-used path pool check; starts at construction so the first
    /// check waits one interval (Transport.py).
    path_pool_last_checked: f64,
    /// Destinations with a path request admitted and not yet answered
    /// (Python `inflight_path_requests`), with the admission time.
    pub(crate) inflight_path_requests: HashMap<[u8; 16], f64>,
    last_receipts_check: f64,
    last_announces_check: f64,
    /// Last on-disk announce-cache sweep. Storage init sets it 60 s ahead so
    /// the first sweep is deferred like Python's.
    last_announce_cache_sweep: f64,
    last_known_destinations_clean: f64,
    last_known_destinations_flush: f64,
    /// Last full persist (scheduled or requested by a departing local client).
    last_data_persist: f64,
    last_blackhole_check: f64,
    last_rate_cull: f64,
    last_held_announce_check: f64,

    pub(crate) is_transport_enabled: bool,
    /// Hash used for wire-facing transport identifiers and local next-hop
    /// answers. Derived from the internal or ephemeral hash by identity policy;
    /// it is not itself a signing key.
    pub(crate) transport_identity_hash: Option<[u8; 16]>,
    /// Configured internal identity hash supplied by `SetTransportIdentity`.
    /// Identity policy uses it directly when forwarding or static identity is
    /// enabled. This actor does not derive RPC keys from it or retain a private key.
    pub(crate) internal_identity_hash: Option<[u8; 16]>,
    /// Optional ephemeral hash used when forwarding and static identity are
    /// disabled. Policy lazily generates it once per actor if not pre-seeded.
    /// The runtime can supply a hash from an identity it owns; this field alone
    /// contains no key and makes no claim about other services' identity choices.
    pub(crate) ephemeral_identity_hash: Option<[u8; 16]>,
    /// Use the configured internal hash even when forwarding is disabled.
    /// Default false; configure before identity policy is applied by
    /// `SetTransportIdentity` or `SetTransportEnabled`.
    pub(crate) static_transport_identity: bool,
    /// [`TransportActorOptions::known_destinations_max`].
    known_destinations_max: Option<usize>,
    /// Replacement hop byte for eligible locally originated egress; zero disables
    /// it. The actor stores this byte without choosing or validating a random
    /// range. Not every packet or interface is eligible for replacement.
    pub(crate) local_hops_delta: u8,
    /// Allowed external source hashes for on-disk blackhole loading. Changing
    /// this vector alone does not reload or purge the table.
    pub(crate) blackhole_sources: Vec<[u8; 16]>,
    /// Network stamp policy from configuration and constructor switches.
    pub(crate) stamp_policy: crate::stamps::StampPolicy,
    /// Destination-type announce filter from `[filter]` and application requests.
    pub(crate) destination_filter: crate::destination_filter::DestinationTypeFilter,
    /// Python `Transport.HOP_LIMITER`: inbound packets with this many wire hops
    /// or more are dropped.
    pub(crate) hop_limiter: u8,
    /// Shared set of currently blackholed identity hashes for runtime Link checks.
    /// Managed mutation/cull paths rebuild it and filter expired entries. Direct
    /// table mutation does not publish a snapshot; a poisoned snapshot lock
    /// prevents publication.
    pub(crate) blackholed_snapshot: Arc<std::sync::RwLock<HashSet<[u8; 16]>>>,
    /// Per-packet announce validation results (Identity.py).
    pub(crate) announce_validation: crate::announce_validation::AnnounceValidationCache,
    /// Path-request stamp worker and generated-stamp cache (Transport.py).
    pub(crate) pr_stamper: crate::pr_stamper::PathRequestStamper,

    /// Whether this actor currently uses a shared-instance peer. Routing policy
    /// uses that peer and reconnect handling invalidates prior routing state.
    is_shared_instance: bool,
    /// Sticky process-mode marker for shared-instance clients. It remains true
    /// after a shared connection drops so shutdown cannot persist an empty
    /// local routing table over the real shared instance's cache.
    shared_instance_client_mode: bool,

    /// Trusted persistence root. Prefer `initialize_storage` to assigning this
    /// field when saved state must also be loaded.
    pub(crate) storage_dir: Option<PathBuf>,
    /// Who owns `storage_dir`; fixed when storage is initialised.
    pub(crate) storage_role: StorageRole,
    /// One-shot guard for lazy packet-hashlist restore. The hashlist is only
    /// authoritative on an enabled transport node that is not a shared
    /// instance client, so startup cannot load it before those roles are
    /// known.
    hashlist_load_attempted: bool,

    /// Unix time of the last routing-save request or attempt, not confirmation
    /// of successful persistence. Zero makes the first dirty periodic save eligible.
    pub(crate) last_state_save: f64,

    /// Requests a periodic routing-state save. Maintenance and managed mutations
    /// set it; queued/synchronous save paths can clear it before success is known.
    /// It is not a reliable comparison between memory and durable disk state.
    pub(crate) state_dirty: bool,
    /// Pending known-destination and ratchet writes, and the store they go to
    /// (Python `Identity.known_destinations_store`).
    kd: store_worker::KdState,
    /// Whether an asynchronous routing writer is in flight. The separate
    /// publication lock and generation counter coordinate queued and synchronous
    /// snapshots; this flag alone is not a cross-process writer lock.
    pub(crate) routing_save_in_flight: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Monotonic claim used to prevent an older queued routing snapshot from
    /// replacing a newer synchronous/shutdown snapshot.
    pub(crate) routing_save_generation: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// Serializes routing snapshot publication while generation ordering
    /// decides whether a queued writer is still current.
    pub(crate) routing_save_lock: std::sync::Arc<std::sync::Mutex<()>>,
    pub(crate) hashlist_save_in_flight: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// `packet_hashlist.revision()` as last loaded or saved.
    pub(crate) hashlist_saved_revision: u64,

    /// Persisted path entries waiting on their interface to re-register.
    /// Drained by `drain_pending_for_interface` on `RegisterInterface`.
    pub(crate) pending_path_entries: Vec<crate::persistence::PersistedPathEntry>,

    /// Announce metadata keyed by destination hash. Fresh network input is
    /// validated before caching, but restored local metadata is trusted and queries
    /// do not re-verify signatures.
    pub(crate) recent_announces: HashMap<[u8; 16], RecentAnnounce>,

    /// Grace window before cache cleaning runs — protects freshly restored
    /// entries from being aged out before real traffic refreshes them.
    startup_complete: bool,
    startup_time: f64,

    /// Cumulative counted failures when trying destination delivery channels.
    /// This is not a complete transport-loss counter.
    pub(crate) channel_drops: u64,

    announce_handlers: Vec<AnnounceHandlerRegistration>,
    next_announce_handler_id: u64,

    /// Shared foreground flag, observed on maintenance ticks. A falling edge
    /// requests asynchronous persistence and a rising edge resets maintenance
    /// checks. Only the `mobile-throttle` feature changes the background tick
    /// period to 2 seconds; neither transition guarantees completed disk writes.
    pub(crate) is_foreground: Arc<AtomicBool>,
}

/// Cached announce metadata used by diagnostics and path/identity lookups.
/// Raw announce packets, when saved, live under `cache/announces/<packet_hash>`
/// and can be replayed by cache requests. This record itself carries no
/// signature-verification evidence: local persistence is a trusted input.
/// `retained` prevents age-based cleanup, not explicit cache clearing.
#[derive(Debug, Clone)]
pub struct RecentAnnounce {
    pub dest_hash: [u8; 16],
    pub hops: u8,
    pub app_data: Option<Vec<u8>>,
    /// Announce receive time in Unix seconds; using the destination does not
    /// refresh it. See `last_used`.
    pub timestamp: f64,
    pub public_key: Option<[u8; 64]>,
    pub ratchet: Option<[u8; 32]>,
    /// When `ratchet` was first received; it expires `RATCHET_EXPIRY` later.
    pub ratchet_received: Option<f64>,
    /// Disk-cache key for the raw announce. `None` for legacy entries whose
    /// cache file could not be recovered; replay paths treat that as a miss.
    pub packet_hash: Option<[u8; 32]>,
    /// Captured at receive so RPC consumers don't re-parse the raw packet.
    pub is_path_response: bool,
    pub retained: bool,
    /// Last `UseDestination` time in Unix seconds. Never-used pathless entries
    /// use the short linger threshold; used entries use the longer destination
    /// timeout. Retained or currently routed entries are preserved by age cleanup.
    pub last_used: Option<f64>,
    /// Ten-byte announce name hash from the destination's expanded hash name,
    /// which can include aspects and a generated-identity suffix. Legacy restored
    /// entries can contain zero when metadata is unavailable; fresh announces
    /// without valid payloads are rejected.
    pub name_hash: [u8; 10],
    /// Network stamp from the announce extension, kept even when it is below
    /// the required value (Identity.py).
    pub stamp: Option<[u8; rns_identity::stamps::NETWORK_STAMP_SIZE]>,
    /// Stamp value; 0 for an unstamped announce, as upstream stores it.
    pub stamp_value: f64,
    /// Announced link-request cost, recorded only with a valid stamp.
    pub lr_cost: Option<f64>,
    /// False for an entry restored from a row that carries no announce facts:
    /// `hops`, `name_hash`, and `is_path_response` are then unknown, not zero.
    pub facts_known: bool,
    /// Emission time stamped into the random hash of the packet that last
    /// refreshed this entry, which may be an older announce heard late; `None`
    /// once restored from storage.
    pub emitted: Option<u64>,
}

impl RecentAnnounce {
    /// The remembered ratchet, unless it is older than `RATCHET_EXPIRY`.
    pub(crate) fn live_ratchet(&self, now: f64) -> Option<[u8; 32]> {
        let received = self.ratchet_received.unwrap_or(now);
        (now < received + rns_wire::constants::RATCHET_EXPIRY as f64)
            .then_some(self.ratchet)
            .flatten()
    }
}

/// One automatic rediscovery queue entry after a failed Link attempt.
/// `blocked_interface` is excluded from that queued request's targets; this
/// record does not send traffic or remove a cached route by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingDiscoveryPathRequest {
    pub destination_hash: [u8; 16],
    pub blocked_interface: Option<InterfaceId>,
}

struct AnnounceHandlerRegistration {
    id: crate::messages::AnnounceHandlerId,
    ownership: AnnounceHandlerOwnership,
    aspect_filter: Option<String>,
    receive_path_responses: bool,
    tx: tokio::sync::mpsc::Sender<crate::messages::AnnounceHandlerEvent>,
    dropped_events: Arc<AtomicU64>,
    paused: Arc<AtomicBool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnnounceHandlerOwnership {
    /// Compatibility registration addressed only by its aspect filter.
    Legacy,
    /// Exact registration addressed by its opaque owner token.
    Subscription,
}

/// Cloneable handle to the actor's one-slot full-state persistence request
/// channel. The actor serializes request handling, but writes may be queued
/// on blocking workers and errors are logged rather than returned here.
#[derive(Clone)]
pub struct PersistenceTrigger {
    tx: mpsc::Sender<()>,
}

impl PersistenceTrigger {
    /// Admit a full-state save request to the one-slot control mailbox. True
    /// means queue admission, not save completion or success. False means the
    /// receiver is closed. There is no internal timeout; apply a caller deadline
    /// when admission must be bounded.
    pub async fn request(&self) -> bool {
        self.tx.send(()).await.is_ok()
    }
}

impl TransportActor {
    /// Construct an unstarted actor with a 4096-command mailbox, default two-million
    /// hash insertion capacity, no interfaces/storage/identity, and forwarding
    /// disabled. Configure the returned actor before running it; retain the sender
    /// for commands. No task or network interface is started here.
    pub fn new() -> (Self, mpsc::Sender<TransportMessage>) {
        Self::new_with_capacity(4096, HASHLIST_MAXSIZE)
    }

    /// Construct an unstarted actor with a caller-sized ordinary mailbox and
    /// duplicate-hash insertion capacity. Dedicated control queues have their
    /// own fixed bounds. Hash restoration does not enforce `hashlist_cap`.
    ///
    /// # Panics
    ///
    /// Panics if `channel_cap` is zero or exceeds Tokio's maximum semaphore
    /// permits, as required by its bounded channel constructor.
    pub fn new_with_capacity(
        channel_cap: usize,
        hashlist_cap: usize,
    ) -> (Self, mpsc::Sender<TransportMessage>) {
        Self::new_with_queues(
            channel_cap,
            hashlist_cap,
            crate::inbound_queues::InboundQueueLengths::default(),
        )
    }

    /// As [`Self::new_with_capacity`], with per-class inbound queue lengths
    /// for registered interfaces (`qlen_in_*`, Transport.py).
    pub fn new_with_queues(
        channel_cap: usize,
        hashlist_cap: usize,
        queue_lengths: crate::inbound_queues::InboundQueueLengths,
    ) -> (Self, mpsc::Sender<TransportMessage>) {
        Self::new_with_options(
            channel_cap,
            hashlist_cap,
            queue_lengths,
            TransportActorOptions::default(),
        )
    }

    /// As [`Self::new_with_queues`], with the settings that cannot change
    /// once the actor exists.
    pub fn new_with_options(
        channel_cap: usize,
        hashlist_cap: usize,
        queue_lengths: crate::inbound_queues::InboundQueueLengths,
        options: TransportActorOptions,
    ) -> (Self, mpsc::Sender<TransportMessage>) {
        let (tx, rx) = mpsc::channel(channel_cap);
        let (inbound_queues, inbound_rx) = crate::inbound_queues::InboundQueues::new(queue_lengths);
        let (announce_dispatch_tx, announce_dispatch_rx) =
            mpsc::channel(crate::announce_dispatch::CAPACITY);
        let (persistence_tx, persistence_rx) = mpsc::channel(1);
        let (path_recovery_tx, path_recovery_rx) =
            mpsc::channel(crate::path_recovery::RECOVERY_QUEUE_CAPACITY);
        let (link_endpoint_dispatch_tx, link_endpoint_dispatch_rx) =
            mpsc::channel(crate::link_endpoint_dispatch::DISPATCH_QUEUE_CAPACITY);

        let actor = Self {
            rx,
            inbound_queues,
            inbound_rx,
            mailbox: tx.downgrade(),
            announce_dispatch_tx,
            announce_dispatch_rx,
            pending_announce_admissions: VecDeque::new(),
            announce_pressure: announce_admission::AnnouncePressure::default(),
            offered_announces: HashMap::new(),
            announce_drain_at: None,
            persistence_tx,
            persistence_rx,
            path_recovery_tx,
            path_recovery_rx,
            link_endpoint_dispatch_tx,
            link_endpoint_dispatch_rx,
            observe_local_link_routes: false,
            local_link_route_attempts: HashMap::new(),
            path_table: PathTable::new(),
            link_table: LinkTable::new(),
            announce_table: AnnounceTable::new(),
            held_announces: HashMap::new(),
            reverse_table: ReverseTable::new(),
            tunnel_table: TunnelTable::new(),
            packet_hashlist: PacketHashlist::new_with_capacity(hashlist_cap),
            rate_table: RateTable::new(),
            rate_table_retain: RATE_TABLE_RETAIN,
            blackhole_table: BlackholeTable::new(),
            traffic_count: rpc::TrafficCount::default(),
            inbound_verdict: inbound::InboundVerdict::default(),
            tunnel_identity: None,
            interface_control: None,
            detaching: HashSet::new(),
            packet_rssi_cache: VecDeque::new(),
            packet_snr_cache: VecDeque::new(),
            packet_q_cache: VecDeque::new(),
            receipt_table: HashMap::new(),
            receipt_msg_ids: HashMap::new(),
            receipt_proof_txs: HashMap::new(),
            receipt_updates: HashMap::new(),
            interfaces: HashMap::new(),
            local_destinations: HashSet::new(),
            local_destination_keys: HashMap::new(),
            destination_channels: HashMap::new(),
            registered_destination_names: HashMap::new(),
            proof_cache: HashMap::new(),
            proof_cache_order: VecDeque::new(),
            local_link_routes: HashMap::new(),
            pending_local_link_requests: HashMap::new(),
            pending_local_link_hops: HashMap::new(),
            pending_local_link_destinations: HashMap::new(),
            link_endpoints: HashMap::new(),
            path_requests: HashMap::new(),
            discovery_path_requests: HashMap::new(),
            discovery_pr_tags: HashSet::new(),
            discovery_pr_tags_prev: HashSet::new(),
            pending_discovery_prs: VecDeque::new(),
            pending_path_request_admissions: VecDeque::new(),
            path_interface_suppressions: HashMap::new(),
            last_discovery_pr_tx: 0.0,
            pending_local_path_requests: HashMap::new(),
            path_states: HashMap::new(),
            path_waiters: HashMap::new(),
            last_tables_cull: 0.0,
            path_pool_last_checked: now_f64(),
            inflight_path_requests: HashMap::new(),
            last_receipts_check: 0.0,
            last_announces_check: 0.0,
            last_announce_cache_sweep: 0.0,
            last_known_destinations_clean: now_f64(),
            last_known_destinations_flush: 0.0,
            last_data_persist: now_f64(),
            last_blackhole_check: 0.0,
            last_rate_cull: 0.0,
            last_held_announce_check: 0.0,
            is_transport_enabled: false,
            transport_identity_hash: None,
            internal_identity_hash: None,
            ephemeral_identity_hash: options.ephemeral_identity_hash,
            static_transport_identity: options.static_transport_identity,
            known_destinations_max: options.known_destinations_max,
            local_hops_delta: options.local_hops_delta,
            blackhole_sources: Vec::new(),
            stamp_policy: crate::stamps::StampPolicy::default(),
            destination_filter: Default::default(),
            hop_limiter: PATHFINDER_M,
            blackholed_snapshot: Arc::new(std::sync::RwLock::new(HashSet::new())),
            announce_validation: crate::announce_validation::AnnounceValidationCache::new(),
            pr_stamper: crate::pr_stamper::PathRequestStamper::with_events(
                options.stamp_events.clone(),
            ),
            is_shared_instance: false,
            shared_instance_client_mode: false,
            storage_dir: None,
            storage_role: StorageRole::Owner,
            hashlist_load_attempted: false,
            last_state_save: 0.0,
            state_dirty: false,
            kd: store_worker::KdState::new(),
            routing_save_in_flight: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            routing_save_generation: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            routing_save_lock: std::sync::Arc::new(std::sync::Mutex::new(())),
            hashlist_save_in_flight: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            hashlist_saved_revision: 0,
            pending_path_entries: Vec::new(),
            recent_announces: HashMap::new(),
            startup_complete: false,
            startup_time: 0.0,
            channel_drops: 0,
            announce_handlers: Vec::new(),
            next_announce_handler_id: 0,
            is_foreground: options
                .is_foreground
                .unwrap_or_else(|| Arc::new(AtomicBool::new(true))),
        };

        (actor, tx)
    }

    /// Shared view of the inbound queue heights, drop counters and lengths.
    pub fn inbound_queues(&self) -> Arc<crate::inbound_queues::InboundQueues> {
        Arc::clone(&self.inbound_queues)
    }

    /// Obtain a cloneable lifecycle handle for scheduled persistence.
    pub fn persistence_trigger(&self) -> PersistenceTrigger {
        PersistenceTrigger {
            tx: self.persistence_tx.clone(),
        }
    }

    /// Obtain exact established-Link binding and local dispatch receipts.
    /// The existing raw mailbox remains available with its legacy semantics.
    pub fn link_endpoint_dispatch_handle(
        &self,
    ) -> crate::link_endpoint_dispatch::LinkEndpointDispatchHandle {
        crate::link_endpoint_dispatch::LinkEndpointDispatchHandle {
            tx: self.link_endpoint_dispatch_tx.clone(),
        }
    }

    /// Set a trusted local storage directory and synchronously load persisted
    /// state. Call before `run` to keep restore work out of live command handling.
    /// Read/parse failures are logged instead of returned, and loading may write
    /// legacy cache migrations. Repeated calls do not reset the actor to an empty
    /// state; this is not a storage-isolation or identity-switch operation.
    ///
    /// The actor owns the directory: this is the start for an actor without a
    /// runtime. Use [`Self::initialize_storage_as`] when a shared instance may
    /// own it.
    pub fn initialize_storage(&mut self, storage_dir: PathBuf) {
        self.initialize_storage_as(storage_dir, StorageRole::Owner);
    }

    /// [`Self::initialize_storage`] for a known role, in upstream's order
    /// (Reticulum.py starts the local interface, then
    /// `Identity.load_known_destinations`, then `Transport.start`). An owner
    /// imports the legacy files, then restores its paths. A shared-instance
    /// client loads the known destinations read-only and restores nothing.
    pub fn initialize_storage_as(&mut self, storage_dir: PathBuf, role: StorageRole) {
        self.kd.attach_storage(&storage_dir);
        self.storage_dir = Some(storage_dir);
        self.storage_role = role;
        let rows = self.kd.start(role == StorageRole::Owner, now_f64());
        self.load_state();
        self.merge_known_destinations(rows);
        self.maybe_load_hashlist();
    }

    /// True when a shared instance owns the storage directory.
    pub(crate) fn storage_client(&self) -> bool {
        self.shared_instance_client_mode || self.storage_role == StorageRole::SharedInstanceClient
    }

    /// Consume the actor and service ordinary commands, dedicated control lanes
    /// and an internal maintenance timer. A foreground change is observed on a
    /// tick; `mobile-throttle` changes tick cadence, not channel admission policy.
    ///
    /// An ordinary `Shutdown` or closure of the ordinary mailbox runs the
    /// synchronous shutdown save path and exits. Save errors are logged, and
    /// returning does not join every previously started background writer/sweep
    /// or confirm durable storage. The caller must supply a Tokio timer runtime.
    pub async fn run(mut self) {
        let mut tick_interval = tokio::time::interval(Duration::from_millis(JOB_INTERVAL_MS));
        let mut was_foreground = true;

        loop {
            // A throttled background actor leaves queued announces to its tick.
            let announce_wake = self
                .announce_drain_at
                .filter(|_| was_foreground || !cfg!(feature = "mobile-throttle"))
                .map(|at| Duration::from_secs_f64((at - now_f64()).clamp(0.0, 3600.0)));
            tokio::select! {
                msg = self.rx.recv() => {
                    match msg {
                        Some(TransportMessage::Shutdown) | None => {
                            self.on_shutdown();
                            break;
                        }
                        Some(msg) => self.handle_message(msg),
                    }
                }
                _ = tokio::time::sleep(announce_wake.unwrap_or_default()), if announce_wake.is_some() => {
                    self.process_announce_queues(now_f64());
                }
                (_, msg) = std::future::poll_fn(|cx| self.inbound_rx.poll_recv(cx, &self.inbound_queues)) => {
                    self.handle_inbound_event(msg);
                }
                Some(request) = self.announce_dispatch_rx.recv() => {
                    self.handle_announce_dispatch(request);
                }
                Some(()) = self.persistence_rx.recv() => {
                    self.persist_data_async();
                }
                Some(request) = self.path_recovery_rx.recv() => {
                    self.recover_local_link_path(request);
                }
                Some(request) = self.link_endpoint_dispatch_rx.recv() => {
                    self.handle_link_endpoint_dispatch(request);
                }
                Some(result) = self.pr_stamper.next_result() => {
                    self.on_path_request_stamp_ready(result);
                }
                Some(result) = self.kd.results.recv() => {
                    self.kd.handle(result);
                }
                _ = tick_interval.tick() => {
                    let is_fg = self.is_foreground.load(std::sync::atomic::Ordering::Relaxed);
                    if is_fg != was_foreground {
                        if is_fg {
                            // Foreground resume: full maintenance pass now.
                            self.on_resume();
                        } else {
                            // Background: flush state so an OS kill (force-quit,
                            // OOM) cannot lose this session's learnings. Async —
                            // on desktop this edge fires on every focus loss.
                            self.save_state_async();
                        }
                        #[cfg(feature = "mobile-throttle")]
                        {
                            let ms = if is_fg { JOB_INTERVAL_MS } else { JOB_INTERVAL_BG_MS };
                            tick_interval = tokio::time::interval(Duration::from_millis(ms));
                            tick_interval.tick().await;
                        }
                        was_foreground = is_fg;
                    }
                    self.on_tick();
                }
            }
        }
    }

    /// Path requests classified during a path-request burst wait in the
    /// ingress-limited queue, behind every other class (Transport.py).
    fn handle_inbound_event(&mut self, item: crate::inbound_queues::Queued) {
        use crate::inbound_queues::Queued;
        match item {
            Queued::ReleasedAnnounce(announce) => self.on_released_announce(announce),
            Queued::PathRequest(request) => {
                // Transport.py `_inbound` drops packets from an offline interface.
                if self
                    .interfaces
                    .get(&request.interface_id)
                    .is_some_and(|entry| !interface_marked_offline(entry))
                {
                    self.path_request(*request, true);
                } else {
                    self.release_path_request_gate(&request.destination);
                }
            }
            Queued::Message(msg) => self.handle_message(*msg),
        }
    }

    fn handle_message(&mut self, msg: TransportMessage) {
        match msg {
            TransportMessage::InterfaceEvent {
                interface_id,
                owner,
                message,
            } => {
                if !owner.is_current()
                    || !self
                        .interfaces
                        .get(&interface_id)
                        .is_some_and(|entry| entry.owner == owner)
                {
                    return;
                }
                let matches_owner = match message.as_ref() {
                    TransportMessage::Inbound(packet) => packet.interface_id == interface_id,
                    TransportMessage::DeregisterInterface { id } => *id == interface_id,
                    TransportMessage::SharedConnectionRestored { interface_id: id } => {
                        *id == interface_id
                    }
                    TransportMessage::SharedConnectionLost => true,
                    TransportMessage::Rpc { .. } => true,
                    TransportMessage::SynthesizeTunnel {
                        interface_id: id, ..
                    } => *id == interface_id,
                    _ => false,
                };
                if matches_owner {
                    self.handle_admitted_message(*message);
                }
            }
            TransportMessage::Inbound(_)
            | TransportMessage::DeregisterInterface { .. }
            | TransportMessage::SharedConnectionLost
            | TransportMessage::SharedConnectionRestored { .. } => {
                tracing::debug!("unowned interface event refused");
            }
            message => self.handle_admitted_message(message),
        }
    }

    fn handle_admitted_message(&mut self, msg: TransportMessage) {
        let variant = msg_variant_name(&msg);
        let _span =
            tracing::span!(tracing::Level::DEBUG, "actor.handle_message", msg = variant).entered();
        match msg {
            TransportMessage::InterfaceEvent { .. } => return,
            TransportMessage::Inbound(packet) => self.on_inbound(packet),
            TransportMessage::SendLinkRequest { request, result_tx } => {
                if !result_tx.is_closed() {
                    let result = self.dispatch_link_request_checked(request);
                    let _ = result_tx.send(result);
                }
            }
            TransportMessage::Outbound(request) => {
                let attempt = self.local_link_attempt(&request);
                if attempt.is_some() {
                    let sent = self.on_outbound_with_receipt_policy(request, true);
                    self.record_local_link_attempt(attempt, sent);
                } else {
                    self.on_outbound(request);
                }
            }
            TransportMessage::OutboundAttached {
                request,
                interface_id,
            } => {
                let attempt = self.local_link_attempt(&request).filter(|(_, dest)| {
                    self.path_table
                        .get_live(dest)
                        .is_some_and(|path| path.interface_id == interface_id)
                });
                let sent = self.on_outbound_attached(request, interface_id);
                self.record_local_link_attempt(attempt, sent);
            }
            TransportMessage::BindLinkEndpoint {
                binding,
                lifecycle_tx,
                result_tx,
            } => {
                let _ = result_tx.send(self.bind_link_endpoint(binding, lifecycle_tx));
            }
            TransportMessage::UnbindLinkEndpoint {
                link_id,
                role,
                result_tx,
            } => {
                let _ = result_tx.send(self.unbind_link_endpoint(link_id, role));
            }
            TransportMessage::SendLinkEndpoint {
                link_id,
                role,
                request,
                result_tx,
            } => {
                let _ = result_tx.send(self.send_link_endpoint(link_id, role, request));
            }
            TransportMessage::SendLinkEndpointExact {
                authority,
                request,
                result_tx,
            } => {
                let binding = authority.binding();
                let key = (binding.link_id, binding.role);
                self.retire_unpublished_link_endpoint(key);
                let current = self.link_endpoints.get(&key).is_some_and(|entry| {
                    entry.binding == binding
                        && Arc::ptr_eq(&entry.generation, &authority.generation)
                });
                let result = if current {
                    self.send_link_endpoint(binding.link_id, binding.role, request)
                } else {
                    crate::messages::LinkEndpointSendResult::NotBound
                };
                let _ = result_tx.send(result);
            }
            TransportMessage::SendLinkEndpointAndUnbind {
                link_id,
                role,
                request,
                result_tx,
            } => {
                let _ = result_tx.send(self.send_link_endpoint_and_unbind(link_id, role, request));
            }
            TransportMessage::SendLinkEndpointBestEffort {
                link_id,
                role,
                request,
                result_tx,
            } => {
                let _ = result_tx.send(self.send_link_endpoint_best_effort(link_id, role, request));
            }
            TransportMessage::SendPacket {
                request,
                attached_interface,
                receipt,
                result_tx,
            } => {
                let packet_attempt = receipt
                    .as_ref()
                    .filter(|registration| {
                        self.observe_local_link_routes
                            && registration.destination_hash == request.destination_hash
                            && attached_interface.is_none_or(|id| {
                                self.path_table
                                    .get_live(&request.destination_hash)
                                    .is_some_and(|path| path.interface_id == id)
                            })
                    })
                    .map(|registration| (registration.full_hash, request.destination_hash));
                let attempt = self.local_link_attempt(&request).filter(|(_, dest)| {
                    attached_interface.is_none_or(|id| {
                        self.path_table
                            .get_live(dest)
                            .is_some_and(|path| path.interface_id == id)
                    })
                });
                let receipt_hash = receipt
                    .as_ref()
                    .map(|registration| registration.truncated_hash);
                if receipt_hash.is_some_and(|hash| self.receipt_table.contains_key(&hash)) {
                    let _ =
                        result_tx.send(crate::messages::OutboundDispatchResult::ReceiptCollision);
                } else {
                    if let Some(registration) = receipt {
                        let mut packet_receipt = PacketReceipt::new(
                            registration.full_hash,
                            registration.truncated_hash,
                            Some(registration.timeout.unwrap_or_else(|| {
                                self.default_receipt_timeout(&registration.destination_hash)
                            })),
                        );
                        packet_receipt.set_destination_identity(
                            registration.destination_hash,
                            Some(registration.destination_public_key),
                        );
                        self.receipt_table
                            .insert(registration.truncated_hash, packet_receipt);
                        self.receipt_updates
                            .insert(registration.truncated_hash, registration.status_tx);
                    }

                    let sent = match attached_interface {
                        Some(interface_id) => self.on_outbound_attached(request, interface_id),
                        None => self.on_outbound_with_receipt_policy(request, false),
                    };
                    self.record_local_link_attempt(attempt, sent);
                    if let Some((hash, dest)) = packet_attempt.filter(|_| sent) {
                        self.record_route_attempt(
                            crate::path_recovery::FailedRouteAttempt::Packet(hash),
                            dest,
                        );
                    }
                    let result = if sent {
                        crate::messages::OutboundDispatchResult::Sent
                    } else {
                        if let Some(hash) = receipt_hash {
                            self.receipt_table.remove(&hash);
                            self.receipt_updates.remove(&hash);
                        }
                        crate::messages::OutboundDispatchResult::NoInterface
                    };
                    let _ = result_tx.send(result);
                }
            }
            TransportMessage::SetReceiptTimeout {
                truncated_hash,
                timeout,
                result_tx,
            } => {
                let updated = self
                    .receipt_table
                    .get_mut(&truncated_hash)
                    .is_some_and(|receipt| {
                        if receipt.status == ReceiptStatus::Sent {
                            receipt.timeout = Some(timeout);
                            true
                        } else {
                            false
                        }
                    });
                let _ = result_tx.send(updated);
            }
            TransportMessage::Tick(_) => {
                self.on_tick();
            }
            TransportMessage::SetLocalDestinationKey { hash, public_key } => {
                if self.local_destinations.contains(&hash) {
                    self.local_destination_keys.insert(hash, public_key);
                }
            }
            TransportMessage::RegisterDestination {
                hash,
                app_name,
                delivery_tx,
            } => {
                self.local_destinations.insert(hash);
                if let Some(tx) = delivery_tx {
                    self.destination_channels.insert(hash, tx.clone());
                    self.registered_destination_names
                        .insert(hash, app_name.clone());
                    // On a shared-instance connection, the shared peer learns the
                    // new destination from a path-response announce sent after
                    // REGISTRATION_ANNOUNCE_DELAY, so the application's own first
                    // announce leaves first and is rebroadcast
                    // (Transport.register_destination).
                    if self.is_shared_instance {
                        let request = crate::link_messages::DestinationEvent::AnnounceRequested(
                            crate::link_messages::AnnounceRequest {
                                app_name: app_name.clone(),
                                path_response: true,
                                tag: None,
                                attached_interface: None,
                            },
                        );
                        tokio::spawn(async move {
                            tokio::time::sleep(REGISTRATION_ANNOUNCE_DELAY).await;
                            if let Err(e) = tx.try_send(request) {
                                warn!(dest = hex::encode(hash), err = %e,
                                    "failed to send the registration path-response announce request");
                            }
                        });
                        debug!(
                            dest = hex::encode(hash),
                            "registration path-response announce scheduled for the shared instance"
                        );
                    }
                }
            }
            TransportMessage::DeregisterDestination { hash } => {
                self.deregister_destination(hash);
            }
            TransportMessage::CacheRequest {
                packet_hash,
                destination_hash,
            } => self.send_cache_request(packet_hash, destination_hash),
            TransportMessage::RequestPath { destination_hash } => {
                self.on_path_request(destination_hash);
            }
            TransportMessage::RequestPathWithOptions {
                destination_hash,
                options,
            } => {
                self.on_path_request_with_options(destination_hash, options);
            }
            TransportMessage::Rpc { query, response_tx } => {
                let response = self.handle_query(query);
                self.process_background_starts();
                let _ = response_tx.send(response);
            }
            TransportMessage::RegisterAnnounceHandler {
                aspect_filter,
                receive_path_responses,
                callback_tx,
            } => {
                let id = self.allocate_announce_handler_id();
                self.announce_handlers.push(AnnounceHandlerRegistration {
                    id,
                    ownership: AnnounceHandlerOwnership::Legacy,
                    aspect_filter,
                    receive_path_responses,
                    tx: callback_tx,
                    dropped_events: Arc::new(AtomicU64::new(0)),
                    paused: Arc::new(AtomicBool::new(false)),
                });
            }
            TransportMessage::RegisterAnnounceSubscription {
                aspect_filter,
                receive_path_responses,
                callback_tx,
                dropped_events,
                paused,
                result_tx,
            } => {
                let id = self.allocate_announce_handler_id();
                self.announce_handlers.push(AnnounceHandlerRegistration {
                    id,
                    ownership: AnnounceHandlerOwnership::Subscription,
                    aspect_filter,
                    receive_path_responses,
                    tx: callback_tx,
                    dropped_events,
                    paused,
                });
                if result_tx.send(id).is_err() {
                    self.announce_handlers
                        .retain(|registration| registration.id != id);
                }
            }
            TransportMessage::DeregisterAnnounceHandler { aspect_filter } => {
                // Also sweep closed channels here so deregister doubles as
                // garbage-collection for handlers whose owner dropped
                // without explicitly unregistering.
                self.announce_handlers.retain(|registration| {
                    if registration.tx.is_closed() {
                        return false;
                    }
                    if registration.ownership == AnnounceHandlerOwnership::Subscription {
                        return true;
                    }
                    aspect_filter
                        .as_ref()
                        .is_some_and(|target| registration.aspect_filter.as_ref() != Some(target))
                });
            }
            TransportMessage::DeregisterAnnounceSubscription { id, result_tx } => {
                let removed = self
                    .announce_handlers
                    .iter()
                    .any(|registration| registration.id == id);
                self.announce_handlers
                    .retain(|registration| registration.id != id && !registration.tx.is_closed());
                if let Some(result_tx) = result_tx {
                    let _ = result_tx.send(removed);
                }
            }
            TransportMessage::SetTransportEnabled { enabled } => {
                debug!(enabled, "setting transport enabled");
                self.is_transport_enabled = enabled;
                if !enabled {
                    self.cancel_background_announcements();
                    self.cancel_recursive_discovery();
                }
                // The runtime sends the identity before the enable flag, so
                // the swap decision must be re-evaluated here.
                self.apply_transport_identity_policy();
                self.maybe_load_hashlist();
            }
            TransportMessage::SetTransportIdentity { identity_hash } => {
                debug!(
                    hash = hex::encode(identity_hash),
                    "setting transport identity"
                );
                if self.internal_identity_hash != Some(identity_hash) {
                    self.cancel_background_announcements();
                }
                self.internal_identity_hash = Some(identity_hash);
                self.apply_transport_identity_policy();
                self.load_python_blackhole_if_ready();
            }
            TransportMessage::SetBlackholeSources { sources } => {
                debug!(count = sources.len(), "setting blackhole sources");
                self.blackhole_sources = sources;
                self.load_python_blackhole_if_ready();
            }
            TransportMessage::SetStampPolicy { policy } => {
                debug!(?policy, "setting stamp policy");
                self.stamp_policy = policy;
            }
            TransportMessage::SetFilterPolicy { policy } => {
                debug!(?policy, "setting destination filter policy");
                self.hop_limiter = policy.hop_limiter;
                self.destination_filter.apply_policy(&policy);
            }
            TransportMessage::SharedConnectionLost => {
                tracing::warn!("shared instance connection lost — suspending transport");
                self.terminate_shared_peer_link_endpoints();
                self.is_shared_instance = false;
                self.shared_instance_client_mode = true;
                self.clear_shared_connection_state();
            }
            TransportMessage::SharedConnectionRestored { interface_id } => {
                tracing::debug!(interface_id, "shared instance connection restored");
                self.terminate_shared_peer_link_endpoints();
                self.shared_instance_client_mode = true;
                self.clear_shared_connection_state();
                self.is_shared_instance = true;
                self.request_announces_from_local_destinations();
            }
            TransportMessage::SynthesizeTunnel { interface_id } => {
                if let Some(entry) = self.interfaces.get_mut(&interface_id) {
                    entry.tunnel.reconnect();
                }
                self.synthesize_tunnel(interface_id, false);
            }
            TransportMessage::SetTunnelIdentity { identity } => {
                self.tunnel_identity = Some(identity);
            }
            TransportMessage::SetInterfaceControl { tx } => {
                self.interface_control = Some(tx);
            }
            TransportMessage::RegisterInterface { id, entry } => {
                if !entry.owner.is_current() {
                    return;
                }
                if entry.effective_clear_mtu().is_err() {
                    entry.owner.retire();
                    return;
                }
                if let Some(existing) = self.interfaces.get(&id)
                    && (existing.owner.epoch() > entry.owner.epoch()
                        || (existing.owner.epoch() == entry.owner.epoch()
                            && existing.owner.revision() >= entry.owner.revision()))
                {
                    if existing.owner.epoch() != entry.owner.epoch() {
                        entry.owner.retire();
                    }
                    return;
                }
                let is_outbound = entry.direction.outbound;
                let iface_name = entry.name.clone();
                let role = entry.role;
                let accepted_child = entry.accepted;
                if role == InterfaceRole::LocalClient && interface_marked_offline(&entry) {
                    tracing::info!(
                        id,
                        name = %iface_name,
                        role = role.as_str(),
                        "skipping registration for interface already marked offline"
                    );
                    entry.owner.retire();
                    return;
                }
                debug!(id, name = %iface_name, outbound = is_outbound, role = role.as_str(), "registering interface");
                if let Some(target) = entry.announce_rate_target
                    && target > self.rate_table_retain
                {
                    self.rate_table_retain = target;
                }
                if let Some(existing) = self.interfaces.get(&id) {
                    if existing.owner.epoch() != entry.owner.epoch() {
                        existing.owner.retire();
                    }
                    self.path_table.drop_all_via(id);
                    // A new interface starts without a tunnel (Interface.py).
                    self.void_tunnel_interface(id);
                    self.link_table.remove_interface(id);
                    self.retire_recursive_discovery_interface(id);
                    self.retire_path_request_admissions(id);
                    self.retire_announce_interface(id);
                    self.terminate_link_endpoints_for_interface(
                        id,
                        crate::messages::LinkEndpointTerminalReason::InterfaceRemoved,
                    );
                }
                entry
                    .owner
                    .set_intake(crate::inbound_queues::InboundIntake {
                        queues: Arc::clone(&self.inbound_queues),
                        ifac: entry.ifac_key.clone().map(|key| (key, entry.ifac_size)),
                        mailbox: self.mailbox.clone(),
                    });
                self.interfaces.insert(id, entry);
                self.interfaces[&id].owner.mark_registered();
                if !self.startup_complete && self.startup_time == 0.0 {
                    self.startup_time = now_f64();
                }
                // Rebind persisted paths that referenced this interface by
                // name, immediately so later queries see them. Accepted
                // clients' names recur across restarts for other peers.
                if !accepted_child {
                    let upstream_name = self.interfaces[&id].upstream_name().to_string();
                    self.drain_pending_for_interface(id, &iface_name, &upstream_name);
                }
                // Python interface registration does not trigger announce
                // retransmission. Cached/path-response announces stay queued
                // for the announce job, and local shared clients only receive
                // live announces or request-driven responses after connect.
            }
            TransportMessage::DeregisterInterface { id } => {
                debug!(id, "deregistering interface");
                self.deregister_interface(id);
            }
            TransportMessage::SetStoragePaths {
                storage_dir,
                role,
                done,
            } => {
                debug!(path = %storage_dir.display(), ?role, "setting storage paths");
                self.initialize_storage_as(storage_dir, role);
                if let Some(done) = done {
                    let _ = done.send(());
                }
            }
            TransportMessage::RegisterReceipt {
                truncated_hash,
                full_hash,
                destination_hash,
                destination_public_key,
                msg_id,
                timeout,
            } => {
                let mut receipt = PacketReceipt::new(
                    full_hash,
                    truncated_hash,
                    Some(
                        timeout.unwrap_or_else(|| self.default_receipt_timeout(&destination_hash)),
                    ),
                );
                receipt.set_destination_identity(destination_hash, Some(destination_public_key));
                self.receipt_table.insert(truncated_hash, receipt);
                self.receipt_msg_ids.insert(truncated_hash, msg_id);
                self.receipt_proof_txs.remove(&truncated_hash);
                debug!(
                    trunc = hex::encode(truncated_hash),
                    "registered receipt for outbound LXMF message"
                );
            }
            TransportMessage::RegisterReceiptWithProof {
                truncated_hash,
                full_hash,
                destination_hash,
                destination_public_key,
                msg_id,
                timeout,
                proof_tx,
            } => {
                let mut receipt = PacketReceipt::new(
                    full_hash,
                    truncated_hash,
                    Some(
                        timeout.unwrap_or_else(|| self.default_receipt_timeout(&destination_hash)),
                    ),
                );
                receipt.set_destination_identity(destination_hash, Some(destination_public_key));
                self.receipt_table.insert(truncated_hash, receipt);
                self.receipt_msg_ids.insert(truncated_hash, msg_id);
                self.receipt_proof_txs.insert(truncated_hash, proof_tx);
                debug!(
                    trunc = hex::encode(truncated_hash),
                    "registered receipt with direct application proof owner"
                );
            }
            TransportMessage::RegisterLink {
                interface_owner,
                link_id,
                destination_hash,
                interface_id,
                next_hop: _,
                remaining_hops: _,
                initiator,
            } => {
                if interface_id == LOCAL_LINK_RESPONDER_INTERFACE
                    && self.local_link_routes.contains_key(&link_id)
                {
                    // The private duplex route owns both directions. A normal
                    // LinkTable entry would point at a non-registry interface,
                    // be culled as dead, and is not consulted for local sends.
                    debug!(link_id = hex::encode(link_id), "registered in-process Link");
                    return;
                }
                if !interface_owner.is_some_and(|owner| {
                    self.interfaces.get(&interface_id).is_some_and(|entry| {
                        owner.matches(&entry.owner)
                            && entry
                                .packet_capacity
                                .link_ceiling(interface_id, entry.active_ifac_bytes())
                                .is_ok()
                    })
                }) {
                    return;
                }
                // Local Links stay out of the transit link table, which Python
                // reserves for relayed Links (Transport.py).

                // Link-addressed packets (LRRTT, Resource, Keepalive, …) use
                // link_id as their destination_hash, not the original
                // destination hash. Register link_id as a local destination
                // and route it to the parent's channel; otherwise those
                // packets hit the data router and get dropped as unroutable.
                self.local_destinations.insert(link_id);
                if let Some(tx) = self.destination_channels.get(&destination_hash) {
                    self.destination_channels.insert(link_id, tx.clone());
                }

                debug!(link_id = hex::encode(link_id), initiator, "registered link");
            }
            TransportMessage::ActivateLink { link_id } => {
                // Local Links are not in the transit link table.
                debug!(link_id = hex::encode(link_id), "activated link");
            }
            TransportMessage::AwaitPath { dest, reply } => {
                if self.path_table.has_path(&dest) {
                    let _ = reply.send(true);
                } else {
                    self.on_path_request(dest);
                    let now = now_f64();
                    self.path_waiters
                        .entry(dest)
                        .or_default()
                        .push((reply, now));
                    debug!(dest = hex::encode(dest), "registered path waiter");
                }
            }
            TransportMessage::Shutdown => unreachable!(),
        }
        self.process_background_starts();
    }

    fn is_local_client_interface(&self, id: InterfaceId) -> bool {
        self.interfaces
            .get(&id)
            .is_some_and(|entry| entry.role == InterfaceRole::LocalClient)
    }

    fn allocate_announce_handler_id(&mut self) -> crate::messages::AnnounceHandlerId {
        loop {
            let id = crate::messages::AnnounceHandlerId(self.next_announce_handler_id);
            self.next_announce_handler_id = self.next_announce_handler_id.wrapping_add(1);
            if self
                .announce_handlers
                .iter()
                .all(|registration| registration.id != id)
            {
                return id;
            }
        }
    }

    fn is_shared_instance_peer_interface(&self, id: InterfaceId) -> bool {
        self.interfaces
            .get(&id)
            .is_some_and(|entry| entry.role == InterfaceRole::SharedInstancePeer)
    }

    /// Python 1.3.8 Transport.should_apply_delta (Transport.py):
    /// mangle only locally-originated (hops==0) non-PLAIN/GROUP packets, never
    /// when this node is itself a shared-instance client, and never on
    /// local-client / shared-instance edges.
    fn should_apply_delta(
        &self,
        header: &rns_wire::header::PacketHeader,
        interface_id: InterfaceId,
    ) -> bool {
        self.local_hops_delta != 0
            && !self.is_shared_instance
            && header.hops == 0
            && header.flags.destination_type != rns_wire::flags::DestinationType::Plain
            && header.flags.destination_type != rns_wire::flags::DestinationType::Group
            && !self.is_local_client_interface(interface_id)
            && !self.is_shared_instance_peer_interface(interface_id)
    }

    /// Python 1.3.8 Transport.mangle_hops (Transport.py): rewrite
    /// the hops byte to the per-boot delta. `transport_insert` additionally
    /// re-frames a HEADER_1 announce as HEADER_2|TRANSPORT carrying this
    /// node's transport identity hash (packet grows by 17 bytes).
    fn mangle_hops(
        &self,
        raw: &[u8],
        header: &rns_wire::header::PacketHeader,
        transport_insert: bool,
    ) -> Vec<u8> {
        if transport_insert && let Some(transport_id) = self.transport_identity_hash {
            let mut flags = header.flags;
            flags.header_type = rns_wire::flags::HeaderType::Header2;
            flags.transport_type = rns_wire::flags::TransportType::Transport;
            let new_header = rns_wire::header::PacketHeader {
                flags,
                hops: self.local_hops_delta,
                transport_id: Some(transport_id),
                destination_hash: header.destination_hash,
                context: header.context,
            };
            let mut out = new_header.pack();
            out.extend_from_slice(&raw[header.size()..]);
            return out;
        }
        let mut out = raw.to_vec();
        out[1] = self.local_hops_delta;
        out
    }

    fn adjusted_inbound_hops(&self, raw_hops: u8, interface_id: InterfaceId) -> u8 {
        let mut hops = raw_hops.saturating_add(1);

        // Python Transport increments every inbound packet, then subtracts for
        // local shared-instance clients and for a leaf's shared-instance peer
        // interface. That keeps local clients spoofed as zero-hop while normal
        // external neighbours become one-hop paths.
        if self.has_local_client_interfaces() {
            if self.is_local_client_interface(interface_id) {
                hops = hops.saturating_sub(1);
            }
        } else if self.is_shared_instance_peer_interface(interface_id) {
            hops = hops.saturating_sub(1);
        }

        hops
    }

    fn has_local_client_interfaces(&self) -> bool {
        self.interfaces
            .values()
            .any(|entry| entry.role == InterfaceRole::LocalClient)
    }

    fn local_client_interface_ids_except(&self, except: Option<InterfaceId>) -> Vec<InterfaceId> {
        self.interfaces
            .iter()
            .filter_map(|(&id, entry)| {
                if except == Some(id) || entry.role != InterfaceRole::LocalClient {
                    None
                } else {
                    Some(id)
                }
            })
            .collect()
    }

    fn clear_shared_connection_state(&mut self) {
        self.path_table = PathTable::new();
        self.link_table = LinkTable::new();
        self.announce_table = AnnounceTable::new();
        self.held_announces.clear();
        self.reverse_table = ReverseTable::new();
        self.tunnel_table = TunnelTable::new();
        self.pending_path_entries.clear();
        self.path_requests.clear();
        self.path_states.clear();
        self.packet_rssi_cache.clear();
        self.packet_snr_cache.clear();
        self.packet_q_cache.clear();
        self.receipt_proof_txs.clear();
        self.discovery_path_requests.clear();
        self.pending_local_path_requests.clear();
        self.pending_discovery_prs.clear();
        self.pending_path_request_admissions.clear();
        self.last_discovery_pr_tx = 0.0;
        self.state_dirty = true;
    }

    /// Python 1.3.8 Transport.py: when transport is disabled and
    /// `static_transport_identity` is unset (the default), the wire-facing
    /// transport identity becomes a fresh per-boot identity while the
    /// persisted one is retained as `internal_identity_hash`
    /// (`Transport._identity`). Re-evaluated on both SetTransportIdentity and
    /// SetTransportEnabled so the runtime's message order doesn't matter.
    fn apply_transport_identity_policy(&mut self) {
        let Some(internal) = self.internal_identity_hash else {
            return;
        };
        if !self.is_transport_enabled && !self.static_transport_identity {
            let ephemeral = *self
                .ephemeral_identity_hash
                .get_or_insert_with(|| rns_identity::identity::Identity::new().hash);
            if self.transport_identity_hash != Some(ephemeral) {
                debug!(
                    hash = hex::encode(ephemeral),
                    "initialized ephemeral transport identity"
                );
                self.transport_identity_hash = Some(ephemeral);
            }
        } else {
            self.transport_identity_hash = Some(internal);
        }
    }

    /// Rebuild the shared blackhole snapshot from the authoritative table.
    /// Called after every blackhole-table mutation; TTL-expired entries drop
    /// out here and on the periodic cull (Python parity: the 60s expiry job,
    /// Transport.py).
    fn publish_blackhole_snapshot(&mut self) {
        // Identity._reset_validation_caches on every blackhole change.
        self.announce_validation.reset();
        let now = now_f64();
        let set: HashSet<[u8; 16]> = self
            .blackhole_table
            .iter_entries()
            .filter(|(_, entry)| entry.ttl.is_none_or(|ttl| now - entry.created < ttl))
            .map(|(hash, _)| hash.into_bytes())
            .collect();
        if let Ok(mut guard) = self.blackholed_snapshot.write() {
            *guard = set;
        }
    }

    fn record_packet_metrics(&mut self, packet_hash: [u8; 32], metrics: PacketMetrics) {
        for (cache, value) in [
            (&mut self.packet_rssi_cache, metrics.rssi),
            (&mut self.packet_snr_cache, metrics.snr),
            (&mut self.packet_q_cache, metrics.q),
        ] {
            if let Some(value) = value {
                cache.push_back((packet_hash, value));
                while cache.len() > LOCAL_CLIENT_CACHE_MAXSIZE {
                    cache.pop_front();
                }
            }
        }
    }

    /// Python `shared_connection_reappeared`: each registered destination
    /// announces as a path response (Transport.py); owners of
    /// non-SINGLE destinations refuse to build an announce.
    fn request_announces_from_local_destinations(&mut self) {
        let destinations: Vec<(
            [u8; 16],
            String,
            mpsc::Sender<crate::link_messages::DestinationEvent>,
        )> = self
            .registered_destination_names
            .iter()
            .filter_map(|(hash, app_name)| {
                self.destination_channels
                    .get(hash)
                    .map(|tx| (*hash, app_name.clone(), tx.clone()))
            })
            .collect();
        for (hash, app_name, tx) in destinations {
            if let Err(e) = tx.try_send(crate::link_messages::DestinationEvent::AnnounceRequested(
                crate::link_messages::AnnounceRequest {
                    app_name,
                    path_response: true,
                    tag: None,
                    attached_interface: None,
                },
            )) {
                self.channel_drops += 1;
                warn!(dest = hex::encode(hash), drops = self.channel_drops, err = %e,
                    "failed to send AnnounceRequested after shared instance reconnect");
            }
        }
    }

    fn send_announce_to_local_clients(
        &mut self,
        cached_raw: &[u8],
        destination_hash: [u8; 16],
        hops: u8,
        except: Option<InterfaceId>,
        context: rns_wire::context::PacketContext,
    ) {
        let ids = self.local_client_interface_ids_except(except);
        if ids.is_empty() {
            return;
        }
        let raw = self.transport_announce_from_raw(cached_raw, destination_hash, hops, context);
        for id in ids {
            self.send_or_retain_announce(id, &raw, true);
        }
    }

    fn transport_announce_from_raw(
        &self,
        cached_raw: &[u8],
        destination_hash: [u8; 16],
        hops: u8,
        context: rns_wire::context::PacketContext,
    ) -> Vec<u8> {
        let Ok((cached_header, payload_offset)) =
            rns_wire::header::PacketHeader::unpack(cached_raw)
        else {
            return cached_raw.to_vec();
        };

        let Some(transport_id) = self.transport_identity_hash else {
            return cached_raw.to_vec();
        };

        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header2,
                context_flag: cached_header.flags.context_flag,
                transport_type: rns_wire::flags::TransportType::Transport,
                destination_type: rns_wire::flags::DestinationType::Single,
                packet_type: rns_wire::flags::PacketType::Announce,
            },
            hops,
            transport_id: Some(transport_id),
            destination_hash,
            context,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&cached_raw[payload_offset..]);
        raw
    }

    /// Returns the number of waiters that were notified.
    fn fire_path_waiters(&mut self, dest: &[u8; 16]) -> usize {
        if let Some(waiters) = self.path_waiters.remove(dest) {
            let n = waiters.len();
            for (reply, _created_at) in waiters {
                let _ = reply.send(true);
            }
            debug!(dest = hex::encode(dest), count = n, "fired path waiters");
            n
        } else {
            0
        }
    }

    /// Pin an entry so `cleanup` never reaps it. Exposed via `RetainDestination`.
    #[allow(dead_code)]
    pub(super) fn retain_destination(&mut self, dest_hash: &[u8; 16]) -> bool {
        if let Some(entry) = self.recent_announces.get_mut(dest_hash) {
            entry.retained = true;
            self.state_dirty = true;
            self.kd.pending.mark_dirty(*dest_hash);
            true
        } else {
            false
        }
    }

    /// Pin all cached announces made by `identity_hash`. Exposed via
    /// `RetainIdentity` for Python 1.2.5 rnid parity.
    pub(super) fn retain_identity(&mut self, identity_hash: &[u8; 16]) -> bool {
        let mut retained = false;
        for entry in self.recent_announces.values_mut() {
            let Some(public_key) = entry.public_key else {
                continue;
            };
            let computed_id_hash = rns_crypto::sha::truncated_hash(&public_key);
            if &computed_id_hash == identity_hash {
                entry.retained = true;
                retained = true;
                self.kd.pending.mark_dirty(entry.dest_hash);
            }
        }
        if retained {
            self.state_dirty = true;
        }
        retained
    }

    /// Mark a destination's cached metadata as used, matching Python's
    /// `_used_destination_data` refresh semantics for shared clients.
    /// `timestamp` stays the announce time (Python keeps announce time and
    /// use time as separate fields); the linger sweep reads `last_used`.
    pub(super) fn use_destination(&mut self, dest_hash: &[u8; 16]) -> bool {
        if let Some(entry) = self.recent_announces.get_mut(dest_hash)
            && !entry.retained
        {
            entry.last_used = Some(now_f64());
            self.state_dirty = true;
            self.kd.pending.mark_dirty(*dest_hash);
            true
        } else {
            false
        }
    }

    /// Release a pin set by `retain_destination`; the release counts as a use.
    pub(super) fn unretain_destination(&mut self, dest_hash: &[u8; 16]) -> bool {
        if let Some(entry) = self.recent_announces.get_mut(dest_hash) {
            entry.retained = false;
            entry.last_used = Some(now_f64());
            self.state_dirty = true;
            self.kd.pending.mark_dirty(*dest_hash);
            true
        } else {
            false
        }
    }

    /// Reap waiters whose caller gave up. The caller owns the deadline, as
    /// Python `await_path(timeout)` does (Transport.py).
    fn expire_path_waiters(&mut self, _now: f64) {
        self.path_waiters.retain(|_, waiters| {
            waiters.retain(|(reply, _)| !reply.is_closed());
            !waiters.is_empty()
        });
    }

    /// Drop `id` from the interface table and unwind tunnels + paths bound
    /// to it; its Link-table entries go at the next table cull (Transport.py
    /// `jobs`). Shared by `DeregisterInterface` and the `Closed`-tx auto-drop.
    fn deregister_interface(&mut self, id: InterfaceId) {
        self.deregister_interface_with_link_reason(
            id,
            crate::messages::LinkEndpointTerminalReason::InterfaceRemoved,
        );
    }

    fn deregister_interface_with_link_reason(
        &mut self,
        id: InterfaceId,
        link_reason: crate::messages::LinkEndpointTerminalReason,
    ) {
        self.terminate_link_endpoints_for_interface(id, link_reason);
        if let Some(entry) = self.interfaces.get(&id) {
            entry.owner.retire();
        }
        let role = self.interfaces.get(&id).map(|entry| entry.role);
        // Flip the driver-shared online flag before dropping the entry:
        // driver tasks gated on it (Auto beacons/discovery, BLE loops) hold
        // their own Arc clones and would otherwise spin forever.
        if let Some(online) = self.interfaces.get(&id).and_then(|e| e.online.as_ref()) {
            online.store(false, std::sync::atomic::Ordering::SeqCst);
        }
        self.void_tunnel_interface(id);
        self.detaching.remove(&id);
        let dropped = self.path_table.drop_all_via(id);
        if dropped > 0 {
            debug!(id, dropped, "dropped paths via deregistered interface");
        }
        self.path_interface_suppressions
            .retain(|(_, interface_id), _| *interface_id != id);
        self.pending_local_path_requests
            .retain(|_, waiting_interface| *waiting_interface != id);
        self.retire_recursive_discovery_interface(id);
        self.retire_path_request_admissions(id);
        self.retire_announce_interface(id);
        self.interfaces.remove(&id);
        if role == Some(InterfaceRole::LocalClient) {
            self.maybe_gracious_persist();
        }
        if role == Some(InterfaceRole::SharedInstancePeer) {
            tracing::warn!(
                interface_id = id,
                "shared instance peer interface deregistered — clearing shared routing state"
            );
            self.is_shared_instance = false;
            self.shared_instance_client_mode = true;
            self.clear_shared_connection_state();
        }
    }

    /// Transport.py: a Link that was never established expires
    /// the path on a non-transport instance and, unless this is a
    /// shared-instance client, queues a throttled rediscovery request. A
    /// 0-hop path is left alone. Unlike upstream, a route newer than the one
    /// the request used is kept.
    fn rediscover_after_failed_link(
        &mut self,
        destination: [u8; 16],
        route: Option<path_recovery::RouteVersion>,
    ) {
        if self.is_transport_enabled {
            return;
        }
        if let Some(path) = self.path_table.get(&destination)
            && (path.hops == 0 || Some(path_recovery::RouteVersion::from_path(path)) != route)
        {
            return;
        }
        if let Some(path) = self.path_table.get_mut(&destination) {
            path.timestamp = 0.0;
            path.expires = 0.0;
            self.last_tables_cull = 0.0;
        }
        let now = now_f64();
        let last_request = self.path_requests.get(&destination).copied().unwrap_or(0.0);
        if !self.shared_instance_client_mode && now - last_request > PATH_REQUEST_MI {
            pathing!(
                dest = hex::encode(destination),
                "rediscovering path since an attempted link was never established"
            );
            self.queue_discovery_path_request(destination, None, now);
        }
    }

    /// Transport.py, with the lifetime of the interface the
    /// path was learned on.
    pub(super) fn mark_path_responsive(&mut self, dest: &[u8; 16]) -> bool {
        let Some(interface_id) = self.path_table.get(dest).map(|path| path.interface_id) else {
            return false;
        };
        let mode = self
            .interfaces
            .get(&interface_id)
            .map_or(InterfaceMode::Full, |entry| entry.mode);
        self.state_dirty = true;
        self.path_table.mark_responsive(dest, mode)
    }

    fn suppress_path_interface(
        &mut self,
        dest: [u8; 16],
        interface_id: InterfaceId,
        duration: f64,
    ) -> bool {
        if duration <= 0.0 || !duration.is_finite() {
            return false;
        }
        let until = now_f64() + duration;
        self.path_interface_suppressions
            .insert((dest, interface_id), until);
        debug!(
            dest = %hex::encode(dest),
            interface_id,
            duration,
            "temporarily suppressing path interface"
        );
        true
    }

    fn is_path_interface_suppressed(
        &mut self,
        dest: [u8; 16],
        interface_id: InterfaceId,
        now: f64,
    ) -> bool {
        let key = (dest, interface_id);
        match self.path_interface_suppressions.get(&key).copied() {
            Some(until) if now < until => true,
            Some(_) => {
                self.path_interface_suppressions.remove(&key);
                false
            }
            None => false,
        }
    }

    fn deregister_destination(&mut self, hash: [u8; 16]) {
        if let Some((destination, route)) = self.pending_local_link_destinations.remove(&hash) {
            self.rediscover_after_failed_link(destination, route);
        }
        self.pending_local_link_requests.remove(&hash);
        self.pending_local_link_hops.remove(&hash);
        self.local_destinations.remove(&hash);
        self.local_destination_keys.remove(&hash);
        self.destination_channels.remove(&hash);
        self.registered_destination_names.remove(&hash);
        if self.local_link_routes.remove(&hash).is_some() {
            self.terminate_link_endpoints_for_link(
                hash,
                crate::messages::LinkEndpointTerminalReason::InterfaceRemoved,
            );
        }
    }

    fn cull_path_interface_suppressions(&mut self, now: f64) {
        self.path_interface_suppressions
            .retain(|_, until| now < *until);
    }

    /// Send raw bytes on `id`, IFAC-wrapping first if configured.
    ///
    /// `try_send` failures: `Full` bumps `tx_drops`; `Closed` auto-deregisters
    /// (zombie interface — receiver dropped without DeregisterInterface).
    #[tracing::instrument(
        level = "trace",
        name = "actor.send_to_interface",
        skip_all,
        fields(interface_id = id, raw_len = raw.len()),
    )]
    fn try_send_to_interface(&mut self, id: InterfaceId, raw: &[u8]) -> InterfaceSendOutcome {
        let Some(entry) = self.interfaces.get(&id) else {
            return InterfaceSendOutcome::Missing;
        };
        if !entry.owner.is_current() {
            return InterfaceSendOutcome::Missing;
        }
        if !entry.accepts_clear_packet(raw.len()) {
            return InterfaceSendOutcome::TooLarge;
        }
        if entry.role == InterfaceRole::LocalClient && interface_marked_offline(entry) {
            return InterfaceSendOutcome::Offline;
        }
        if !entry.direction.outbound {
            return InterfaceSendOutcome::NotOutbound;
        }
        let request_owner =
            rns_wire::header::PacketHeader::unpack(raw)
                .ok()
                .and_then(|(header, offset)| {
                    if header.flags.packet_type != rns_wire::flags::PacketType::LinkRequest {
                        return None;
                    }
                    let link_id = rns_wire::hash::link_id_from_raw(raw, header.flags.header_type);
                    self.destination_channels.contains_key(&link_id).then_some((
                        link_id,
                        offset,
                        header.destination_hash,
                    ))
                });
        if let Some((link_id, offset, _)) = request_owner {
            let Ok(signal) = rns_wire::link_signalling::parse_request_signalling(&raw[offset..])
            else {
                return InterfaceSendOutcome::TooLarge;
            };
            if signal.mode != rns_wire::link_signalling::DEFAULT_LINK_MODE
                || entry
                    .packet_capacity
                    .link_ceiling(id, entry.active_ifac_bytes())
                    .is_err()
            {
                return InterfaceSendOutcome::TooLarge;
            }
            match self.pending_local_link_requests.get(&link_id) {
                Some(owners) => {
                    if owners
                        .get(&id)
                        .is_some_and(|owner| !owner.matches(&entry.owner))
                        || (!owners.contains_key(&id) && owners.len() >= 64)
                    {
                        return InterfaceSendOutcome::Missing;
                    }
                }
                None if self.pending_local_link_requests.len() >= 4096 => {
                    return InterfaceSendOutcome::Full;
                }
                None => {}
            }
        }
        let owner = entry.owner.id();
        let data: Bytes = if let Some(ref ifac_key) = entry.ifac_key {
            let Ok(wire) = crate::ifac::try_ifac_sign(raw, ifac_key, entry.ifac_size) else {
                return InterfaceSendOutcome::TooLarge;
            };
            Bytes::from(wire)
        } else {
            Bytes::copy_from_slice(raw)
        };
        match entry.tx.try_send(data) {
            Ok(()) => {
                self.count_tx_packet();
                // Python counts every transmitted announce (Transport.py).
                if rns_wire::header::PacketHeader::unpack(raw).is_ok_and(|(header, _)| {
                    header.flags.packet_type == rns_wire::flags::PacketType::Announce
                }) {
                    self.record_interface_event(id, InterfaceEvent::SentAnnounce, raw.len());
                    self.count_transport_event(InterfaceEvent::SentAnnounce);
                }
                if let Some((link_id, _, destination_hash)) = request_owner {
                    self.pending_local_link_requests
                        .entry(link_id)
                        .or_default()
                        .entry(id)
                        .or_insert(owner);
                    let hops = self.path_table.hops_to(&destination_hash);
                    self.pending_local_link_hops
                        .entry(link_id)
                        .or_insert((destination_hash, hops));
                    let route = self
                        .path_table
                        .get(&destination_hash)
                        .map(path_recovery::RouteVersion::from_path);
                    self.pending_local_link_destinations
                        .entry(link_id)
                        .or_insert((destination_hash, route));
                }
                InterfaceSendOutcome::Sent
            }
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => InterfaceSendOutcome::Full,
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => InterfaceSendOutcome::Closed,
        }
    }

    fn send_to_interface(&mut self, id: InterfaceId, raw: &[u8]) -> bool {
        // Transport.transmit has no online check; the driver's process_outgoing drops it.
        if self.interfaces.get(&id).is_some_and(offline_for_send) {
            return true;
        }
        self.send_to_interface_unchecked(id, raw)
    }

    fn send_to_interface_unchecked(&mut self, id: InterfaceId, raw: &[u8]) -> bool {
        match self.try_send_to_interface(id, raw) {
            InterfaceSendOutcome::Sent => true,
            InterfaceSendOutcome::Full => {
                let Some(entry) = self.interfaces.get_mut(&id) else {
                    return false;
                };
                entry.tx_dropped_bytes = entry.tx_dropped_bytes.saturating_add(raw.len() as u64);
                let tx_drops = entry
                    .tx_drops
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    + 1;
                if tx_drops <= 8 || tx_drops.is_power_of_two() {
                    tracing::error!(
                        interface_id = id,
                        interface_name = %entry.name,
                        queue_remaining = entry.tx.capacity(),
                        queue_max = entry.tx.max_capacity(),
                        tx_drops,
                        "PACKET DROPPED: interface TX channel full"
                    );
                }
                false
            }
            InterfaceSendOutcome::Closed => {
                let interface_name = self
                    .interfaces
                    .get(&id)
                    .map(|entry| entry.name.as_str())
                    .unwrap_or("unknown");
                tracing::info!(
                    interface_id = id,
                    interface_name,
                    "interface TX channel closed (downstream task exited); auto-deregistering"
                );
                self.deregister_interface_with_link_reason(
                    id,
                    crate::messages::LinkEndpointTerminalReason::InterfaceClosed,
                );
                false
            }
            InterfaceSendOutcome::Offline => {
                let interface_name = self
                    .interfaces
                    .get(&id)
                    .map(|entry| entry.name.as_str())
                    .unwrap_or("unknown");
                tracing::info!(
                    interface_id = id,
                    interface_name,
                    "interface marked offline; auto-deregistering"
                );
                self.deregister_interface_with_link_reason(
                    id,
                    crate::messages::LinkEndpointTerminalReason::InterfaceOffline,
                );
                false
            }
            InterfaceSendOutcome::Missing
            | InterfaceSendOutcome::NotOutbound
            | InterfaceSendOutcome::TooLarge => false,
        }
    }

    /// Transport.prioritize_interfaces (Transport.py): fastest first,
    /// registration order among equal bitrates.
    fn prioritized_interface_ids(&self) -> Vec<InterfaceId> {
        let mut ids: Vec<InterfaceId> = self.interfaces.keys().copied().collect();
        ids.sort_by_key(|id| (std::cmp::Reverse(self.interfaces[id].bitrate), *id));
        ids
    }

    #[tracing::instrument(
        level = "trace",
        name = "actor.broadcast_on_interfaces",
        skip_all,
        fields(raw_len = raw.len()),
    )]
    fn broadcast_on_interfaces(&mut self, raw: &[u8], except: Option<InterfaceId>) -> bool {
        // Collect ids first so the borrow on self.interfaces ends before
        // send_to_interface (which may mutate it via auto-deregister) runs.
        let ids: Vec<InterfaceId> = self
            .prioritized_interface_ids()
            .into_iter()
            .filter(|id| {
                let entry = &self.interfaces[id];
                // Transport.py: broadcast only where OUT and online.
                except != Some(*id) && entry.direction.outbound && !offline_for_send(entry)
            })
            .collect();
        // Python 1.3.8 Transport.py: locally-originated non-announce
        // packets get the per-boot hops delta, decided per egress interface.
        let delta_header = (self.local_hops_delta != 0)
            .then(|| rns_wire::header::PacketHeader::unpack(raw).ok())
            .flatten()
            .map(|(header, _)| header);
        let mut sent = false;
        for id in ids {
            sent |= match &delta_header {
                Some(header) if self.should_apply_delta(header, id) => {
                    let mangled = self.mangle_hops(raw, header, false);
                    self.send_to_interface(id, &mangled)
                }
                _ => self.send_to_interface(id, raw),
            };
        }
        sent
    }

    fn interface_allows_announce(
        &self,
        id: InterfaceId,
        destination_hash: &[u8; 16],
        except: Option<InterfaceId>,
    ) -> bool {
        let Some(entry) = self.interfaces.get(&id) else {
            return false;
        };
        if !entry.direction.outbound {
            return false;
        }
        // A physical broadcast interface can have hidden neighbors, so an
        // announce may need to leave through the same radio it arrived on.
        // Announce scheduling/rebroadcast observation bounds propagation;
        // the mode gates below still exclude AP and same-Roaming relaying.
        // Shared IPC edges, unlike a radio, each name one peer and must not
        // echo that peer's announce straight back to it.
        if except == Some(id) && entry.role != InterfaceRole::Normal {
            return false;
        }

        // Python 1.3.8 Transport.py hoists the instance-local check
        // and the announce's next-hop (learned-from) interface.
        // `from_iface_mode`: None = no live path; Some(None) = path via an
        // unregistered interface (Python's mode-less hasattr case);
        // Some(Some(mode)) otherwise. Never consulted for local destinations.
        let local = self.local_destinations.contains(destination_hash);
        let from_iface_mode = self
            .path_table
            .get_live(destination_hash)
            .map(|path| self.interfaces.get(&path.interface_id).map(|i| i.mode));
        let from_to_internal = self
            .path_table
            .get_live(destination_hash)
            .and_then(|path| self.interfaces.get(&path.interface_id))
            .is_some_and(|i| i.announces_to_internal == Some(true));

        // Mode-independent gate: a non-local announce whose next-hop interface
        // doesn't exist is never rebroadcast (Transport.py).
        if !local && from_iface_mode.is_none() {
            pathing!(
                dest = hex::encode(destination_hash),
                interface = id,
                "blocking announce broadcast: next hop interface doesn't exist"
            );
            return false;
        }

        // Per-interface announces_from_internal opt-out for internal-origin
        // announces; checked before the egress-mode gates (Transport.py).
        if !local
            && !entry.announces_from_internal
            && from_iface_mode == Some(Some(InterfaceMode::Internal))
        {
            pathing!(
                dest = hex::encode(destination_hash),
                interface = id,
                "blocking announce broadcast: internal-mode next hop interface"
            );
            return false;
        }

        match entry.mode {
            InterfaceMode::AccessPoint => false,
            InterfaceMode::Internal => {
                // Internal egress relays everything except mode-less-origin
                // announces and, unless the origin sets announces_to_internal,
                // boundary-origin ones (Transport.py).
                local
                    || match from_iface_mode {
                        Some(None) => false,
                        Some(Some(InterfaceMode::Boundary)) => from_to_internal,
                        _ => true,
                    }
            }
            InterfaceMode::Roaming => {
                local
                    || !matches!(
                        from_iface_mode,
                        Some(None) | Some(Some(InterfaceMode::Roaming | InterfaceMode::Boundary))
                    )
            }
            InterfaceMode::Boundary => {
                local
                    || !matches!(
                        from_iface_mode,
                        Some(None) | Some(Some(InterfaceMode::Roaming))
                    )
            }
            InterfaceMode::Full | InterfaceMode::PointToPoint | InterfaceMode::Gateway => true,
        }
    }

    /// Broadcast an instance-local announce and report whether at least one
    /// eligible interface queue actually accepted the packet.
    fn broadcast_local_announce_on_interfaces(
        &mut self,
        raw: &[u8],
        except: Option<InterfaceId>,
    ) -> bool {
        let header = rns_wire::header::PacketHeader::unpack(raw)
            .ok()
            .map(|(h, _)| h);
        let destination_hash = header
            .as_ref()
            .map(|h| h.destination_hash)
            .unwrap_or([0u8; 16]);
        let ids: Vec<InterfaceId> = self
            .prioritized_interface_ids()
            .into_iter()
            .filter(|id| {
                !offline_for_send(&self.interfaces[id])
                    && self.interface_allows_announce(*id, &destination_hash, except)
            })
            .collect();
        let mut accepted = false;
        for id in ids {
            // Python 1.3.8 Transport.py: delta-mangled HEADER_1 announces
            // are re-framed as HEADER_2|TRANSPORT with our transport identity.
            let sent = match &header {
                Some(h) if self.should_apply_delta(h, id) => {
                    let transport_insert =
                        h.flags.header_type == rns_wire::flags::HeaderType::Header1;
                    let mangled = self.mangle_hops(raw, h, transport_insert);
                    self.send_or_retain_announce(id, &mangled, false)
                }
                _ => self.send_or_retain_announce(id, raw, false),
            };
            accepted |= sent;
        }
        accepted
    }

    /// Python `Transport._outbound` for a broadcast announce (Transport.py:
    /// 1676-1791): offline interfaces are skipped; Roaming, Boundary and
    /// non-local Internal egress and hop-0 announces send at once, uncapped.
    /// Otherwise an announce sends at once when the queue is empty, the cap
    /// window is open and the bitrate is known; else it is queued, replacing a
    /// queued copy only when newer, and refused when the queue is full. The
    /// `skip` interfaces are Python's `blocked_interfaces`.
    fn broadcast_announce_skipping(
        &mut self,
        raw: &[u8],
        except: Option<InterfaceId>,
        skip: &[InterfaceId],
    ) {
        let destination_hash = rns_wire::header::PacketHeader::unpack(raw)
            .ok()
            .map(|(h, _)| h.destination_hash)
            .unwrap_or([0u8; 16]);
        let hops = raw.get(1).copied().unwrap_or(0);
        let emitted = announce_emitted_from_raw(raw);
        let local = self.local_destinations.contains(&destination_hash);
        let now = now_f64();
        let shared = std::sync::Arc::new(crate::messages::QueuedAnnounce {
            destination_hash,
            time: now,
            hops,
            raw: Bytes::copy_from_slice(raw),
        });

        let ids: Vec<InterfaceId> = self
            .interfaces
            .keys()
            .copied()
            .filter(|id| {
                !skip.contains(id) && self.interface_allows_announce(*id, &destination_hash, except)
            })
            .collect();

        for id in ids {
            let Some(entry) = self.interfaces.get_mut(&id) else {
                continue;
            };
            if interface_marked_offline(entry) {
                continue;
            }
            let capped = hops > 0
                && match entry.mode {
                    InterfaceMode::Roaming | InterfaceMode::Boundary => false,
                    InterfaceMode::Internal => local,
                    _ => true,
                };
            if !capped {
                self.send_queued_announce(id, raw);
                continue;
            }
            // A background lane must see every capped announce, so those queue
            // and the actor wakes to offer them.
            if entry.announce_queue.is_empty()
                && now > entry.announce_allowed_at
                && entry.bitrate != 0
                && crate::background_egress::lookup(&entry.tx).is_none()
            {
                entry.announce_allowed_at = now + announce_wait_time(entry, raw.len());
                self.send_queued_announce(id, raw);
                continue;
            }
            if entry.announce_queue.len() >= MAX_QUEUED_ANNOUNCES {
                continue;
            }
            if let Some(existing) = entry
                .announce_queue
                .iter_mut()
                .find(|queued| queued.destination_hash == destination_hash)
            {
                let existing_emitted = announce_emitted_from_raw(&existing.raw);
                if emitted
                    .zip(existing_emitted)
                    .is_some_and(|(new, old)| new > old)
                {
                    self.announce_pressure.coalesced += 1;
                    *existing = shared.clone();
                }
                continue;
            }
            self.announce_pressure.queued += 1;
            entry.announce_queue.push(shared.clone());
            let allowed_at = entry.announce_allowed_at;
            self.wake_for_announce_at(allowed_at);
        }
    }

    #[cfg(test)]
    fn broadcast_announce_on_interfaces(&mut self, raw: &[u8], except: Option<InterfaceId>) {
        self.broadcast_announce_skipping(raw, except, &[]);
    }

    /// Python `Transport.transmit` then `sent_announce`: the announce counts
    /// as sent whatever the interface does with it.
    fn send_queued_announce(&mut self, id: InterfaceId, raw: &[u8]) {
        let sent = |actor: &Self| {
            actor
                .interfaces
                .get(&id)
                .map(|entry| entry.ingress.announces_sent())
        };
        let before = sent(self);
        self.send_to_interface(id, raw);
        // A delivered announce is counted where it is transmitted.
        if before.is_some() && sent(self) == before {
            self.record_interface_event(id, InterfaceEvent::SentAnnounce, raw.len());
            self.count_transport_event(InterfaceEvent::SentAnnounce);
        }
    }

    /// `None` when the cached announce fails to parse — Python 1.3.8
    /// Transport.py treats that as a cache miss and never emits the raw
    /// bytes (unpack also rejects hops >= PATHFINDER_M, Packet.py).
    fn path_response_from_cached_announce(
        &self,
        cached_raw: &[u8],
        destination_hash: [u8; 16],
        hops: u8,
    ) -> Option<Vec<u8>> {
        let Ok((cached_header, payload_offset)) =
            rns_wire::header::PacketHeader::unpack(cached_raw)
        else {
            return None;
        };
        if cached_header.hops >= PATHFINDER_M {
            return None;
        }

        let (header_type, transport_type, transport_id) =
            if let Some(transport_id) = self.transport_identity_hash {
                (
                    rns_wire::flags::HeaderType::Header2,
                    rns_wire::flags::TransportType::Transport,
                    Some(transport_id),
                )
            } else {
                (
                    cached_header.flags.header_type,
                    cached_header.flags.transport_type,
                    cached_header.transport_id,
                )
            };

        let flags = rns_wire::flags::PacketFlags {
            header_type,
            context_flag: cached_header.flags.context_flag,
            transport_type,
            destination_type: rns_wire::flags::DestinationType::Single,
            packet_type: rns_wire::flags::PacketType::Announce,
        };
        let header = rns_wire::header::PacketHeader {
            flags,
            hops,
            transport_id,
            destination_hash,
            context: rns_wire::context::PacketContext::PathResponse,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&cached_raw[payload_offset..]);
        Some(raw)
    }

    /// Whether an unexpired or 0-hop path is cached. This does not probe reachability.
    pub fn has_path(&self, dest_hash: &[u8; 16]) -> bool {
        self.path_table.has_path(dest_hash)
    }

    /// Return hops for a cached path `has_path` would report, else None.
    pub fn hops_to(&self, dest_hash: &[u8; 16]) -> Option<u8> {
        self.path_table.hops_to(dest_hash)
    }

    /// Test-only: flush all pending announce retransmits immediately,
    /// bypassing `ANNOUNCES_CHECK_INTERVAL` and the per-entry retransmit
    /// timeouts. Production code must never call this.
    #[cfg(test)]
    fn flush_pending_announces(&mut self) {
        let far_future = now_f64() + 10.0;
        let due = self.announce_table.due_for_retransmit(far_future);
        for hash in due {
            let send_info = self.announce_table.get(&hash).map(|e| {
                (
                    e.packet_raw.clone(),
                    e.source_interface,
                    e.attached_interface,
                    e.block_rebroadcast,
                    e.dedup_interfaces.clone(),
                )
            });
            if let Some((raw, _source_iface, Some(attached_interface), true, _)) = send_info {
                self.send_to_interface(attached_interface, &raw);
                self.announce_table.remove(&hash);
                if let Some(held_entry) = self.held_announces.remove(hash.as_bytes()) {
                    self.announce_table.insert(*hash.as_bytes(), held_entry);
                }
                continue;
            }
            if let Some(entry) = self.announce_table.get_mut(&hash) {
                entry.retries += 1;
                entry.retransmit_timeout = far_future + PATHFINDER_G + rand_window();
            }
            if let Some((raw, source_iface, _, _, skip)) = send_info {
                self.broadcast_announce_skipping(&raw, source_iface, &skip);
            }
        }
        self.flush_announce_queues();
    }

    /// Test-only helper: drain every interface's announce queue synchronously,
    /// bypassing the bandwidth-spacing gate. Mirrors what `process_announce_queues`
    /// does but without the `now >= announce_allowed_at` check.
    #[cfg(test)]
    pub(crate) fn flush_announce_queues(&mut self) {
        let iface_ids: Vec<InterfaceId> = self.interfaces.keys().copied().collect();
        for iface_id in iface_ids {
            loop {
                let next = match self.interfaces.get_mut(&iface_id) {
                    Some(entry) if !entry.announce_queue.is_empty() && entry.direction.outbound => {
                        Some(entry.announce_queue.remove(0).raw.clone())
                    }
                    _ => None,
                };
                match next {
                    Some(raw) => {
                        self.send_to_interface(iface_id, &raw);
                    }
                    None => break,
                }
            }
        }
    }
}

/// Offline, and not a local client (whose offline state means a dead handle to reap).
fn offline_for_send(entry: &InterfaceEntry) -> bool {
    entry.role != InterfaceRole::LocalClient && interface_marked_offline(entry)
}

/// Seconds until the next capped announce may leave (Interface.py).
fn announce_wait_time(entry: &InterfaceEntry, len: usize) -> f64 {
    (len as f64 * 8.0 / entry.bitrate as f64) / entry.announce_cap
}

fn interface_marked_offline(entry: &InterfaceEntry) -> bool {
    entry
        .online
        .as_ref()
        .map(|online| !online.load(std::sync::atomic::Ordering::SeqCst))
        .unwrap_or(false)
}

fn announce_timebase(random_blob: &[u8; 10]) -> u64 {
    let mut emitted = [0u8; 8];
    emitted[3..].copy_from_slice(&random_blob[5..10]);
    u64::from_be_bytes(emitted)
}

fn announce_emitted_from_raw(raw: &[u8]) -> Option<u64> {
    let (header, data_offset) = rns_wire::header::PacketHeader::unpack(raw).ok()?;
    if header.flags.packet_type != rns_wire::flags::PacketType::Announce || data_offset >= raw.len()
    {
        return None;
    }
    let announce = rns_identity::announce::AnnounceData::unpack(
        &raw[data_offset..],
        header.flags.context_flag,
    )
    .ok()?;
    Some(announce_timebase(&announce.random_hash))
}

fn path_timebase_from_random_blobs<'a>(random_blobs: impl Iterator<Item = &'a [u8; 10]>) -> u64 {
    random_blobs.map(announce_timebase).max().unwrap_or(0)
}

/// Random jitter in `[0, PATHFINDER_RW)` for announce rebroadcast timing.
/// The jitter avoids synchronized retransmits when many nodes learn the
/// same announce in the same tick.
fn rand_window() -> f64 {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let r: f64 = rng.r#gen();
    r * PATHFINDER_RW
}

/// Python `path_request` search decision (Transport.py):
/// `None` means no search, `Some(None)` a search on every interface, and
/// `Some(Some(modes))` a search limited to those interface modes.
fn path_search_modes(
    recursive_prs: bool,
    mode: InterfaceMode,
) -> Option<Option<&'static [InterfaceMode]>> {
    if recursive_prs || mode_discovers_unknown_paths(mode) {
        Some(None)
    } else if mode == InterfaceMode::Boundary {
        // Interface.py BOUNDARY_SEARCH_MODES.
        Some(Some(&[InterfaceMode::Boundary, InterfaceMode::Gateway]))
    } else {
        None
    }
}

fn mode_discovers_unknown_paths(mode: InterfaceMode) -> bool {
    // Python 1.3.8 Interface.py DISCOVER_PATHS_FOR.
    matches!(
        mode,
        InterfaceMode::AccessPoint
            | InterfaceMode::Gateway
            | InterfaceMode::Roaming
            | InterfaceMode::Internal
    )
}

#[cfg(test)]
mod tests {
    /// Upstream 1.6.1's stamp switches, for tests about something else that feed
    /// unstamped announces, path requests or link requests: 1.6.2 enforces stamps
    /// and always stamps link requests by default.
    pub(crate) fn without_stamp_enforcement(actor: &mut TransportActor) {
        actor.stamp_policy.stamps_enforced = false;
        actor.stamp_policy.lr_stamps_enforced = false;
        actor.stamp_policy.always_stamp_lrs = false;
    }

    mod announce_admission;
    mod announce_identity;
    mod announce_ingress;
    mod announce_rebroadcast;
    mod bitrate_timing;
    mod discovery_api;
    mod discovery_public_api;
    mod held_announces;
    mod inbound_queues;
    mod interface_stats;
    mod link_endpoint_dispatch;
    mod local_client_path_response;
    mod outbound_wrap;
    mod packet_capacity;
    mod path_request_gate;
    mod path_request_tags;
    mod path_table_lifecycle;
    mod paths_and_filters;
    mod restored_state;
    mod slow_media_discovery;
    mod transport_api_defaults;
    mod tunnels;

    fn owned_event(
        actor: &TransportActor,
        id: InterfaceId,
        message: TransportMessage,
    ) -> TransportMessage {
        match actor.interfaces.get(&id) {
            Some(entry) => TransportMessage::InterfaceEvent {
                interface_id: id,
                owner: entry.owner.clone(),
                message: Box::new(message),
            },
            None => message,
        }
    }
    use super::*;
    use crate::constants::{InterfaceDirection, InterfaceMode};
    use crate::messages::{
        InboundPacket, InterfaceEntry, InterfaceInspectionSnapshot, InterfaceInspectionSource,
        LinkEndpointBinding, LinkEndpointRole, LinkEndpointSendResult, LinkEndpointTerminalReason,
        OutboundRequest, TransportQuery, TransportQueryResponse,
    };
    use crate::path_table::PathEntry;

    fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rns-transport-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_valid_announce(app_name: &str, hops: u8) -> (Bytes, [u8; 16]) {
        let identity = rns_identity::identity::Identity::new();
        let dest_hash = rns_identity::destination::Destination::hash_from_name_and_identity(
            app_name,
            Some(&identity.hash),
        );
        let announce_data =
            rns_identity::announce::AnnounceData::create(&identity, app_name, None, None).unwrap();
        let payload = announce_data.pack();

        let flags = rns_wire::flags::PacketFlags {
            header_type: rns_wire::flags::HeaderType::Header1,
            context_flag: false,
            transport_type: rns_wire::flags::TransportType::Broadcast,
            destination_type: rns_wire::flags::DestinationType::Single,
            packet_type: rns_wire::flags::PacketType::Announce,
        };
        let header = rns_wire::header::PacketHeader {
            flags,
            hops,
            transport_id: None,
            destination_hash: dest_hash,
            context: rns_wire::context::PacketContext::None,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&payload);
        (Bytes::from(raw), dest_hash)
    }

    fn make_announce_for_with_random_blob(
        identity: &rns_identity::identity::Identity,
        app_name: &str,
        hops: u8,
        random_blob: [u8; 10],
    ) -> (Bytes, [u8; 16]) {
        let dest_hash = rns_identity::destination::Destination::hash_from_name_and_identity(
            app_name,
            Some(&identity.hash),
        );
        let public_key = identity.get_public_key();
        let name_hash = rns_identity::name_hash::name_hash(app_name);
        let mut signed_data = Vec::new();
        signed_data.extend_from_slice(&dest_hash);
        signed_data.extend_from_slice(&public_key);
        signed_data.extend_from_slice(&name_hash);
        signed_data.extend_from_slice(&random_blob);
        let signature = identity.sign(&signed_data).unwrap();
        let announce_data = rns_identity::announce::AnnounceData {
            public_key,
            name_hash,
            random_hash: random_blob,
            ratchet: None,
            signature,
            app_data: None,
        };
        let payload = announce_data.pack();

        let flags = rns_wire::flags::PacketFlags {
            header_type: rns_wire::flags::HeaderType::Header1,
            context_flag: false,
            transport_type: rns_wire::flags::TransportType::Broadcast,
            destination_type: rns_wire::flags::DestinationType::Single,
            packet_type: rns_wire::flags::PacketType::Announce,
        };
        let header = rns_wire::header::PacketHeader {
            flags,
            hops,
            transport_id: None,
            destination_hash: dest_hash,
            context: rns_wire::context::PacketContext::None,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&payload);
        (Bytes::from(raw), dest_hash)
    }

    fn random_blob(prefix: u8, emitted: u64) -> [u8; 10] {
        let mut blob = [prefix; 10];
        let emitted = emitted.to_be_bytes();
        blob[5..].copy_from_slice(&emitted[3..8]);
        blob
    }

    /// Dummy-payload variant with no valid signature — only for tests that
    /// do not exercise announce validation.
    #[allow(dead_code)]
    fn make_announce_packet_for_identity(
        dest_hash: [u8; 16],
        hops: u8,
        _identity: Option<&rns_identity::identity::Identity>,
    ) -> Bytes {
        let flags = rns_wire::flags::PacketFlags {
            header_type: rns_wire::flags::HeaderType::Header1,
            context_flag: false,
            transport_type: rns_wire::flags::TransportType::Broadcast,
            destination_type: rns_wire::flags::DestinationType::Single,
            packet_type: rns_wire::flags::PacketType::Announce,
        };
        let header = rns_wire::header::PacketHeader {
            flags,
            hops,
            transport_id: None,
            destination_hash: dest_hash,
            context: rns_wire::context::PacketContext::None,
        };
        let mut raw = header.pack();
        // Add some payload to meet minimum packet requirements
        raw.extend_from_slice(&[0u8; 32]);
        Bytes::from(raw)
    }

    fn make_data_packet(dest_hash: [u8; 16], hops: u8) -> Bytes {
        let flags = rns_wire::flags::PacketFlags {
            header_type: rns_wire::flags::HeaderType::Header1,
            context_flag: false,
            transport_type: rns_wire::flags::TransportType::Broadcast,
            destination_type: rns_wire::flags::DestinationType::Single,
            packet_type: rns_wire::flags::PacketType::Data,
        };
        let header = rns_wire::header::PacketHeader {
            flags,
            hops,
            transport_id: None,
            destination_hash: dest_hash,
            context: rns_wire::context::PacketContext::None,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&[0xDD; 32]);
        Bytes::from(raw)
    }

    fn make_link_request_packet(dest_hash: [u8; 16], hops: u8) -> Bytes {
        let flags = rns_wire::flags::PacketFlags {
            header_type: rns_wire::flags::HeaderType::Header1,
            context_flag: false,
            transport_type: rns_wire::flags::TransportType::Broadcast,
            destination_type: rns_wire::flags::DestinationType::Single,
            packet_type: rns_wire::flags::PacketType::LinkRequest,
        };
        let header = rns_wire::header::PacketHeader {
            flags,
            hops,
            transport_id: None,
            destination_hash: dest_hash,
            context: rns_wire::context::PacketContext::None,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&[0xCC; 64]);
        Bytes::from(raw)
    }

    fn make_link_data_packet(link_id: [u8; 16], hops: u8) -> Bytes {
        make_link_data_packet_with_context(
            link_id,
            hops,
            rns_wire::context::PacketContext::Resource,
        )
    }

    fn make_link_data_packet_with_context(
        link_id: [u8; 16],
        hops: u8,
        context: rns_wire::context::PacketContext,
    ) -> Bytes {
        let flags = rns_wire::flags::PacketFlags {
            header_type: rns_wire::flags::HeaderType::Header1,
            context_flag: false,
            transport_type: rns_wire::flags::TransportType::Broadcast,
            destination_type: rns_wire::flags::DestinationType::Link,
            packet_type: rns_wire::flags::PacketType::Data,
        };
        let header = rns_wire::header::PacketHeader {
            flags,
            hops,
            transport_id: None,
            destination_hash: link_id,
            context,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&[0xDA; 32]);
        Bytes::from(raw)
    }

    fn make_proof_packet_with_payload(dest_hash: [u8; 16], hops: u8, payload: &[u8]) -> Bytes {
        let flags = rns_wire::flags::PacketFlags {
            header_type: rns_wire::flags::HeaderType::Header1,
            context_flag: false,
            transport_type: rns_wire::flags::TransportType::Broadcast,
            destination_type: rns_wire::flags::DestinationType::Single,
            packet_type: rns_wire::flags::PacketType::Proof,
        };
        let header = rns_wire::header::PacketHeader {
            flags,
            hops,
            transport_id: None,
            destination_hash: dest_hash,
            context: rns_wire::context::PacketContext::None,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(payload);
        Bytes::from(raw)
    }

    fn make_proof_packet(dest_hash: [u8; 16], hops: u8) -> Bytes {
        make_proof_packet_with_payload(dest_hash, hops, &[0xEE; 32])
    }

    fn make_link_proof_packet(link_id: [u8; 16], hops: u8) -> Bytes {
        let flags = rns_wire::flags::PacketFlags {
            header_type: rns_wire::flags::HeaderType::Header1,
            context_flag: false,
            transport_type: rns_wire::flags::TransportType::Broadcast,
            destination_type: rns_wire::flags::DestinationType::Link,
            packet_type: rns_wire::flags::PacketType::Proof,
        };
        let header = rns_wire::header::PacketHeader {
            flags,
            hops,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::LinkProof,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&[0xEF; 32]);
        Bytes::from(raw)
    }

    /// Announces an interface carried: sent at once or still queued.
    fn carried(
        actor: &TransportActor,
        id: InterfaceId,
        rx: &mut mpsc::Receiver<Bytes>,
        sent: &mut usize,
    ) -> usize {
        while rx.try_recv().is_ok() {
            *sent += 1;
        }
        *sent + actor.interfaces[&id].announce_queue.len()
    }

    fn make_test_interface(name: &str) -> (InterfaceEntry, mpsc::Receiver<Bytes>) {
        let (tx, rx) = mpsc::channel(64);
        let entry = InterfaceEntry::new(
            name.to_string(),
            InterfaceMode::Gateway,
            InterfaceDirection::bidirectional(),
            115_200,
            500,
            tx,
        );
        (entry, rx)
    }

    fn make_test_interface_with_capacity(
        name: &str,
        capacity: usize,
    ) -> (InterfaceEntry, mpsc::Receiver<Bytes>) {
        let (tx, rx) = mpsc::channel(capacity);
        let entry = InterfaceEntry::new(
            name.to_string(),
            InterfaceMode::Gateway,
            InterfaceDirection::bidirectional(),
            115_200,
            500,
            tx,
        );
        (entry, rx)
    }

    fn dispatch_untracked_packet(
        actor: &mut TransportActor,
        raw: Bytes,
        destination_hash: [u8; 16],
    ) -> crate::messages::OutboundDispatchResult {
        let (result_tx, mut result_rx) = tokio::sync::oneshot::channel();
        actor.handle_message(TransportMessage::SendPacket {
            request: OutboundRequest {
                raw,
                destination_hash,
            },
            attached_interface: None,
            receipt: None,
            result_tx,
        });
        result_rx.try_recv().unwrap()
    }

    #[test]
    fn test_actor_creation() {
        let (actor, _tx) = TransportActor::new();
        assert!(actor.path_table.is_empty());
        assert!(actor.link_table.is_empty());
        assert!(actor.packet_hashlist.is_empty());
    }

    #[test]
    fn test_register_destination() {
        let (mut actor, _tx) = TransportActor::new();
        let hash = [0xAA; 16];
        actor.handle_message(TransportMessage::RegisterDestination {
            hash,
            app_name: "test.app".to_string(),
            delivery_tx: None,
        });
        assert!(actor.local_destinations.contains(&hash));
    }

    #[tokio::test(start_paused = true)]
    async fn shared_instance_registration_requests_path_response_announce() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_shared_instance = true;
        let hash = [0xAB; 16];
        let (delivery_tx, mut delivery_rx) = mpsc::channel(1);

        actor.handle_message(TransportMessage::RegisterDestination {
            hash,
            app_name: "test.shared".to_string(),
            delivery_tx: Some(delivery_tx),
        });

        // The application's own announce gets REGISTRATION_ANNOUNCE_DELAY to leave first.
        tokio::time::sleep(REGISTRATION_ANNOUNCE_DELAY - Duration::from_millis(1)).await;
        assert!(delivery_rx.try_recv().is_err());
        let crate::link_messages::DestinationEvent::AnnounceRequested(request) =
            tokio::time::timeout(Duration::from_millis(2), delivery_rx.recv())
                .await
                .expect("announce request after the delay")
                .unwrap()
        else {
            panic!("expected announce request");
        };
        assert_eq!(request.app_name, "test.shared");
        assert!(request.path_response);
        assert!(request.tag.is_none());
        assert!(request.attached_interface.is_none());
    }

    #[test]
    fn test_deregister_destination() {
        let (mut actor, _tx) = TransportActor::new();
        let hash = [0xAA; 16];
        actor.local_destinations.insert(hash);
        actor.handle_message(TransportMessage::DeregisterDestination { hash });
        assert!(!actor.local_destinations.contains(&hash));
    }

    #[test]
    fn deregister_announce_handler_without_filter_removes_all() {
        let (mut actor, _tx) = TransportActor::new();
        let (first_tx, _first_rx) = mpsc::channel(1);
        let (second_tx, _second_rx) = mpsc::channel(1);
        actor.handle_message(TransportMessage::RegisterAnnounceHandler {
            aspect_filter: Some("first.aspect".into()),
            receive_path_responses: false,
            callback_tx: first_tx,
        });
        actor.handle_message(TransportMessage::RegisterAnnounceHandler {
            aspect_filter: None,
            receive_path_responses: true,
            callback_tx: second_tx,
        });
        assert_eq!(actor.announce_handlers.len(), 2);

        actor.handle_message(TransportMessage::DeregisterAnnounceHandler {
            aspect_filter: None,
        });
        assert!(actor.announce_handlers.is_empty());
    }

    #[test]
    fn deregister_announce_subscription_removes_only_its_token() {
        let (mut actor, _tx) = TransportActor::new();
        let (first_tx, _first_rx) = mpsc::channel(1);
        let (second_tx, _second_rx) = mpsc::channel(1);
        let (first_result_tx, mut first_result_rx) = tokio::sync::oneshot::channel();
        let (second_result_tx, mut second_result_rx) = tokio::sync::oneshot::channel();
        actor.handle_message(TransportMessage::RegisterAnnounceSubscription {
            aspect_filter: Some("same.aspect".into()),
            receive_path_responses: false,
            callback_tx: first_tx,
            dropped_events: Arc::new(AtomicU64::new(0)),
            paused: Arc::new(AtomicBool::new(false)),
            result_tx: first_result_tx,
        });
        actor.handle_message(TransportMessage::RegisterAnnounceSubscription {
            aspect_filter: Some("same.aspect".into()),
            receive_path_responses: false,
            callback_tx: second_tx,
            dropped_events: Arc::new(AtomicU64::new(0)),
            paused: Arc::new(AtomicBool::new(false)),
            result_tx: second_result_tx,
        });
        let first_id = first_result_rx.try_recv().unwrap();
        let second_id = second_result_rx.try_recv().unwrap();
        assert_ne!(first_id, second_id);

        let (removed_tx, mut removed_rx) = tokio::sync::oneshot::channel();
        actor.handle_message(TransportMessage::DeregisterAnnounceSubscription {
            id: first_id,
            result_tx: Some(removed_tx),
        });
        assert!(removed_rx.try_recv().unwrap());
        assert_eq!(actor.announce_handlers.len(), 1);
        assert_eq!(actor.announce_handlers[0].id, second_id);
    }

    #[test]
    fn legacy_deregistration_never_removes_exact_subscription() {
        let (mut actor, _tx) = TransportActor::new();
        let (legacy_tx, _legacy_rx) = mpsc::channel(1);
        let (subscription_tx, _subscription_rx) = mpsc::channel(1);
        actor.handle_message(TransportMessage::RegisterAnnounceHandler {
            aspect_filter: Some("same.aspect".into()),
            receive_path_responses: true,
            callback_tx: legacy_tx,
        });
        let (result_tx, mut result_rx) = tokio::sync::oneshot::channel();
        actor.handle_message(TransportMessage::RegisterAnnounceSubscription {
            aspect_filter: Some("same.aspect".into()),
            receive_path_responses: true,
            callback_tx: subscription_tx,
            dropped_events: Arc::new(AtomicU64::new(0)),
            paused: Arc::new(AtomicBool::new(false)),
            result_tx,
        });
        let subscription_id = result_rx.try_recv().unwrap();

        actor.handle_message(TransportMessage::DeregisterAnnounceHandler {
            aspect_filter: Some("same.aspect".into()),
        });

        assert_eq!(actor.announce_handlers.len(), 1);
        assert_eq!(actor.announce_handlers[0].id, subscription_id);
        assert_eq!(
            actor.announce_handlers[0].ownership,
            AnnounceHandlerOwnership::Subscription
        );
    }

    #[test]
    fn cancelled_subscription_ack_rolls_back_registration() {
        let (mut actor, _tx) = TransportActor::new();
        let (callback_tx, _callback_rx) = mpsc::channel(1);
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        drop(result_rx);

        actor.handle_message(TransportMessage::RegisterAnnounceSubscription {
            aspect_filter: Some("cancelled.aspect".into()),
            receive_path_responses: false,
            callback_tx,
            dropped_events: Arc::new(AtomicU64::new(0)),
            paused: Arc::new(AtomicBool::new(false)),
            result_tx,
        });

        assert!(actor.announce_handlers.is_empty());
    }

    #[test]
    fn announce_handler_ids_skip_live_wraparound_collision() {
        let (mut actor, _tx) = TransportActor::new();
        let (callback_tx, _callback_rx) = mpsc::channel(1);
        actor.announce_handlers.push(AnnounceHandlerRegistration {
            id: crate::messages::AnnounceHandlerId(0),
            ownership: AnnounceHandlerOwnership::Subscription,
            aspect_filter: None,
            receive_path_responses: false,
            tx: callback_tx,
            dropped_events: Arc::new(AtomicU64::new(0)),
            paused: Arc::new(AtomicBool::new(false)),
        });
        actor.next_announce_handler_id = 0;

        assert_eq!(
            actor.allocate_announce_handler_id(),
            crate::messages::AnnounceHandlerId(1)
        );
    }

    #[tokio::test]
    async fn test_actor_shutdown() {
        let (actor, tx) = TransportActor::new();
        let handle = tokio::spawn(actor.run());
        tx.send(TransportMessage::Shutdown).await.unwrap();
        handle.await.unwrap();
    }

    #[test]
    fn test_register_interface() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry, _rx) = make_test_interface("test_iface");
        actor.handle_message(TransportMessage::RegisterInterface { id: 1, entry });
        assert!(actor.interfaces.contains_key(&1));
        assert_eq!(actor.interfaces.get(&1).unwrap().name, "test_iface");
    }

    #[test]
    fn test_broadcast_interface_relays_announce_to_hidden_neighbors() {
        let (mut actor, _tx) = TransportActor::new();
        let dest = [0xAB; 16];

        // A normal radio and a driver with per-peer fan-out can both have
        // neighbors that cannot hear each other.
        let (normal, _rx) = make_test_interface("normal");
        actor.interfaces.insert(1, normal);
        let (mut mp, _rx2) = make_test_interface("ble");
        mp.multipoint = true;
        actor.interfaces.insert(2, mp);
        // The relayed announce has installed a path (next-hop gate parity).
        actor
            .path_table
            .insert(dest, PathEntry::new(None, 1, 2, InterfaceMode::Gateway));

        assert!(
            actor.interface_allows_announce(1, &dest, Some(1)),
            "normal broadcast interface must reach hidden neighbors"
        );
        assert!(
            actor.interface_allows_announce(2, &dest, Some(2)),
            "multipoint interface must relay an announce back to its other peers"
        );

        for role in [
            InterfaceRole::LocalClient,
            InterfaceRole::SharedInstancePeer,
        ] {
            actor.interfaces.get_mut(&1).unwrap().role = role;
            assert!(
                !actor.interface_allows_announce(1, &dest, Some(1)),
                "a shared IPC edge must not echo to its only peer"
            );
        }
    }

    #[test]
    fn test_deregister_interface() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry, _rx) = make_test_interface("test_iface");
        actor.interfaces.insert(1, entry);
        actor.handle_message(owned_event(
            &actor,
            1,
            TransportMessage::DeregisterInterface { id: 1 },
        ));
        assert!(!actor.interfaces.contains_key(&1));
    }

    /// T1-3 regression: deregistering must flip the driver-shared `online`
    /// flag so flag-gated driver tasks (Auto beacons/discovery, BLE loops,
    /// RNodeMulti subs) exit instead of spinning on an orphaned Arc.
    #[test]
    fn test_deregister_interface_flips_shared_online_flag() {
        let (mut actor, _tx) = TransportActor::new();
        let (mut entry, _rx) = make_test_interface("test_iface");
        let online = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        entry.online = Some(online.clone());
        actor.interfaces.insert(1, entry);

        actor.handle_message(owned_event(
            &actor,
            1,
            TransportMessage::DeregisterInterface { id: 1 },
        ));

        assert!(!actor.interfaces.contains_key(&1));
        assert!(
            !online.load(std::sync::atomic::Ordering::SeqCst),
            "driver-shared online flag must be false after deregister"
        );
    }

    #[test]
    fn test_send_to_interface() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry, mut rx) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry);

        let data = vec![0x01, 0x02, 0x03];
        actor.send_to_interface(1, &data);

        let received = rx.try_recv().unwrap();
        assert_eq!(received, data);
    }

    #[test]
    fn test_send_to_interface_inbound_only() {
        let (mut actor, _tx) = TransportActor::new();
        let (mut entry, mut rx) = make_test_interface("iface_in");
        entry.direction = InterfaceDirection::inbound_only();
        actor.interfaces.insert(1, entry);

        actor.send_to_interface(1, &[0x01, 0x02]);
        assert!(rx.try_recv().is_err()); // Should not have sent
    }

    #[test]
    fn test_send_to_interface_full_channel_counts_drops_without_deregistering() {
        let (mut actor, _tx) = TransportActor::new();
        let (tx, mut rx) = mpsc::channel(1);
        let tx_drops = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut entry = InterfaceEntry::new(
            "full".to_string(),
            InterfaceMode::Full,
            InterfaceDirection::bidirectional(),
            1_000_000,
            500,
            tx,
        );
        entry.tx_drops = tx_drops.clone();
        actor.interfaces.insert(1, entry);

        actor.send_to_interface(1, &[0x01]);
        actor.send_to_interface(1, &[0x02]);
        actor.send_to_interface(1, &[0x03]);

        assert_eq!(rx.try_recv().unwrap(), Bytes::from_static(&[0x01]));
        assert_eq!(tx_drops.load(std::sync::atomic::Ordering::Relaxed), 2);
        assert!(actor.interfaces.contains_key(&1));
    }

    #[test]
    fn test_register_interface_skips_already_offline_child() {
        let (mut actor, _tx) = TransportActor::new();
        let (_raw, dest_hash) = make_valid_announce("test.offline.local_client", 0);
        actor.recent_announces.insert(
            dest_hash,
            RecentAnnounce {
                dest_hash,
                hops: 0,
                app_data: None,
                timestamp: now_f64(),
                public_key: None,
                ratchet: None,
                ratchet_received: None,
                packet_hash: Some([0xAB; 32]),
                is_path_response: false,
                retained: false,
                last_used: None,
                name_hash: [0u8; 10],
                stamp: None,
                stamp_value: 0.0,
                lr_cost: None,
                facts_known: true,
                emitted: None,
            },
        );

        let (mut entry, mut rx) = make_test_interface("SharedInstanceServer/client_4");
        entry.role = InterfaceRole::LocalClient;
        entry.online = Some(Arc::new(AtomicBool::new(false)));
        let tx_drops = entry.tx_drops.clone();

        actor.handle_message(TransportMessage::RegisterInterface { id: 4, entry });

        assert!(
            !actor.interfaces.contains_key(&4),
            "offline child handles must not be registered after disconnect"
        );
        assert!(
            rx.try_recv().is_err(),
            "offline child must not receive cached announce replay"
        );
        assert_eq!(
            tx_drops.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "offline registration should not count as TX pressure"
        );
    }

    #[test]
    fn test_register_interface_allows_offline_shared_instance_peer() {
        let (mut actor, _tx) = TransportActor::new();
        let (mut entry, mut rx) = make_test_interface("SharedInstanceClient");
        entry.role = InterfaceRole::SharedInstancePeer;
        entry.online = Some(Arc::new(AtomicBool::new(false)));

        actor.handle_message(TransportMessage::RegisterInterface { id: 44, entry });

        assert!(
            actor.interfaces.contains_key(&44),
            "shared-instance peers must remain registered while reconnecting"
        );
        actor.send_to_interface(44, &[0xA5, 0x5A]);
        assert!(rx.try_recv().is_err(), "nothing is queued while offline");
        assert!(
            actor.interfaces.contains_key(&44),
            "offline shared peer should not be auto-deregistered"
        );
    }

    #[test]
    fn test_register_local_client_does_not_replay_cached_announces() {
        let (mut actor, _tx) = TransportActor::new();

        let cached_announces = 1_200;
        for i in 0..cached_announces {
            let mut dest_hash = [0; 16];
            dest_hash[8..].copy_from_slice(&(i as u64).to_be_bytes());
            actor.recent_announces.insert(
                dest_hash,
                RecentAnnounce {
                    dest_hash,
                    hops: 1,
                    app_data: None,
                    timestamp: i as f64,
                    public_key: None,
                    ratchet: None,
                    ratchet_received: None,
                    packet_hash: None,
                    is_path_response: false,
                    retained: false,
                    last_used: None,
                    name_hash: [0; 10],
                    stamp: None,
                    stamp_value: 0.0,
                    lr_cost: None,
                    facts_known: true,
                    emitted: None,
                },
            );
        }
        assert!(
            actor.recent_announces.len() > 1_000,
            "fixture must model the large cache seen in contributor reports"
        );

        let (mut entry, mut rx) = make_test_interface("SharedInstanceServer/client_9");
        entry.role = InterfaceRole::LocalClient;
        let tx_drops = entry.tx_drops.clone();

        actor.handle_message(TransportMessage::RegisterInterface { id: 9, entry });

        assert_eq!(
            rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty),
            "registering a local shared client must not dump cached announces"
        );
        assert_eq!(
            tx_drops.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "registering a local shared client must not create TX pressure"
        );
        assert!(actor.interfaces.contains_key(&9));
    }

    #[test]
    fn test_register_interface_does_not_replay_announce_table() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_transport_enabled = true;

        let dest_hash = [0xA7; 16];
        actor.announce_table.insert(
            dest_hash,
            crate::announce::AnnounceEntry {
                timestamp: now_f64(),
                retransmit_timeout: now_f64(),
                retries: 0,
                hops: 2,
                packet_raw: vec![0x51, 0x01, 0x02],
                local_rebroadcasts: 0,
                block_rebroadcast: false,
                attached_interface: None,
                source_interface: None,
                packet_hash: [0; 32],
                dedup_interfaces: Vec::new(),
            },
        );

        let (entry, mut rx) = make_test_interface("tcp_backbone");
        actor.handle_message(TransportMessage::RegisterInterface { id: 10, entry });

        assert_eq!(
            rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty),
            "interface registration must not replay queued announces"
        );
        assert!(
            actor.announce_table.get(&dest_hash).is_some(),
            "announce job, not registration, owns queued announce processing"
        );
    }

    #[test]
    fn local_client_path_request_uses_cached_announce_without_startup_dump() {
        let dir = std::env::temp_dir().join("rns_local_client_cached_path_response");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.is_transport_enabled = true;
        actor.transport_identity_hash = Some([0x77; 16]);
        actor.storage_dir = Some(dir.clone());
        actor.kd.attach_storage(&dir);

        let cached_announces = 1_200;
        for i in 0..cached_announces {
            let mut dest_hash = [0; 16];
            dest_hash[8..].copy_from_slice(&(i as u64).to_be_bytes());
            actor.recent_announces.insert(
                dest_hash,
                RecentAnnounce {
                    dest_hash,
                    hops: 1,
                    app_data: None,
                    timestamp: i as f64,
                    public_key: None,
                    ratchet: None,
                    ratchet_received: None,
                    packet_hash: None,
                    is_path_response: false,
                    retained: false,
                    last_used: None,
                    name_hash: [0; 10],
                    stamp: None,
                    stamp_value: 0.0,
                    lr_cost: None,
                    facts_known: true,
                    emitted: None,
                },
            );
        }
        let (target_raw, target_dest) = make_valid_announce("test.shared.cached_path_response", 2);
        let target_ph =
            rns_wire::hash::packet_hash(&target_raw, rns_wire::flags::HeaderType::Header1);
        crate::store::seed_cached_announce(&dir, &target_ph, &target_raw, None).unwrap();
        actor.recent_announces.insert(
            target_dest,
            RecentAnnounce {
                dest_hash: target_dest,
                hops: 3,
                app_data: None,
                timestamp: cached_announces as f64,
                public_key: None,
                ratchet: None,
                ratchet_received: None,
                packet_hash: Some(target_ph),
                is_path_response: false,
                retained: false,
                last_used: None,
                name_hash: [0; 10],
                stamp: None,
                stamp_value: 0.0,
                lr_cost: None,
                facts_known: true,
                emitted: None,
            },
        );
        let mut target_path =
            crate::path_table::PathEntry::new(Some([0x22; 16]), 3, 2, InterfaceMode::Gateway);
        target_path.packet_hash = Some(target_ph);
        actor.path_table.insert(target_dest, target_path);
        assert!(
            actor.recent_announces.len() > 1_000,
            "fixture must keep a large cache while proving request-driven use"
        );

        let (mut local_client, mut local_rx) =
            make_test_interface("SharedInstanceServer/client_10");
        local_client.role = InterfaceRole::LocalClient;
        actor.handle_message(TransportMessage::RegisterInterface {
            id: 1,
            entry: local_client,
        });
        assert_eq!(
            local_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty),
            "local shared client must not receive cached announces on connect"
        );

        actor.handle_inbound_path_request(&make_path_request_payload(target_dest, None), 1);
        assert_eq!(
            local_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty),
            "path request should queue the cached response for the announce job"
        );

        actor.flush_pending_announces();
        let response = local_rx
            .try_recv()
            .expect("cached announce should be returned after a local path request");
        let (header, _) = rns_wire::header::PacketHeader::unpack(&response).unwrap();
        assert_eq!(header.destination_hash, target_dest);
        assert_eq!(header.hops, 3);
        assert_eq!(header.transport_id, Some([0x77; 16]));
        assert_eq!(
            header.context,
            rns_wire::context::PacketContext::PathResponse
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_send_to_interface_auto_deregisters_offline_entry_before_queueing() {
        let (mut actor, _tx) = TransportActor::new();
        let (mut entry, mut rx) = make_test_interface("SharedInstanceServer/client_5");
        entry.role = InterfaceRole::LocalClient;
        entry.online = Some(Arc::new(AtomicBool::new(false)));
        let tx_drops = entry.tx_drops.clone();
        actor.interfaces.insert(5, entry);

        actor.send_to_interface(5, &[0x01, 0x02, 0x03]);

        assert!(
            !actor.interfaces.contains_key(&5),
            "offline interface should be reaped before enqueue"
        );
        assert!(
            rx.try_recv().is_err(),
            "offline interface should not receive outbound bytes"
        );
        assert_eq!(
            tx_drops.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "offline interface should not report queue drops"
        );
    }

    #[test]
    fn test_broadcast_on_interfaces() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry1, mut rx1) = make_test_interface("iface1");
        let (entry2, mut rx2) = make_test_interface("iface2");
        let (entry3, mut rx3) = make_test_interface("iface3");
        actor.interfaces.insert(1, entry1);
        actor.interfaces.insert(2, entry2);
        actor.interfaces.insert(3, entry3);

        let data = vec![0xAA, 0xBB];
        actor.broadcast_on_interfaces(&data, Some(2));

        // Interface 1 and 3 should receive, interface 2 (excluded) should not
        assert!(rx1.try_recv().is_ok());
        assert!(rx2.try_recv().is_err());
        assert!(rx3.try_recv().is_ok());
    }

    /// Regression test for the SharedInstance zombie-interface leak
    /// (investigated 2026-04-24): when an interface's tx receiver is dropped
    /// without a matching `DeregisterInterface`, `send_to_interface` must
    /// detect `TrySendError::Closed` on the first attempt and auto-reap the
    /// entry so it can't absorb every subsequent broadcast into a dead
    /// mailbox. Prior behavior logged `tx_drops` forever, accumulating tens
    /// of thousands of dropped packets per minute.
    #[test]
    fn test_send_to_interface_auto_deregisters_closed_channel() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry, rx) = make_test_interface("zombie");
        actor.interfaces.insert(7, entry);
        assert!(actor.interfaces.contains_key(&7));

        // Simulate the downstream write-loop exiting: the receiver is dropped
        // while the sender (inside the interface entry) stays alive.
        drop(rx);

        let data = vec![0xDE, 0xAD];
        actor.send_to_interface(7, &data);

        assert!(
            !actor.interfaces.contains_key(&7),
            "send_to_interface should reap entries whose tx channel is Closed"
        );
    }

    /// Same scenario but via `broadcast_on_interfaces` — the collection
    /// walker must tolerate self.interfaces mutation from the inner
    /// auto-deregister path (we collect ids first to avoid the borrow).
    #[test]
    fn test_broadcast_reaps_closed_interface() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry_live, mut rx_live) = make_test_interface("live");
        let (entry_dead, rx_dead) = make_test_interface("dead");
        actor.interfaces.insert(1, entry_live);
        actor.interfaces.insert(2, entry_dead);
        drop(rx_dead);

        actor.broadcast_on_interfaces(&[0xAA], None);

        assert!(rx_live.try_recv().is_ok(), "live interface still receives");
        assert!(actor.interfaces.contains_key(&1));
        assert!(
            !actor.interfaces.contains_key(&2),
            "dead interface should be reaped by broadcast"
        );
    }

    /// `DeregisterInterface` must be idempotent: a second message for the
    /// same id (e.g. auto-deregister already fired, then an explicit
    /// `DeregisterInterface { id }` arrives from the read-loop teardown in
    /// `local.rs`) must not panic and must leave state untouched.
    #[test]
    fn test_duplicate_deregister_is_idempotent() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry, _rx) = make_test_interface("twice");
        actor.interfaces.insert(9, entry);

        actor.handle_message(owned_event(
            &actor,
            9,
            TransportMessage::DeregisterInterface { id: 9 },
        ));
        assert!(!actor.interfaces.contains_key(&9));

        // Second deregister on a missing id: must be a no-op.
        actor.handle_message(owned_event(
            &actor,
            9,
            TransportMessage::DeregisterInterface { id: 9 },
        ));
        assert!(!actor.interfaces.contains_key(&9));

        // And a deregister for an id that never existed.
        actor.handle_message(owned_event(
            &actor,
            999,
            TransportMessage::DeregisterInterface { id: 999 },
        ));
    }

    /// Deregistering an interface must cascade through every routing table
    /// that points at it: paths via the interface and the interface entry
    /// go away in one shot, and tunnels anchored to it unbind.
    #[test]
    fn test_deregister_cleans_path_and_tunnel_tables() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry, _rx) = make_test_interface("doomed");
        actor.interfaces.insert(42, entry);

        // Install a path via interface 42 and a tunnel anchored on it.
        let dest = [0x11; 16];
        actor.path_table.insert(
            dest,
            crate::path_table::PathEntry::new(None, 2, 42, InterfaceMode::Gateway),
        );
        let tunnel_id = [0x22; 32];
        let mut tunnel_paths = std::collections::HashMap::new();
        tunnel_paths.insert(
            dest,
            crate::tunnel::TunnelPath {
                used: 0.0,
                timestamp: now_f64(),
                next_hop: None,
                hops: 2,
                expires: now_f64() + 600.0,
                random_blobs: vec![],
                packet_hash: None,
            },
        );
        actor.tunnel_table.insert(crate::tunnel::TunnelEntry {
            tunnel_id,
            interface_id: Some(42),
            tunnel_paths,
            expires: now_f64() + 600.0,
        });

        assert!(actor.path_table.has_path(&dest));
        assert_eq!(
            actor.tunnel_table.get(&tunnel_id).unwrap().interface_id,
            Some(42)
        );

        actor.handle_message(owned_event(
            &actor,
            42,
            TransportMessage::DeregisterInterface { id: 42 },
        ));

        assert!(
            !actor.interfaces.contains_key(&42),
            "interface entry removed"
        );
        assert!(
            !actor.path_table.has_path(&dest),
            "paths via the interface dropped"
        );
        // The tunnel loses its binding but keeps its paths.
        assert_eq!(
            actor.tunnel_table.get(&tunnel_id).unwrap().interface_id,
            None,
            "tunnel interface voided"
        );
    }

    /// `RegisterInterface` with an id that's already in use replaces the
    /// entry in place. The old `tx` is dropped, so anything still holding
    /// the old `rx` observes `Closed` on the next recv. We cover this
    /// deliberately because it's the failure mode if a reconnect raced a
    /// deregister: the caller may have allocated a fresh id or reused one.
    #[test]
    fn test_register_over_existing_id_replaces_entry() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry_old, mut rx_old) = make_test_interface("old");
        actor.handle_message(TransportMessage::RegisterInterface {
            id: 5,
            entry: entry_old,
        });
        let (lifecycle_tx, mut lifecycle_rx) = mpsc::unbounded_channel();
        assert_eq!(
            actor.bind_link_endpoint(
                LinkEndpointBinding {
                    interface_owner: actor.interfaces.get(&(5)).map(|entry| entry.owner.id()),

                    link_id: [0x5A; 16],
                    interface_id: 5,
                    role: LinkEndpointRole::Initiator,
                },
                lifecycle_tx,
            ),
            crate::messages::LinkEndpointBindResult::Bound
        );

        let (entry_new, mut rx_new) = make_test_interface("new");
        actor.handle_message(TransportMessage::RegisterInterface {
            id: 5,
            entry: entry_new,
        });

        assert_eq!(actor.interfaces.get(&5).unwrap().name, "new");
        assert_eq!(
            lifecycle_rx.try_recv().unwrap().reason,
            LinkEndpointTerminalReason::InterfaceRemoved,
            "replacing an interface id must not silently rebind its established Links"
        );
        assert!(lifecycle_rx.try_recv().is_err());

        // A send on id=5 reaches the new receiver, not the old one.
        actor.send_to_interface(5, &[0xAB]);
        assert!(rx_new.try_recv().is_ok(), "new rx gets the packet");
        // Old rx sees the sender dropped — try_recv returns Disconnected.
        assert!(
            matches!(
                rx_old.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected)
            ),
            "old rx observes the old tx was dropped"
        );
    }

    /// `on_inbound` must tolerate `InboundPacket { interface_id, .. }` where
    /// `interface_id` is not in `self.interfaces`. This happens naturally
    /// during teardown: a packet was enqueued by the read-loop just before
    /// the deregister message fired, and arrives at the actor afterwards.
    #[test]
    fn test_inbound_packet_for_unknown_interface_id() {
        let (mut actor, _tx) = TransportActor::new();
        // No interface registered. Fabricate a minimal packet header that
        // decodes cleanly so we exercise the "unknown interface_id" path
        // rather than the malformed-header path.
        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Single,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: [0x33; 16],
            context: rns_wire::context::PacketContext::None,
        };
        let raw = header.pack();

        let paths_before = actor.path_table.is_empty();
        let interfaces_before = actor.interfaces.len();

        actor.on_inbound(crate::messages::InboundPacket {
            interface_id: 12345,
            raw: Bytes::from(raw),
            rssi: None,
            snr: None,
            q: None,
        });

        assert_eq!(
            actor.interfaces.len(),
            interfaces_before,
            "interface set untouched"
        );
        assert_eq!(
            actor.path_table.is_empty(),
            paths_before,
            "path table untouched"
        );
    }

    #[test]
    fn test_broadcast_announce_skips_access_point() {
        // AccessPoint interfaces must not receive relayed announces.
        let (mut actor, _tx) = TransportActor::new();
        let (entry1, mut rx1) = make_test_interface("full_iface");
        let (mut entry2, mut rx2) = make_test_interface("ap_iface");
        entry2.mode = InterfaceMode::AccessPoint;
        let (entry3, mut rx3) = make_test_interface("gateway_iface");
        actor.interfaces.insert(1, entry1);
        actor.interfaces.insert(2, entry2);
        actor.interfaces.insert(3, entry3);

        let (data, dest) = make_valid_announce("test.ap.skip", 1);
        actor
            .path_table
            .insert(dest, PathEntry::new(None, 1, 1, InterfaceMode::Gateway));
        actor.broadcast_announce_on_interfaces(&data, None);
        actor.flush_announce_queues();

        // Full and Gateway should receive, AccessPoint should not
        assert!(rx1.try_recv().is_ok());
        assert!(rx2.try_recv().is_err()); // AP skipped
        assert!(rx3.try_recv().is_ok());
    }

    #[test]
    fn test_announce_propagation() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        // Only transport-enabled nodes rebroadcast announces.
        actor.is_transport_enabled = true;
        actor.transport_identity_hash = Some([0xAB; 16]);
        let (entry1, mut _rx1) = make_test_interface("iface1");
        let (entry2, mut rx2) = make_test_interface("iface2");
        actor.interfaces.insert(1, entry1);
        actor.interfaces.insert(2, entry2);

        let (raw, dest_hash) = make_valid_announce("test.propagation", 3);

        // Inject announce on interface 1
        actor.on_inbound(InboundPacket {
            raw: raw.clone(),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        // Path table stores Python-parity inbound-adjusted hops.
        assert!(actor.path_table.has_path(&dest_hash));
        assert_eq!(actor.path_table.hops_to(&dest_hash), Some(4));

        // Flush deferred announces (rebroadcast is now deferred via announce table)
        actor.flush_pending_announces();

        // Interface 2 should receive the adjusted hop value for the next leg.
        let rebroadcast = rx2.try_recv().unwrap();
        assert_eq!(rebroadcast[1], 4);
        let (rebroadcast_header, _) = rns_wire::header::PacketHeader::unpack(&rebroadcast).unwrap();
        assert_eq!(
            rebroadcast_header.flags.header_type,
            rns_wire::flags::HeaderType::Header2
        );
        assert_eq!(rebroadcast_header.transport_id, Some([0xAB; 16]));
    }

    #[test]
    fn test_announce_not_rebroadcast_without_transport() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        // transport disabled (default) — should NOT rebroadcast
        let (entry1, mut _rx1) = make_test_interface("iface1");
        let (entry2, mut rx2) = make_test_interface("iface2");
        actor.interfaces.insert(1, entry1);
        actor.interfaces.insert(2, entry2);

        let (raw, dest_hash) = make_valid_announce("test.no_rebroadcast", 3);

        actor.on_inbound(InboundPacket {
            raw: raw.clone(),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        // Path should still be learned
        assert!(actor.path_table.has_path(&dest_hash));

        // But announce should NOT be in announce_table for rebroadcast
        actor.flush_pending_announces();
        assert!(
            rx2.try_recv().is_err(),
            "non-transport node should not rebroadcast announces"
        );
    }

    #[test]
    fn test_data_forwarding() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_transport_enabled = true;
        let transport_id = [0xAA; 16];
        actor.transport_identity_hash = Some(transport_id);

        let (entry1, mut _rx1) = make_test_interface("iface1");
        let (entry2, mut rx2) = make_test_interface("iface2");
        actor.interfaces.insert(1, entry1);
        actor.interfaces.insert(2, entry2);

        // Insert a path pointing to interface 2
        let dest_hash = [0x22; 16];
        let path_entry = crate::path_table::PathEntry::new(
            Some([0xBB; 16]),
            2,
            2, // interface 2
            InterfaceMode::Gateway,
        );
        actor.path_table.insert(dest_hash, path_entry);

        // Inject in-transport Header2 data addressed to this transport.
        let raw = make_header2_data_packet(transport_id, dest_hash, 1, b"transported_data");
        actor.on_inbound(InboundPacket {
            raw: raw.clone(),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        // Interface 2 should have received the forwarded packet
        let forwarded = rx2.try_recv().unwrap();
        assert_eq!(forwarded[1], 2); // raw 1 -> inbound-adjusted 2
        let (forwarded_header, offset) =
            rns_wire::header::PacketHeader::unpack(&forwarded).unwrap();
        assert_eq!(
            forwarded_header.flags.header_type,
            rns_wire::flags::HeaderType::Header2
        );
        assert_eq!(forwarded_header.transport_id, Some([0xBB; 16]));
        assert_eq!(&forwarded[offset..], b"transported_data");
    }

    #[test]
    fn test_proof_routing() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_transport_enabled = true; // reverse table + proof routing requires transport

        let (entry1, mut rx1) = make_test_interface("iface1");
        let (entry2, mut _rx2) = make_test_interface("iface2");
        actor.interfaces.insert(1, entry1);
        actor.interfaces.insert(2, entry2);

        // Insert reverse entry: dest_hash -> interface 1
        let dest_hash = [0x33; 16];
        actor.reverse_table.insert(dest_hash, 1, None);

        // Inject proof on interface 2
        let raw = make_proof_packet(dest_hash, 0);
        actor.on_inbound(InboundPacket {
            raw,
            interface_id: 2,
            rssi: None,
            snr: None,
            q: None,
        });

        // Interface 1 should have received the proof
        let proof = rx1.try_recv().unwrap();
        assert!(!proof.is_empty());
    }

    #[test]
    fn test_duplicate_rejection() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry1, _rx1) = make_test_interface("iface1");
        let (entry2, mut rx2) = make_test_interface("iface2");
        actor.interfaces.insert(1, entry1);
        actor.interfaces.insert(2, entry2);

        let (raw, _dest_hash) = make_valid_announce("test.duplicate", 0);

        // First inject
        actor.on_inbound(InboundPacket {
            raw: raw.clone(),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        // Drain rebroadcast
        let _ = rx2.try_recv();

        // Second inject of same packet — should be dropped as duplicate
        actor.on_inbound(InboundPacket {
            raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        // Interface 2 should NOT have received another rebroadcast
        assert!(rx2.try_recv().is_err());
    }

    #[test]
    fn test_link_request_forwarding() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_transport_enabled = true;
        let transport_id = [0xAA; 16];
        actor.transport_identity_hash = Some(transport_id);

        let (entry1, _rx1) = make_test_interface("iface1");
        let (mut entry2, mut rx2) = make_test_interface("iface2");
        entry2.bitrate = 5;
        actor.interfaces.insert(1, entry1);
        actor.interfaces.insert(2, entry2);

        // Insert a path pointing to interface 2
        let dest_hash = [0x55; 16];
        let path_entry =
            crate::path_table::PathEntry::new(Some([0xBB; 16]), 1, 2, InterfaceMode::Gateway);
        actor.path_table.insert(dest_hash, path_entry);

        // Inject in-transport link request on interface 1
        let raw = make_header2_link_request_packet(transport_id, dest_hash, 0, &[0x42; 64]);
        let link_id = rns_wire::hash::link_id_from_raw(&raw, rns_wire::flags::HeaderType::Header2);
        actor.on_inbound(InboundPacket {
            raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        // Interface 2 should have received the forwarded link request
        let forwarded = rx2.try_recv().unwrap();
        assert_eq!(forwarded[1], 1); // raw 0 -> inbound-adjusted 1
        let (forwarded_header, _) = rns_wire::header::PacketHeader::unpack(&forwarded).unwrap();
        assert_eq!(
            forwarded_header.flags.header_type,
            rns_wire::flags::HeaderType::Header1
        );
        assert_eq!(forwarded_header.transport_id, None);

        let link_entry = actor.link_table.get(&link_id).unwrap();
        assert_eq!(
            link_entry.proof_timeout,
            crate::link_table::transit_link_proof_deadline(
                link_entry.timestamp,
                link_entry.remaining_hops,
                Some(5),
            ),
            "relay proof lifetime includes a bounded outbound MTU round trip"
        );
    }

    fn make_lrproof_packet_with_payload(link_id: [u8; 16], hops: u8, payload: &[u8]) -> Bytes {
        let flags = rns_wire::flags::PacketFlags {
            header_type: rns_wire::flags::HeaderType::Header1,
            context_flag: false,
            transport_type: rns_wire::flags::TransportType::Broadcast,
            destination_type: rns_wire::flags::DestinationType::Link,
            packet_type: rns_wire::flags::PacketType::Proof,
        };
        let header = rns_wire::header::PacketHeader {
            flags,
            hops,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::Lrproof,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(payload);
        Bytes::from(raw)
    }

    fn make_lrproof_packet(
        link_id: [u8; 16],
        hops: u8,
        destination_identity: &rns_identity::identity::Identity,
        signalling: Option<[u8; 3]>,
    ) -> Bytes {
        let destination_public_key = destination_identity.get_public_key();
        let mut destination_ed25519 = [0u8; 32];
        destination_ed25519.copy_from_slice(&destination_public_key[32..64]);
        let responder_x25519_pub = [0x42; 32];

        let mut signed_data = Vec::new();
        signed_data.extend_from_slice(&link_id);
        signed_data.extend_from_slice(&responder_x25519_pub);
        signed_data.extend_from_slice(&destination_ed25519);
        if let Some(signalling) = signalling {
            signed_data.extend_from_slice(&signalling);
        }
        let signature = destination_identity.sign(&signed_data).unwrap();

        let mut payload = Vec::new();
        payload.extend_from_slice(&signature);
        payload.extend_from_slice(&responder_x25519_pub);
        if let Some(signalling) = signalling {
            payload.extend_from_slice(&signalling);
        }
        make_lrproof_packet_with_payload(link_id, hops, &payload)
    }

    #[test]
    fn test_lrproof_routing_through_relay() {
        // LRPROOF travels back up the link-table chain toward the initiator.
        // A mismatch between the packet's and the entry's remaining-hops value
        // silently drops the proof at the relay, so this guards that path.
        //
        // Scenario: Initiator → Relay → Destination (remaining_hops=1 at relay)
        let (mut relay, _tx) = TransportActor::new();
        relay.is_transport_enabled = true;

        let (entry1, mut rx1) = make_test_interface("to_initiator");
        let (entry2, _rx2) = make_test_interface("to_destination");
        relay.interfaces.insert(1, entry1);
        relay.interfaces.insert(2, entry2);

        // Create a link_table entry as if the relay forwarded a LINKREQUEST
        // from interface 1 (initiator side) to interface 2 (destination side)
        let link_id = [0x77; 16];
        let destination_hash = [0xCC; 16];
        let destination_identity = rns_identity::identity::Identity::new();
        insert_announce_for(&mut relay, destination_hash, &destination_identity);
        let link_entry = crate::link_table::LinkEntry {
            interface_owner: relay.interfaces.get(&(2)).map(|entry| entry.owner.clone()),
            receiving_owner: relay.interfaces.get(&(1)).map(|entry| entry.owner.clone()),
            requested_mode: 1,
            accepted_mtu_ceiling: 500,
            traffic: 0,

            timestamp: now_f64(),
            next_hop: Some([0xBB; 16]),
            interface_id: 2,   // next-hop interface (toward destination)
            remaining_hops: 1, // 1 hop from relay to destination
            destination_hash,
            validated: false,
            proof_timeout: now_f64() + 120.0,
            receiving_interface: 1, // came from initiator side
            taken_hops: 0,
        };
        relay.link_table.insert(link_id, link_entry);

        // Destination sends LRPROOF with hops=0 (new proof, not incremented).
        // Proof arrives at relay on interface 2 (the destination side).
        let proof = make_lrproof_packet(
            link_id,
            0,
            &destination_identity,
            Some(rns_wire::link_signalling::SignallingData::new(1, 500).pack()),
        );
        relay.on_inbound(InboundPacket {
            raw: proof,
            interface_id: 2, // arrived from destination side
            rssi: None,
            snr: None,
            q: None,
        });

        // Relay should route the proof back to interface 1 (initiator side)
        let routed = rx1
            .try_recv()
            .expect("LRPROOF should be routed to initiator interface");
        assert!(!routed.is_empty());
        // The forwarded proof should have hops incremented to 1
        assert_eq!(
            routed[1], 1,
            "proof hops should be incremented when forwarded"
        );

        // Link should now be validated
        let entry = relay.link_table.get(&link_id).unwrap();
        assert!(
            entry.validated,
            "link should be marked validated after proof routing"
        );
    }

    #[test]
    fn test_lrproof_routing_direct_attached_destination() {
        // Scenario: Initiator -> relay -> directly attached destination.
        // The relay's path to the destination has remaining_hops=1, and the
        // destination emits a fresh LRPROOF with hops=0.
        let (mut relay, _tx) = TransportActor::new();
        relay.is_transport_enabled = true;

        let (entry1, mut rx1) = make_test_interface("to_initiator");
        let (entry2, _rx2) = make_test_interface("to_destination");
        relay.interfaces.insert(1, entry1);
        relay.interfaces.insert(2, entry2);

        let link_id = [0x79; 16];
        let destination_hash = [0xCD; 16];
        let destination_identity = rns_identity::identity::Identity::new();
        insert_announce_for(&mut relay, destination_hash, &destination_identity);
        relay.link_table.insert(
            link_id,
            crate::link_table::LinkEntry {
                interface_owner: relay.interfaces.get(&(2)).map(|entry| entry.owner.clone()),
                receiving_owner: relay.interfaces.get(&(1)).map(|entry| entry.owner.clone()),
                requested_mode: 1,
                accepted_mtu_ceiling: 500,
                traffic: 0,

                timestamp: now_f64(),
                next_hop: None,
                interface_id: 2,
                remaining_hops: 1,
                destination_hash,
                validated: false,
                proof_timeout: now_f64() + 120.0,
                receiving_interface: 1,
                taken_hops: 0,
            },
        );

        let proof = make_lrproof_packet(link_id, 0, &destination_identity, None);
        relay.on_inbound(InboundPacket {
            raw: proof,
            interface_id: 2,
            rssi: None,
            snr: None,
            q: None,
        });

        let routed = rx1
            .try_recv()
            .expect("direct-attached LRPROOF should route back to initiator");
        assert_eq!(
            routed[1], 1,
            "forwarded direct-attached proof should be one hop from initiator"
        );
        assert!(relay.link_table.get(&link_id).unwrap().validated);
    }

    #[test]
    fn test_lrproof_transit_rejects_invalid_signature() {
        let (mut relay, _tx) = TransportActor::new();
        relay.is_transport_enabled = true;

        let (entry1, mut rx1) = make_test_interface("to_initiator");
        let (entry2, _rx2) = make_test_interface("to_destination");
        relay.interfaces.insert(1, entry1);
        relay.interfaces.insert(2, entry2);

        let link_id = [0x7C; 16];
        let destination_hash = [0xDC; 16];
        let destination_identity = rns_identity::identity::Identity::new();
        insert_announce_for(&mut relay, destination_hash, &destination_identity);
        relay.link_table.insert(
            link_id,
            crate::link_table::LinkEntry {
                interface_owner: relay.interfaces.get(&(2)).map(|entry| entry.owner.clone()),
                receiving_owner: relay.interfaces.get(&(1)).map(|entry| entry.owner.clone()),
                requested_mode: 1,
                accepted_mtu_ceiling: 500,
                traffic: 0,

                timestamp: now_f64(),
                next_hop: None,
                interface_id: 2,
                remaining_hops: 1,
                destination_hash,
                validated: false,
                proof_timeout: now_f64() + 120.0,
                receiving_interface: 1,
                taken_hops: 0,
            },
        );

        let mut proof =
            make_lrproof_packet(link_id, 0, &destination_identity, Some([4, 5, 6])).to_vec();
        let last = proof.len() - 1;
        proof[last] ^= 0x01;
        relay.on_inbound(InboundPacket {
            raw: Bytes::from(proof),
            interface_id: 2,
            rssi: None,
            snr: None,
            q: None,
        });

        assert!(
            rx1.try_recv().is_err(),
            "invalid LRPROOF must not be forwarded"
        );
        assert!(
            !relay.link_table.get(&link_id).unwrap().validated,
            "invalid LRPROOF must not mark link-table entry validated"
        );
    }

    #[test]
    fn test_lrproof_transit_requires_known_destination_identity() {
        let (mut relay, _tx) = TransportActor::new();
        relay.is_transport_enabled = true;

        let (entry1, mut rx1) = make_test_interface("to_initiator");
        let (entry2, _rx2) = make_test_interface("to_destination");
        relay.interfaces.insert(1, entry1);
        relay.interfaces.insert(2, entry2);

        let link_id = [0x7D; 16];
        let destination_hash = [0xDD; 16];
        let destination_identity = rns_identity::identity::Identity::new();
        relay.link_table.insert(
            link_id,
            crate::link_table::LinkEntry {
                interface_owner: relay.interfaces.get(&(2)).map(|entry| entry.owner.clone()),
                receiving_owner: relay.interfaces.get(&(1)).map(|entry| entry.owner.clone()),
                requested_mode: 1,
                accepted_mtu_ceiling: 500,
                traffic: 0,

                timestamp: now_f64(),
                next_hop: None,
                interface_id: 2,
                remaining_hops: 1,
                destination_hash,
                validated: false,
                proof_timeout: now_f64() + 120.0,
                receiving_interface: 1,
                taken_hops: 0,
            },
        );

        relay.on_inbound(InboundPacket {
            raw: make_lrproof_packet(link_id, 0, &destination_identity, None),
            interface_id: 2,
            rssi: None,
            snr: None,
            q: None,
        });

        assert!(
            rx1.try_recv().is_err(),
            "LRPROOF without known destination identity must not be forwarded"
        );
        assert!(!relay.link_table.get(&link_id).unwrap().validated);
    }

    #[test]
    fn test_lrproof_transit_rejects_malformed_lengths() {
        for (idx, payload_len) in [95usize, 97, 98, 100].into_iter().enumerate() {
            let (mut relay, _tx) = TransportActor::new();
            relay.is_transport_enabled = true;

            let (entry1, mut rx1) = make_test_interface("to_initiator");
            let (entry2, _rx2) = make_test_interface("to_destination");
            relay.interfaces.insert(1, entry1);
            relay.interfaces.insert(2, entry2);

            let mut link_id = [0x7E; 16];
            link_id[15] = idx as u8;
            let destination_hash = [0xDE; 16];
            let destination_identity = rns_identity::identity::Identity::new();
            insert_announce_for(&mut relay, destination_hash, &destination_identity);
            relay.link_table.insert(
                link_id,
                crate::link_table::LinkEntry {
                    interface_owner: relay.interfaces.get(&(2)).map(|entry| entry.owner.clone()),
                    receiving_owner: relay.interfaces.get(&(1)).map(|entry| entry.owner.clone()),
                    requested_mode: 1,
                    accepted_mtu_ceiling: 500,
                    traffic: 0,

                    timestamp: now_f64(),
                    next_hop: None,
                    interface_id: 2,
                    remaining_hops: 1,
                    destination_hash,
                    validated: false,
                    proof_timeout: now_f64() + 120.0,
                    receiving_interface: 1,
                    taken_hops: 0,
                },
            );

            relay.on_inbound(InboundPacket {
                raw: make_lrproof_packet_with_payload(link_id, 0, &vec![0xAA; payload_len]),
                interface_id: 2,
                rssi: None,
                snr: None,
                q: None,
            });

            assert!(
                rx1.try_recv().is_err(),
                "malformed LRPROOF length {payload_len} must not be forwarded"
            );
            assert!(!relay.link_table.get(&link_id).unwrap().validated);
        }
    }

    #[test]
    fn test_link_data_routes_via_link_table_both_directions() {
        let (mut relay, _tx) = TransportActor::new();
        relay.is_transport_enabled = true;

        let (entry1, mut rx1) = make_test_interface("to_initiator");
        let (entry2, mut rx2) = make_test_interface("to_destination");
        relay.interfaces.insert(1, entry1);
        relay.interfaces.insert(2, entry2);

        let link_id = [0x7A; 16];
        relay.link_table.insert(
            link_id,
            crate::link_table::LinkEntry {
                interface_owner: relay.interfaces.get(&(2)).map(|entry| entry.owner.clone()),
                receiving_owner: relay.interfaces.get(&(1)).map(|entry| entry.owner.clone()),
                requested_mode: 1,
                accepted_mtu_ceiling: 500,
                traffic: 0,

                timestamp: now_f64(),
                next_hop: None,
                interface_id: 2,
                remaining_hops: 1,
                destination_hash: [0xCE; 16],
                validated: true,
                proof_timeout: now_f64() + 120.0,
                receiving_interface: 1,
                taken_hops: 1,
            },
        );

        relay.on_inbound(InboundPacket {
            raw: make_link_data_packet(link_id, 0),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        let to_destination = rx2
            .try_recv()
            .expect("initiator link data should route to destination side");
        assert_eq!(to_destination[1], 1);

        relay.on_inbound(InboundPacket {
            raw: make_link_data_packet(link_id, 0),
            interface_id: 2,
            rssi: None,
            snr: None,
            q: None,
        });
        let to_initiator = rx1
            .try_recv()
            .expect("destination link data should route to initiator side");
        assert_eq!(to_initiator[1], 1);
    }

    #[test]
    fn test_link_table_forwarding_inserts_hash_after_claim() {
        let (mut relay, _tx) = TransportActor::new();
        relay.is_transport_enabled = true;

        let (entry1, _rx1) = make_test_interface("to_initiator");
        let (entry2, mut rx2) = make_test_interface("to_destination");
        relay.interfaces.insert(1, entry1);
        relay.interfaces.insert(2, entry2);

        let link_id = [0x7F; 16];
        relay.link_table.insert(
            link_id,
            crate::link_table::LinkEntry {
                interface_owner: relay.interfaces.get(&(2)).map(|entry| entry.owner.clone()),
                receiving_owner: relay.interfaces.get(&(1)).map(|entry| entry.owner.clone()),
                requested_mode: 1,
                accepted_mtu_ceiling: 500,
                traffic: 0,

                timestamp: now_f64(),
                next_hop: None,
                interface_id: 2,
                remaining_hops: 1,
                destination_hash: [0xDF; 16],
                validated: true,
                proof_timeout: now_f64() + 120.0,
                receiving_interface: 1,
                taken_hops: 1,
            },
        );

        let raw =
            make_link_data_packet_with_context(link_id, 0, rns_wire::context::PacketContext::None);
        let packet_hash = rns_wire::hash::packet_hash(&raw, rns_wire::flags::HeaderType::Header1);
        assert!(
            !relay.packet_hashlist.contains(&packet_hash),
            "link-table packets must not be inserted before routing claims them"
        );

        relay.on_inbound(InboundPacket {
            raw: raw.clone(),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        assert!(
            relay.packet_hashlist.contains(&packet_hash),
            "claimed link-table packet hash must be inserted after forwarding"
        );
        rx2.try_recv().expect("first link packet should forward");

        relay.on_inbound(InboundPacket {
            raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        assert!(
            rx2.try_recv().is_err(),
            "duplicate link-table packet should be dropped after hash insertion"
        );
    }

    #[test]
    fn test_link_proof_routes_via_link_table() {
        let (mut relay, _tx) = TransportActor::new();
        relay.is_transport_enabled = true;

        let (entry1, mut rx1) = make_test_interface("to_initiator");
        let (entry2, _rx2) = make_test_interface("to_destination");
        relay.interfaces.insert(1, entry1);
        relay.interfaces.insert(2, entry2);

        let link_id = [0x7B; 16];
        relay.link_table.insert(
            link_id,
            crate::link_table::LinkEntry {
                interface_owner: relay.interfaces.get(&(2)).map(|entry| entry.owner.clone()),
                receiving_owner: relay.interfaces.get(&(1)).map(|entry| entry.owner.clone()),
                requested_mode: 1,
                accepted_mtu_ceiling: 500,
                traffic: 0,

                timestamp: now_f64(),
                next_hop: None,
                interface_id: 2,
                remaining_hops: 1,
                destination_hash: [0xCF; 16],
                validated: true,
                proof_timeout: now_f64() + 120.0,
                receiving_interface: 1,
                taken_hops: 1,
            },
        );

        relay.on_inbound(InboundPacket {
            raw: make_link_proof_packet(link_id, 0),
            interface_id: 2,
            rssi: None,
            snr: None,
            q: None,
        });

        let routed = rx1
            .try_recv()
            .expect("link proof should route back to initiator side");
        assert_eq!(routed[1], 1);
    }

    #[test]
    fn test_lrproof_routing_3hop_chain() {
        // Test multi-relay chain: Initiator → RelayA → RelayB → Destination
        // RelayA has remaining_hops=2, RelayB has remaining_hops=1.

        // RelayB — closer to destination.
        let (mut relay_b, _tx_b) = TransportActor::new();
        relay_b.is_transport_enabled = true;

        let (entry_b1, mut rx_b1) = make_test_interface("relayB_to_relayA");
        let (entry_b2, _rx_b2) = make_test_interface("relayB_to_dest");
        relay_b.interfaces.insert(1, entry_b1);
        relay_b.interfaces.insert(2, entry_b2);

        let link_id = [0x88; 16];
        let destination_hash = [0xEE; 16];
        let destination_identity = rns_identity::identity::Identity::new();
        insert_announce_for(&mut relay_b, destination_hash, &destination_identity);
        relay_b.link_table.insert(
            link_id,
            crate::link_table::LinkEntry {
                interface_owner: relay_b
                    .interfaces
                    .get(&(2))
                    .map(|entry| entry.owner.clone()),
                receiving_owner: relay_b
                    .interfaces
                    .get(&(1))
                    .map(|entry| entry.owner.clone()),
                requested_mode: 1,
                accepted_mtu_ceiling: 500,
                traffic: 0,

                timestamp: now_f64(),
                next_hop: Some([0xDD; 16]),
                interface_id: 2, // toward destination
                remaining_hops: 1,
                destination_hash,
                validated: false,
                proof_timeout: now_f64() + 120.0,
                receiving_interface: 1, // from RelayA
                taken_hops: 1,
            },
        );

        // RelayA — closer to initiator.
        let (mut relay_a, _tx_a) = TransportActor::new();
        relay_a.is_transport_enabled = true;

        let (entry_a1, mut rx_a1) = make_test_interface("relayA_to_initiator");
        let (entry_a2, _rx_a2) = make_test_interface("relayA_to_relayB");
        relay_a.interfaces.insert(1, entry_a1);
        relay_a.interfaces.insert(2, entry_a2);

        insert_announce_for(&mut relay_a, destination_hash, &destination_identity);
        relay_a.link_table.insert(
            link_id,
            crate::link_table::LinkEntry {
                interface_owner: relay_a
                    .interfaces
                    .get(&(2))
                    .map(|entry| entry.owner.clone()),
                receiving_owner: relay_a
                    .interfaces
                    .get(&(1))
                    .map(|entry| entry.owner.clone()),
                requested_mode: 1,
                accepted_mtu_ceiling: 500,
                traffic: 0,

                timestamp: now_f64(),
                next_hop: Some([0xCC; 16]),
                interface_id: 2, // toward RelayB
                remaining_hops: 2,
                destination_hash,
                validated: false,
                proof_timeout: now_f64() + 120.0,
                receiving_interface: 1, // from Initiator
                taken_hops: 0,
            },
        );

        // Proof travels back: Destination → RelayB → RelayA.
        // Destination sends proof with hops=0.
        let proof = make_lrproof_packet(
            link_id,
            0,
            &destination_identity,
            Some(rns_wire::link_signalling::SignallingData::new(1, 500).pack()),
        );
        relay_b.on_inbound(InboundPacket {
            raw: proof,
            interface_id: 2, // from destination
            rssi: None,
            snr: None,
            q: None,
        });

        // RelayB should forward proof to RelayA (interface 1) with hops=1
        let forwarded_b = rx_b1
            .try_recv()
            .expect("RelayB should route proof toward RelayA");
        assert_eq!(forwarded_b[1], 1, "RelayB should increment proof hops to 1");

        // RelayA receives proof with hops=1.
        relay_a.on_inbound(InboundPacket {
            raw: forwarded_b,
            interface_id: 2, // from RelayB
            rssi: None,
            snr: None,
            q: None,
        });

        // RelayA should forward proof to Initiator (interface 1) with hops=2
        let forwarded_a = rx_a1
            .try_recv()
            .expect("RelayA should route proof toward Initiator");
        assert_eq!(forwarded_a[1], 2, "RelayA should increment proof hops to 2");

        // Both links should be validated
        assert!(relay_b.link_table.get(&link_id).unwrap().validated);
        assert!(relay_a.link_table.get(&link_id).unwrap().validated);
    }

    #[test]
    fn test_outbound_broadcast_plain() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry1, mut rx1) = make_test_interface("iface1");
        let (entry2, mut rx2) = make_test_interface("iface2");
        actor.interfaces.insert(1, entry1);
        actor.interfaces.insert(2, entry2);

        // Build a Plain/Data outbound
        let flags = rns_wire::flags::PacketFlags {
            header_type: rns_wire::flags::HeaderType::Header1,
            context_flag: false,
            transport_type: rns_wire::flags::TransportType::Broadcast,
            destination_type: rns_wire::flags::DestinationType::Plain,
            packet_type: rns_wire::flags::PacketType::Data,
        };
        let header = rns_wire::header::PacketHeader {
            flags,
            hops: 0,
            transport_id: None,
            destination_hash: [0x66; 16],
            context: rns_wire::context::PacketContext::None,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&[0xFF; 20]);

        actor.on_outbound(OutboundRequest {
            raw: Bytes::from(raw),
            destination_hash: [0x66; 16],
        });

        // Both interfaces should receive the broadcast
        assert!(rx1.try_recv().is_ok());
        assert!(rx2.try_recv().is_ok());
    }

    #[test]
    fn test_outbound_single_with_path() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry1, mut rx1) = make_test_interface("iface1");
        let (entry2, mut rx2) = make_test_interface("iface2");
        actor.interfaces.insert(1, entry1);
        actor.interfaces.insert(2, entry2);

        let dest_hash = [0x77; 16];

        // Insert path to interface 2
        let path_entry =
            crate::path_table::PathEntry::new(Some([0xBB; 16]), 1, 2, InterfaceMode::Gateway);
        actor.path_table.insert(dest_hash, path_entry);

        let raw = make_data_packet(dest_hash, 0);
        actor.on_outbound(OutboundRequest {
            raw,
            destination_hash: dest_hash,
        });

        // Only interface 2 should receive (directed via path)
        assert!(rx1.try_recv().is_err());
        assert!(rx2.try_recv().is_ok());
    }

    #[test]
    fn outbound_no_path_proof_does_not_request_path() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry, mut rx) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry);

        let dest_hash = [0x42; 16];
        let raw = make_proof_packet(dest_hash, 0);
        actor.on_outbound(OutboundRequest {
            raw: raw.clone(),
            destination_hash: dest_hash,
        });

        let sent = rx.try_recv().expect("proof should broadcast");
        assert_eq!(sent, raw);
        assert!(
            rx.try_recv().is_err(),
            "proof should not be followed by a path request"
        );
        assert!(!actor.path_requests.contains_key(&dest_hash));
    }

    #[test]
    fn outbound_no_path_data_is_only_broadcast() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry, mut rx) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry);

        let dest_hash = [0x43; 16];
        let raw = make_data_packet(dest_hash, 0);
        actor.on_outbound(OutboundRequest {
            raw: raw.clone(),
            destination_hash: dest_hash,
        });

        assert_eq!(rx.try_recv().expect("data should broadcast"), raw);
        assert!(rx.try_recv().is_err(), "no path request follows the packet");
        assert!(!actor.path_requests.contains_key(&dest_hash));
    }

    fn assert_link_request_pins_to_path_owner(
        owner_name: &str,
        owner_mode: InterfaceMode,
        owner_role: InterfaceRole,
        alternate_name: &str,
        alternate_mode: InterfaceMode,
        alternate_role: InterfaceRole,
    ) {
        let (mut actor, _tx) = TransportActor::new();
        let (mut owner_entry, mut owner_rx) = make_test_interface(owner_name);
        let (mut alternate_entry, mut alternate_rx) = make_test_interface(alternate_name);
        owner_entry.mode = owner_mode;
        owner_entry.role = owner_role;
        alternate_entry.mode = alternate_mode;
        alternate_entry.role = alternate_role;
        actor.interfaces.insert(1, owner_entry);
        actor.interfaces.insert(2, alternate_entry);

        let dest_hash = [0xA7; 16];
        let owner_path = crate::path_table::PathEntry::new(None, 1, 1, owner_mode);
        actor.path_table.insert(dest_hash, owner_path);

        actor.on_outbound(OutboundRequest {
            raw: make_link_request_packet(dest_hash, 0),
            destination_hash: dest_hash,
        });

        let sent = owner_rx
            .try_recv()
            .expect("Direct LinkRequest should follow the owned path");
        let (header, _) = rns_wire::header::PacketHeader::unpack(&sent).unwrap();
        assert_eq!(
            header.flags.packet_type,
            rns_wire::flags::PacketType::LinkRequest
        );
        assert!(
            alternate_rx.try_recv().is_err(),
            "alternate interface {alternate_name} stays unused while {owner_name} owns the path"
        );
    }

    #[test]
    fn direct_link_request_without_path_broadcasts_to_all_interfaces() {
        let (mut actor, _tx) = TransportActor::new();
        let (mut auto_entry, mut auto_rx) = make_test_interface("Local Network");
        let (mut tcp_entry, mut tcp_rx) = make_test_interface("TCP peer");
        let (mut rnode_entry, mut rnode_rx) = make_test_interface("RNode");
        auto_entry.mode = InterfaceMode::Full;
        tcp_entry.mode = InterfaceMode::Full;
        rnode_entry.mode = InterfaceMode::Full;
        actor.interfaces.insert(1, auto_entry);
        actor.interfaces.insert(2, tcp_entry);
        actor.interfaces.insert(3, rnode_entry);

        let dest_hash = [0xA8; 16];
        actor.on_outbound(OutboundRequest {
            raw: make_link_request_packet(dest_hash, 0),
            destination_hash: dest_hash,
        });

        auto_rx
            .try_recv()
            .expect("no-path Direct LinkRequest should broadcast to Local Network");
        tcp_rx
            .try_recv()
            .expect("no-path Direct LinkRequest should broadcast to TCP");
        rnode_rx
            .try_recv()
            .expect("no-path Direct LinkRequest should broadcast to RNode");
    }

    #[test]
    fn unattached_established_link_never_broadcasts_or_requests_a_path() {
        let (mut actor, _tx) = TransportActor::new();
        let (tcp, mut tcp_rx) = make_test_interface("TCP hub");
        let (rnode, mut rnode_rx) = make_test_interface("RNode");
        actor.interfaces.insert(1, tcp);
        actor.interfaces.insert(2, rnode);

        let link_id = [0xB1; 16];
        assert!(!actor.on_outbound_with_receipt_policy(
            OutboundRequest {
                raw: make_link_data_packet(link_id, 0),
                destination_hash: link_id,
            },
            true,
        ));

        assert!(tcp_rx.try_recv().is_err());
        assert!(rnode_rx.try_recv().is_err());
        assert!(!actor.path_requests.contains_key(&link_id));
        assert!(
            actor.receipt_table.is_empty(),
            "an unattached Link packet must not leave an impossible generic receipt"
        );
    }

    #[test]
    fn unattached_established_link_ignores_fake_destination_path() {
        let (mut actor, _tx) = TransportActor::new();
        let (tcp, mut tcp_rx) = make_test_interface("TCP hub");
        let (rnode, mut rnode_rx) = make_test_interface("RNode");
        actor.interfaces.insert(1, tcp);
        actor.interfaces.insert(2, rnode);

        let link_id = [0xB2; 16];
        actor.path_table.insert(
            link_id,
            PathEntry::new(Some([0xC2; 16]), 1, 2, InterfaceMode::Gateway),
        );
        assert!(!actor.on_outbound_with_receipt_policy(
            OutboundRequest {
                raw: make_link_proof_packet(link_id, 0),
                destination_hash: link_id,
            },
            false,
        ));

        assert!(tcp_rx.try_recv().is_err());
        assert!(rnode_rx.try_recv().is_err());
        assert!(!actor.path_requests.contains_key(&link_id));
    }

    #[test]
    fn bound_link_endpoint_sends_only_on_its_immutable_interface() {
        let (mut actor, _tx) = TransportActor::new();
        let (tcp, mut tcp_rx) = make_test_interface("TCP hub");
        let (rnode, mut rnode_rx) = make_test_interface("RNode");
        actor.interfaces.insert(1, tcp);
        actor.interfaces.insert(2, rnode);

        let link_id = [0xB3; 16];
        let binding = LinkEndpointBinding {
            interface_owner: actor.interfaces.get(&(1)).map(|entry| entry.owner.id()),

            link_id,
            interface_id: 1,
            role: LinkEndpointRole::Initiator,
        };
        let (lifecycle_tx, _lifecycle_rx) = mpsc::unbounded_channel();
        assert_eq!(
            actor.bind_link_endpoint(binding, lifecycle_tx),
            crate::messages::LinkEndpointBindResult::Bound
        );

        let raw =
            make_link_data_packet_with_context(link_id, 0, rns_wire::context::PacketContext::None);
        assert_eq!(
            actor.send_link_endpoint(
                link_id,
                LinkEndpointRole::Initiator,
                OutboundRequest {
                    raw: raw.clone(),
                    destination_hash: link_id,
                },
            ),
            LinkEndpointSendResult::Sent
        );
        assert_eq!(tcp_rx.try_recv().unwrap(), raw);
        assert!(
            rnode_rx.try_recv().is_err(),
            "an unrelated RNode-shaped queue must receive no established-Link bytes"
        );

        let (replacement_tx, _replacement_rx) = mpsc::unbounded_channel();
        assert_eq!(
            actor.bind_link_endpoint(
                LinkEndpointBinding {
                    interface_id: 2,
                    ..binding
                },
                replacement_tx,
            ),
            crate::messages::LinkEndpointBindResult::Conflict {
                interface_id: 1,
                role: LinkEndpointRole::Initiator,
            }
        );
    }

    #[test]
    fn link_packet_on_unbound_interface_is_unclaimed_for_the_attached_copy() {
        let (mut actor, _tx) = TransportActor::new();
        let (tcp, _tcp_rx) = make_test_interface("attached");
        let (rnode, _rnode_rx) = make_test_interface("failed over");
        actor.interfaces.insert(1, tcp);
        actor.interfaces.insert(2, rnode);
        let link_id = [0xB4; 16];
        let (dtx, mut drx) = mpsc::channel(8);
        actor.local_destinations.insert(link_id);
        actor.destination_channels.insert(link_id, dtx);
        let binding = LinkEndpointBinding {
            interface_owner: actor.interfaces.get(&1).map(|entry| entry.owner.id()),
            link_id,
            interface_id: 1,
            role: LinkEndpointRole::Initiator,
        };
        let (lifecycle_tx, _lifecycle_rx) = mpsc::unbounded_channel();
        actor.bind_link_endpoint(binding, lifecycle_tx);
        let raw =
            make_link_data_packet_with_context(link_id, 0, rns_wire::context::PacketContext::None);
        let inbound = |actor: &mut TransportActor, interface_id| {
            actor.on_inbound(InboundPacket {
                raw: raw.clone(),
                interface_id,
                rssi: None,
                snr: None,
                q: None,
            })
        };

        inbound(&mut actor, 2);
        assert!(drx.try_recv().is_err());
        inbound(&mut actor, 1);
        assert!(matches!(
            drx.try_recv(),
            Ok(crate::link_messages::DestinationEvent::InboundPacket {
                interface_id: 1,
                ..
            })
        ));
        inbound(&mut actor, 1);
        assert!(drx.try_recv().is_err(), "the attached copy is remembered");
    }

    #[test]
    fn bound_link_endpoint_rejects_packets_larger_than_the_wire_mtu() {
        let (mut actor, _tx) = TransportActor::new();
        let (interface, mut interface_rx) = make_test_interface("bounded endpoint");
        actor.interfaces.insert(3, interface);

        let link_id = [0xBA; 16];
        let (lifecycle_tx, mut lifecycle_rx) = mpsc::unbounded_channel();
        assert_eq!(
            actor.bind_link_endpoint(
                LinkEndpointBinding {
                    interface_owner: actor.interfaces.get(&(3)).map(|entry| entry.owner.id()),

                    link_id,
                    interface_id: 3,
                    role: LinkEndpointRole::Initiator,
                },
                lifecycle_tx,
            ),
            crate::messages::LinkEndpointBindResult::Bound
        );

        let mut raw = make_link_data_packet(link_id, 0).to_vec();
        raw.resize(rns_wire::constants::MTU + 1, 0);
        assert_eq!(
            actor.send_link_endpoint(
                link_id,
                LinkEndpointRole::Initiator,
                OutboundRequest {
                    raw: Bytes::from(raw),
                    destination_hash: link_id,
                },
            ),
            LinkEndpointSendResult::InvalidPacket
        );
        assert!(interface_rx.try_recv().is_err());
        assert!(lifecycle_rx.try_recv().is_err());
    }

    #[test]
    fn bound_link_endpoint_retains_fifo_when_target_queue_is_full() {
        let (mut actor, _tx) = TransportActor::new();
        let (target, mut target_rx) = make_test_interface_with_capacity("slow target", 1);
        target.tx.try_send(Bytes::from_static(b"occupied")).unwrap();
        let (rnode, mut rnode_rx) = make_test_interface_with_capacity("unrelated RNode", 1);
        actor.interfaces.insert(7, target);
        actor.interfaces.insert(8, rnode);

        let link_id = [0xB4; 16];
        let (lifecycle_tx, mut lifecycle_rx) = mpsc::unbounded_channel();
        assert_eq!(
            actor.bind_link_endpoint(
                LinkEndpointBinding {
                    interface_owner: actor.interfaces.get(&(7)).map(|entry| entry.owner.id()),

                    link_id,
                    interface_id: 7,
                    role: LinkEndpointRole::Responder,
                },
                lifecycle_tx,
            ),
            crate::messages::LinkEndpointBindResult::Bound
        );

        let first = make_link_data_packet_with_context(
            link_id,
            0,
            rns_wire::context::PacketContext::Resource,
        );
        let second = make_link_proof_packet(link_id, 0);
        assert_eq!(
            actor.send_link_endpoint(
                link_id,
                LinkEndpointRole::Responder,
                OutboundRequest {
                    raw: first.clone(),
                    destination_hash: link_id,
                },
            ),
            LinkEndpointSendResult::Queued { depth: 1 }
        );
        assert_eq!(
            actor.send_link_endpoint(
                link_id,
                LinkEndpointRole::Responder,
                OutboundRequest {
                    raw: second.clone(),
                    destination_hash: link_id,
                },
            ),
            LinkEndpointSendResult::Queued { depth: 2 }
        );

        assert_eq!(
            target_rx.try_recv().unwrap(),
            Bytes::from_static(b"occupied")
        );
        actor.drain_link_endpoint_egress();
        assert_eq!(target_rx.try_recv().unwrap(), first);
        actor.drain_link_endpoint_egress();
        assert_eq!(target_rx.try_recv().unwrap(), second);
        assert!(rnode_rx.try_recv().is_err());
        assert!(lifecycle_rx.try_recv().is_err());
    }

    #[test]
    fn best_effort_link_endpoint_drops_without_growing_or_overtaking_control_fifo() {
        let (mut actor, _tx) = TransportActor::new();
        let (target, mut target_rx) = make_test_interface_with_capacity("media target", 1);
        target.tx.try_send(Bytes::from_static(b"occupied")).unwrap();
        let drop_counter = target.tx_drops.clone();
        actor.interfaces.insert(13, target);

        let link_id = [0xBB; 16];
        let (lifecycle_tx, mut lifecycle_rx) = mpsc::unbounded_channel();
        assert_eq!(
            actor.bind_link_endpoint(
                LinkEndpointBinding {
                    interface_owner: actor.interfaces.get(&(13)).map(|entry| entry.owner.id()),

                    link_id,
                    interface_id: 13,
                    role: LinkEndpointRole::Responder,
                },
                lifecycle_tx,
            ),
            crate::messages::LinkEndpointBindResult::Bound
        );

        let media =
            make_link_data_packet_with_context(link_id, 0, rns_wire::context::PacketContext::None);
        assert_eq!(
            actor.send_link_endpoint_best_effort(
                link_id,
                LinkEndpointRole::Responder,
                OutboundRequest {
                    raw: media.clone(),
                    destination_hash: link_id,
                },
            ),
            LinkEndpointSendResult::DroppedBackpressure
        );
        assert_eq!(drop_counter.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert!(
            actor.link_endpoints[&(link_id, LinkEndpointRole::Responder)]
                .egress
                .is_empty()
        );

        let control = make_link_proof_packet(link_id, 0);
        assert_eq!(
            actor.send_link_endpoint(
                link_id,
                LinkEndpointRole::Responder,
                OutboundRequest {
                    raw: control.clone(),
                    destination_hash: link_id,
                },
            ),
            LinkEndpointSendResult::Queued { depth: 1 }
        );
        assert_eq!(
            actor.send_link_endpoint_best_effort(
                link_id,
                LinkEndpointRole::Responder,
                OutboundRequest {
                    raw: media,
                    destination_hash: link_id,
                },
            ),
            LinkEndpointSendResult::DroppedBackpressure
        );
        assert_eq!(
            actor.link_endpoints[&(link_id, LinkEndpointRole::Responder)]
                .egress
                .len(),
            1
        );

        assert_eq!(
            target_rx.try_recv().unwrap(),
            Bytes::from_static(b"occupied")
        );
        actor.drain_link_endpoint_egress();
        assert_eq!(target_rx.try_recv().unwrap(), control);
        assert!(target_rx.try_recv().is_err());
        assert!(lifecycle_rx.try_recv().is_err());
    }

    #[test]
    fn final_link_packet_drains_before_endpoint_unbind() {
        let (mut actor, _tx) = TransportActor::new();
        let (target, mut target_rx) = make_test_interface_with_capacity("closing target", 1);
        target.tx.try_send(Bytes::from_static(b"occupied")).unwrap();
        actor.interfaces.insert(14, target);

        let link_id = [0xBC; 16];
        actor.local_destinations.insert(link_id);
        let (destination_tx, _destination_rx) = mpsc::channel(1);
        actor.destination_channels.insert(link_id, destination_tx);
        let binding = LinkEndpointBinding {
            interface_owner: actor.interfaces.get(&(14)).map(|entry| entry.owner.id()),

            link_id,
            interface_id: 14,
            role: LinkEndpointRole::Initiator,
        };
        let (lifecycle_tx, mut lifecycle_rx) = mpsc::unbounded_channel();
        assert_eq!(
            actor.bind_link_endpoint(binding, lifecycle_tx),
            crate::messages::LinkEndpointBindResult::Bound
        );

        let prior_control = make_link_proof_packet(link_id, 0);
        assert_eq!(
            actor.send_link_endpoint(
                link_id,
                LinkEndpointRole::Initiator,
                OutboundRequest {
                    raw: prior_control.clone(),
                    destination_hash: link_id,
                },
            ),
            LinkEndpointSendResult::Queued { depth: 1 }
        );
        let close = make_link_data_packet_with_context(
            link_id,
            0,
            rns_wire::context::PacketContext::LinkClose,
        );
        assert_eq!(
            actor.send_link_endpoint_and_unbind(
                link_id,
                LinkEndpointRole::Initiator,
                OutboundRequest {
                    raw: close.clone(),
                    destination_hash: link_id,
                },
            ),
            LinkEndpointSendResult::Queued { depth: 2 }
        );
        assert!(
            actor
                .link_endpoints
                .contains_key(&(link_id, LinkEndpointRole::Initiator))
        );
        assert!(actor.local_destinations.contains(&link_id));
        assert_eq!(
            actor.send_link_endpoint(
                link_id,
                LinkEndpointRole::Initiator,
                OutboundRequest {
                    raw: make_link_data_packet(link_id, 0),
                    destination_hash: link_id,
                },
            ),
            LinkEndpointSendResult::Terminated(LinkEndpointTerminalReason::Unbound)
        );

        assert_eq!(
            target_rx.try_recv().unwrap(),
            Bytes::from_static(b"occupied")
        );
        actor.drain_link_endpoint_egress();
        assert_eq!(target_rx.try_recv().unwrap(), prior_control);
        assert!(
            actor
                .link_endpoints
                .contains_key(&(link_id, LinkEndpointRole::Initiator))
        );
        assert!(lifecycle_rx.try_recv().is_err());

        actor.drain_link_endpoint_egress();
        assert_eq!(target_rx.try_recv().unwrap(), close);
        assert!(
            !actor
                .link_endpoints
                .contains_key(&(link_id, LinkEndpointRole::Initiator))
        );
        assert!(!actor.local_destinations.contains(&link_id));
        assert!(!actor.destination_channels.contains_key(&link_id));
        let terminal = lifecycle_rx.try_recv().unwrap();
        assert_eq!(terminal.binding, binding);
        assert_eq!(terminal.reason, LinkEndpointTerminalReason::Unbound);
        assert_eq!(terminal.dropped_packets, 0);
        assert!(lifecycle_rx.try_recv().is_err());
    }

    #[test]
    fn queued_atomic_close_releases_destination_when_interface_dies_before_drain() {
        let (mut actor, _tx) = TransportActor::new();
        let (target, _target_rx) = make_test_interface_with_capacity("terminal target", 1);
        target.tx.try_send(Bytes::from_static(b"occupied")).unwrap();
        actor.interfaces.insert(15, target);

        let link_id = [0xBD; 16];
        actor.local_destinations.insert(link_id);
        let (destination_tx, _destination_rx) = mpsc::channel(1);
        actor.destination_channels.insert(link_id, destination_tx);
        let (initiator_tx, _initiator_rx) = mpsc::channel(1);
        let (responder_tx, _responder_rx) = mpsc::channel(1);
        actor.local_link_routes.insert(
            link_id,
            LocalLinkRoute {
                initiator_tx,
                responder_tx,
            },
        );

        let binding = LinkEndpointBinding {
            interface_owner: actor.interfaces.get(&(15)).map(|entry| entry.owner.id()),

            link_id,
            interface_id: 15,
            role: LinkEndpointRole::Initiator,
        };
        let (lifecycle_tx, mut lifecycle_rx) = mpsc::unbounded_channel();
        assert_eq!(
            actor.bind_link_endpoint(binding, lifecycle_tx),
            crate::messages::LinkEndpointBindResult::Bound
        );

        for index in 0..LINK_ENDPOINT_EGRESS_QUEUE_CAPACITY - 1 {
            let mut raw = make_link_data_packet(link_id, 0).to_vec();
            *raw.last_mut().unwrap() = index as u8;
            assert_eq!(
                actor.send_link_endpoint(
                    link_id,
                    LinkEndpointRole::Initiator,
                    OutboundRequest {
                        raw: Bytes::from(raw),
                        destination_hash: link_id,
                    },
                ),
                LinkEndpointSendResult::Queued { depth: index + 1 }
            );
        }

        let close = make_link_data_packet_with_context(
            link_id,
            0,
            rns_wire::context::PacketContext::LinkClose,
        );
        assert_eq!(
            actor.send_link_endpoint_and_unbind(
                link_id,
                LinkEndpointRole::Initiator,
                OutboundRequest {
                    raw: close,
                    destination_hash: link_id,
                },
            ),
            LinkEndpointSendResult::Queued {
                depth: LINK_ENDPOINT_EGRESS_QUEUE_CAPACITY
            }
        );
        assert!(
            actor
                .link_endpoints
                .contains_key(&(link_id, LinkEndpointRole::Initiator))
        );

        actor.deregister_interface(15);

        assert!(
            !actor
                .link_endpoints
                .contains_key(&(link_id, LinkEndpointRole::Initiator))
        );
        assert!(!actor.local_destinations.contains(&link_id));
        assert!(!actor.destination_channels.contains_key(&link_id));
        assert!(!actor.local_link_routes.contains_key(&link_id));
        let terminal = lifecycle_rx.try_recv().unwrap();
        assert_eq!(terminal.binding, binding);
        assert_eq!(
            terminal.reason,
            LinkEndpointTerminalReason::InterfaceRemoved
        );
        assert_eq!(
            terminal.dropped_packets,
            LINK_ENDPOINT_EGRESS_QUEUE_CAPACITY
        );
        actor.deregister_interface(15);
        assert!(lifecycle_rx.try_recv().is_err());
    }

    #[test]
    fn interface_removal_terminates_bound_link_once() {
        let (mut actor, _tx) = TransportActor::new();
        let (interface, _rx) = make_test_interface("ephemeral peer");
        actor.interfaces.insert(9, interface);

        let link_id = [0xB5; 16];
        let binding = LinkEndpointBinding {
            interface_owner: actor.interfaces.get(&(9)).map(|entry| entry.owner.id()),

            link_id,
            interface_id: 9,
            role: LinkEndpointRole::Initiator,
        };
        let (lifecycle_tx, mut lifecycle_rx) = mpsc::unbounded_channel();
        assert_eq!(
            actor.bind_link_endpoint(binding, lifecycle_tx),
            crate::messages::LinkEndpointBindResult::Bound
        );

        actor.deregister_interface(9);
        let event = lifecycle_rx.try_recv().unwrap();
        assert_eq!(event.binding, binding);
        assert_eq!(event.reason, LinkEndpointTerminalReason::InterfaceRemoved);
        assert_eq!(event.dropped_packets, 0);
        actor.deregister_interface(9);
        assert!(lifecycle_rx.try_recv().is_err());
        assert_eq!(
            actor.send_link_endpoint(
                link_id,
                LinkEndpointRole::Initiator,
                OutboundRequest {
                    raw: make_link_data_packet(link_id, 0),
                    destination_hash: link_id,
                },
            ),
            LinkEndpointSendResult::NotBound
        );
    }

    #[test]
    fn bound_link_endpoint_full_fifo_drops_newest_and_keeps_the_link() {
        let (mut actor, _tx) = TransportActor::new();
        let (target, mut target_rx) = make_test_interface_with_capacity("blocked target", 1);
        target.tx.try_send(Bytes::from_static(b"occupied")).unwrap();
        actor.interfaces.insert(11, target);

        let link_id = [0xB8; 16];
        let binding = LinkEndpointBinding {
            interface_owner: actor.interfaces.get(&(11)).map(|entry| entry.owner.id()),

            link_id,
            interface_id: 11,
            role: LinkEndpointRole::Responder,
        };
        let (lifecycle_tx, mut lifecycle_rx) = mpsc::unbounded_channel();
        assert_eq!(
            actor.bind_link_endpoint(binding, lifecycle_tx),
            crate::messages::LinkEndpointBindResult::Bound
        );
        let tagged = |index: usize| {
            let mut raw = make_link_data_packet(link_id, 0).to_vec();
            raw.extend_from_slice(&(index as u32).to_be_bytes());
            OutboundRequest {
                raw: Bytes::from(raw),
                destination_hash: link_id,
            }
        };

        for index in 0..LINK_ENDPOINT_EGRESS_QUEUE_CAPACITY {
            assert_eq!(
                actor.send_link_endpoint(link_id, LinkEndpointRole::Responder, tagged(index)),
                LinkEndpointSendResult::Queued { depth: index + 1 }
            );
        }

        // Past the bound the newest packet is dropped and counted; the Link stays.
        let dropped = tagged(9_999);
        let dropped_len = dropped.raw.len() as u64;
        assert_eq!(
            actor.send_link_endpoint(link_id, LinkEndpointRole::Responder, dropped),
            LinkEndpointSendResult::DroppedBackpressure
        );
        let key = (link_id, LinkEndpointRole::Responder);
        assert_eq!(
            actor.link_endpoints[&key].egress.len(),
            LINK_ENDPOINT_EGRESS_QUEUE_CAPACITY
        );
        assert_eq!(
            actor.interfaces[&11]
                .tx_drops
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        assert_eq!(actor.interfaces[&11].tx_dropped_bytes, dropped_len);
        assert!(lifecycle_rx.try_recv().is_err());

        // Room returns: the FIFO drains in order and new packets are admitted.
        assert_eq!(
            target_rx.try_recv().unwrap(),
            Bytes::from_static(b"occupied")
        );
        actor.drain_link_endpoint_egress();
        assert_eq!(target_rx.try_recv().unwrap(), tagged(0).raw);
        // A new send first gives the freed slot to the FIFO head.
        assert_eq!(
            actor.send_link_endpoint(link_id, LinkEndpointRole::Responder, tagged(256)),
            LinkEndpointSendResult::Queued {
                depth: LINK_ENDPOINT_EGRESS_QUEUE_CAPACITY - 1
            }
        );
        assert_eq!(target_rx.try_recv().unwrap(), tagged(1).raw);
        for index in 2..=LINK_ENDPOINT_EGRESS_QUEUE_CAPACITY {
            actor.drain_link_endpoint_egress();
            assert_eq!(target_rx.try_recv().unwrap(), tagged(index).raw);
        }
        assert!(actor.link_endpoints[&key].egress.is_empty());
        assert!(lifecycle_rx.try_recv().is_err());
    }

    #[test]
    fn link_close_is_admitted_past_a_full_fifo_and_unbinds_after_the_drain() {
        let (mut actor, _tx) = TransportActor::new();
        let (target, mut target_rx) = make_test_interface_with_capacity("blocked target", 1);
        target.tx.try_send(Bytes::from_static(b"occupied")).unwrap();
        actor.interfaces.insert(11, target);

        let link_id = [0xB7; 16];
        let binding = LinkEndpointBinding {
            interface_owner: actor.interfaces.get(&(11)).map(|entry| entry.owner.id()),

            link_id,
            interface_id: 11,
            role: LinkEndpointRole::Initiator,
        };
        let (lifecycle_tx, mut lifecycle_rx) = mpsc::unbounded_channel();
        assert_eq!(
            actor.bind_link_endpoint(binding, lifecycle_tx),
            crate::messages::LinkEndpointBindResult::Bound
        );
        for index in 0..LINK_ENDPOINT_EGRESS_QUEUE_CAPACITY {
            let mut raw = make_link_data_packet(link_id, 0).to_vec();
            raw.extend_from_slice(&(index as u32).to_be_bytes());
            assert_eq!(
                actor.send_link_endpoint(
                    link_id,
                    LinkEndpointRole::Initiator,
                    OutboundRequest {
                        raw: Bytes::from(raw),
                        destination_hash: link_id,
                    },
                ),
                LinkEndpointSendResult::Queued { depth: index + 1 }
            );
        }

        let close = make_link_data_packet_with_context(
            link_id,
            0,
            rns_wire::context::PacketContext::LinkClose,
        );
        assert_eq!(
            actor.send_link_endpoint_and_unbind(
                link_id,
                LinkEndpointRole::Initiator,
                OutboundRequest {
                    raw: close.clone(),
                    destination_hash: link_id,
                },
            ),
            LinkEndpointSendResult::Queued {
                depth: LINK_ENDPOINT_EGRESS_QUEUE_CAPACITY + 1
            }
        );
        // Nothing follows the close.
        assert_eq!(
            actor.send_link_endpoint(
                link_id,
                LinkEndpointRole::Initiator,
                OutboundRequest {
                    raw: make_link_data_packet(link_id, 0),
                    destination_hash: link_id,
                },
            ),
            LinkEndpointSendResult::Terminated(LinkEndpointTerminalReason::Unbound)
        );

        assert_eq!(
            target_rx.try_recv().unwrap(),
            Bytes::from_static(b"occupied")
        );
        let mut last = Bytes::new();
        for _ in 0..=LINK_ENDPOINT_EGRESS_QUEUE_CAPACITY {
            actor.drain_link_endpoint_egress();
            last = target_rx.try_recv().unwrap();
        }
        assert_eq!(last, close);
        assert!(actor.link_endpoints.is_empty());
        let event = lifecycle_rx.try_recv().unwrap();
        assert_eq!(event.reason, LinkEndpointTerminalReason::Unbound);
        assert_eq!(event.dropped_packets, 0);
    }

    #[test]
    fn typed_link_endpoint_commands_bind_send_and_unbind() {
        let (mut actor, _tx) = TransportActor::new();
        let (interface, mut rx) = make_test_interface("typed endpoint");
        actor.interfaces.insert(12, interface);
        let link_id = [0xB9; 16];
        let binding = LinkEndpointBinding {
            interface_owner: actor.interfaces.get(&(12)).map(|entry| entry.owner.id()),

            link_id,
            interface_id: 12,
            role: LinkEndpointRole::Initiator,
        };
        let (lifecycle_tx, mut lifecycle_rx) = mpsc::unbounded_channel();
        let (bind_tx, mut bind_rx) = tokio::sync::oneshot::channel();
        actor.handle_message(TransportMessage::BindLinkEndpoint {
            binding,
            lifecycle_tx,
            result_tx: bind_tx,
        });
        assert_eq!(
            bind_rx.try_recv().unwrap(),
            crate::messages::LinkEndpointBindResult::Bound
        );

        let raw = make_link_data_packet(link_id, 0);
        let (send_tx, mut send_rx) = tokio::sync::oneshot::channel();
        actor.handle_message(TransportMessage::SendLinkEndpoint {
            link_id,
            role: LinkEndpointRole::Initiator,
            request: OutboundRequest {
                raw: raw.clone(),
                destination_hash: link_id,
            },
            result_tx: send_tx,
        });
        assert_eq!(send_rx.try_recv().unwrap(), LinkEndpointSendResult::Sent);
        assert_eq!(rx.try_recv().unwrap(), raw);

        let (unbind_tx, mut unbind_rx) = tokio::sync::oneshot::channel();
        actor.handle_message(TransportMessage::UnbindLinkEndpoint {
            link_id,
            role: LinkEndpointRole::Initiator,
            result_tx: unbind_tx,
        });
        assert_eq!(
            unbind_rx.try_recv().unwrap(),
            crate::messages::LinkEndpointUnbindResult::Unbound
        );
        assert_eq!(
            lifecycle_rx.try_recv().unwrap().reason,
            LinkEndpointTerminalReason::Unbound
        );
        assert!(lifecycle_rx.try_recv().is_err());
    }

    #[test]
    fn closed_interface_terminates_every_bound_link_once() {
        let (mut actor, _tx) = TransportActor::new();
        let (interface, rx) = make_test_interface("closed peer");
        actor.interfaces.insert(10, interface);

        let first_id = [0xB6; 16];
        let second_id = [0xB7; 16];
        let (first_tx, mut first_rx) = mpsc::unbounded_channel();
        let (second_tx, mut second_rx) = mpsc::unbounded_channel();
        assert_eq!(
            actor.bind_link_endpoint(
                LinkEndpointBinding {
                    interface_owner: actor.interfaces.get(&(10)).map(|entry| entry.owner.id()),

                    link_id: first_id,
                    interface_id: 10,
                    role: LinkEndpointRole::Initiator,
                },
                first_tx,
            ),
            crate::messages::LinkEndpointBindResult::Bound
        );
        assert_eq!(
            actor.bind_link_endpoint(
                LinkEndpointBinding {
                    interface_owner: actor.interfaces.get(&(10)).map(|entry| entry.owner.id()),

                    link_id: second_id,
                    interface_id: 10,
                    role: LinkEndpointRole::Responder,
                },
                second_tx,
            ),
            crate::messages::LinkEndpointBindResult::Bound
        );
        drop(rx);

        assert_eq!(
            actor.send_link_endpoint(
                first_id,
                LinkEndpointRole::Initiator,
                OutboundRequest {
                    raw: make_link_data_packet(first_id, 0),
                    destination_hash: first_id,
                },
            ),
            LinkEndpointSendResult::Terminated(LinkEndpointTerminalReason::InterfaceClosed)
        );
        assert_eq!(
            first_rx.try_recv().unwrap().reason,
            LinkEndpointTerminalReason::InterfaceClosed
        );
        assert_eq!(
            second_rx.try_recv().unwrap().reason,
            LinkEndpointTerminalReason::InterfaceClosed
        );
        assert!(first_rx.try_recv().is_err());
        assert!(second_rx.try_recv().is_err());
        assert!(!actor.interfaces.contains_key(&10));
    }

    #[test]
    fn direct_link_request_pins_to_path_owner_across_interface_types() {
        let cases = [
            (
                "Local Network",
                InterfaceMode::Full,
                InterfaceRole::Normal,
                "TCP peer",
                InterfaceMode::Full,
                InterfaceRole::Normal,
            ),
            (
                "BLE peer",
                InterfaceMode::Full,
                InterfaceRole::Normal,
                "TCP peer",
                InterfaceMode::Full,
                InterfaceRole::Normal,
            ),
            (
                "RNode",
                InterfaceMode::Full,
                InterfaceRole::Normal,
                "TCP peer",
                InterfaceMode::Full,
                InterfaceRole::Normal,
            ),
            (
                "TCP peer",
                InterfaceMode::Full,
                InterfaceRole::Normal,
                "Local Network",
                InterfaceMode::Full,
                InterfaceRole::Normal,
            ),
            (
                "SharedInstanceServer/client",
                InterfaceMode::Full,
                InterfaceRole::LocalClient,
                "TCP peer",
                InterfaceMode::Full,
                InterfaceRole::Normal,
            ),
        ];

        for (owner_name, owner_mode, owner_role, alternate_name, alternate_mode, alternate_role) in
            cases
        {
            assert_link_request_pins_to_path_owner(
                owner_name,
                owner_mode,
                owner_role,
                alternate_name,
                alternate_mode,
                alternate_role,
            );
        }
    }

    #[test]
    fn suppressed_path_owner_does_not_reclaim_route_during_rediscovery() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        let (auto_entry, _auto_rx) = make_test_interface("Local Network");
        let (tcp_entry, _tcp_rx) = make_test_interface("TCP peer");
        actor.interfaces.insert(1, auto_entry);
        actor.interfaces.insert(2, tcp_entry);

        let identity = rns_identity::identity::Identity::new();
        let (auto_announce, dest_hash) =
            make_announce_for_with_random_blob(&identity, "lxmf.delivery", 1, [0x11; 10]);
        let (tcp_announce, _) =
            make_announce_for_with_random_blob(&identity, "lxmf.delivery", 1, [0x22; 10]);

        actor.path_table.insert(
            dest_hash,
            crate::path_table::PathEntry::new(None, 1, 1, InterfaceMode::Full),
        );
        match actor.handle_query(TransportQuery::SuppressCurrentPathInterface {
            dest: dest_hash,
            duration: 30.0,
        }) {
            TransportQueryResponse::BoolResult(true) => {}
            other => panic!("expected current path-interface suppression, got {other:?}"),
        }
        actor.path_table.remove(&dest_hash);

        actor.on_inbound(InboundPacket {
            raw: auto_announce,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        assert!(
            !actor.path_table.has_path(&dest_hash),
            "suppressed Local Network announce must not reinstall the failed path"
        );

        actor.on_inbound(InboundPacket {
            raw: tcp_announce,
            interface_id: 2,
            rssi: None,
            snr: None,
            q: None,
        });
        let path = actor
            .path_table
            .get(&dest_hash)
            .expect("alternate TCP announce should install a path");
        assert_eq!(path.interface_id, 2);
    }

    #[test]
    fn test_rate_tracking() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry1, _rx1) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry1);

        let dest_hash = [0x88; 16];

        for _ in 0..5 {
            actor
                .rate_table
                .check_interface_rate(dest_hash, 3600.0, 5, 0.0);
        }

        let entry = actor.rate_table.iter().next().expect("rate entry").1;
        assert_eq!(entry.timestamps.len(), 5);
        assert_eq!(entry.violations, 4);
    }

    #[test]
    fn test_ifac_interface_send() {
        let (mut actor, _tx) = TransportActor::new();
        let (mut entry, mut rx) = make_test_interface("ifac_iface");

        // Configure IFAC on this interface
        let ifac_key = rns_identity::ifac::derive_ifac_key(Some("test"), Some("pass")).unwrap();
        entry.ifac_key = Some(ifac_key.into());
        entry.ifac_size = 4;
        actor.interfaces.insert(1, entry);

        let data = vec![0x01, 0x02, 0x03, 0x04];
        actor.send_to_interface(1, &data);

        let sent = rx.try_recv().unwrap();
        // The sent data should be longer (IFAC tag prepended)
        assert_eq!(sent.len(), 4 + data.len()); // ifac_size + original

        // The IFAC flag should be set on byte 0 (flags byte)
        assert!(sent[0] & 0x80 != 0);
    }

    #[test]
    fn test_ifac_inbound_verify() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.is_transport_enabled = true; // rebroadcast requires transport
        let ifac_key = rns_identity::ifac::derive_ifac_key(Some("test"), Some("pass")).unwrap();
        let ifac_size = 4;

        let (mut entry1, _rx1) = make_test_interface("ifac_in");
        entry1.ifac_key = Some(ifac_key.into());
        entry1.ifac_size = ifac_size;
        actor.interfaces.insert(1, entry1);

        let (entry2, mut rx2) = make_test_interface("iface2");
        actor.interfaces.insert(2, entry2);

        // Build a valid signed announce packet
        let (announce, dest_hash) = make_valid_announce("test.ifac", 0);

        // Sign it with IFAC
        let signed = crate::ifac::ifac_sign(&announce, &ifac_key, ifac_size);

        // Inject the signed packet
        actor.on_inbound(InboundPacket {
            raw: Bytes::from(signed),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        // Path should be learned
        assert!(actor.path_table.has_path(&dest_hash));

        // Flush deferred announces (rebroadcast is now deferred via announce table)
        actor.flush_pending_announces();

        // Rebroadcast should appear on interface 2
        assert!(rx2.try_recv().is_ok());
    }

    #[test]
    fn test_ifac_inbound_reject_bad() {
        let (mut actor, _tx) = TransportActor::new();
        let ifac_key = rns_identity::ifac::derive_ifac_key(Some("test"), Some("pass")).unwrap();
        let wrong_key = rns_identity::ifac::derive_ifac_key(Some("wrong"), Some("key")).unwrap();
        let ifac_size = 4;

        let (mut entry1, _rx1) = make_test_interface("ifac_in");
        entry1.ifac_key = Some(ifac_key.into());
        entry1.ifac_size = ifac_size;
        actor.interfaces.insert(1, entry1);

        // Build valid announce and sign with WRONG IFAC key
        let (announce, dest_hash) = make_valid_announce("test.ifac_reject", 0);
        let signed = crate::ifac::ifac_sign(&announce, &wrong_key, ifac_size);

        actor.on_inbound(InboundPacket {
            raw: Bytes::from(signed),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        // Path should NOT be learned (IFAC verification fails)
        assert!(!actor.path_table.has_path(&dest_hash));
    }

    #[test]
    fn test_clear_interface_rejects_ifac_flag_before_packet_accounting() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry, _rx) = make_test_interface("clear_in");
        actor.interfaces.insert(1, entry);

        let (raw, _dest_hash) = make_valid_announce("test.ifac_on_clear", 0);
        let mut raw = raw.to_vec();
        raw[0] |= 0x80;

        actor.on_inbound(InboundPacket {
            raw: Bytes::from(raw),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        assert!(actor.packet_hashlist.is_empty());
        assert!(actor.packet_rssi_cache.is_empty());
        assert!(actor.path_table.is_empty());
    }

    #[test]
    fn test_announce_retransmit() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_transport_enabled = true;

        let (entry1, mut rx1) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry1);

        let (raw, dest_hash) = make_valid_announce("test.retransmit", 0);
        // Processing the announce installs the path before any retransmit
        // (next-hop gate parity).
        actor.path_table.insert(
            dest_hash,
            PathEntry::new(None, 1, 1, InterfaceMode::Gateway),
        );

        // Insert an announce entry that is due for retransmit
        let announce_entry = crate::announce::AnnounceEntry {
            timestamp: 0.0,
            retransmit_timeout: 0.0, // already due
            retries: 0,
            hops: 0,
            packet_raw: raw.to_vec(),
            local_rebroadcasts: 0,
            block_rebroadcast: false,
            attached_interface: None,
            source_interface: None,
            packet_hash: [0; 32],
            dedup_interfaces: Vec::new(),
        };
        actor.announce_table.insert(dest_hash, announce_entry);

        // Trigger tick
        actor.last_announces_check = 0.0;
        actor.on_tick();

        // Interface 1 should have received the retransmit
        assert!(rx1.try_recv().is_ok());
    }

    #[test]
    fn test_local_data_delivery() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry1, _rx1) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry1);

        let dest_hash = [0xCC; 16];
        actor.local_destinations.insert(dest_hash);

        let (dest_tx, mut dest_rx) = mpsc::channel(16);
        actor.destination_channels.insert(dest_hash, dest_tx);

        // Inject data packet for local destination
        let raw = make_data_packet(dest_hash, 0);
        actor.on_inbound(InboundPacket {
            raw: raw.clone(),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        // Should be delivered to destination channel as DestinationEvent
        let delivered = dest_rx.try_recv().unwrap();
        match delivered {
            crate::link_messages::DestinationEvent::InboundPacket { raw: data, .. } => {
                assert_eq!(data, raw);
            }
            _ => panic!("expected InboundPacket event"),
        }
    }

    #[test]
    fn in_process_link_route_keeps_initiator_and_responder_duplex() {
        let (mut actor, _tx) = TransportActor::new();
        let destination_hash = [0xC1; 16];
        let request_raw = make_link_request_packet(destination_hash, 0);
        let link_id =
            rns_wire::hash::link_id_from_raw(&request_raw, rns_wire::flags::HeaderType::Header1);
        let (initiator_tx, mut initiator_rx) = mpsc::channel(8);
        let (responder_tx, mut responder_rx) = mpsc::channel(8);
        actor.local_destinations.insert(destination_hash);
        actor.local_destinations.insert(link_id);
        actor
            .destination_channels
            .insert(destination_hash, responder_tx);
        actor.destination_channels.insert(link_id, initiator_tx);

        assert!(actor.on_outbound_with_receipt_policy(
            OutboundRequest {
                raw: request_raw.clone(),
                destination_hash,
            },
            true,
        ));
        assert!(matches!(
            responder_rx.try_recv().unwrap(),
            crate::link_messages::DestinationEvent::LinkRequest {
                raw,
                interface_id: LOCAL_LINK_RESPONDER_INTERFACE,
                ..
            } if raw == request_raw
        ));

        actor.handle_message(TransportMessage::RegisterLink {
            interface_owner: actor
                .interfaces
                .get(&(LOCAL_LINK_RESPONDER_INTERFACE))
                .map(|entry| entry.owner.id()),

            link_id,
            destination_hash,
            interface_id: LOCAL_LINK_RESPONDER_INTERFACE,
            next_hop: None,
            remaining_hops: 0,
            initiator: false,
        });
        assert!(actor.link_table.get(&link_id).is_none());

        let proof = make_link_proof_packet(link_id, 0);
        assert!(actor.on_outbound_attached(
            OutboundRequest {
                raw: proof.clone(),
                destination_hash: link_id,
            },
            LOCAL_LINK_RESPONDER_INTERFACE,
        ));
        assert!(matches!(
            initiator_rx.try_recv().unwrap(),
            crate::link_messages::DestinationEvent::InboundPacket {
                raw,
                interface_id: LOCAL_LINK_INITIATOR_INTERFACE,
                ..
            } if raw == proof
        ));

        let from_initiator = make_link_data_packet(link_id, 0);
        assert!(actor.on_outbound_attached(
            OutboundRequest {
                raw: from_initiator.clone(),
                destination_hash: link_id,
            },
            LOCAL_LINK_INITIATOR_INTERFACE,
        ));
        assert!(matches!(
            responder_rx.try_recv().unwrap(),
            crate::link_messages::DestinationEvent::InboundPacket {
                raw,
                interface_id: LOCAL_LINK_RESPONDER_INTERFACE,
                ..
            } if raw == from_initiator
        ));

        let from_responder = make_link_data_packet(link_id, 0);
        assert!(actor.on_outbound_with_receipt_policy(
            OutboundRequest {
                raw: from_responder.clone(),
                destination_hash: link_id,
            },
            true,
        ));
        assert!(matches!(
            initiator_rx.try_recv().unwrap(),
            crate::link_messages::DestinationEvent::InboundPacket {
                raw,
                interface_id: LOCAL_LINK_INITIATOR_INTERFACE,
                ..
            } if raw == from_responder
        ));

        let (initiator_lifecycle_tx, mut initiator_lifecycle_rx) = mpsc::unbounded_channel();
        let (responder_lifecycle_tx, mut responder_lifecycle_rx) = mpsc::unbounded_channel();
        assert_eq!(
            actor.bind_link_endpoint(
                LinkEndpointBinding {
                    interface_owner: actor
                        .interfaces
                        .get(&(LOCAL_LINK_INITIATOR_INTERFACE))
                        .map(|entry| entry.owner.id()),

                    link_id,
                    interface_id: LOCAL_LINK_INITIATOR_INTERFACE,
                    role: LinkEndpointRole::Initiator,
                },
                initiator_lifecycle_tx,
            ),
            crate::messages::LinkEndpointBindResult::Bound
        );
        assert_eq!(
            actor.bind_link_endpoint(
                LinkEndpointBinding {
                    interface_owner: actor
                        .interfaces
                        .get(&(LOCAL_LINK_RESPONDER_INTERFACE))
                        .map(|entry| entry.owner.id()),

                    link_id,
                    interface_id: LOCAL_LINK_RESPONDER_INTERFACE,
                    role: LinkEndpointRole::Responder,
                },
                responder_lifecycle_tx,
            ),
            crate::messages::LinkEndpointBindResult::Bound
        );

        let typed_from_initiator = make_link_proof_packet(link_id, 0);
        assert_eq!(
            actor.send_link_endpoint(
                link_id,
                LinkEndpointRole::Initiator,
                OutboundRequest {
                    raw: typed_from_initiator.clone(),
                    destination_hash: link_id,
                },
            ),
            LinkEndpointSendResult::Sent
        );
        assert!(matches!(
            responder_rx.try_recv().unwrap(),
            crate::link_messages::DestinationEvent::InboundPacket {
                raw,
                interface_id: LOCAL_LINK_RESPONDER_INTERFACE,
                ..
            } if raw == typed_from_initiator
        ));

        let typed_from_responder = make_link_proof_packet(link_id, 0);
        assert_eq!(
            actor.send_link_endpoint(
                link_id,
                LinkEndpointRole::Responder,
                OutboundRequest {
                    raw: typed_from_responder.clone(),
                    destination_hash: link_id,
                },
            ),
            LinkEndpointSendResult::Sent
        );
        assert!(matches!(
            initiator_rx.try_recv().unwrap(),
            crate::link_messages::DestinationEvent::InboundPacket {
                raw,
                interface_id: LOCAL_LINK_INITIATOR_INTERFACE,
                ..
            } if raw == typed_from_responder
        ));

        actor.handle_message(TransportMessage::DeregisterDestination { hash: link_id });
        assert!(!actor.local_link_routes.contains_key(&link_id));
        assert_eq!(
            initiator_lifecycle_rx.try_recv().unwrap().reason,
            LinkEndpointTerminalReason::InterfaceRemoved
        );
        assert_eq!(
            responder_lifecycle_rx.try_recv().unwrap().reason,
            LinkEndpointTerminalReason::InterfaceRemoved
        );
        assert!(initiator_lifecycle_rx.try_recv().is_err());
        assert!(responder_lifecycle_rx.try_recv().is_err());
    }

    #[test]
    fn data_path_response_context_does_not_install_path() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry1, _rx1) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry1);

        let dest_hash = [0x3A; 16];
        let flags = rns_wire::flags::PacketFlags {
            header_type: rns_wire::flags::HeaderType::Header1,
            context_flag: false,
            transport_type: rns_wire::flags::TransportType::Broadcast,
            destination_type: rns_wire::flags::DestinationType::Single,
            packet_type: rns_wire::flags::PacketType::Data,
        };
        let header = rns_wire::header::PacketHeader {
            flags,
            hops: 0,
            transport_id: None,
            destination_hash: dest_hash,
            context: rns_wire::context::PacketContext::PathResponse,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(b"not_an_announce");

        actor.on_inbound(InboundPacket {
            raw: Bytes::from(raw),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        assert!(
            !actor.path_table.has_path(&dest_hash),
            "only validated ANNOUNCE path responses may install paths"
        );
    }

    #[test]
    fn test_valid_announce_accepted() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        let (entry1, _rx1) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry1);

        let (raw, dest_hash) = make_valid_announce("test.valid", 0);

        actor.on_inbound(InboundPacket {
            raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        assert!(actor.path_table.has_path(&dest_hash));
    }

    #[test]
    fn test_header_only_announce_rejected() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry1, _rx1) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry1);

        let (raw, dest_hash) = make_valid_announce("test.header_only", 0);
        let header_only = Bytes::copy_from_slice(&raw[..rns_wire::constants::HEADER_MINSIZE]);

        actor.on_inbound(InboundPacket {
            raw: header_only,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        assert!(!actor.path_table.has_path(&dest_hash));
        assert!(!actor.recent_announces.contains_key(&dest_hash));
    }

    #[test]
    fn test_blackholed_identity_announce_rejected_but_destination_hash_entry_is_not() {
        let identity = rns_identity::identity::Identity::new();
        let (raw, dest_hash) = make_announce_for(&identity, "test.blackhole.identity", 0);
        assert_ne!(
            dest_hash, identity.hash,
            "test requires distinct destination and identity hashes"
        );

        let (mut destination_blackholed_actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut destination_blackholed_actor);
        let (entry1, _rx1) = make_test_interface("iface1");
        destination_blackholed_actor.interfaces.insert(1, entry1);
        destination_blackholed_actor
            .blackhole_table
            .add_with_reason(dest_hash, None, crate::blackhole::BlackholeReason::Manual);
        destination_blackholed_actor.on_inbound(InboundPacket {
            raw: raw.clone(),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        assert!(destination_blackholed_actor.path_table.has_path(&dest_hash));
        assert!(
            destination_blackholed_actor
                .recent_announces
                .contains_key(&dest_hash)
        );

        let (mut identity_blackholed_actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut identity_blackholed_actor);
        let (entry1, _rx1) = make_test_interface("iface1");
        identity_blackholed_actor.interfaces.insert(1, entry1);
        identity_blackholed_actor.blackhole_table.add_with_reason(
            identity.hash,
            None,
            crate::blackhole::BlackholeReason::Manual,
        );
        identity_blackholed_actor.on_inbound(InboundPacket {
            raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        assert!(!identity_blackholed_actor.path_table.has_path(&dest_hash));
        assert!(
            !identity_blackholed_actor
                .recent_announces
                .contains_key(&dest_hash)
        );
    }

    #[test]
    fn test_known_destination_key_mismatch_rejects_inbound_announce() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry1, _rx1) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry1);

        let identity = rns_identity::identity::Identity::new();
        let other_identity = rns_identity::identity::Identity::new();
        let other_public_key = other_identity.get_public_key();
        let (raw, dest_hash) = make_announce_for(&identity, "test.known_key_mismatch", 0);
        actor.recent_announces.insert(
            dest_hash,
            RecentAnnounce {
                dest_hash,
                hops: 4,
                app_data: Some(b"existing".to_vec()),
                timestamp: 1.0,
                public_key: Some(other_public_key),
                ratchet: None,
                ratchet_received: None,
                packet_hash: Some([0xAB; 32]),
                is_path_response: false,
                retained: false,
                last_used: None,
                name_hash: [0xCC; 10],
                stamp: None,
                stamp_value: 0.0,
                lr_cost: None,
                facts_known: true,
                emitted: None,
            },
        );

        actor.on_inbound(InboundPacket {
            raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        assert!(!actor.path_table.has_path(&dest_hash));
        let cached = actor
            .recent_announces
            .get(&dest_hash)
            .expect("existing entry must not be removed");
        assert_eq!(cached.public_key, Some(other_public_key));
        assert_eq!(cached.packet_hash, Some([0xAB; 32]));
        assert_eq!(cached.name_hash, [0xCC; 10]);
    }

    #[test]
    fn retain_identity_marks_all_matching_recent_announces() {
        let (mut actor, _tx) = TransportActor::new();
        let identity = rns_identity::identity::Identity::new();
        let public_key = identity.get_public_key();
        let other_public_key = rns_identity::identity::Identity::new().get_public_key();
        let dest_a = [0xA1; 16];
        let dest_b = [0xB2; 16];
        let dest_c = [0xC3; 16];

        for (dest_hash, public_key) in [
            (dest_a, Some(public_key)),
            (dest_b, Some(public_key)),
            (dest_c, Some(other_public_key)),
        ] {
            actor.recent_announces.insert(
                dest_hash,
                RecentAnnounce {
                    dest_hash,
                    hops: 1,
                    app_data: None,
                    timestamp: 1.0,
                    public_key,
                    ratchet: None,
                    ratchet_received: None,
                    packet_hash: None,
                    is_path_response: false,
                    retained: false,
                    last_used: None,
                    name_hash: [0; 10],
                    stamp: None,
                    stamp_value: 0.0,
                    lr_cost: None,
                    facts_known: true,
                    emitted: None,
                },
            );
        }

        assert!(actor.retain_identity(&identity.hash));
        assert!(actor.recent_announces[&dest_a].retained);
        assert!(actor.recent_announces[&dest_b].retained);
        assert!(!actor.recent_announces[&dest_c].retained);
        assert!(actor.state_dirty);
    }

    #[test]
    fn test_replayed_announce_random_blob_does_not_replace_path() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.is_transport_enabled = true;
        let (entry1, _rx1) = make_test_interface("iface1");
        let (entry2, _rx2) = make_test_interface("iface2");
        actor.interfaces.insert(1, entry1);
        actor.interfaces.insert(2, entry2);

        let identity = rns_identity::identity::Identity::new();
        let blob = random_blob(0xA1, 100);
        let (raw_first, dest_hash) =
            make_announce_for_with_random_blob(&identity, "test.replay.same", 3, blob);
        let (raw_replay, _) =
            make_announce_for_with_random_blob(&identity, "test.replay.same", 1, blob);
        let (htx, mut hrx) = mpsc::channel(8);
        actor.announce_handlers.push(AnnounceHandlerRegistration {
            id: crate::messages::AnnounceHandlerId(0),
            ownership: AnnounceHandlerOwnership::Subscription,
            aspect_filter: None,
            receive_path_responses: false,
            tx: htx,
            dropped_events: Arc::new(AtomicU64::new(0)),
            paused: Arc::new(AtomicBool::new(false)),
        });

        actor.on_inbound(InboundPacket {
            raw: raw_first,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        let first_event = hrx.try_recv().expect("fresh announce should dispatch");
        assert_eq!(first_event.hops, 4);

        actor.on_inbound(InboundPacket {
            raw: raw_replay,
            interface_id: 2,
            rssi: None,
            snr: None,
            q: None,
        });

        let path = actor.path_table.get(&dest_hash).unwrap();
        assert_eq!(path.hops, 4);
        assert_eq!(path.interface_id, 1);
        assert_eq!(path.random_blobs.len(), 1);
        assert!(path.has_random_blob(&blob));
        assert_eq!(
            actor.recent_announces.get(&dest_hash).unwrap().hops,
            4,
            "replayed announces must not refresh recent announce state"
        );
        assert!(
            hrx.try_recv().is_err(),
            "replayed announces must not dispatch announce handlers"
        );
        assert_eq!(
            actor
                .announce_table
                .get(&dest_hash)
                .unwrap()
                .source_interface,
            Some(1),
            "replayed announces must not refresh rebroadcast state"
        );
    }

    #[test]
    fn test_newer_equal_or_higher_hop_announce_replaces_path() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        let (entry1, _rx1) = make_test_interface("iface1");
        let (entry2, _rx2) = make_test_interface("iface2");
        actor.interfaces.insert(1, entry1);
        actor.interfaces.insert(2, entry2);

        let identity = rns_identity::identity::Identity::new();
        let old_blob = random_blob(0xA2, 100);
        let equal_new_blob = random_blob(0xB2, 101);
        let higher_new_blob = random_blob(0xC2, 102);
        let (raw_first, dest_hash) =
            make_announce_for_with_random_blob(&identity, "test.replay.newer", 3, old_blob);
        let (raw_equal_new, _) =
            make_announce_for_with_random_blob(&identity, "test.replay.newer", 3, equal_new_blob);
        let (raw_higher_new, _) =
            make_announce_for_with_random_blob(&identity, "test.replay.newer", 5, higher_new_blob);

        actor.on_inbound(InboundPacket {
            raw: raw_first,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        actor.on_inbound(InboundPacket {
            raw: raw_equal_new,
            interface_id: 2,
            rssi: None,
            snr: None,
            q: None,
        });
        let path = actor.path_table.get(&dest_hash).unwrap();
        assert_eq!(path.hops, 4);
        assert_eq!(path.interface_id, 2);
        assert!(path.has_random_blob(&old_blob));
        assert!(path.has_random_blob(&equal_new_blob));

        actor.on_inbound(InboundPacket {
            raw: raw_higher_new,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        let path = actor.path_table.get(&dest_hash).unwrap();
        assert_eq!(path.hops, 6);
        assert_eq!(path.interface_id, 1);
        assert!(path.has_random_blob(&higher_new_blob));
    }

    /// Python 1.6.1 prefilters an older emission even for an expired path
    /// (Transport.py `announce_prefilter`); only an awaited path takes it.
    #[test]
    fn test_older_higher_hop_announce_waits_for_expiry_or_unresponsive_path() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        let (entry1, _rx1) = make_test_interface("iface1");
        let (entry2, _rx2) = make_test_interface("iface2");
        actor.interfaces.insert(1, entry1);
        actor.interfaces.insert(2, entry2);

        let identity = rns_identity::identity::Identity::new();
        let current_blob = random_blob(0xA3, 200);
        let older_blob = random_blob(0xB3, 199);
        let (raw_current, dest_hash) =
            make_announce_for_with_random_blob(&identity, "test.replay.older", 1, current_blob);
        let (raw_older, _) =
            make_announce_for_with_random_blob(&identity, "test.replay.older", 5, older_blob);

        actor.on_inbound(InboundPacket {
            raw: raw_current.clone(),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        actor.on_inbound(InboundPacket {
            raw: raw_older.clone(),
            interface_id: 2,
            rssi: None,
            snr: None,
            q: None,
        });
        let path = actor.path_table.get(&dest_hash).unwrap();
        assert_eq!(path.hops, 2);
        assert_eq!(path.interface_id, 1);
        assert!(!path.has_random_blob(&older_blob));

        actor.path_table.get_mut(&dest_hash).unwrap().expires = 0.0;
        actor.on_inbound(InboundPacket {
            raw: raw_older.clone(),
            interface_id: 2,
            rssi: None,
            snr: None,
            q: None,
        });
        assert_eq!(actor.path_table.get(&dest_hash).unwrap().hops, 2);
        assert_eq!(actor.interfaces[&2].ingress.announces_filtered(), 2);

        actor.path_requests.insert(dest_hash, now_f64());
        actor.on_inbound(InboundPacket {
            raw: raw_older,
            interface_id: 2,
            rssi: None,
            snr: None,
            q: None,
        });
        let path = actor.path_table.get(&dest_hash).unwrap();
        assert_eq!(path.hops, 6);
        assert_eq!(path.interface_id, 2);
        assert!(path.has_random_blob(&older_blob));
    }

    #[test]
    fn test_unresponsive_path_accepts_same_timebase_higher_hop_replay() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        let (entry1, _rx1) = make_test_interface("iface1");
        let (entry2, _rx2) = make_test_interface("iface2");
        actor.interfaces.insert(1, entry1);
        actor.interfaces.insert(2, entry2);

        let identity = rns_identity::identity::Identity::new();
        let blob = random_blob(0xA4, 300);
        let (raw_current, dest_hash) =
            make_announce_for_with_random_blob(&identity, "test.replay.unresponsive", 1, blob);
        let (raw_replay, _) =
            make_announce_for_with_random_blob(&identity, "test.replay.unresponsive", 5, blob);

        actor.on_inbound(InboundPacket {
            raw: raw_current,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        actor
            .path_table
            .set_state(dest_hash, crate::constants::PathState::Unresponsive);
        actor.on_inbound(InboundPacket {
            raw: raw_replay,
            interface_id: 2,
            rssi: None,
            snr: None,
            q: None,
        });

        let path = actor.path_table.get(&dest_hash).unwrap();
        assert_eq!(path.hops, 6);
        assert_eq!(path.interface_id, 2);
        assert_eq!(
            actor.path_table.get_state(&dest_hash),
            crate::constants::PathState::Unknown,
            "replacement path must clear stale unresponsive state"
        );
    }

    #[test]
    fn test_tampered_signature_rejected() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry1, _rx1) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry1);

        let (raw, dest_hash) = make_valid_announce("test.tamper", 0);
        let mut raw = raw.to_vec();

        // Tamper with a byte in the payload (signature area)
        let last = raw.len() - 1;
        raw[last] ^= 0xFF;

        actor.on_inbound(InboundPacket {
            raw: Bytes::from(raw),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        // Path should NOT be learned due to invalid signature
        assert!(!actor.path_table.has_path(&dest_hash));
    }

    #[test]
    fn test_wrong_dest_hash_rejected() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry1, _rx1) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry1);

        // Create a valid announce but then change the dest_hash in the header
        let identity = rns_identity::identity::Identity::new();
        let app_name = "test.wrong_hash";
        let dest_hash = rns_identity::destination::Destination::hash_from_name_and_identity(
            app_name,
            Some(&identity.hash),
        );
        let announce_data =
            rns_identity::announce::AnnounceData::create(&identity, app_name, None, None).unwrap();
        let payload = announce_data.pack();

        // Use a WRONG dest_hash in the header
        let wrong_hash = [0xFF; 16];
        let flags = rns_wire::flags::PacketFlags {
            header_type: rns_wire::flags::HeaderType::Header1,
            context_flag: false,
            transport_type: rns_wire::flags::TransportType::Broadcast,
            destination_type: rns_wire::flags::DestinationType::Single,
            packet_type: rns_wire::flags::PacketType::Announce,
        };
        let header = rns_wire::header::PacketHeader {
            flags,
            hops: 0,
            transport_id: None,
            destination_hash: wrong_hash,
            context: rns_wire::context::PacketContext::None,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&payload);

        actor.on_inbound(InboundPacket {
            raw: Bytes::from(raw),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        // Neither the wrong hash nor the real hash should be learned
        assert!(!actor.path_table.has_path(&wrong_hash));
        assert!(!actor.path_table.has_path(&dest_hash));
    }

    fn make_header2_data_packet(
        transport_id: [u8; 16],
        dest_hash: [u8; 16],
        hops: u8,
        payload: &[u8],
    ) -> Bytes {
        let flags = rns_wire::flags::PacketFlags {
            header_type: rns_wire::flags::HeaderType::Header2,
            context_flag: false,
            transport_type: rns_wire::flags::TransportType::Transport,
            destination_type: rns_wire::flags::DestinationType::Single,
            packet_type: rns_wire::flags::PacketType::Data,
        };
        let header = rns_wire::header::PacketHeader {
            flags,
            hops,
            transport_id: Some(transport_id),
            destination_hash: dest_hash,
            context: rns_wire::context::PacketContext::None,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(payload);
        Bytes::from(raw)
    }

    fn make_header2_link_request_packet(
        transport_id: [u8; 16],
        dest_hash: [u8; 16],
        hops: u8,
        payload: &[u8],
    ) -> Bytes {
        let flags = rns_wire::flags::PacketFlags {
            header_type: rns_wire::flags::HeaderType::Header2,
            context_flag: false,
            transport_type: rns_wire::flags::TransportType::Transport,
            destination_type: rns_wire::flags::DestinationType::Single,
            packet_type: rns_wire::flags::PacketType::LinkRequest,
        };
        let header = rns_wire::header::PacketHeader {
            flags,
            hops,
            transport_id: Some(transport_id),
            destination_hash: dest_hash,
            context: rns_wire::context::PacketContext::None,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(payload);
        Bytes::from(raw)
    }

    fn make_header2_announce(
        transport_id: [u8; 16],
        app_name: &str,
        hops: u8,
    ) -> (Bytes, [u8; 16], rns_identity::identity::Identity) {
        let identity = rns_identity::identity::Identity::new();
        let dest_hash = rns_identity::destination::Destination::hash_from_name_and_identity(
            app_name,
            Some(&identity.hash),
        );
        let announce_data =
            rns_identity::announce::AnnounceData::create(&identity, app_name, None, None).unwrap();
        let payload = announce_data.pack();

        let flags = rns_wire::flags::PacketFlags {
            header_type: rns_wire::flags::HeaderType::Header2,
            context_flag: false,
            transport_type: rns_wire::flags::TransportType::Transport,
            destination_type: rns_wire::flags::DestinationType::Single,
            packet_type: rns_wire::flags::PacketType::Announce,
        };
        let header = rns_wire::header::PacketHeader {
            flags,
            hops,
            transport_id: Some(transport_id),
            destination_hash: dest_hash,
            context: rns_wire::context::PacketContext::None,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&payload);
        (Bytes::from(raw), dest_hash, identity)
    }

    #[test]
    fn test_header2_data_local_delivery() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry1, _rx1) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry1);

        let transport_id = [0xAA; 16];
        actor.transport_identity_hash = Some(transport_id);
        let dest_hash = [0xBB; 16];
        actor.local_destinations.insert(dest_hash);

        let (dest_tx, mut dest_rx) = mpsc::channel(16);
        actor.destination_channels.insert(dest_hash, dest_tx);

        // Build Header2 Data packet (as a transport relay would send)
        let payload = b"encrypted_lxmf_data_here";
        let raw = make_header2_data_packet(transport_id, dest_hash, 2, payload);

        actor.on_inbound(InboundPacket {
            raw: raw.clone(),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        // Should be delivered to destination channel
        let delivered = dest_rx.try_recv().unwrap();
        match delivered {
            crate::link_messages::DestinationEvent::InboundPacket { raw: data, .. } => {
                // The raw bytes delivered include the full Header2 header
                assert_eq!(data, raw);
                // Verify that PacketHeader::unpack correctly extracts the payload
                let (hdr, data_offset) = rns_wire::header::PacketHeader::unpack(&data).unwrap();
                assert_eq!(hdr.destination_hash, dest_hash);
                assert_eq!(hdr.transport_id, Some(transport_id));
                assert_eq!(data_offset, 35); // Header2 offset
                assert_eq!(&data[data_offset..], payload);
            }
            _ => panic!("expected InboundPacket event"),
        }
    }

    #[test]
    fn test_header2_data_transport_forwarding() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_transport_enabled = true;

        let (entry1, _rx1) = make_test_interface("iface_in");
        let (entry2, mut rx2) = make_test_interface("iface_out");
        actor.interfaces.insert(1, entry1);
        actor.interfaces.insert(2, entry2);

        let transport_id = [0xAA; 16]; // hub identity
        let dest_hash = [0xBB; 16]; // final destination (NOT local)
        actor.transport_identity_hash = Some(transport_id);

        // Set up path: dest_hash is reachable via interface 2
        let path_entry = crate::path_table::PathEntry::new(
            Some([0xCC; 16]), // next_hop
            1,
            2, // interface 2
            InterfaceMode::Gateway,
        );
        actor.path_table.insert(dest_hash, path_entry);

        // Inject Header2 Data
        let payload = b"relay_this_data";
        let raw = make_header2_data_packet(transport_id, dest_hash, 1, payload);

        actor.on_inbound(InboundPacket {
            raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        // Should be forwarded via interface 2 with Python-style final-hop
        // Header2 -> Header1 rewrite and inbound-adjusted hops.
        let forwarded = rx2.try_recv().unwrap();
        assert_eq!(forwarded[1], 2); // raw 1 -> inbound-adjusted 2
        let (hdr, offset) = rns_wire::header::PacketHeader::unpack(&forwarded).unwrap();
        assert_eq!(hdr.flags.header_type, rns_wire::flags::HeaderType::Header1);
        assert_eq!(hdr.transport_id, None);
        assert_eq!(hdr.destination_hash, dest_hash);
        assert_eq!(&forwarded[offset..], payload);
    }

    #[test]
    fn test_header2_transport_packet_for_other_transport_is_dropped() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_transport_enabled = true;
        actor.transport_identity_hash = Some([0xAA; 16]);

        let (entry1, _rx1) = make_test_interface("iface_in");
        let (entry2, mut rx2) = make_test_interface("iface_out");
        actor.interfaces.insert(1, entry1);
        actor.interfaces.insert(2, entry2);

        let dest_hash = [0xBB; 16];
        actor.path_table.insert(
            dest_hash,
            crate::path_table::PathEntry::new(None, 1, 2, InterfaceMode::Gateway),
        );

        let raw = make_header2_data_packet([0xCC; 16], dest_hash, 1, b"not_for_us");
        actor.on_inbound(InboundPacket {
            raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        assert!(rx2.try_recv().is_err());
    }

    #[test]
    fn test_header2_packet_for_other_transport_is_not_forwarded_to_local_client() {
        let (mut actor, _tx) = TransportActor::new();
        actor.transport_identity_hash = Some([0xAA; 16]);

        let (external, _external_rx) = make_test_interface("external");
        let (mut local_client, mut local_rx) = make_test_interface("SharedInstanceServer/client");
        local_client.role = InterfaceRole::LocalClient;
        actor.interfaces.insert(1, external);
        actor.interfaces.insert(2, local_client);

        let dest_hash = [0xBC; 16];
        actor.path_table.insert(
            dest_hash,
            crate::path_table::PathEntry::new(None, 0, 2, InterfaceMode::Gateway),
        );

        let raw = make_header2_data_packet([0xCC; 16], dest_hash, 0, b"wrong_transport");
        actor.on_inbound(InboundPacket {
            raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        assert!(local_rx.try_recv().is_err());
    }

    #[test]
    fn test_outbound_header1_to_header2_wrapping() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry1, mut rx1) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry1);

        let dest_hash = [0xDD; 16];
        let next_hop = [0xEE; 16];

        // next_hop present + hops > 1 triggers Header1 -> Header2 wrap.
        // At 1 hop, only a shared-instance client wraps.
        let path_entry =
            crate::path_table::PathEntry::new(Some(next_hop), 2, 1, InterfaceMode::Gateway);
        actor.path_table.insert(dest_hash, path_entry);

        // Build outbound Header1 Data
        let payload = b"outbound_message_data";
        let flags = rns_wire::flags::PacketFlags {
            header_type: rns_wire::flags::HeaderType::Header1,
            context_flag: false,
            transport_type: rns_wire::flags::TransportType::Broadcast,
            destination_type: rns_wire::flags::DestinationType::Single,
            packet_type: rns_wire::flags::PacketType::Data,
        };
        let header = rns_wire::header::PacketHeader {
            flags,
            hops: 0,
            transport_id: None,
            destination_hash: dest_hash,
            context: rns_wire::context::PacketContext::None,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(payload);

        actor.on_outbound(OutboundRequest {
            raw: Bytes::from(raw),
            destination_hash: dest_hash,
        });

        // Interface should receive Header2 with transport_id = next_hop
        let sent = rx1.try_recv().unwrap();
        let (sent_hdr, sent_offset) = rns_wire::header::PacketHeader::unpack(&sent).unwrap();
        assert_eq!(
            sent_hdr.flags.header_type,
            rns_wire::flags::HeaderType::Header2
        );
        assert_eq!(
            sent_hdr.flags.transport_type,
            rns_wire::flags::TransportType::Transport
        );
        assert_eq!(sent_hdr.transport_id, Some(next_hop));
        assert_eq!(sent_hdr.destination_hash, dest_hash);
        assert_eq!(sent_offset, 35);
        // Payload is preserved after wrapping
        assert_eq!(&sent[sent_offset..], payload);
    }

    #[test]
    fn test_outbound_wrapping_preserves_context_and_flags() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry1, mut rx1) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry1);

        let dest_hash = [0x11; 16];
        let next_hop = [0x22; 16];

        let path_entry =
            crate::path_table::PathEntry::new(Some(next_hop), 2, 1, InterfaceMode::Gateway);
        actor.path_table.insert(dest_hash, path_entry);

        // Build Header1 with specific context and destination type
        let flags = rns_wire::flags::PacketFlags {
            header_type: rns_wire::flags::HeaderType::Header1,
            context_flag: false,
            transport_type: rns_wire::flags::TransportType::Broadcast,
            destination_type: rns_wire::flags::DestinationType::Single,
            packet_type: rns_wire::flags::PacketType::Data,
        };
        let header = rns_wire::header::PacketHeader {
            flags,
            hops: 0,
            transport_id: None,
            destination_hash: dest_hash,
            context: rns_wire::context::PacketContext::None,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&[0xAB; 50]); // substantial payload

        actor.on_outbound(OutboundRequest {
            raw: Bytes::from(raw.clone()),
            destination_hash: dest_hash,
        });

        let sent = rx1.try_recv().unwrap();
        let (sent_hdr, offset) = rns_wire::header::PacketHeader::unpack(&sent).unwrap();

        // Packet type and destination type preserved
        assert_eq!(
            sent_hdr.flags.packet_type,
            rns_wire::flags::PacketType::Data
        );
        assert_eq!(
            sent_hdr.flags.destination_type,
            rns_wire::flags::DestinationType::Single
        );
        assert_eq!(sent_hdr.context, rns_wire::context::PacketContext::None);
        assert_eq!(sent_hdr.hops, 0);
        // Payload = everything after the original 19-byte Header1 header
        assert_eq!(&sent[offset..], &[0xAB; 50]);
    }

    #[test]
    fn test_header2_announce_learns_next_hop() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        let (entry1, _rx1) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry1);

        let transport_id = [0xAA; 16]; // transport relay
        let (raw, dest_hash, _identity) = make_header2_announce(transport_id, "test.h2announce", 2);

        actor.on_inbound(InboundPacket {
            raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        // Path should be learned with next_hop = transport_id
        assert!(actor.path_table.has_path(&dest_hash));
        let path = actor.path_table.get(&dest_hash).unwrap();
        assert_eq!(path.next_hop, Some(transport_id));
        assert_eq!(path.hops, 3);
        assert_eq!(path.interface_id, 1);
    }

    #[test]
    fn test_tunnel_learned_header2_announce_records_full_metadata() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        let (entry1, _rx1) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry1);

        let tunnel_id = [0x31; 32];
        actor.tunnel_table.insert(crate::tunnel::TunnelEntry {
            tunnel_id,
            interface_id: Some(1),
            tunnel_paths: std::collections::HashMap::new(),
            expires: now_f64() + 600.0,
        });

        let transport_id = [0xAA; 16];
        let (raw, dest_hash, _identity) =
            make_header2_announce(transport_id, "test.tunnel.h2announce", 2);
        let expected_packet_hash =
            rns_wire::hash::packet_hash(&raw, rns_wire::flags::HeaderType::Header2);

        actor.on_inbound(InboundPacket {
            raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        let tunnel = actor.tunnel_table.get(&tunnel_id).unwrap();
        let tunnel_path = tunnel.tunnel_paths.get(&dest_hash).unwrap();
        assert_eq!(tunnel_path.next_hop, Some(transport_id));
        assert_eq!(tunnel_path.hops, 3);
        assert_eq!(tunnel_path.packet_hash, Some(expected_packet_hash));
        assert!(
            !tunnel_path.random_blobs.is_empty(),
            "tunnel path must preserve announce random blobs for freshness comparisons"
        );
    }

    #[test]
    fn test_restore_tunnel_path_preserves_next_hop_and_packet_hash() {
        let (mut actor, _tx) = TransportActor::new();

        let tunnel_id = [0x32; 32];
        let dest_hash = [0x44; 16];
        let next_hop = [0x55; 16];
        let packet_hash = [0x66; 32];
        let random_blob = random_blob(0x77, 100);
        let mut tunnel_paths = std::collections::HashMap::new();
        tunnel_paths.insert(
            dest_hash,
            crate::tunnel::TunnelPath {
                used: 0.0,
                timestamp: now_f64(),
                next_hop: Some(next_hop),
                hops: 4,
                expires: now_f64() + 600.0,
                random_blobs: vec![random_blob],
                packet_hash: Some(packet_hash),
            },
        );
        actor.tunnel_table.insert(crate::tunnel::TunnelEntry {
            tunnel_id,
            interface_id: None,
            tunnel_paths,
            expires: now_f64() + 600.0,
        });

        actor.restore_tunnel_paths(&tunnel_id, 9);

        let restored = actor.path_table.get(&dest_hash).unwrap();
        assert_eq!(restored.next_hop, Some(next_hop));
        assert_eq!(restored.packet_hash, Some(packet_hash));
        assert_eq!(restored.interface_id, 9);
        assert!(restored.has_random_blob(&random_blob));
    }

    #[test]
    fn test_restore_tunnel_path_drops_older_than_active_path() {
        let (mut actor, _tx) = TransportActor::new();

        let tunnel_id = [0x33; 32];
        let dest_hash = [0x45; 16];
        let mut active = crate::path_table::PathEntry::new(None, 4, 1, InterfaceMode::Gateway);
        let active_blob = random_blob(0x80, 200);
        active.add_random_blob(active_blob);
        actor.path_table.insert(dest_hash, active);

        let tunnel_blob = random_blob(0x81, 100);
        let mut tunnel_paths = std::collections::HashMap::new();
        tunnel_paths.insert(
            dest_hash,
            crate::tunnel::TunnelPath {
                used: 0.0,
                timestamp: now_f64(),
                next_hop: Some([0x99; 16]),
                hops: 4,
                expires: now_f64() + 600.0,
                random_blobs: vec![tunnel_blob],
                packet_hash: Some([0x88; 32]),
            },
        );
        actor.tunnel_table.insert(crate::tunnel::TunnelEntry {
            tunnel_id,
            interface_id: None,
            tunnel_paths,
            expires: now_f64() + 600.0,
        });

        actor.restore_tunnel_paths(&tunnel_id, 9);

        let active_after = actor.path_table.get(&dest_hash).unwrap();
        assert_eq!(active_after.interface_id, 1);
        assert!(active_after.has_random_blob(&active_blob));
        assert!(
            !actor
                .tunnel_table
                .get(&tunnel_id)
                .unwrap()
                .tunnel_paths
                .contains_key(&dest_hash),
            "older tunnel path should be pruned after losing freshness comparison"
        );
    }

    #[test]
    fn test_maintenance_culls_stale_tunnel_paths() {
        let (mut actor, _tx) = TransportActor::new();

        let tunnel_id = [0x34; 32];
        let stale_dest = [0x46; 16];
        let fresh_dest = [0x47; 16];
        let mut tunnel_paths = std::collections::HashMap::new();
        tunnel_paths.insert(
            stale_dest,
            crate::tunnel::TunnelPath {
                used: 0.0,
                timestamp: now_f64() - TUNNEL_PATH_TIMEOUT as f64 - 1.0,
                next_hop: None,
                hops: 1,
                expires: now_f64() + 600.0,
                random_blobs: vec![],
                packet_hash: Some([0x46; 32]),
            },
        );
        tunnel_paths.insert(
            fresh_dest,
            crate::tunnel::TunnelPath {
                used: 0.0,
                timestamp: now_f64(),
                next_hop: None,
                hops: 1,
                expires: now_f64() + 600.0,
                random_blobs: vec![],
                packet_hash: Some([0x47; 32]),
            },
        );
        actor.tunnel_table.insert(crate::tunnel::TunnelEntry {
            tunnel_id,
            interface_id: Some(1),
            tunnel_paths,
            expires: now_f64() + 600.0,
        });

        actor.cull_stale_tunnel_paths(now_f64());

        let tunnel = actor.tunnel_table.get(&tunnel_id).unwrap();
        assert!(!tunnel.tunnel_paths.contains_key(&stale_dest));
        assert!(tunnel.tunnel_paths.contains_key(&fresh_dest));
    }

    #[test]
    fn test_header1_announce_learns_path_no_next_hop() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        let (entry1, _rx1) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry1);

        let (raw, dest_hash) = make_valid_announce("test.direct", 0);

        actor.on_inbound(InboundPacket {
            raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        assert!(actor.path_table.has_path(&dest_hash));
        let path = actor.path_table.get(&dest_hash).unwrap();
        assert_eq!(
            path.next_hop, None,
            "Header1 announce should have no next_hop"
        );
        assert_eq!(path.hops, 1);
    }

    #[test]
    fn test_announce_then_outbound_wrapping_chain() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        let (entry1, mut rx1) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry1);

        // Step 1: Receive Header2 announce (from dest via transport relay)
        // Use raw hops=2 so the path records inbound-adjusted hops=3.
        let transport_id = [0xCC; 16];
        let (announce_raw, dest_hash, _identity) =
            make_header2_announce(transport_id, "test.chain", 2);

        actor.on_inbound(InboundPacket {
            raw: announce_raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        // Drain the announce rebroadcast
        let _ = rx1.try_recv();

        // Verify path learned with next_hop
        assert!(actor.path_table.has_path(&dest_hash));
        assert_eq!(
            actor.path_table.get(&dest_hash).unwrap().next_hop,
            Some(transport_id)
        );

        // Send outbound Data to that destination.
        let payload = b"hello_mesh_world";
        let flags = rns_wire::flags::PacketFlags {
            header_type: rns_wire::flags::HeaderType::Header1,
            context_flag: false,
            transport_type: rns_wire::flags::TransportType::Broadcast,
            destination_type: rns_wire::flags::DestinationType::Single,
            packet_type: rns_wire::flags::PacketType::Data,
        };
        let header = rns_wire::header::PacketHeader {
            flags,
            hops: 0,
            transport_id: None,
            destination_hash: dest_hash,
            context: rns_wire::context::PacketContext::None,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(payload);

        actor.on_outbound(OutboundRequest {
            raw: Bytes::from(raw),
            destination_hash: dest_hash,
        });

        // Should be wrapped as Header2 with transport_id = transport relay
        let sent = rx1.try_recv().unwrap();
        let (sent_hdr, offset) = rns_wire::header::PacketHeader::unpack(&sent).unwrap();
        assert_eq!(
            sent_hdr.flags.header_type,
            rns_wire::flags::HeaderType::Header2
        );
        assert_eq!(sent_hdr.transport_id, Some(transport_id));
        assert_eq!(sent_hdr.destination_hash, dest_hash);
        assert_eq!(&sent[offset..], payload);
    }

    #[test]
    fn test_header1_data_unknown_dest_no_transport_dropped() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_transport_enabled = false;

        let (entry1, _rx1) = make_test_interface("iface1");
        let (entry2, mut rx2) = make_test_interface("iface2");
        actor.interfaces.insert(1, entry1);
        actor.interfaces.insert(2, entry2);

        let dest_hash = [0xFF; 16]; // unknown, not local, no path
        let raw = make_data_packet(dest_hash, 0);

        actor.on_inbound(InboundPacket {
            raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        // Nothing forwarded (not a transport node)
        assert!(rx2.try_recv().is_err());
    }

    #[test]
    fn test_header1_data_transport_enabled_does_not_forward() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_transport_enabled = true;

        let (entry1, _rx1) = make_test_interface("iface1");
        let (entry2, mut rx2) = make_test_interface("iface2");
        actor.interfaces.insert(1, entry1);
        actor.interfaces.insert(2, entry2);

        let dest_hash = [0x44; 16];
        let path_entry = crate::path_table::PathEntry::new(
            None, // direct path, no next_hop
            0,
            2,
            InterfaceMode::Gateway,
        );
        actor.path_table.insert(dest_hash, path_entry);

        let raw = make_data_packet(dest_hash, 0);

        actor.on_inbound(InboundPacket {
            raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        // Python transport relays only in-transport Header2 packets addressed
        // to the local transport identity. Header1 traffic is direct only.
        assert!(rx2.try_recv().is_err());
    }

    #[test]
    fn test_header2_link_request_final_hop_rewrites_to_header1() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_transport_enabled = true;

        let (entry1, _rx1) = make_test_interface("iface_in");
        let (entry2, mut rx2) = make_test_interface("iface_out");
        actor.interfaces.insert(1, entry1);
        actor.interfaces.insert(2, entry2);

        let transport_id = [0xAA; 16];
        let dest_hash = [0xBB; 16];
        actor.transport_identity_hash = Some(transport_id);
        actor.path_table.insert(
            dest_hash,
            crate::path_table::PathEntry::new(None, 1, 2, InterfaceMode::Gateway),
        );

        let payload = [0x42; 64];
        let raw = make_header2_link_request_packet(transport_id, dest_hash, 1, &payload);
        actor.on_inbound(InboundPacket {
            raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        let forwarded = rx2.try_recv().unwrap();
        let (hdr, offset) = rns_wire::header::PacketHeader::unpack(&forwarded).unwrap();
        assert_eq!(hdr.flags.header_type, rns_wire::flags::HeaderType::Header1);
        assert_eq!(
            hdr.flags.packet_type,
            rns_wire::flags::PacketType::LinkRequest
        );
        assert_eq!(hdr.transport_id, None);
        assert_eq!(hdr.hops, 2);
        assert_eq!(&forwarded[offset..], &payload);
    }

    #[test]
    fn test_outbound_no_next_hop_sends_header1() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry1, mut rx1) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry1);

        let dest_hash = [0x55; 16];
        let path_entry = crate::path_table::PathEntry::new(
            None, // no next_hop → no wrapping
            0,
            1,
            InterfaceMode::Gateway,
        );
        actor.path_table.insert(dest_hash, path_entry);

        let raw = make_data_packet(dest_hash, 0);
        actor.on_outbound(OutboundRequest {
            raw,
            destination_hash: dest_hash,
        });

        let sent = rx1.try_recv().unwrap();
        let (sent_hdr, _) = rns_wire::header::PacketHeader::unpack(&sent).unwrap();
        assert_eq!(
            sent_hdr.flags.header_type,
            rns_wire::flags::HeaderType::Header1,
            "no next_hop should send as Header1 without wrapping"
        );
        assert_eq!(sent_hdr.transport_id, None);
    }

    #[test]
    fn zero_hop_shared_client_paths_do_not_inherit_owner_transport_header() {
        use rns_wire::flags::{HeaderType, PacketType};
        for client_mode in [false, true] {
            for hops in [0, 1, 2] {
                for packet_type in [PacketType::Data, PacketType::LinkRequest] {
                    let (mut actor, _) = TransportActor::new();
                    actor.shared_instance_client_mode = client_mode;
                    actor.is_shared_instance = client_mode;
                    let (entry, mut rx) = make_test_interface("shared-peer");
                    actor.interfaces.insert(1, entry);
                    let destination = [0x55; 16];
                    actor.path_table.insert(
                        destination,
                        crate::path_table::PathEntry::new(
                            Some([0x66; 16]),
                            hops,
                            1,
                            InterfaceMode::Full,
                        ),
                    );
                    let original = if packet_type == PacketType::LinkRequest {
                        make_link_request_packet(destination, 0)
                    } else {
                        make_data_packet(destination, 0)
                    };
                    let (mut header, offset) =
                        rns_wire::header::PacketHeader::unpack(&original).unwrap();
                    header.flags.packet_type = packet_type;
                    let mut raw = header.pack();
                    raw.extend_from_slice(&original[offset..]);
                    actor.on_outbound(OutboundRequest {
                        raw: Bytes::from(raw),
                        destination_hash: destination,
                    });
                    let sent = rx.try_recv().unwrap();
                    let (header, _) = rns_wire::header::PacketHeader::unpack(&sent).unwrap();
                    let wrapped = hops > 1 || (hops == 1 && client_mode);
                    assert_eq!(
                        header.flags.header_type,
                        if wrapped {
                            HeaderType::Header2
                        } else {
                            HeaderType::Header1
                        }
                    );
                    assert_eq!(header.transport_id, wrapped.then_some([0x66; 16]));
                }
            }
        }
    }

    #[test]
    fn test_peer_hub_client_full_relay_chain() {
        let (mut peer, _peer_tx) = TransportActor::new();
        without_stamp_enforcement(&mut peer);
        let (mut hub, _hub_tx) = TransportActor::new();
        without_stamp_enforcement(&mut hub);
        let (mut client, _client_tx) = TransportActor::new();
        without_stamp_enforcement(&mut client);

        hub.is_transport_enabled = true; // Hub is transport node
        let hub_transport_id = [0xA1; 16];
        hub.transport_identity_hash = Some(hub_transport_id);

        // Wire interfaces (we'll manually relay between them)
        let (peer_iface, mut peer_rx) = make_test_interface("peer_tcp");
        let (hub_iface1, mut hub_rx1) = make_test_interface("hub_tcp_to_peer");
        let (hub_iface2, mut hub_rx2) = make_test_interface("hub_tcp_to_client");
        let (client_iface, _client_rx) = make_test_interface("client_tcp");

        peer.interfaces.insert(1, peer_iface);
        hub.interfaces.insert(1, hub_iface1);
        hub.interfaces.insert(2, hub_iface2);
        client.interfaces.insert(1, client_iface);

        // Client announces itself.
        let client_identity = rns_identity::identity::Identity::new();
        let client_dest_hash = rns_identity::destination::Destination::hash_from_name_and_identity(
            "lxmf.delivery",
            Some(&client_identity.hash),
        );
        let announce_data = rns_identity::announce::AnnounceData::create(
            &client_identity,
            "lxmf.delivery",
            None,
            None,
        )
        .unwrap();
        let announce_payload = announce_data.pack();

        // Register the client's local destination.
        let (client_dest_tx, mut client_dest_rx) = mpsc::channel(16);
        client.local_destinations.insert(client_dest_hash);
        client
            .destination_channels
            .insert(client_dest_hash, client_dest_tx);

        // Client sends announce as Header1 outbound.
        let announce_flags = rns_wire::flags::PacketFlags {
            header_type: rns_wire::flags::HeaderType::Header1,
            context_flag: false,
            transport_type: rns_wire::flags::TransportType::Broadcast,
            destination_type: rns_wire::flags::DestinationType::Single,
            packet_type: rns_wire::flags::PacketType::Announce,
        };
        let announce_header = rns_wire::header::PacketHeader {
            flags: announce_flags,
            hops: 0,
            transport_id: None,
            destination_hash: client_dest_hash,
            context: rns_wire::context::PacketContext::None,
        };
        let mut announce_raw = announce_header.pack();
        announce_raw.extend_from_slice(&announce_payload);

        // Inject the announce into the hub.
        hub.on_inbound(InboundPacket {
            raw: Bytes::from(announce_raw.clone()),
            interface_id: 2, // arrived from client-side interface
            rssi: None,
            snr: None,
            q: None,
        });

        // Hub should have learned path to client_dest_hash via interface 2.
        assert!(hub.path_table.has_path(&client_dest_hash));
        let hub_path = hub.path_table.get(&client_dest_hash).unwrap();
        assert_eq!(hub_path.interface_id, 2);
        assert_eq!(hub_path.next_hop, None, "direct announce → no next_hop");

        // Flush deferred announces (rebroadcast is now deferred via announce table)
        hub.flush_pending_announces();

        // Hub rebroadcasts on both normal interfaces: the source interface
        // may also have neighbors that could not hear the original sender.
        let rebroadcast = hub_rx1.try_recv().unwrap();
        assert_eq!(rebroadcast[1], 1); // hub's inbound-adjusted announce hops
        let source_rebroadcast = hub_rx2.try_recv().unwrap();
        assert_eq!(source_rebroadcast, rebroadcast);

        // Peer receives the rebroadcast.
        peer.on_inbound(InboundPacket {
            raw: rebroadcast,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        // Peer should know the path to client_dest_hash.
        assert!(peer.path_table.has_path(&client_dest_hash));
        assert_eq!(
            peer.path_table.get(&client_dest_hash).unwrap().next_hop,
            Some(hub_transport_id)
        );

        // Peer sends LXMF Data to the client. Production would encrypt and
        // wrap into a Data packet; the test uses an opaque ciphertext.
        let lxmf_ciphertext = b"fake_encrypted_lxmf_message_payload_with_some_data";

        let data_flags = rns_wire::flags::PacketFlags {
            header_type: rns_wire::flags::HeaderType::Header1,
            context_flag: false,
            transport_type: rns_wire::flags::TransportType::Broadcast,
            destination_type: rns_wire::flags::DestinationType::Single,
            packet_type: rns_wire::flags::PacketType::Data,
        };
        let data_header = rns_wire::header::PacketHeader {
            flags: data_flags,
            hops: 0,
            transport_id: None,
            destination_hash: client_dest_hash,
            context: rns_wire::context::PacketContext::None,
        };
        let mut data_raw = data_header.pack();
        data_raw.extend_from_slice(lxmf_ciphertext);

        // Peer sends outbound.
        peer.on_outbound(OutboundRequest {
            raw: Bytes::from(data_raw.clone()),
            destination_hash: client_dest_hash,
        });

        // Peer's interface sends Header2 addressed to the hub learned from
        // the transport announce.
        let peer_sent = peer_rx.try_recv().unwrap();
        let (peer_sent_header, _) = rns_wire::header::PacketHeader::unpack(&peer_sent).unwrap();
        assert_eq!(peer_sent_header.transport_id, Some(hub_transport_id));

        // Hub receives the Data from the peer.
        hub.on_inbound(InboundPacket {
            raw: peer_sent.clone(),
            interface_id: 1, // arrived from peer side
            rssi: None,
            snr: None,
            q: None,
        });

        // Hub is a transport node with a path to client_dest_hash via
        // interface 2, so process_data() forwards it.
        let hub_forwarded = hub_rx2.try_recv().unwrap();

        // Verify hub forwarded final hop as Header1 with inbound-adjusted hops.
        let (fwd_hdr, fwd_offset) = rns_wire::header::PacketHeader::unpack(&hub_forwarded).unwrap();
        assert_eq!(fwd_hdr.flags.packet_type, rns_wire::flags::PacketType::Data);
        assert_eq!(
            fwd_hdr.flags.header_type,
            rns_wire::flags::HeaderType::Header1
        );
        assert_eq!(fwd_hdr.destination_hash, client_dest_hash);
        assert_eq!(fwd_hdr.hops, 1);
        assert_eq!(&hub_forwarded[fwd_offset..], lxmf_ciphertext);

        // Client receives the forwarded Data.
        client.on_inbound(InboundPacket {
            raw: hub_forwarded,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        // Client's local destination should have received the packet.
        let delivered = client_dest_rx.try_recv().unwrap();
        match delivered {
            crate::link_messages::DestinationEvent::InboundPacket { raw, .. } => {
                let (d_hdr, d_offset) = rns_wire::header::PacketHeader::unpack(&raw).unwrap();
                assert_eq!(d_hdr.destination_hash, client_dest_hash);
                assert_eq!(
                    &raw[d_offset..],
                    lxmf_ciphertext,
                    "LXMF ciphertext should arrive intact"
                );
            }
            _ => panic!("expected InboundPacket event"),
        }
    }

    #[test]
    fn test_bidirectional_via_hub() {
        let (mut hub, _hub_tx) = TransportActor::new();
        hub.is_transport_enabled = true;
        let hub_transport_id = [0xAA; 16];
        hub.transport_identity_hash = Some(hub_transport_id);

        let (hub_iface1, mut hub_rx1) = make_test_interface("hub_to_tdeck");
        let (hub_iface2, mut hub_rx2) = make_test_interface("hub_to_rust");
        hub.interfaces.insert(1, hub_iface1);
        hub.interfaces.insert(2, hub_iface2);

        // Hub knows paths to both nodes
        let tdeck_dest = [0x11; 16];
        let rust_dest = [0x22; 16];

        // Path to T-Deck: via interface 1, direct final hop
        hub.path_table.insert(
            tdeck_dest,
            crate::path_table::PathEntry::new(None, 1, 1, InterfaceMode::Gateway),
        );
        // Path to Rust: via interface 2, direct final hop
        hub.path_table.insert(
            rust_dest,
            crate::path_table::PathEntry::new(None, 1, 2, InterfaceMode::Gateway),
        );

        // T-Deck → Hub → Rust
        let msg_a = make_header2_data_packet(hub_transport_id, rust_dest, 0, b"a");
        hub.on_inbound(InboundPacket {
            raw: msg_a,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        let fwd_a = hub_rx2
            .try_recv()
            .expect("should forward to Rust via iface 2");
        let (hdr_a, _) = rns_wire::header::PacketHeader::unpack(&fwd_a).unwrap();
        assert_eq!(hdr_a.destination_hash, rust_dest);

        // Rust → Hub → T-Deck
        let msg_b = make_header2_data_packet(hub_transport_id, tdeck_dest, 0, b"b");
        hub.on_inbound(InboundPacket {
            raw: msg_b,
            interface_id: 2,
            rssi: None,
            snr: None,
            q: None,
        });
        let fwd_b = hub_rx1
            .try_recv()
            .expect("should forward to T-Deck via iface 1");
        let (hdr_b, _) = rns_wire::header::PacketHeader::unpack(&fwd_b).unwrap();
        assert_eq!(hdr_b.destination_hash, tdeck_dest);
    }

    #[test]
    fn test_packet_hash_dedup_header1_then_header2() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_transport_enabled = true;
        let transport_id = [0xBB; 16];
        actor.transport_identity_hash = Some(transport_id);

        let (entry1, _rx1) = make_test_interface("iface1");
        let (entry2, mut rx2) = make_test_interface("iface2");
        actor.interfaces.insert(1, entry1);
        actor.interfaces.insert(2, entry2);

        let dest_hash = [0x99; 16];
        actor.path_table.insert(
            dest_hash,
            crate::path_table::PathEntry::new(Some([0xAA; 16]), 1, 2, InterfaceMode::Gateway),
        );

        // Inject Header2 Data addressed to this transport.
        let raw_h2 = make_header2_data_packet(transport_id, dest_hash, 0, b"dedupe");
        actor.on_inbound(InboundPacket {
            raw: raw_h2.clone(),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        // First packet should be forwarded
        assert!(rx2.try_recv().is_ok());

        // Now inject the exact same packet again — should be deduplicated.
        actor.on_inbound(InboundPacket {
            raw: raw_h2,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        assert!(rx2.try_recv().is_err(), "duplicate should be dropped");
    }

    /// Dedup hash is content-stable: Header1 and its Header2-wrapped twin
    /// collide so a wrapped relay cannot bypass dedup on the next hop.
    #[test]
    fn test_header1_header2_same_content_same_hash() {
        // This validates the hash dedup design: same dest+context+payload
        // produces the same hash regardless of Header1 vs Header2 wrapping
        let dest = [0xBB; 16];
        let transport_id = [0xCC; 16];
        let payload = b"test_payload_data";

        // Header1
        let raw_h1 = {
            let flags = rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Single,
                packet_type: rns_wire::flags::PacketType::Data,
            };
            let header = rns_wire::header::PacketHeader {
                flags,
                hops: 0,
                transport_id: None,
                destination_hash: dest,
                context: rns_wire::context::PacketContext::None,
            };
            let mut raw = header.pack();
            raw.extend_from_slice(payload);
            raw
        };

        // Header2 with same dest+context+payload
        let raw_h2 = {
            let flags = rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header2,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Transport,
                destination_type: rns_wire::flags::DestinationType::Single,
                packet_type: rns_wire::flags::PacketType::Data,
            };
            let header = rns_wire::header::PacketHeader {
                flags,
                hops: 3,
                transport_id: Some(transport_id),
                destination_hash: dest,
                context: rns_wire::context::PacketContext::None,
            };
            let mut raw = header.pack();
            raw.extend_from_slice(payload);
            raw
        };

        let hash_h1 = rns_wire::hash::packet_hash(&raw_h1, rns_wire::flags::HeaderType::Header1);
        let hash_h2 = rns_wire::hash::packet_hash(&raw_h2, rns_wire::flags::HeaderType::Header2);
        assert_eq!(
            hash_h1, hash_h2,
            "Header1 and Header2 with same content must produce same packet hash"
        );
    }

    #[test]
    fn test_shared_instance_wraps_at_1_hop() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_shared_instance = true;

        let (entry1, mut rx1) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry1);

        let dest_hash = [0xAA; 16];
        let next_hop = [0xBB; 16];

        // Path with 1 hop and next_hop: should wrap on shared instance
        let path_entry =
            crate::path_table::PathEntry::new(Some(next_hop), 1, 1, InterfaceMode::Gateway);
        actor.path_table.insert(dest_hash, path_entry);

        let raw = make_data_packet(dest_hash, 0);
        actor.on_outbound(OutboundRequest {
            raw,
            destination_hash: dest_hash,
        });

        let sent = rx1.try_recv().unwrap();
        let (sent_hdr, _) = rns_wire::header::PacketHeader::unpack(&sent).unwrap();
        assert_eq!(
            sent_hdr.flags.header_type,
            rns_wire::flags::HeaderType::Header2
        );
        assert_eq!(sent_hdr.transport_id, Some(next_hop));
    }

    #[test]
    fn test_non_shared_instance_sends_1_hop_path_unwrapped() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_shared_instance = false;

        let (entry1, mut rx1) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry1);

        let dest_hash = [0xAA; 16];
        let next_hop = [0xBB; 16];

        // Transport.py: a one-hop neighbour is sent the raw packet.
        let path_entry =
            crate::path_table::PathEntry::new(Some(next_hop), 1, 1, InterfaceMode::Gateway);
        actor.path_table.insert(dest_hash, path_entry);

        let raw = make_data_packet(dest_hash, 0);
        actor.on_outbound(OutboundRequest {
            raw,
            destination_hash: dest_hash,
        });

        let sent = rx1.try_recv().unwrap();
        let (sent_hdr, _) = rns_wire::header::PacketHeader::unpack(&sent).unwrap();
        assert_eq!(
            sent_hdr.flags.header_type,
            rns_wire::flags::HeaderType::Header1
        );
        assert_eq!(sent_hdr.transport_id, None);
    }

    #[test]
    fn test_path_expire_force_cull() {
        let mut table = PathTable::new();
        let hash = [0xCC; 16];
        table.insert(
            hash,
            crate::path_table::PathEntry::new(None, 1, 1, InterfaceMode::Gateway),
        );
        assert!(table.has_path(&hash));

        // expire() should set expires=0 and immediately cull
        table.expire(&hash);
        assert!(!table.has_path(&hash));
    }

    #[test]
    fn test_announce_queue_life_culling() {
        let (mut actor, _tx) = TransportActor::new();
        let (mut entry, _rx) = make_test_interface("iface1");
        // Add stale announce queue entries
        entry
            .announce_queue
            .push(std::sync::Arc::new(crate::messages::QueuedAnnounce {
                destination_hash: [0x01; 16],
                time: 0.0, // Very old
                hops: 1,
                raw: Bytes::from_static(&[0u8; 32]),
            }));
        entry
            .announce_queue
            .push(std::sync::Arc::new(crate::messages::QueuedAnnounce {
                destination_hash: [0x02; 16],
                time: now_f64(), // Fresh
                hops: 1,
                raw: Bytes::from_static(&[0u8; 32]),
            }));
        actor.interfaces.insert(1, entry);

        // Cull at current time
        actor.cull_announce_queues(now_f64());

        // Only the fresh entry should remain
        assert_eq!(actor.interfaces.get(&1).unwrap().announce_queue.len(), 1);
        assert_eq!(
            actor.interfaces.get(&1).unwrap().announce_queue[0].destination_hash,
            [0x02; 16]
        );
    }

    #[test]
    fn local_links_route_by_link_id_outside_the_transit_link_table() {
        let (mut actor, _tx) = TransportActor::new();
        let (interface, _wire) = make_test_interface("admitted interface");
        actor.interfaces.insert(1, interface);
        let (delivery, _rx) = mpsc::channel(4);
        actor.destination_channels.insert([0xBB; 16], delivery);

        for (link_id, initiator) in [([0xAA; 16], true), ([0xAB; 16], false)] {
            actor.handle_message(TransportMessage::RegisterLink {
                interface_owner: actor.interfaces.get(&(1)).map(|entry| entry.owner.id()),
                link_id,
                destination_hash: [0xBB; 16],
                interface_id: 1,
                next_hop: None,
                remaining_hops: 3,
                initiator,
            });
            actor.handle_message(TransportMessage::ActivateLink { link_id });
            assert!(actor.local_destinations.contains(&link_id));
            assert!(actor.destination_channels.contains_key(&link_id));
        }
        assert!(actor.link_table.is_empty());
    }

    #[test]
    fn test_deferred_cache_clean() {
        let (mut actor, _tx) = TransportActor::new();
        assert!(!actor.startup_complete);

        // Before any interface is registered, startup_time is 0
        assert_eq!(actor.startup_time, 0.0);

        // Register an interface to start the startup timer
        let (entry, _rx) = make_test_interface("iface1");
        actor.handle_message(TransportMessage::RegisterInterface { id: 1, entry });
        assert!(actor.startup_time > 0.0);
        assert!(!actor.startup_complete);
    }

    #[test]
    fn test_held_announce_storage() {
        let (mut actor, _tx) = TransportActor::new();
        let (mut entry, _rx) = make_test_interface("iface1");

        let dest_hash = [0xDD; 16];
        entry.ingress.hold_announce(crate::ingress::HeldAnnounce {
            raw: Bytes::from_static(&[0u8; 32]),
            hops: 2,
            destination_hash: dest_hash,
            receiving_interface_id: 1,
        });
        actor.interfaces.insert(1, entry);

        assert_eq!(actor.interfaces.get(&1).unwrap().ingress.held_count(), 1);
    }

    #[test]
    fn test_interface_stats_include_pr_and_burst_state() {
        let (mut actor, _tx) = TransportActor::new();
        let (mut entry, _rx) = make_test_interface("stats_iface");

        for _ in 0..50 {
            entry.ingress.received_announce();
            entry.ingress.received_path_request();
        }
        assert!(entry.ingress.should_ingress_limit());
        assert!(entry.ingress.should_ingress_limit_pr());
        for _ in 0..3 {
            entry.ingress.sent_announce();
            entry.ingress.sent_path_request();
        }
        actor.interfaces.insert(1, entry);

        match actor.handle_query(TransportQuery::GetInterfaceStats) {
            TransportQueryResponse::InterfaceStats(stats) => {
                assert_eq!(stats.len(), 1);
                let entry = &stats[0];
                assert!(entry.incoming_announce_frequency > 0.0);
                assert!(entry.outgoing_announce_frequency > 0.0);
                assert!(entry.incoming_pr_frequency > 0.0);
                assert!(entry.outgoing_pr_frequency > 0.0);
                assert!(entry.burst_active);
                assert!(entry.burst_activated > 0.0);
                assert!(entry.pr_burst_active);
                assert!(entry.pr_burst_activated > 0.0);
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[test]
    fn interface_stats_follow_bitrate_order() {
        let (mut actor, _tx) = TransportActor::new();
        for (id, name, bitrate) in [
            (1, "slow", 1_200),
            (2, "fast", 10_000_000),
            (3, "fast-b", 10_000_000),
        ] {
            let (mut entry, _rx) = make_test_interface(name);
            entry.bitrate = bitrate;
            actor.interfaces.insert(id, entry);
        }
        let TransportQueryResponse::InterfaceStats(stats) =
            actor.handle_query(TransportQuery::GetInterfaceStats)
        else {
            panic!("unexpected interface stats response");
        };
        let names: Vec<&str> = stats.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["fast", "fast-b", "slow"]);
    }

    #[test]
    fn interface_inspection_runs_once_per_stats_snapshot() {
        let (mut actor, _tx) = TransportActor::new();
        let (mut entry, _rx) = make_test_interface("inspected_iface");
        let calls = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let callback_calls = Arc::clone(&calls);
        entry.inspection = Some(InterfaceInspectionSource::new(move || {
            callback_calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            InterfaceInspectionSnapshot {
                active_clients: Some(7),
                blocked_ips: Some(2),
                last_connect_error: Some("refused"),
                connect_failures: 3,
                ..Default::default()
            }
        }));
        actor.interfaces.insert(1, entry);

        let TransportQueryResponse::InterfaceStats(stats) =
            actor.handle_query(TransportQuery::GetInterfaceStats)
        else {
            panic!("unexpected interface stats response");
        };
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(stats[0].clients, Some(7));
        assert_eq!(stats[0].blocked_ips, Some(2));
        assert_eq!(stats[0].last_connect_error.as_deref(), Some("refused"));
        assert_eq!(stats[0].connect_failures, 3);
    }

    #[test]
    fn panicking_interface_inspection_cannot_unwind_transport_actor() {
        let (mut actor, _tx) = TransportActor::new();
        let (mut entry, _rx) = make_test_interface("panicking_inspection");
        entry.inspection = Some(InterfaceInspectionSource::new(|| {
            panic!("driver inspection bug")
        }));
        actor.interfaces.insert(1, entry);

        let TransportQueryResponse::InterfaceStats(stats) =
            actor.handle_query(TransportQuery::GetInterfaceStats)
        else {
            panic!("unexpected interface stats response");
        };
        assert_eq!(stats[0].clients, None);
        assert_eq!(stats[0].blocked_ips, None);
    }

    /// Floods a fresh actor with a tight burst of *unique* announces on one
    /// interface, then asserts: (a) the per-interface ingress controller
    /// engaged burst mode, and (b) the controller is now holding at least
    /// one of the held announces. This is the integration sibling of the
    /// `IngressController` unit tests in `ingress.rs` — it pins the wiring
    /// in `inbound.rs` that calls `received_announce()` and `hold_announce()`.
    #[test]
    fn test_inbound_announce_flood_engages_ingress_hold() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.is_transport_enabled = true;

        let (entry_in, _rx_in) = make_test_interface("flooded_iface");
        let (entry_out, _rx_out) = make_test_interface("relay_iface");
        actor.interfaces.insert(1, entry_in);
        actor.interfaces.insert(2, entry_out);

        // Burst many distinct announces. Each unique destination ensures the
        // packet hashlist doesn't dedupe them — every one passes through the
        // ingress gate on its own merits.
        for _ in 0..50 {
            let (raw, _dest) = make_valid_announce("test.flood", 1);
            actor.on_inbound(crate::messages::InboundPacket {
                raw,
                interface_id: 1,
                rssi: None,
                snr: None,
                q: None,
            });
        }

        let entry = actor.interfaces.get(&1).expect("inbound interface present");
        assert!(
            entry.ingress.is_burst_active(),
            "flood of 50 announces in a tight loop must engage burst mode"
        );
        assert!(
            entry.ingress.held_count() > 0,
            "burst mode must result in at least one held announce (got {})",
            entry.ingress.held_count()
        );
    }

    /// Ingress-limit is bypassed for announces whose destination matches an
    /// outstanding path request — the announce *is* the answer, so holding it
    /// only delays resolution. This pins the bypass: with the interface in
    /// burst-active state, an announce for a pending `path_requests` entry
    /// must be processed (held_count unchanged), while one for an unknown
    /// destination must still be held.
    #[test]
    fn test_path_request_destination_bypasses_ingress_hold() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.is_transport_enabled = true;

        let (entry_in, _rx_in) = make_test_interface("path_req_iface");
        actor.interfaces.insert(1, entry_in);

        // Drive the controller into burst-active state.
        for _ in 0..50 {
            let (raw, _dest) = make_valid_announce("test.flood", 1);
            actor.on_inbound(crate::messages::InboundPacket {
                raw,
                interface_id: 1,
                rssi: None,
                snr: None,
                q: None,
            });
        }
        assert!(
            actor.interfaces.get(&1).unwrap().ingress.is_burst_active(),
            "precondition: burst must be active before testing bypass"
        );
        let held_before = actor.interfaces.get(&1).unwrap().ingress.held_count();

        // Build an announce for a fresh destination, register it as an active
        // path request, then send it. The bypass must let it through.
        let (raw_match, dest_match) = make_valid_announce("test.path_req.match", 1);
        actor.path_requests.insert(dest_match, now_f64());
        actor.on_inbound(crate::messages::InboundPacket {
            raw: raw_match,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        let held_after_bypass = actor.interfaces.get(&1).unwrap().ingress.held_count();
        assert_eq!(
            held_after_bypass, held_before,
            "an announce whose destination is in path_requests must NOT be held"
        );
        assert!(
            actor.recent_announces[&dest_match].last_used.is_some(),
            "an announce answering our path request marks the destination used"
        );

        // Discovery requests on behalf of another peer use the same bypass.
        let (raw_discovery, dest_discovery) = make_valid_announce("test.path_req.discovery", 1);
        assert!(actor.begin_or_join_recursive_discovery(dest_discovery, 1, now_f64()));
        actor.on_inbound(crate::messages::InboundPacket {
            raw: raw_discovery,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        let held_after_discovery = actor.interfaces.get(&1).unwrap().ingress.held_count();
        assert_eq!(
            held_after_discovery, held_after_bypass,
            "an announce whose destination is in discovery_path_requests must NOT be held"
        );

        // Control: an announce for an unknown destination must still be held.
        let (raw_other, _dest_other) = make_valid_announce("test.path_req.other", 1);
        actor.on_inbound(crate::messages::InboundPacket {
            raw: raw_other,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        let held_after_other = actor.interfaces.get(&1).unwrap().ingress.held_count();
        assert!(
            held_after_other > held_after_discovery,
            "control: a burst-time announce without a matching path request must still be held"
        );
    }

    #[test]
    fn test_invalid_announces_do_not_trip_ingress_hold() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_transport_enabled = true;

        let (entry_in, _rx_in) = make_test_interface("invalid_flood_iface");
        actor.interfaces.insert(1, entry_in);

        for _ in 0..50 {
            let (raw, _dest) = make_valid_announce("test.invalid.flood", 1);
            let mut raw = raw.to_vec();
            let last = raw.len() - 1;
            raw[last] ^= 0x01;
            actor.on_inbound(crate::messages::InboundPacket {
                raw: Bytes::from(raw),
                interface_id: 1,
                rssi: None,
                snr: None,
                q: None,
            });
        }

        let entry = actor.interfaces.get(&1).unwrap();
        assert!(
            !entry.ingress.is_burst_active(),
            "signature-invalid announces must be dropped before ingress accounting"
        );
        assert_eq!(entry.ingress.held_count(), 0);
        assert_eq!(actor.path_table.iter().count(), 0);
    }

    #[test]
    fn test_known_reannounce_bypasses_ingress_hold() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.is_transport_enabled = true;

        let (entry_in, _rx_in) = make_test_interface("known_reannounce_iface");
        actor.interfaces.insert(1, entry_in);

        let identity = rns_identity::identity::Identity::new();
        let old_blob = random_blob(0x91, 10);
        let (first_raw, dest_hash) =
            make_announce_for_with_random_blob(&identity, "test.known.ingress", 1, old_blob);
        actor.on_inbound(crate::messages::InboundPacket {
            raw: first_raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        assert!(actor.path_table.has_path(&dest_hash));

        for _ in 0..50 {
            let (raw, _dest) = make_valid_announce("test.known.flood", 1);
            actor.on_inbound(crate::messages::InboundPacket {
                raw,
                interface_id: 1,
                rssi: None,
                snr: None,
                q: None,
            });
        }
        let held_before = actor.interfaces.get(&1).unwrap().ingress.held_count();
        assert!(actor.interfaces.get(&1).unwrap().ingress.is_burst_active());

        let new_blob = random_blob(0x92, 11);
        let (reannounce_raw, _) =
            make_announce_for_with_random_blob(&identity, "test.known.ingress", 1, new_blob);
        actor.on_inbound(crate::messages::InboundPacket {
            raw: reannounce_raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        assert_eq!(
            actor.interfaces.get(&1).unwrap().ingress.held_count(),
            held_before,
            "known re-announces must not be held during ingress burst"
        );
        assert!(
            actor
                .path_table
                .get(&dest_hash)
                .unwrap()
                .has_random_blob(&new_blob),
            "known re-announce must refresh the active path"
        );
    }

    #[test]
    fn test_known_path_response_bypasses_ingress_hold_but_unknown_is_held() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.is_transport_enabled = true;

        let (entry_in, _rx_in) = make_test_interface("path_response_ingress_iface");
        actor.interfaces.insert(1, entry_in);

        let identity = rns_identity::identity::Identity::new();
        let (first_raw, known_dest) = make_announce_for(&identity, "test.known.path_response", 1);
        actor.on_inbound(crate::messages::InboundPacket {
            raw: first_raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        assert!(actor.path_table.has_path(&known_dest));

        for _ in 0..50 {
            let (raw, _dest) = make_valid_announce("test.path_response.flood", 1);
            actor.on_inbound(crate::messages::InboundPacket {
                raw,
                interface_id: 1,
                rssi: None,
                snr: None,
                q: None,
            });
        }
        assert!(actor.interfaces.get(&1).unwrap().ingress.is_burst_active());
        let held_before = actor.interfaces.get(&1).unwrap().ingress.held_count();

        let (known_response, _) = make_announce_for_context(
            &identity,
            "test.known.path_response",
            1,
            rns_wire::context::PacketContext::PathResponse,
        );
        actor.on_inbound(crate::messages::InboundPacket {
            raw: known_response,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        assert_eq!(
            actor.interfaces.get(&1).unwrap().ingress.held_count(),
            held_before,
            "known path responses must not be held during ingress burst"
        );

        let other_identity = rns_identity::identity::Identity::new();
        let (unknown_response, unknown_dest) = make_announce_for_context(
            &other_identity,
            "test.unknown.path_response",
            1,
            rns_wire::context::PacketContext::PathResponse,
        );
        actor.on_inbound(crate::messages::InboundPacket {
            raw: unknown_response,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        assert!(
            actor.interfaces.get(&1).unwrap().ingress.held_count() > held_before,
            "unsolicited unknown path responses remain subject to ingress hold"
        );
        assert!(
            !actor.path_table.has_path(&unknown_dest),
            "held unknown path response must not install a route immediately"
        );
    }

    /// Python `Transport._outbound` (Transport.py): a capped
    /// rebroadcast leaves at once on an empty queue and opens the
    /// `tx_time / announce_cap` window; the next one queues behind it and
    /// `process_announce_queues` releases it only once the window passes.
    #[test]
    fn test_broadcast_announce_sends_then_queues_behind_cap() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry, mut rx) = make_test_interface("spaced_iface");
        actor.interfaces.insert(1, entry);

        let (raw, dest) = make_valid_announce("test.cap", 1);
        let raw_len = raw.len();
        actor.local_destinations.insert(dest);
        let before = now_f64();
        actor.broadcast_announce_on_interfaces(&raw, None);
        assert!(rx.try_recv().is_ok(), "empty queue sends at once");
        let entry = actor.interfaces.get(&1).unwrap();
        let expected_delay = (raw_len as f64 * 8.0) / entry.bitrate as f64 / entry.announce_cap;
        assert!(entry.announce_allowed_at >= before + expected_delay);
        let allowed_at = entry.announce_allowed_at;

        let (raw2, dest2) = make_valid_announce("test.cap.b", 1);
        actor.local_destinations.insert(dest2);
        actor.broadcast_announce_on_interfaces(&raw2, None);
        assert!(rx.try_recv().is_err(), "inside the window it queues");
        assert_eq!(actor.interfaces[&1].announce_queue.len(), 1);

        actor.process_announce_queues(allowed_at - 0.001);
        assert!(
            rx.try_recv().is_err(),
            "drain before the window must not send"
        );
        actor.process_announce_queues(allowed_at);
        assert!(rx.try_recv().is_ok());
        assert!(actor.interfaces[&1].announce_queue.is_empty());
    }

    /// Python `Interface.process_announce_queue` (Interface.py): each send
    /// sets `announce_allowed_at = now + wait_time`, so a queued announce that
    /// leaves late still closes the interface for the full wait, and the
    /// actor is woken for the next one when that wait ends.
    #[test]
    fn queued_announce_waits_the_full_interval_from_each_send() {
        let (mut actor, _tx) = TransportActor::new();
        let (entry, mut rx) = make_test_interface("full_wait_iface");
        actor.interfaces.insert(1, entry);

        let mut lens = Vec::new();
        for (index, aspect) in ["test.wait.a", "test.wait.b", "test.wait.c"]
            .into_iter()
            .enumerate()
        {
            let (raw, dest) = make_valid_announce(aspect, 1);
            actor.local_destinations.insert(dest);
            actor.broadcast_announce_on_interfaces(&raw, None);
            assert_eq!(
                rx.try_recv().is_ok(),
                index == 0,
                "only the first leaves at once"
            );
            lens.push(raw.len());
        }
        let wait = |len: usize| {
            let entry = &actor.interfaces[&1];
            (len as f64 * 8.0) / entry.bitrate as f64 / entry.announce_cap
        };
        let (wait_b, wait_c) = (wait(lens[1]), wait(lens[2]));
        let opened = actor.interfaces[&1].announce_allowed_at;
        assert_eq!(
            actor.announce_drain_at,
            Some(opened),
            "queueing arms the wake for the end of the first wait"
        );

        // The second leaves a little late, as after a busy actor pass.
        let late = opened + 0.2;
        actor.process_announce_queues(late);
        assert!(rx.try_recv().is_ok());
        assert_eq!(actor.interfaces[&1].announce_allowed_at, late + wait_b);
        assert_eq!(actor.announce_drain_at, Some(late + wait_b));

        actor.process_announce_queues(late + wait_b - 0.001);
        assert!(
            rx.try_recv().is_err(),
            "no gap is shorter than the wait after the send before it"
        );
        actor.process_announce_queues(late + wait_b);
        assert!(rx.try_recv().is_ok());
        assert_eq!(
            actor.interfaces[&1].announce_allowed_at,
            late + wait_b + wait_c
        );
        assert!(actor.interfaces[&1].announce_queue.is_empty());
        assert_eq!(actor.announce_drain_at, None, "an empty queue arms no wake");
    }

    /// Python 1.3.8 Transport.py keeps one queued announce per
    /// destination and replaces it only when the wire emission time advances.
    #[test]
    fn rebroadcast_queue_coalesces_destination_to_freshest_announce() {
        let (mut actor, _tx) = TransportActor::new();
        let (mut entry, _rx) = make_test_interface("coalesced_iface");
        entry.announce_allowed_at = f64::MAX;
        actor.interfaces.insert(1, entry);

        let identity = rns_identity::identity::Identity::new();
        let (initial, dest) = make_announce_for_with_random_blob(
            &identity,
            "test.queue.coalesce",
            4,
            random_blob(1, 20),
        );
        actor.local_destinations.insert(dest);
        actor.broadcast_announce_on_interfaces(&initial, None);

        let (older, older_dest) = make_announce_for_with_random_blob(
            &identity,
            "test.queue.coalesce",
            2,
            random_blob(2, 19),
        );
        assert_eq!(older_dest, dest);
        actor.broadcast_announce_on_interfaces(&older, None);

        let queue = &actor.interfaces.get(&1).unwrap().announce_queue;
        assert_eq!(queue.len(), 1, "older re-announce must not grow the queue");
        assert_eq!(queue[0].raw, initial);
        assert_eq!(queue[0].hops, 4);

        let (newer, newer_dest) = make_announce_for_with_random_blob(
            &identity,
            "test.queue.coalesce",
            1,
            random_blob(3, 21),
        );
        assert_eq!(newer_dest, dest);
        actor.broadcast_announce_on_interfaces(&newer, None);

        let queue = &actor.interfaces.get(&1).unwrap().announce_queue;
        assert_eq!(queue.len(), 1, "newer re-announce must replace in place");
        assert_eq!(queue[0].raw, newer);
        assert_eq!(queue[0].hops, 1);
        assert_eq!(announce_emitted_from_raw(&queue[0].raw), Some(21));
    }

    #[test]
    fn test_blackhole_rpc_operations() {
        let (mut actor, _tx) = TransportActor::new();

        // Add a blackhole via RPC
        let resp = actor.handle_query(crate::messages::TransportQuery::BlackholeIdentity {
            hash: [0xAA; 16],
            ttl: None,
            reason: crate::blackhole::BlackholeReason::Manual,
            reason_label: None,
        });
        assert!(matches!(
            resp,
            crate::messages::TransportQueryResponse::OptBoolResult(Some(true))
        ));
        assert!(actor.blackhole_table.is_blackholed(&[0xAA; 16]));

        // Remove via RPC: True when something was removed.
        let resp = actor.handle_query(crate::messages::TransportQuery::UnblackholeIdentity {
            hash: [0xAA; 16],
        });
        assert!(matches!(
            resp,
            crate::messages::TransportQueryResponse::OptBoolResult(Some(true))
        ));
        assert!(!actor.blackhole_table.is_blackholed(&[0xAA; 16]));

        // Removing an absent hash answers None, as upstream does.
        let resp = actor.handle_query(crate::messages::TransportQuery::UnblackholeIdentity {
            hash: [0xAA; 16],
        });
        assert!(matches!(
            resp,
            crate::messages::TransportQueryResponse::OptBoolResult(None)
        ));

        // IsBlackholed query
        actor.blackhole_table.add_with_reason(
            [0xBB; 16],
            None,
            crate::blackhole::BlackholeReason::Malformed,
        );
        let resp =
            actor.handle_query(crate::messages::TransportQuery::IsBlackholed { hash: [0xBB; 16] });
        assert!(matches!(
            resp,
            crate::messages::TransportQueryResponse::BoolResult(true)
        ));
        let resp =
            actor.handle_query(crate::messages::TransportQuery::IsBlackholed { hash: [0xCC; 16] });
        assert!(matches!(
            resp,
            crate::messages::TransportQueryResponse::BoolResult(false)
        ));

        // ClearSystemBlackholes drops Malformed/RateLimit/ProtocolViolation but
        // leaves Manual entries intact.
        let manual_identity = rns_identity::identity::Identity::new();
        let manual_public_key = manual_identity.get_public_key();
        actor.recent_announces.insert(
            [0xD0; 16],
            RecentAnnounce {
                dest_hash: [0xD0; 16],
                hops: 1,
                app_data: None,
                timestamp: 1.0,
                public_key: Some(manual_public_key),
                ratchet: None,
                ratchet_received: None,
                packet_hash: None,
                is_path_response: false,
                retained: false,
                last_used: None,
                name_hash: [0; 10],
                stamp: None,
                stamp_value: 0.0,
                lr_cost: None,
                facts_known: true,
                emitted: None,
            },
        );
        actor.blackhole_table.add_with_reason(
            manual_identity.hash,
            None,
            crate::blackhole::BlackholeReason::Manual,
        );
        actor.blackhole_table.add_with_reason(
            [0xEE; 16],
            None,
            crate::blackhole::BlackholeReason::RateLimit,
        );
        let resp = actor.handle_query(crate::messages::TransportQuery::ClearSystemBlackholes);
        let cleared = match resp {
            crate::messages::TransportQueryResponse::IntResult(n) => n,
            other => panic!("expected IntResult, got {other:?}"),
        };
        assert_eq!(cleared, 2);
        assert!(actor.blackhole_table.is_blackholed(&manual_identity.hash));
        assert!(!actor.blackhole_table.is_blackholed(&[0xBB; 16]));
        assert!(!actor.blackhole_table.is_blackholed(&[0xEE; 16]));

        let payload =
            match actor.handle_query(crate::messages::TransportQuery::BuildBlackholeManifest {
                publisher: [0x99; 16],
            }) {
                crate::messages::TransportQueryResponse::Data(payload) => payload,
                other => panic!("expected Data manifest, got {other:?}"),
            };
        let decoded = crate::discovery::decode_manifest(&payload).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].0, manual_identity.hash);
        assert_eq!(decoded[0].1.source.as_bytes(), &[0x99; 16]);

        let (mut subscriber, _tx) = TransportActor::new();
        let applied =
            match subscriber.handle_query(crate::messages::TransportQuery::ApplyBlackholeManifest {
                publisher: [0x99; 16],
                payload,
            }) {
                crate::messages::TransportQueryResponse::IntResult(n) => n,
                other => panic!("expected IntResult, got {other:?}"),
            };
        assert_eq!(applied, 1);
        assert!(
            subscriber
                .blackhole_table
                .is_blackholed(&manual_identity.hash)
        );
    }

    // Python 1.3.8 Transport.py: transport disabled + default config
    // swaps the wire-facing identity to a per-boot ephemeral one, keeping the
    // persisted hash as the internal identity.
    #[test]
    fn ephemeral_transport_identity_swap_when_transport_disabled() {
        let (mut actor, _tx) = TransportActor::new();
        let persistent = [0x11; 16];

        actor.handle_message(TransportMessage::SetTransportIdentity {
            identity_hash: persistent,
        });

        assert_eq!(actor.internal_identity_hash, Some(persistent));
        let ephemeral = actor
            .transport_identity_hash
            .expect("wire identity must be set");
        assert_ne!(
            ephemeral, persistent,
            "wire identity must not expose the persisted hash"
        );

        // Per-boot stable: a repeated identity set keeps the same ephemeral.
        actor.handle_message(TransportMessage::SetTransportIdentity {
            identity_hash: persistent,
        });
        assert_eq!(actor.transport_identity_hash, Some(ephemeral));

        // Enabling transport restores the persistent identity (the runtime
        // sends SetTransportIdentity before SetTransportEnabled).
        actor.handle_message(TransportMessage::SetTransportEnabled { enabled: true });
        assert_eq!(actor.transport_identity_hash, Some(persistent));
    }

    #[test]
    fn static_transport_identity_flag_keeps_persistent_identity() {
        let (mut actor, _tx) = TransportActor::new();
        actor.static_transport_identity = true;
        let persistent = [0x22; 16];

        actor.handle_message(TransportMessage::SetTransportIdentity {
            identity_hash: persistent,
        });

        assert_eq!(actor.transport_identity_hash, Some(persistent));
        assert_eq!(actor.internal_identity_hash, Some(persistent));
        assert_eq!(actor.ephemeral_identity_hash, None);
    }

    #[test]
    fn preseeded_ephemeral_identity_hash_is_used() {
        // The runtime may generate the full ephemeral Identity itself (its
        // discovery/blackhole destinations need the keys) and pre-seed the
        // hash so both layers agree on the wire value.
        let (mut actor, _tx) = TransportActor::new();
        actor.ephemeral_identity_hash = Some([0xEE; 16]);

        actor.handle_message(TransportMessage::SetTransportIdentity {
            identity_hash: [0x33; 16],
        });

        assert_eq!(actor.transport_identity_hash, Some([0xEE; 16]));
        assert_eq!(actor.internal_identity_hash, Some([0x33; 16]));
    }

    #[test]
    fn transport_enabled_before_identity_keeps_persistent_identity() {
        let (mut actor, _tx) = TransportActor::new();
        actor.handle_message(TransportMessage::SetTransportEnabled { enabled: true });
        actor.handle_message(TransportMessage::SetTransportIdentity {
            identity_hash: [0x44; 16],
        });
        assert_eq!(actor.transport_identity_hash, Some([0x44; 16]));
        assert_eq!(actor.ephemeral_identity_hash, None);
    }

    // ---- local_hops_delta (Python 1.3.8 Transport.py.3.7
    // eacff56f instance-local exclusions) ----

    fn make_data_packet_with_dest_type(
        dest_hash: [u8; 16],
        destination_type: rns_wire::flags::DestinationType,
    ) -> Bytes {
        let flags = rns_wire::flags::PacketFlags {
            header_type: rns_wire::flags::HeaderType::Header1,
            context_flag: false,
            transport_type: rns_wire::flags::TransportType::Broadcast,
            destination_type,
            packet_type: rns_wire::flags::PacketType::Data,
        };
        let header = rns_wire::header::PacketHeader {
            flags,
            hops: 0,
            transport_id: None,
            destination_hash: dest_hash,
            context: rns_wire::context::PacketContext::None,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&[0xDD; 32]);
        Bytes::from(raw)
    }

    #[test]
    fn local_hops_delta_disabled_by_default_is_noop() {
        let (mut actor, _tx) = TransportActor::new();
        assert_eq!(actor.local_hops_delta, 0);
        let (entry, mut rx) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry);

        let raw = make_data_packet([0x21; 16], 0);
        actor.on_outbound(OutboundRequest {
            raw: raw.clone(),
            destination_hash: [0x21; 16],
        });
        let sent = rx.try_recv().unwrap();
        assert_eq!(&sent[..], &raw[..], "disabled delta must not touch bytes");
    }

    #[test]
    fn local_hops_delta_mangles_outbound_by_destination_type() {
        let (mut actor, _tx) = TransportActor::new();
        actor.local_hops_delta = 5;
        let (entry, mut rx) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry);

        // SINGLE data: hops byte rewritten to the delta, rest untouched.
        let raw =
            make_data_packet_with_dest_type([0x21; 16], rns_wire::flags::DestinationType::Single);
        actor.on_outbound(OutboundRequest {
            raw: raw.clone(),
            destination_hash: [0x21; 16],
        });
        let sent = rx.try_recv().unwrap();
        assert_eq!(sent[1], 5);
        assert_eq!(sent[0], raw[0]);
        assert_eq!(&sent[2..], &raw[2..]);
        while rx.try_recv().is_ok() {} // drain the automatic path request

        // PLAIN and GROUP destinations are excluded (Transport.py).
        for dest_type in [
            rns_wire::flags::DestinationType::Plain,
            rns_wire::flags::DestinationType::Group,
        ] {
            let raw = make_data_packet_with_dest_type([0x22; 16], dest_type);
            actor.on_outbound(OutboundRequest {
                raw: raw.clone(),
                destination_hash: [0x22; 16],
            });
            let sent = rx.try_recv().unwrap();
            assert_eq!(&sent[..], &raw[..], "{dest_type:?} must not be mangled");
        }
    }

    #[test]
    fn local_hops_delta_announce_transport_insert() {
        let (mut actor, _tx) = TransportActor::new();
        actor.local_hops_delta = 4;
        let transport_id = [0x77; 16];
        actor.transport_identity_hash = Some(transport_id);
        let (entry, mut rx) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry);

        let (raw, dest_hash) = make_valid_announce("delta.announce", 0);
        actor.local_destinations.insert(dest_hash);
        actor.on_outbound(OutboundRequest {
            raw: raw.clone(),
            destination_hash: dest_hash,
        });

        let sent = rx.try_recv().unwrap();
        let (header, offset) = rns_wire::header::PacketHeader::unpack(&sent).unwrap();
        assert_eq!(
            header.flags.header_type,
            rns_wire::flags::HeaderType::Header2
        );
        assert_eq!(
            header.flags.transport_type,
            rns_wire::flags::TransportType::Transport
        );
        assert_eq!(
            header.flags.packet_type,
            rns_wire::flags::PacketType::Announce
        );
        assert_eq!(header.transport_id, Some(transport_id));
        assert_eq!(header.destination_hash, dest_hash);
        assert_eq!(header.hops, 4);
        assert_eq!(
            sent.len(),
            raw.len() + 16,
            "HEADER_2 insert adds the 16-byte transport_id"
        );
        assert_eq!(
            &sent[offset..],
            &raw[rns_wire::constants::HEADER_MINSIZE..],
            "announce payload must be preserved"
        );
        // The hashable part skips hops/transport bits, so the packet hash is
        // stable across the mangle (Python Packet.get_hashable_part).
        assert_eq!(
            rns_wire::hash::packet_hash(&sent, rns_wire::flags::HeaderType::Header2),
            rns_wire::hash::packet_hash(&raw, rns_wire::flags::HeaderType::Header1),
        );
    }

    #[test]
    fn local_hops_delta_applies_on_known_path_sends() {
        let (mut actor, _tx) = TransportActor::new();
        actor.local_hops_delta = 3;
        let (entry, mut rx) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry);

        // Transport-wrapped send (Transport.py): hops byte = delta.
        let dest_a = [0x31; 16];
        actor.path_table.insert(
            dest_a,
            crate::path_table::PathEntry::new(Some([0xBB; 16]), 2, 1, InterfaceMode::Gateway),
        );
        actor.on_outbound(OutboundRequest {
            raw: make_data_packet(dest_a, 0),
            destination_hash: dest_a,
        });
        let sent = rx.try_recv().unwrap();
        let (header, _) = rns_wire::header::PacketHeader::unpack(&sent).unwrap();
        assert_eq!(
            header.flags.header_type,
            rns_wire::flags::HeaderType::Header2
        );
        assert_eq!(header.transport_id, Some([0xBB; 16]));
        assert_eq!(header.hops, 3, "wrapped send must carry the delta");

        // Direct send (Transport.py): mangle_hops.
        let dest_b = [0x32; 16];
        actor.path_table.insert(
            dest_b,
            crate::path_table::PathEntry::new(None, 1, 1, InterfaceMode::Gateway),
        );
        actor.on_outbound(OutboundRequest {
            raw: make_data_packet(dest_b, 0),
            destination_hash: dest_b,
        });
        let sent = rx.try_recv().unwrap();
        assert_eq!(sent[1], 3, "direct send must carry the delta");
    }

    #[test]
    fn local_hops_delta_skips_local_client_and_shared_peer_interfaces() {
        let (mut actor, _tx) = TransportActor::new();
        actor.local_hops_delta = 6;

        let (mut client, mut client_rx) = make_test_interface("local_client");
        client.role = InterfaceRole::LocalClient;
        let (mut peer, mut peer_rx) = make_test_interface("shared_peer");
        peer.role = InterfaceRole::SharedInstancePeer;
        let (normal, mut normal_rx) = make_test_interface("external");
        actor.interfaces.insert(1, client);
        actor.interfaces.insert(2, peer);
        actor.interfaces.insert(3, normal);

        actor.on_outbound(OutboundRequest {
            raw: make_data_packet([0x41; 16], 0),
            destination_hash: [0x41; 16],
        });

        assert_eq!(client_rx.try_recv().unwrap()[1], 0, "local client exempt");
        assert_eq!(peer_rx.try_recv().unwrap()[1], 0, "shared peer exempt");
        assert_eq!(normal_rx.try_recv().unwrap()[1], 6, "external mangled");
    }

    #[test]
    fn local_hops_delta_suppressed_when_connected_to_shared_instance() {
        let (mut actor, _tx) = TransportActor::new();
        actor.local_hops_delta = 6;
        actor.is_shared_instance = true;
        let (entry, mut rx) = make_test_interface("iface1");
        actor.interfaces.insert(1, entry);

        actor.on_outbound(OutboundRequest {
            raw: make_data_packet([0x42; 16], 0),
            destination_hash: [0x42; 16],
        });
        assert_eq!(
            rx.try_recv().unwrap()[1],
            0,
            "shared-instance clients never apply the delta themselves"
        );
    }

    #[test]
    fn local_hops_delta_link_table_substitution_and_instance_local_exemption() {
        // Shared-instance host forwarding link traffic for a local client
        // (Transport.py).
        let (mut actor, _tx) = TransportActor::new();
        actor.local_hops_delta = 6;

        let (mut client, _client_rx) = make_test_interface("local_client");
        client.role = InterfaceRole::LocalClient;
        let (external, mut external_rx) = make_test_interface("external");
        actor.interfaces.insert(1, client);
        actor.interfaces.insert(2, external);

        let link_id = [0x51; 16];
        actor.link_table.insert(
            link_id,
            crate::link_table::LinkEntry {
                interface_owner: actor.interfaces.get(&(2)).map(|entry| entry.owner.clone()),
                receiving_owner: actor.interfaces.get(&(1)).map(|entry| entry.owner.clone()),
                requested_mode: 1,
                accepted_mtu_ceiling: 500,
                traffic: 0,

                timestamp: now_f64(),
                next_hop: None,
                interface_id: 2,
                remaining_hops: 1,
                destination_hash: [0xC1; 16],
                validated: true,
                proof_timeout: now_f64() + 120.0,
                receiving_interface: 1,
                taken_hops: 0,
            },
        );
        actor.on_inbound(InboundPacket {
            raw: make_link_data_packet(link_id, 0),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        let forwarded = external_rx.try_recv().unwrap();
        assert_eq!(forwarded[1], 6, "local-client link traffic gets the delta");

        // Instance-local link (both sides local clients): exempt — this is
        // the 1.3.6 regression fixed in 1.3.7 (eacff56f).
        let (mut actor, _tx) = TransportActor::new();
        actor.local_hops_delta = 6;
        let (mut client_a, _rx_a) = make_test_interface("client_a");
        client_a.role = InterfaceRole::LocalClient;
        let (mut client_b, mut rx_b) = make_test_interface("client_b");
        client_b.role = InterfaceRole::LocalClient;
        actor.interfaces.insert(1, client_a);
        actor.interfaces.insert(2, client_b);

        let link_id = [0x52; 16];
        actor.link_table.insert(
            link_id,
            crate::link_table::LinkEntry {
                interface_owner: actor.interfaces.get(&(2)).map(|entry| entry.owner.clone()),
                receiving_owner: actor.interfaces.get(&(1)).map(|entry| entry.owner.clone()),
                requested_mode: 1,
                accepted_mtu_ceiling: 500,
                traffic: 0,

                timestamp: now_f64(),
                next_hop: None,
                interface_id: 2,
                remaining_hops: 0,
                destination_hash: [0xC2; 16],
                validated: true,
                proof_timeout: now_f64() + 120.0,
                receiving_interface: 1,
                taken_hops: 0,
            },
        );
        actor.on_inbound(InboundPacket {
            raw: make_link_data_packet(link_id, 0),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        let forwarded = rx_b.try_recv().unwrap();
        assert_eq!(
            forwarded[1], 0,
            "instance-local link traffic must keep its true hop count"
        );
    }

    #[test]
    fn local_hops_delta_lrproof_transit_exclusions() {
        // Destination is a local client, initiator is external: the proof
        // leaving the instance gets the delta (Transport.py).
        let (mut actor, _tx) = TransportActor::new();
        actor.local_hops_delta = 6;
        actor.is_transport_enabled = true;

        let (external, mut external_rx) = make_test_interface("to_initiator");
        let (mut client, _client_rx) = make_test_interface("local_client");
        client.role = InterfaceRole::LocalClient;
        actor.interfaces.insert(1, external);
        actor.interfaces.insert(2, client);

        let link_id = [0x61; 16];
        let destination_hash = [0xC3; 16];
        let destination_identity = rns_identity::identity::Identity::new();
        insert_announce_for(&mut actor, destination_hash, &destination_identity);
        actor.link_table.insert(
            link_id,
            crate::link_table::LinkEntry {
                interface_owner: actor.interfaces.get(&(2)).map(|entry| entry.owner.clone()),
                receiving_owner: actor.interfaces.get(&(1)).map(|entry| entry.owner.clone()),
                requested_mode: 1,
                accepted_mtu_ceiling: 500,
                traffic: 0,

                timestamp: now_f64(),
                next_hop: None,
                interface_id: 2,
                remaining_hops: 0,
                destination_hash,
                validated: false,
                proof_timeout: now_f64() + 120.0,
                receiving_interface: 1,
                taken_hops: 1,
            },
        );
        let proof = make_lrproof_packet(link_id, 0, &destination_identity, None);
        actor.on_inbound(InboundPacket {
            raw: proof,
            interface_id: 2,
            rssi: None,
            snr: None,
            q: None,
        });
        let routed = external_rx.try_recv().unwrap();
        assert_eq!(routed[1], 6, "proof leaving the instance gets the delta");

        // Instance-local link: proof between two local clients is exempt.
        let (mut actor, _tx) = TransportActor::new();
        actor.local_hops_delta = 6;
        let (mut client_a, mut rx_a) = make_test_interface("client_a");
        client_a.role = InterfaceRole::LocalClient;
        let (mut client_b, _rx_b) = make_test_interface("client_b");
        client_b.role = InterfaceRole::LocalClient;
        actor.interfaces.insert(1, client_a);
        actor.interfaces.insert(2, client_b);

        let link_id = [0x62; 16];
        let destination_hash = [0xC4; 16];
        let destination_identity = rns_identity::identity::Identity::new();
        insert_announce_for(&mut actor, destination_hash, &destination_identity);
        actor.link_table.insert(
            link_id,
            crate::link_table::LinkEntry {
                interface_owner: actor.interfaces.get(&(2)).map(|entry| entry.owner.clone()),
                receiving_owner: actor.interfaces.get(&(1)).map(|entry| entry.owner.clone()),
                requested_mode: 1,
                accepted_mtu_ceiling: 500,
                traffic: 0,

                timestamp: now_f64(),
                next_hop: None,
                interface_id: 2,
                remaining_hops: 0,
                destination_hash,
                validated: false,
                proof_timeout: now_f64() + 120.0,
                receiving_interface: 1,
                taken_hops: 0,
            },
        );
        let proof = make_lrproof_packet(link_id, 0, &destination_identity, None);
        actor.on_inbound(InboundPacket {
            raw: proof,
            interface_id: 2,
            rssi: None,
            snr: None,
            q: None,
        });
        let routed = rx_a.try_recv().unwrap();
        assert_eq!(
            routed[1], 0,
            "instance-local link proof must keep its true hop count"
        );
    }

    #[test]
    fn local_hops_delta_reverse_proof_exclusions() {
        // Proof originated by a local client heading to an external requester
        // gets the delta (Transport.py).
        let (mut actor, _tx) = TransportActor::new();
        actor.local_hops_delta = 6;
        actor.is_transport_enabled = true;

        let (external, mut external_rx) = make_test_interface("external");
        let (mut client, _client_rx) = make_test_interface("local_client");
        client.role = InterfaceRole::LocalClient;
        actor.interfaces.insert(1, external);
        actor.interfaces.insert(2, client);

        let proof_hash = [0x71; 16];
        actor.reverse_table.insert(proof_hash, 1, None);
        actor.on_inbound(InboundPacket {
            raw: make_proof_packet(proof_hash, 0),
            interface_id: 2,
            rssi: None,
            snr: None,
            q: None,
        });
        let routed = external_rx.try_recv().unwrap();
        assert_eq!(routed[1], 6, "local-client proof gets the delta");

        // Proof heading back to a local client is exempt (1.3.7 eacff56f).
        let (mut actor, _tx) = TransportActor::new();
        actor.local_hops_delta = 6;
        actor.is_transport_enabled = true;
        let (mut client_a, mut rx_a) = make_test_interface("client_a");
        client_a.role = InterfaceRole::LocalClient;
        let (mut client_b, _rx_b) = make_test_interface("client_b");
        client_b.role = InterfaceRole::LocalClient;
        actor.interfaces.insert(1, client_a);
        actor.interfaces.insert(2, client_b);

        let proof_hash = [0x72; 16];
        actor.reverse_table.insert(proof_hash, 1, None);
        actor.on_inbound(InboundPacket {
            raw: make_proof_packet(proof_hash, 0),
            interface_id: 2,
            rssi: None,
            snr: None,
            q: None,
        });
        let routed = rx_a.try_recv().unwrap();
        assert_eq!(
            routed[1], 0,
            "proof to a local client must keep its true hop count"
        );
    }

    #[test]
    fn local_hops_delta_strips_transport_header_on_local_client_delivery() {
        // Transport.py: with the delta active, HEADER_2 frames
        // delivered to a local shared client lose their transport headers.
        let (mut actor, _tx) = TransportActor::new();
        actor.local_hops_delta = 6;
        actor.is_transport_enabled = true;
        let transport_id = [0x88; 16];
        actor.transport_identity_hash = Some(transport_id);

        let (external, _external_rx) = make_test_interface("external");
        let (mut client, mut client_rx) = make_test_interface("local_client");
        client.role = InterfaceRole::LocalClient;
        actor.interfaces.insert(1, external);
        actor.interfaces.insert(2, client);

        let dest_hash = [0x81; 16];
        actor.path_table.insert(
            dest_hash,
            crate::path_table::PathEntry::new(None, 0, 2, InterfaceMode::Gateway),
        );

        let raw = make_header2_data_packet(transport_id, dest_hash, 1, b"to_local_client");
        actor.on_inbound(InboundPacket {
            raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        let delivered = client_rx.try_recv().unwrap();
        let (header, offset) = rns_wire::header::PacketHeader::unpack(&delivered).unwrap();
        assert_eq!(
            header.flags.header_type,
            rns_wire::flags::HeaderType::Header1,
            "transport headers must be stripped for local-client delivery"
        );
        assert_eq!(
            header.flags.transport_type,
            rns_wire::flags::TransportType::Broadcast
        );
        assert_eq!(header.transport_id, None);
        assert_eq!(header.hops, 2, "raw 1 -> inbound-adjusted 2");
        assert_eq!(&delivered[offset..], b"to_local_client");
    }

    // Shared snapshot consumed by the runtime link layer for the Python 1.3.8
    // Link.py blackholed-identity link teardown.
    #[test]
    fn blackhole_snapshot_tracks_rpc_mutations() {
        let (mut actor, _tx) = TransportActor::new();
        let snapshot = actor.blackholed_snapshot.clone();
        assert!(snapshot.read().unwrap().is_empty());

        actor.handle_query(crate::messages::TransportQuery::BlackholeIdentity {
            hash: [0xAB; 16],
            ttl: None,
            reason: crate::blackhole::BlackholeReason::Manual,
            reason_label: None,
        });
        assert!(snapshot.read().unwrap().contains(&[0xAB; 16]));

        actor.handle_query(crate::messages::TransportQuery::UnblackholeIdentity {
            hash: [0xAB; 16],
        });
        assert!(!snapshot.read().unwrap().contains(&[0xAB; 16]));

        // System entries surface too, and ClearSystemBlackholes removes them.
        actor.handle_query(crate::messages::TransportQuery::BlackholeIdentity {
            hash: [0xAC; 16],
            ttl: None,
            reason: crate::blackhole::BlackholeReason::RateLimit,
            reason_label: None,
        });
        assert!(snapshot.read().unwrap().contains(&[0xAC; 16]));
        actor.handle_query(crate::messages::TransportQuery::ClearSystemBlackholes);
        assert!(!snapshot.read().unwrap().contains(&[0xAC; 16]));
    }

    #[test]
    fn blackhole_snapshot_filters_expired_entries() {
        let (mut actor, _tx) = TransportActor::new();
        let now = crate::now_f64();
        actor.blackhole_table.insert_entry(
            [0xE1; 16],
            crate::blackhole::BlackholeEntry {
                created: now - 100.0,
                ttl: Some(50.0),
                reason: crate::blackhole::BlackholeReason::Manual,
                reason_label: None,
                source: None,
            },
        );
        actor.blackhole_table.insert_entry(
            [0xE2; 16],
            crate::blackhole::BlackholeEntry {
                created: now,
                ttl: Some(500.0),
                reason: crate::blackhole::BlackholeReason::Manual,
                reason_label: None,
                source: None,
            },
        );
        actor.publish_blackhole_snapshot();

        let snapshot = actor.blackholed_snapshot.read().unwrap();
        assert!(
            !snapshot.contains(&[0xE1; 16]),
            "expired TTL must not surface"
        );
        assert!(snapshot.contains(&[0xE2; 16]));
    }

    #[test]
    fn test_announce_cache_persistence_roundtrip() {
        use crate::persistence::*;

        let announces = vec![RecentAnnounce {
            dest_hash: [0xAA; 16],
            hops: 2,
            app_data: Some(vec![1, 2, 3]),
            timestamp: 1234567890.0,
            public_key: Some([0x42; 64]),
            ratchet: None,
            ratchet_received: None,
            packet_hash: Some([0x55; 32]),
            is_path_response: true,
            retained: false,
            last_used: Some(1234567999.0),
            name_hash: [0x77; 10],
            stamp: None,
            stamp_value: 0.0,
            lr_cost: None,
            facts_known: true,
            emitted: None,
        }];

        let dir = std::env::temp_dir().join("reticulum_rs_test_announce_cache");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("announce_cache.msgpack");

        save_announce_cache(&announces, &path).unwrap();
        let loaded = load_announce_cache(&path).unwrap();

        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].destination_hash, [0xAA; 16].to_vec());
        assert_eq!(loaded[0].hops, 2);
        assert_eq!(loaded[0].app_data, Some(vec![1, 2, 3]));
        assert_eq!(loaded[0].packet_hash, Some([0x55; 32].to_vec()));
        assert!(loaded[0].is_path_response);
        assert_eq!(loaded[0].last_used, Some(1234567999.0));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_void_tunnel_on_interface_disconnect() {
        let (mut actor, _tx) = TransportActor::new();

        // Create a tunnel on interface 1
        let tunnel_id = [0xFF; 32];
        let dest_hash = [0xAA; 16];

        let mut tunnel_paths = std::collections::HashMap::new();
        tunnel_paths.insert(
            dest_hash,
            crate::tunnel::TunnelPath {
                used: 0.0,
                timestamp: now_f64(),
                next_hop: None,
                hops: 2,
                expires: now_f64() + 600.0,
                random_blobs: vec![],
                packet_hash: None,
            },
        );

        actor.tunnel_table.insert(crate::tunnel::TunnelEntry {
            tunnel_id,
            interface_id: Some(1),
            tunnel_paths,
            expires: now_f64() + 600.0,
        });

        // Also add a path for this dest through the tunnel
        let path_entry = crate::path_table::PathEntry::new(None, 2, 1, InterfaceMode::Gateway);
        actor.path_table.insert(dest_hash, path_entry);
        assert!(actor.path_table.has_path(&dest_hash));

        actor.void_tunnel_interface(1);

        // Voiding only unbinds; deregistration drops the paths via 1.
        assert!(actor.path_table.has_path(&dest_hash));
        let tunnel = actor.tunnel_table.get(&tunnel_id).unwrap();
        assert_eq!(tunnel.interface_id, None);
        assert!(tunnel.tunnel_paths.contains_key(&dest_hash));
    }

    #[test]
    fn load_state_drops_expired_paths_and_stages_others() {
        let dir = std::env::temp_dir().join("rns_load_drop_expired");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Pre-populate with a fresh + an expired entry, both bound to the
        // same logical interface name.
        let now = crate::now_f64();
        let mut table = crate::path_table::PathTable::new();
        table.insert(
            [0xAA; 16],
            crate::path_table::PathEntry::new(None, 1, 7, InterfaceMode::Gateway),
        );
        // expired entry — manually construct so we can backdate `expires`.
        table.insert(
            [0xBB; 16],
            crate::path_table::PathEntry {
                used: 0.0,
                timestamp: now - 86400.0,
                next_hop: None,
                hops: 1,
                expires: now - 1.0,
                random_blobs: Default::default(),
                interface_id: 7,
                packet_hash: None,
            },
        );

        let mut names = std::collections::HashMap::new();
        names.insert(7u64, "tcp_backbone".to_string());
        let path = dir.join("path_table.msgpack");
        crate::persistence::save_path_table(&table, &names, &path).unwrap();

        let (mut actor, _tx) = TransportActor::new();
        actor.storage_dir = Some(dir.clone());
        actor.kd.attach_storage(&dir);
        actor.load_state();

        // Expired entry dropped, fresh entry staged for rebind.
        assert_eq!(actor.pending_path_entries.len(), 1);
        assert_eq!(
            actor.pending_path_entries[0].interface_name.as_deref(),
            Some("tcp_backbone")
        );
        // Live path table is still empty until RegisterInterface arrives.
        assert!(!actor.path_table.has_path(&[0xAA; 16]));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn initialize_storage_resolves_destination_table_from_cached_announces() {
        let dir = std::env::temp_dir().join("rns_load_python_destination_cache_index");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let now = crate::now_f64();
        let cached_dest = [0xCA; 16];
        let missing_dest = [0xDB; 16];
        let mut cached_entry =
            crate::path_table::PathEntry::new(None, 1, 7, InterfaceMode::Gateway);
        cached_entry.timestamp = now;
        cached_entry.expires = now + 3600.0;
        cached_entry.packet_hash = Some([0x11; 32]);
        let mut missing_entry =
            crate::path_table::PathEntry::new(None, 1, 7, InterfaceMode::Gateway);
        missing_entry.timestamp = now;
        missing_entry.expires = now + 3600.0;
        missing_entry.packet_hash = Some([0x22; 32]);

        let mut table = crate::path_table::PathTable::new();
        table.insert(cached_dest, cached_entry);
        table.insert(missing_dest, missing_entry);

        let mut names = std::collections::HashMap::new();
        names.insert(7u64, "Border_TCP".to_string());
        crate::persistence::save_python_destination_table(
            &table,
            &names,
            &dir.join("destination_table"),
        )
        .unwrap();

        // Disk cache file exists only for cached_dest's announce packet hash.
        crate::store::seed_cached_announce(&dir, &[0x11; 32], &[0xFE; 42], Some("Border_TCP"))
            .unwrap();

        let (mut actor, _tx) = TransportActor::new();
        actor.initialize_storage(dir.clone());

        assert_eq!(actor.pending_path_entries.len(), 1);
        assert_eq!(
            actor.pending_path_entries[0].destination_hash,
            cached_dest.to_vec()
        );
        assert!(actor.recent_announces.contains_key(&cached_dest));
        assert!(!actor.recent_announces.contains_key(&missing_dest));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn register_interface_rebinds_pending_paths_to_new_id() {
        let dir = std::env::temp_dir().join("rns_rebind_paths");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Save with interface_id=7 → name "tcp_backbone".
        let mut table = crate::path_table::PathTable::new();
        table.insert(
            [0xAA; 16],
            crate::path_table::PathEntry::new(None, 1, 7, InterfaceMode::Gateway),
        );
        let mut names = std::collections::HashMap::new();
        names.insert(7u64, "tcp_backbone".to_string());
        crate::persistence::save_path_table(&table, &names, &dir.join("path_table.msgpack"))
            .unwrap();

        // Fresh actor → load → register interface under a *different* id.
        let (mut actor, _tx) = TransportActor::new();
        actor.storage_dir = Some(dir.clone());
        actor.kd.attach_storage(&dir);
        actor.load_state();
        assert_eq!(actor.pending_path_entries.len(), 1);

        let (entry, _rx) = make_test_interface("tcp_backbone");
        actor.handle_message(TransportMessage::RegisterInterface { id: 42, entry });

        // Path is now in the live table, bound to the new id.
        assert!(actor.path_table.has_path(&[0xAA; 16]));
        let bound = actor.path_table.iter().next().unwrap().1;
        assert_eq!(bound.interface_id, 42);
        // Pending list drained.
        assert!(actor.pending_path_entries.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A table names its interface by the hash of upstream's `str(interface)`
    /// (Transport.py `find_interface_from_hash`); one an earlier version of
    /// this crate wrote hashes the registered name. Both bind, by the hash
    /// alone or by the name kept with the cached announce, and what is saved
    /// afterwards carries upstream's hash.
    #[cfg(feature = "sqlite-store")]
    #[test]
    fn a_restored_path_binds_by_upstreams_interface_string_or_the_registered_name() {
        const UPSTREAM: &str = "TCPInterface[uplink/127.0.0.1:4242]";
        for (saved_as, cached_reference) in [
            (UPSTREAM, Some(UPSTREAM)),
            (UPSTREAM, None),
            ("uplink", Some("uplink")),
            ("uplink", None),
        ] {
            let dir = unique_temp_dir("rebind-upstream-name");
            let now = now_f64();
            let mut path = crate::path_table::PathEntry::new(None, 1, 7, InterfaceMode::Gateway);
            path.timestamp = now;
            path.expires = now + 3600.0;
            path.packet_hash = Some([0x11; 32]);
            let mut table = crate::path_table::PathTable::new();
            table.insert([0xCA; 16], path);
            let names = std::collections::HashMap::from([(7u64, saved_as.to_string())]);
            let table_path = dir.join("destination_table");
            crate::persistence::save_python_destination_table(&table, &names, &table_path).unwrap();
            crate::store::seed_cached_announce(&dir, &[0x11; 32], &[0xFE; 42], cached_reference)
                .unwrap();

            let (mut actor, _tx) = TransportActor::new();
            actor.initialize_storage(dir.clone());
            assert_eq!(actor.pending_path_entries.len(), 1);
            let (mut entry, _rx) = make_test_interface("uplink");
            entry.inspection = Some(crate::messages::InterfaceInspectionSource::identified(
                crate::messages::InterfaceIdentity::new(UPSTREAM, "uplink", "TCPClientInterface"),
            ));
            actor.handle_message(TransportMessage::RegisterInterface { id: 42, entry });
            assert!(
                actor.path_table.has_path(&[0xCA; 16]),
                "saved as {saved_as}, cached with {cached_reference:?}"
            );

            actor.save_state();
            let saved = crate::persistence::load_python_destination_table(&table_path).unwrap();
            assert_eq!(
                saved[0].interface_hash,
                crate::persistence::interface_hash_from_name(UPSTREAM)
            );
            actor.on_shutdown();
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn shared_connection_restored_discards_local_routing_state() {
        let (mut actor, _tx) = TransportActor::new();
        let (interface, _wire) = make_test_interface("shared owner");
        actor.interfaces.insert(42, interface);

        actor.path_table.insert(
            [0xAA; 16],
            crate::path_table::PathEntry::new(None, 1, 7, InterfaceMode::Gateway),
        );
        actor
            .pending_path_entries
            .push(crate::persistence::PersistedPathEntry {
                used: None,
                destination_hash: vec![0xBB; 16],
                timestamp: 1.0,
                next_hop: None,
                hops: 1,
                expires: 9999999999.0,
                random_blobs: Vec::new(),
                interface_id: 0,
                interface_name: Some("SharedInstanceClient".to_string()),
                interface_hash: None,
                packet_hash: None,
            });
        actor.path_requests.insert([0xCC; 16], 1.0);
        actor
            .path_states
            .insert([0xDD; 16], crate::constants::PathState::Unresponsive);
        actor.recent_announces.insert(
            [0xEE; 16],
            RecentAnnounce {
                dest_hash: [0xEE; 16],
                hops: 1,
                app_data: None,
                timestamp: 1.0,
                public_key: Some([0x11; 64]),
                ratchet: None,
                ratchet_received: None,
                packet_hash: None,
                is_path_response: false,
                retained: false,
                last_used: None,
                name_hash: [0; 10],
                stamp: None,
                stamp_value: 0.0,
                lr_cost: None,
                facts_known: true,
                emitted: None,
            },
        );

        actor.handle_message(owned_event(
            &actor,
            42,
            TransportMessage::SharedConnectionRestored { interface_id: 42 },
        ));

        assert!(actor.is_shared_instance);
        assert!(actor.shared_instance_client_mode);
        assert!(!actor.path_table.has_path(&[0xAA; 16]));
        assert!(actor.pending_path_entries.is_empty());
        assert!(actor.path_requests.is_empty());
        assert!(actor.path_states.is_empty());
        assert!(
            actor.recent_announces.contains_key(&[0xEE; 16]),
            "known destination metadata is retained separately from routing state"
        );
    }

    #[test]
    fn legacy_v2_path_snapshot_is_dropped_on_load() {
        // v2 had no `interface_name`; entries can't be rebound, so they
        // must not leak into pending or the live table.
        use serde::Serialize;
        #[derive(Serialize)]
        struct V2Entry {
            destination_hash: Vec<u8>,
            timestamp: f64,
            next_hop: Option<Vec<u8>>,
            hops: u8,
            expires: f64,
            random_blobs: Vec<Vec<u8>>,
            interface_id: u64,
        }
        #[derive(Serialize)]
        struct V2Table {
            entries: Vec<V2Entry>,
            version: u32,
        }

        let dir = std::env::temp_dir().join("rns_legacy_v2_drop");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let v2 = V2Table {
            entries: vec![V2Entry {
                destination_hash: vec![0xAA; 16],
                timestamp: 1.0,
                next_hop: None,
                hops: 1,
                expires: 9999999999.0,
                random_blobs: vec![],
                interface_id: 1,
            }],
            version: 2,
        };
        let bytes = rmp_serde::to_vec(&v2).unwrap();
        std::fs::write(dir.join("path_table.msgpack"), &bytes).unwrap();

        let (mut actor, _tx) = TransportActor::new();
        actor.storage_dir = Some(dir.clone());
        actor.kd.attach_storage(&dir);
        actor.load_state();
        assert!(actor.pending_path_entries.is_empty());
        assert_eq!(actor.path_table.iter().count(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_then_load_round_trips_interface_name() {
        // Same actor lifecycle, on every platform: save with iface name
        // populated, load, register interface under a fresh id, assert the
        // entry rebinds.
        let dir = std::env::temp_dir().join("rns_round_trip_iface_name");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // First lifecycle: register iface, insert path, shutdown saves.
        {
            let (mut actor, _tx) = TransportActor::new();
            actor.storage_dir = Some(dir.clone());
            actor.kd.attach_storage(&dir);
            let (entry, _rx) = make_test_interface("ble_peer");
            actor.handle_message(TransportMessage::RegisterInterface { id: 1, entry });
            actor.path_table.insert(
                [0xCC; 16],
                crate::path_table::PathEntry::new(None, 2, 1, InterfaceMode::Gateway),
            );
            actor.on_shutdown();
        }

        // Second lifecycle: load, register iface under a different id, expect rebind.
        let (mut actor2, _tx2) = TransportActor::new();
        actor2.storage_dir = Some(dir.clone());
        actor2.load_state();
        assert_eq!(actor2.pending_path_entries.len(), 1);

        let (entry, _rx) = make_test_interface("ble_peer");
        actor2.handle_message(TransportMessage::RegisterInterface { id: 99, entry });
        assert!(actor2.path_table.has_path(&[0xCC; 16]));
        assert_eq!(actor2.path_table.iter().next().unwrap().1.interface_id, 99);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn periodic_save_writes_path_table_when_dirty() {
        let dir = std::env::temp_dir().join("rns_periodic_save_dirty");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (mut actor, _tx) = TransportActor::new();
        actor.storage_dir = Some(dir.clone());
        actor.kd.attach_storage(&dir);
        let (entry, _rx) = make_test_interface("tcp_backbone");
        actor.handle_message(TransportMessage::RegisterInterface { id: 1, entry });
        actor.path_table.insert(
            [0xAA; 16],
            crate::path_table::PathEntry::new(None, 1, 1, InterfaceMode::Gateway),
        );
        // Bypass the actor message path → manually flag dirty (production
        // mutation sites do this themselves).
        actor.state_dirty = true;

        // Backdate so the save trigger fires; push last_tables_cull forward
        // so the cull paths (which also flag dirty as a defensive
        // false-positive) don't run this tick and re-dirty the flag.
        let n = now_f64();
        actor.last_state_save = n - STATE_SAVE_INTERVAL_SECS - 1.0;
        actor.last_tables_cull = n;
        actor.last_blackhole_check = n;

        let path = dir.join("path_table.msgpack");
        assert!(!path.exists(), "no save yet — file shouldn't exist");

        actor.on_tick();

        assert!(path.exists(), "dirty + interval elapsed must save");
        assert!(!actor.state_dirty, "save should clear dirty flag");
        let entries = crate::persistence::load_path_table(&path).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].destination_hash, [0xAA; 16].to_vec());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn periodic_save_skipped_when_clean() {
        // Dirty gate: an idle device with no mutations since last save
        // shouldn't spin disk on every flush interval.
        let dir = std::env::temp_dir().join("rns_periodic_save_clean");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (mut actor, _tx) = TransportActor::new();
        actor.storage_dir = Some(dir.clone());
        actor.kd.attach_storage(&dir);
        let (entry, _rx) = make_test_interface("tcp_backbone");
        actor.handle_message(TransportMessage::RegisterInterface { id: 1, entry });

        // Backdate to make the interval check pass — but state_dirty stays
        // false, so no save should happen.
        actor.last_state_save = now_f64() - STATE_SAVE_INTERVAL_SECS - 1.0;
        actor.state_dirty = false;
        let path = dir.join("path_table.msgpack");

        actor.on_tick();

        assert!(!path.exists(), "clean state must not trigger periodic save");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn announce_marks_state_dirty() {
        // Sanity check that the hot path — receiving an announce that
        // inserts a path_table entry — actually flips the dirty flag.
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.is_transport_enabled = true;
        let (entry, _rx) = make_test_interface("test_iface");
        actor.interfaces.insert(1, entry);
        assert!(!actor.state_dirty);

        let (raw, _dest) = make_valid_announce("test.dirty", 1);
        actor.on_inbound(crate::messages::InboundPacket {
            raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        assert!(actor.state_dirty, "inbound announce should set state_dirty");
    }

    #[test]
    fn foreground_to_background_triggers_save() {
        // The run loop owns its interval; exercise the save path directly.
        let dir = std::env::temp_dir().join("rns_fg_to_bg_save");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (mut actor, _tx) = TransportActor::new();
        actor.storage_dir = Some(dir.clone());
        actor.kd.attach_storage(&dir);
        let (entry, _rx) = make_test_interface("tcp_backbone");
        actor.handle_message(TransportMessage::RegisterInterface { id: 1, entry });
        actor.path_table.insert(
            [0xBB; 16],
            crate::path_table::PathEntry::new(None, 1, 1, InterfaceMode::Gateway),
        );

        let path = dir.join("path_table.msgpack");
        assert!(!path.exists());

        // Same call site the falling edge in `run` makes.
        actor.save_state();

        assert!(path.exists(), "falling-edge save must write path_table");
        assert!(
            actor.last_state_save > 0.0,
            "save should bump last_state_save"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shared_instance_save_state_skips_transport_snapshots() {
        let dir = std::env::temp_dir().join("rns_shared_client_skip_save");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (mut actor, _tx) = TransportActor::new();
        actor.storage_dir = Some(dir.clone());
        actor.kd.attach_storage(&dir);
        actor.is_shared_instance = true;
        actor.shared_instance_client_mode = true;
        actor.state_dirty = true;
        actor.path_table.insert(
            [0xAA; 16],
            crate::path_table::PathEntry::new(None, 1, 1, InterfaceMode::Gateway),
        );
        actor.recent_announces.insert(
            [0xBB; 16],
            RecentAnnounce {
                dest_hash: [0xBB; 16],
                hops: 1,
                app_data: None,
                timestamp: 1.0,
                public_key: Some([0x22; 64]),
                ratchet: None,
                ratchet_received: None,
                packet_hash: None,
                is_path_response: false,
                retained: false,
                last_used: None,
                name_hash: [0; 10],
                stamp: None,
                stamp_value: 0.0,
                lr_cost: None,
                facts_known: true,
                emitted: None,
            },
        );

        actor.save_state();

        assert!(!dir.join("path_table.msgpack").exists());
        assert!(!dir.join("destination_table").exists());
        assert!(!dir.join("announce_cache.msgpack").exists());
        assert!(!dir.join("packet_hashlist.raw").exists());
        assert!(!actor.state_dirty);
        assert!(actor.last_state_save > 0.0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hashlist_restore_waits_for_authoritative_transport_role() {
        let dir = unique_temp_dir("hashlist-lazy-authority");
        let raw_path = dir.join("packet_hashlist.raw");
        std::fs::write(&raw_path, [0xAA; 32]).unwrap();

        let (mut actor, _tx) = TransportActor::new();
        actor.initialize_storage(dir.clone());
        assert!(actor.packet_hashlist.is_empty());
        assert!(!actor.hashlist_load_attempted);

        actor.handle_message(TransportMessage::SetTransportEnabled { enabled: true });
        assert!(actor.hashlist_load_attempted);
        assert!(actor.packet_hashlist.contains(&[0xAA; 32]));

        // Restore is process-local and one-shot. A later file replacement
        // cannot silently replace live deduplication state.
        std::fs::write(&raw_path, [0xBB; 32]).unwrap();
        actor.handle_message(TransportMessage::SetTransportEnabled { enabled: true });
        assert!(actor.packet_hashlist.contains(&[0xAA; 32]));
        assert!(!actor.packet_hashlist.contains(&[0xBB; 32]));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shared_instance_client_neither_loads_nor_saves_hashlist() {
        let load_dir = unique_temp_dir("hashlist-shared-client-load");
        std::fs::write(load_dir.join("packet_hashlist.raw"), [0xAA; 32]).unwrap();

        let (mut client, _tx) = TransportActor::new();
        client.is_transport_enabled = true;
        client.shared_instance_client_mode = true;
        client.initialize_storage(load_dir.clone());
        assert!(client.packet_hashlist.is_empty());
        assert!(!client.hashlist_load_attempted);

        let save_dir = unique_temp_dir("hashlist-shared-client-save");
        client.storage_dir = Some(save_dir.clone());
        client.packet_hashlist.insert([0xBB; 32]);
        client.save_state();
        assert!(!save_dir.join("packet_hashlist.raw").exists());

        let _ = std::fs::remove_dir_all(&load_dir);
        let _ = std::fs::remove_dir_all(&save_dir);
    }

    #[test]
    fn non_transport_node_does_not_persist_hashlist() {
        let dir = unique_temp_dir("hashlist-disabled-save");
        let (mut actor, _tx) = TransportActor::new();
        actor.storage_dir = Some(dir.clone());
        actor.kd.attach_storage(&dir);
        actor.packet_hashlist.insert([0xAA; 32]);

        actor.save_state();

        assert!(!dir.join("packet_hashlist.raw").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn authoritative_shutdown_flushes_hashlist_synchronously() {
        let dir = unique_temp_dir("hashlist-shutdown");
        let (mut actor, _tx) = TransportActor::new();
        actor.storage_dir = Some(dir.clone());
        actor.kd.attach_storage(&dir);
        actor.is_transport_enabled = true;
        actor.packet_hashlist.insert([0xAA; 32]);

        actor.on_shutdown();

        let loaded =
            crate::persistence::load_hashlist_raw(&dir.join("packet_hashlist.raw")).unwrap();
        assert_eq!(loaded.hashes, vec![[0xAA; 32]]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn persistence_trigger_flushes_the_authoritative_hashlist() {
        let dir = unique_temp_dir("hashlist-persistence-trigger");
        let path = dir.join("packet_hashlist.raw");
        let (mut actor, tx) = TransportActor::new();
        actor.storage_dir = Some(dir.clone());
        actor.kd.attach_storage(&dir);
        actor.is_transport_enabled = true;
        actor.packet_hashlist.insert([0xAA; 32]);
        let trigger = actor.persistence_trigger();
        let actor_task = tokio::spawn(actor.run());

        assert!(trigger.request().await);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if path.exists()
                    && crate::persistence::load_hashlist_raw(&path)
                        .is_ok_and(|loaded| loaded.hashes == vec![[0xAA; 32]])
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("scheduled persistence did not complete");

        tx.send(TransportMessage::Shutdown).await.unwrap();
        actor_task.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn synchronous_flush_cannot_be_overwritten_by_older_async_snapshot() {
        let dir = unique_temp_dir("hashlist-sync-ordering");
        let path = dir.join("packet_hashlist.raw");
        let (mut actor, _tx) = TransportActor::new();
        actor.storage_dir = Some(dir.clone());
        actor.kd.attach_storage(&dir);
        actor.is_transport_enabled = true;
        actor.packet_hashlist.insert([0xBB; 32]);

        actor
            .hashlist_save_in_flight
            .store(true, std::sync::atomic::Ordering::Release);
        let in_flight = actor.hashlist_save_in_flight.clone();
        let old_path = path.clone();
        let old_writer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(250));
            crate::persistence::save_raw_hashes(&[[0xAA; 32]], &old_path).unwrap();
            in_flight.store(false, std::sync::atomic::Ordering::Release);
        });

        actor.save_state();
        old_writer.join().unwrap();

        let loaded = crate::persistence::load_hashlist_raw(&path).unwrap();
        assert_eq!(loaded.hashes, vec![[0xBB; 32]]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hashlist_wait_timeout_refuses_a_concurrent_sync_writer() {
        let (actor, _tx) = TransportActor::new();
        actor
            .hashlist_save_in_flight
            .store(true, std::sync::atomic::Ordering::Release);

        assert!(!actor.wait_for_hashlist_save_until(std::time::Instant::now()));

        actor
            .hashlist_save_in_flight
            .store(false, std::sync::atomic::Ordering::Release);
    }

    #[test]
    fn legacy_hashlist_migrates_atomically_without_removing_source() {
        let dir = unique_temp_dir("hashlist-legacy-migration");
        let legacy_path = dir.join("packet_hashlist");
        let legacy = vec![vec![0xAA; 32], vec![0xAA; 32], vec![0xBB; 32]];
        std::fs::write(&legacy_path, rmp_serde::to_vec(&legacy).unwrap()).unwrap();

        let (mut actor, _tx) = TransportActor::new();
        actor.is_transport_enabled = true;
        actor.initialize_storage(dir.clone());

        assert!(actor.packet_hashlist.contains(&[0xAA; 32]));
        assert!(actor.packet_hashlist.contains(&[0xBB; 32]));
        assert!(legacy_path.exists(), "migration must retain legacy source");
        let loaded =
            crate::persistence::load_hashlist_raw(&dir.join("packet_hashlist.raw")).unwrap();
        assert_eq!(loaded.hashes.len(), 2);
        assert!(loaded.hashes.contains(&[0xAA; 32]));
        assert!(loaded.hashes.contains(&[0xBB; 32]));
        assert!(
            std::fs::read_dir(&dir)
                .unwrap()
                .flatten()
                .all(|entry| !entry.file_name().to_string_lossy().contains(".tmp-")),
            "atomic migration must not leave a temporary file"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn existing_partial_raw_hashlist_never_falls_back_to_legacy() {
        let dir = unique_temp_dir("hashlist-raw-precedence");
        std::fs::write(dir.join("packet_hashlist.raw"), [0x11; 7]).unwrap();
        let legacy = vec![vec![0xAA; 32]];
        std::fs::write(
            dir.join("packet_hashlist"),
            rmp_serde::to_vec(&legacy).unwrap(),
        )
        .unwrap();

        let (mut actor, _tx) = TransportActor::new();
        actor.is_transport_enabled = true;
        actor.initialize_storage(dir.clone());

        assert!(actor.hashlist_load_attempted);
        assert!(actor.packet_hashlist.is_empty());
        assert!(
            !actor.packet_hashlist.contains(&[0xAA; 32]),
            "an existing canonical file must suppress legacy fallback"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_primary_legacy_hashlist_falls_back_to_rust_sidecar() {
        let dir = unique_temp_dir("hashlist-legacy-precedence");
        std::fs::write(dir.join("packet_hashlist"), b"not-msgpack").unwrap();
        let sidecar = crate::persistence::PersistedHashlist {
            hashes: vec![vec![0xCC; 32]],
            version: 1,
        };
        std::fs::write(
            dir.join("hashlist.msgpack"),
            rmp_serde::to_vec(&sidecar).unwrap(),
        )
        .unwrap();

        let (mut actor, _tx) = TransportActor::new();
        actor.is_transport_enabled = true;
        actor.initialize_storage(dir.clone());

        assert!(actor.packet_hashlist.contains(&[0xCC; 32]));
        assert!(dir.join("packet_hashlist.raw").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn outbound_announce_respects_access_point_mode() {
        let (mut actor, _tx) = TransportActor::new();
        let (mut ap, mut ap_rx) = make_test_interface("ap");
        ap.mode = InterfaceMode::AccessPoint;
        actor.interfaces.insert(1, ap);
        let (gw, mut gw_rx) = make_test_interface("gateway");
        actor.interfaces.insert(2, gw);

        let (raw, dest) = make_valid_announce("test.outbound.ap", 0);
        // Own announces are always for registered (instance-local) destinations.
        actor.local_destinations.insert(dest);
        actor.handle_message(TransportMessage::Outbound(OutboundRequest {
            raw,
            destination_hash: dest,
        }));

        assert!(
            ap_rx.try_recv().is_err(),
            "AP-mode interfaces must not receive general announce broadcasts"
        );
        assert!(
            gw_rx.try_recv().is_ok(),
            "gateway-mode interface should carry the announce"
        );
    }

    #[test]
    fn announce_mode_rules_match_roaming_and_boundary_policy() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_transport_enabled = true;

        let (mut via_roaming, _rx1) = make_test_interface("via_roaming");
        via_roaming.mode = InterfaceMode::Roaming;
        actor.interfaces.insert(1, via_roaming);
        let (mut gateway, mut rx2) = make_test_interface("gateway");
        gateway.mode = InterfaceMode::Gateway;
        actor.interfaces.insert(2, gateway);
        let (mut roaming, mut rx3) = make_test_interface("roaming");
        roaming.mode = InterfaceMode::Roaming;
        actor.interfaces.insert(3, roaming);
        let (mut boundary, mut rx4) = make_test_interface("boundary");
        boundary.mode = InterfaceMode::Boundary;
        actor.interfaces.insert(4, boundary);

        let (raw, dest) = make_valid_announce("test.mode.roaming", 1);
        actor.path_table.insert(
            dest,
            crate::path_table::PathEntry::new(None, 1, 1, InterfaceMode::Roaming),
        );
        let mut sent = [0usize; 5];

        actor.broadcast_announce_on_interfaces(&raw, None);

        assert_eq!(
            carried(&actor, 2, &mut rx2, &mut sent[2]),
            1,
            "gateway should rebroadcast a path learned from roaming"
        );
        assert_eq!(
            carried(&actor, 3, &mut rx3, &mut sent[3]),
            0,
            "roaming should not rebroadcast a path learned from roaming"
        );
        assert_eq!(
            carried(&actor, 4, &mut rx4, &mut sent[4]),
            0,
            "boundary should not rebroadcast a path learned from roaming"
        );

        let (raw2, dest2) = make_valid_announce("test.mode.gateway", 1);
        actor.path_table.insert(
            dest2,
            crate::path_table::PathEntry::new(None, 1, 2, InterfaceMode::Gateway),
        );
        actor.broadcast_announce_on_interfaces(&raw2, None);

        assert_eq!(
            carried(&actor, 3, &mut rx3, &mut sent[3]),
            1,
            "roaming may rebroadcast paths learned from gateway/full-style interfaces"
        );
        assert_eq!(
            carried(&actor, 4, &mut rx4, &mut sent[4]),
            1,
            "boundary may rebroadcast paths learned from gateway/full-style interfaces"
        );
    }

    /// Python 1.3.8 Packet.py: raw hops byte >= PATHFINDER_M is
    /// malformed for every packet type; 127 is the maximum valid value.
    #[test]
    fn inbound_hop_count_at_or_above_max_is_dropped_for_all_packet_types() {
        let (mut actor, _tx) = TransportActor::new();
        let (interface, _wire) = make_test_interface("admitted interface");
        actor.interfaces.insert(1, interface);

        let (dest_tx, mut dest_rx) = mpsc::channel(8);
        let dest = [0xE1; 16];
        actor.local_destinations.insert(dest);
        actor.destination_channels.insert(dest, dest_tx);

        // Data: 128 dropped at parse, 127 delivered.
        actor.on_inbound(InboundPacket {
            raw: make_data_packet(dest, PATHFINDER_M),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        assert!(dest_rx.try_recv().is_err(), "hops=128 data must be dropped");
        actor.on_inbound(InboundPacket {
            raw: make_data_packet(dest, PATHFINDER_M - 1),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        assert!(
            dest_rx.try_recv().is_ok(),
            "hops=127 data must be processed"
        );

        // LinkRequest: 128 dropped at parse, 127 delivered.
        let lr_dest = [0xE2; 16];
        let (lr_tx, mut lr_rx) = mpsc::channel(8);
        actor.local_destinations.insert(lr_dest);
        actor.destination_channels.insert(lr_dest, lr_tx);
        actor.on_inbound(InboundPacket {
            raw: make_link_request_packet(lr_dest, PATHFINDER_M),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        assert!(
            lr_rx.try_recv().is_err(),
            "hops=128 link request must be dropped"
        );
        actor.on_inbound(InboundPacket {
            raw: make_link_request_packet(lr_dest, PATHFINDER_M - 1),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        assert!(
            lr_rx.try_recv().is_ok(),
            "hops=127 link request must be processed"
        );

        // Proof: 128 leaves the receipt pending, 127 validates and delivers it.
        let proof_dest = [0xE3; 16];
        let proof_identity = rns_identity::identity::Identity::new();
        let mut packet_hash = [0x44; 32];
        packet_hash[..16].copy_from_slice(&proof_dest);
        let proof_signature = proof_identity.sign(&packet_hash).unwrap();
        let mut receipt =
            PacketReceipt::new(packet_hash, proof_dest, Some(Duration::from_secs(180)));
        receipt.set_destination_identity([0xA3; 16], Some(proof_identity.get_public_key()));
        actor.receipt_table.insert(proof_dest, receipt);
        actor.on_inbound(InboundPacket {
            raw: make_proof_packet_with_payload(proof_dest, PATHFINDER_M, &proof_signature),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        assert!(
            actor.receipt_table.contains_key(&proof_dest),
            "hops=128 proof must be dropped"
        );
        actor.on_inbound(InboundPacket {
            raw: make_proof_packet_with_payload(proof_dest, PATHFINDER_M - 1, &proof_signature),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        assert!(
            !actor.receipt_table.contains_key(&proof_dest),
            "hops=127 proof must be processed"
        );

        // Announce: 128 dropped at parse, no path learned.
        let (announce_raw, announce_dest) = make_valid_announce("test.hops.parse", PATHFINDER_M);
        actor.on_inbound(InboundPacket {
            raw: announce_raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        assert!(
            actor.path_table.get(&announce_dest).is_none(),
            "hops=128 announce must be dropped"
        );
    }

    #[test]
    fn delivery_proof_requires_destination_signature() {
        let (mut actor, _tx) = TransportActor::new();
        let (iface, _rx) = make_test_interface("proof");
        actor.interfaces.insert(1, iface);

        let destination = rns_identity::identity::Identity::new();
        let attacker = rns_identity::identity::Identity::new();
        let destination_hash = [0xD1; 16];
        let packet_hash = [0x61; 32];
        let mut proof_hash = [0u8; 16];
        proof_hash.copy_from_slice(&packet_hash[..16]);
        let mut receipt =
            PacketReceipt::new(packet_hash, proof_hash, Some(Duration::from_secs(180)));
        receipt.set_destination_identity(destination_hash, Some(destination.get_public_key()));
        actor.receipt_table.insert(proof_hash, receipt);
        actor
            .receipt_msg_ids
            .insert(proof_hash, "message-1".to_string());

        let forged = attacker.sign(&packet_hash).unwrap();
        actor.on_inbound(InboundPacket {
            raw: make_proof_packet_with_payload(proof_hash, 0, &forged),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        assert!(
            actor.receipt_table.contains_key(&proof_hash),
            "forged proof must leave the receipt pending"
        );
        assert!(
            actor.receipt_msg_ids.contains_key(&proof_hash),
            "forged proof must not conclude application delivery"
        );

        let valid = destination.sign(&packet_hash).unwrap();
        actor.on_inbound(InboundPacket {
            raw: make_proof_packet_with_payload(proof_hash, 0, &valid),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        assert!(!actor.receipt_table.contains_key(&proof_hash));
        assert!(!actor.receipt_msg_ids.contains_key(&proof_hash));
    }

    #[test]
    fn direct_delivery_proof_owner_bypasses_full_destination_channel() {
        let (mut actor, _tx) = TransportActor::new();
        let (iface, _rx) = make_test_interface("direct-proof-owner");
        actor.interfaces.insert(1, iface);

        let destination = rns_identity::identity::Identity::new();
        let destination_hash = [0xD3; 16];
        let packet_hash = [0x63; 32];
        let mut proof_hash = [0u8; 16];
        proof_hash.copy_from_slice(&packet_hash[..16]);
        let (proof_tx, mut proof_rx) = mpsc::unbounded_channel();

        actor.handle_message(TransportMessage::RegisterReceiptWithProof {
            truncated_hash: proof_hash,
            full_hash: packet_hash,
            destination_hash,
            destination_public_key: destination.get_public_key(),
            msg_id: "direct-owner-message".to_string(),
            timeout: Some(Duration::from_secs(180)),
            proof_tx,
        });

        let (legacy_tx, _legacy_rx) = mpsc::channel(1);
        legacy_tx
            .try_send(crate::link_messages::DestinationEvent::LinkClosed {
                link_id: [0x64; 16],
            })
            .unwrap();
        actor.destination_channels.insert([0x65; 16], legacy_tx);

        let signature = destination.sign(&packet_hash).unwrap();
        actor.on_inbound(InboundPacket {
            raw: make_proof_packet_with_payload(proof_hash, 0, &signature),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        assert!(matches!(
            proof_rx.try_recv(),
            Ok(crate::link_messages::DestinationEvent::DeliveryProof { msg_id, .. })
                if msg_id == "direct-owner-message"
        ));
        assert!(!actor.receipt_table.contains_key(&proof_hash));
        assert!(!actor.receipt_msg_ids.contains_key(&proof_hash));
        assert!(!actor.receipt_proof_txs.contains_key(&proof_hash));
        assert_eq!(actor.channel_drops, 0);
    }

    #[test]
    fn set_receipt_timeout_updates_only_pending_receipts() {
        let (mut actor, _tx) = TransportActor::new();
        let packet_hash = [0x62; 32];
        let truncated_hash = [0x62; 16];
        actor.receipt_table.insert(
            truncated_hash,
            PacketReceipt::new(packet_hash, truncated_hash, Some(Duration::from_secs(180))),
        );

        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        actor.handle_message(TransportMessage::SetReceiptTimeout {
            truncated_hash,
            timeout: Duration::from_secs(7),
            result_tx,
        });
        assert!(result_rx.blocking_recv().unwrap());
        assert_eq!(
            actor.receipt_table[&truncated_hash].timeout,
            Some(Duration::from_secs(7))
        );

        actor
            .receipt_table
            .get_mut(&truncated_hash)
            .unwrap()
            .deliver();
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        actor.handle_message(TransportMessage::SetReceiptTimeout {
            truncated_hash,
            timeout: Duration::from_secs(1),
            result_tx,
        });
        assert!(!result_rx.blocking_recv().unwrap());
        assert_eq!(
            actor.receipt_table[&truncated_hash].timeout,
            Some(Duration::from_secs(7))
        );
    }

    #[test]
    fn outbound_destination_binding_survives_receipt_registration_order() {
        let destination = rns_identity::identity::Identity::new();
        let destination_hash = [0xD2; 16];
        let raw = make_data_packet(destination_hash, 0);
        let (packet_hash, proof_hash) =
            rns_wire::hash::packet_hash_pair(&raw, rns_wire::flags::HeaderType::Header1);

        // LXMF registers after enqueueing the outbound packet.
        let (mut outbound_first, _tx) = TransportActor::new();
        insert_announce_for(&mut outbound_first, destination_hash, &destination);
        outbound_first.on_outbound(OutboundRequest {
            raw: raw.clone(),
            destination_hash,
        });
        outbound_first.handle_message(TransportMessage::RegisterReceipt {
            truncated_hash: proof_hash,
            full_hash: packet_hash,
            destination_hash,
            destination_public_key: destination.get_public_key(),
            msg_id: "outbound-first".to_string(),
            timeout: None,
        });
        let receipt = &outbound_first.receipt_table[&proof_hash];
        assert_eq!(receipt.destination_hash, Some(destination_hash));
        assert_eq!(
            receipt.destination_public_key,
            Some(destination.get_public_key())
        );

        // rnprobe registers before enqueueing the outbound packet.
        let (mut registration_first, _tx) = TransportActor::new();
        insert_announce_for(&mut registration_first, destination_hash, &destination);
        registration_first.handle_message(TransportMessage::RegisterReceipt {
            truncated_hash: proof_hash,
            full_hash: packet_hash,
            destination_hash,
            destination_public_key: destination.get_public_key(),
            msg_id: "registration-first".to_string(),
            timeout: None,
        });
        registration_first.on_outbound(OutboundRequest {
            raw,
            destination_hash,
        });
        let receipt = &registration_first.receipt_table[&proof_hash];
        assert_eq!(receipt.destination_hash, Some(destination_hash));
        assert_eq!(
            receipt.destination_public_key,
            Some(destination.get_public_key())
        );
    }

    #[test]
    fn receipt_maintenance_removes_application_message_index() {
        let (mut actor, _tx) = TransportActor::new();
        let proof_hash = [0x71; 16];
        actor.receipt_table.insert(
            proof_hash,
            PacketReceipt::new([0x71; 32], proof_hash, Some(Duration::ZERO)),
        );
        actor
            .receipt_msg_ids
            .insert(proof_hash, "timed-out-message".to_string());

        actor.on_tick();

        assert!(!actor.receipt_table.contains_key(&proof_hash));
        assert!(!actor.receipt_msg_ids.contains_key(&proof_hash));
    }

    #[test]
    fn tracked_send_reports_no_interface_and_does_not_leak_receipt() {
        let (mut actor, _tx) = TransportActor::new();
        let destination = rns_identity::identity::Identity::new();
        let destination_hash = [0x72; 16];
        let raw = make_data_packet(destination_hash, 0);
        let (packet_hash, truncated_hash) =
            rns_wire::hash::packet_hash_pair(&raw, rns_wire::flags::HeaderType::Header1);
        let (status_tx, _status_rx) =
            tokio::sync::watch::channel(crate::messages::ReceiptUpdate::Sent);
        let (result_tx, mut result_rx) = tokio::sync::oneshot::channel();

        actor.handle_message(TransportMessage::SendPacket {
            request: OutboundRequest {
                raw,
                destination_hash,
            },
            attached_interface: None,
            receipt: Some(crate::messages::TrackedReceiptRegistration {
                truncated_hash,
                full_hash: packet_hash,
                destination_hash,
                destination_public_key: destination.get_public_key(),
                timeout: Some(Duration::from_secs(1)),
                status_tx,
            }),
            result_tx,
        });

        assert_eq!(
            result_rx.try_recv().unwrap(),
            crate::messages::OutboundDispatchResult::NoInterface
        );
        assert!(!actor.receipt_table.contains_key(&truncated_hash));
        assert!(!actor.receipt_updates.contains_key(&truncated_hash));
    }

    #[test]
    fn local_announce_reports_no_interface_when_only_eligible_queue_is_full() {
        let (mut actor, _tx) = TransportActor::new();
        let (full, mut full_rx) = make_test_interface_with_capacity("full announce", 1);
        full.tx.try_send(Bytes::from_static(b"occupied")).unwrap();
        actor.interfaces.insert(1, full);
        let (raw, destination_hash) = make_valid_announce("test.dispatch.full", 0);
        actor.local_destinations.insert(destination_hash);

        let result = dispatch_untracked_packet(&mut actor, raw, destination_hash);

        assert_eq!(result, crate::messages::OutboundDispatchResult::NoInterface);
        assert_eq!(full_rx.try_recv().unwrap(), Bytes::from_static(b"occupied"));
        assert!(full_rx.try_recv().is_err());
    }

    #[test]
    fn local_announce_reports_no_interface_when_only_eligible_queue_is_closed() {
        let (mut actor, _tx) = TransportActor::new();
        let (closed, closed_rx) = make_test_interface("closed announce");
        drop(closed_rx);
        actor.interfaces.insert(1, closed);
        let (raw, destination_hash) = make_valid_announce("test.dispatch.closed", 0);
        actor.local_destinations.insert(destination_hash);

        let result = dispatch_untracked_packet(&mut actor, raw, destination_hash);

        assert_eq!(result, crate::messages::OutboundDispatchResult::NoInterface);
        assert!(!actor.interfaces.contains_key(&1));
    }

    #[test]
    fn local_announce_reports_no_interface_when_only_eligible_queue_is_offline() {
        let (mut actor, _tx) = TransportActor::new();
        let (mut offline, mut offline_rx) = make_test_interface("offline announce");
        offline.role = InterfaceRole::LocalClient;
        offline.online = Some(Arc::new(AtomicBool::new(false)));
        actor.interfaces.insert(1, offline);
        let (raw, destination_hash) = make_valid_announce("test.dispatch.offline", 0);
        actor.local_destinations.insert(destination_hash);

        let result = dispatch_untracked_packet(&mut actor, raw, destination_hash);

        assert_eq!(result, crate::messages::OutboundDispatchResult::NoInterface);
        assert!(!actor.interfaces.contains_key(&1));
        assert!(offline_rx.try_recv().is_err());
    }

    #[test]
    fn local_announce_reports_sent_when_any_eligible_queue_accepts() {
        let (mut actor, _tx) = TransportActor::new();
        let (full, mut full_rx) = make_test_interface_with_capacity("full announce", 1);
        full.tx.try_send(Bytes::from_static(b"occupied")).unwrap();
        let (accepted, mut accepted_rx) = make_test_interface("accepted announce");
        actor.interfaces.insert(1, full);
        actor.interfaces.insert(2, accepted);
        let (raw, destination_hash) = make_valid_announce("test.dispatch.accepted", 0);
        actor.local_destinations.insert(destination_hash);

        let result = dispatch_untracked_packet(&mut actor, raw.clone(), destination_hash);

        assert_eq!(result, crate::messages::OutboundDispatchResult::Sent);
        assert_eq!(accepted_rx.try_recv().unwrap(), raw);
        assert_eq!(full_rx.try_recv().unwrap(), Bytes::from_static(b"occupied"));
        assert!(full_rx.try_recv().is_err());
    }

    #[test]
    fn tracked_send_receives_authenticated_delivery_update() {
        let (mut actor, _tx) = TransportActor::new();
        let (interface, mut interface_rx) = make_test_interface("tracked");
        actor.interfaces.insert(1, interface);
        let destination = rns_identity::identity::Identity::new();
        let destination_hash = [0x73; 16];
        let raw = make_data_packet(destination_hash, 0);
        let (packet_hash, truncated_hash) =
            rns_wire::hash::packet_hash_pair(&raw, rns_wire::flags::HeaderType::Header1);
        let (status_tx, mut status_rx) =
            tokio::sync::watch::channel(crate::messages::ReceiptUpdate::Sent);
        let (result_tx, mut result_rx) = tokio::sync::oneshot::channel();

        actor.handle_message(TransportMessage::SendPacket {
            request: OutboundRequest {
                raw: raw.clone(),
                destination_hash,
            },
            attached_interface: None,
            receipt: Some(crate::messages::TrackedReceiptRegistration {
                truncated_hash,
                full_hash: packet_hash,
                destination_hash,
                destination_public_key: destination.get_public_key(),
                timeout: Some(Duration::from_secs(1)),
                status_tx,
            }),
            result_tx,
        });

        assert_eq!(
            result_rx.try_recv().unwrap(),
            crate::messages::OutboundDispatchResult::Sent
        );
        assert_eq!(interface_rx.try_recv().unwrap(), raw);
        assert_eq!(
            *status_rx.borrow_and_update(),
            crate::messages::ReceiptUpdate::Sent
        );

        let proof = destination.sign(&packet_hash).unwrap();
        let proof_raw = make_proof_packet_with_payload(truncated_hash, 0, &proof);
        actor.on_inbound(InboundPacket {
            raw: proof_raw.clone(),
            interface_id: 1,
            rssi: Some(-87.0),
            snr: Some(6.5),
            q: None,
        });

        let crate::messages::ReceiptUpdate::Delivered {
            proof_hash,
            metrics,
            ..
        } = *status_rx.borrow_and_update()
        else {
            panic!("receipt not delivered");
        };
        // Packet.py: the receipt keeps the proof packet.
        assert_eq!(
            proof_hash,
            Some(rns_wire::hash::packet_hash(
                &proof_raw,
                rns_wire::flags::HeaderType::Header1
            ))
        );
        assert_eq!(metrics.rssi, Some(-87.0));
        assert_eq!(metrics.snr, Some(6.5));
        assert!(!actor.receipt_table.contains_key(&truncated_hash));
        assert!(!actor.receipt_updates.contains_key(&truncated_hash));
    }

    #[test]
    fn tracked_receipt_timeout_is_reported_and_reaped() {
        let (mut actor, _tx) = TransportActor::new();
        let (interface, _interface_rx) = make_test_interface("tracked-timeout");
        actor.interfaces.insert(1, interface);
        let destination = rns_identity::identity::Identity::new();
        let destination_hash = [0x74; 16];
        let raw = make_data_packet(destination_hash, 0);
        let (packet_hash, truncated_hash) =
            rns_wire::hash::packet_hash_pair(&raw, rns_wire::flags::HeaderType::Header1);
        let (status_tx, mut status_rx) =
            tokio::sync::watch::channel(crate::messages::ReceiptUpdate::Sent);
        let (result_tx, _result_rx) = tokio::sync::oneshot::channel();
        actor.handle_message(TransportMessage::SendPacket {
            request: OutboundRequest {
                raw,
                destination_hash,
            },
            attached_interface: None,
            receipt: Some(crate::messages::TrackedReceiptRegistration {
                truncated_hash,
                full_hash: packet_hash,
                destination_hash,
                destination_public_key: destination.get_public_key(),
                timeout: Some(Duration::ZERO),
                status_tx,
            }),
            result_tx,
        });

        actor.on_tick();

        assert_eq!(
            *status_rx.borrow_and_update(),
            crate::messages::ReceiptUpdate::TimedOut
        );
        assert!(!actor.receipt_table.contains_key(&truncated_hash));
        assert!(!actor.receipt_updates.contains_key(&truncated_hash));
    }

    /// The announce hop cap is checked post-adjustment with `>=`: a raw
    /// 127-hop announce (128 after increment) is not path-learned, while a
    /// raw 126-hop announce is.
    #[test]
    fn announce_hop_cap_boundary_after_inbound_adjustment() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        let (iface, _rx) = make_test_interface("wire");
        actor.interfaces.insert(1, iface);

        let (raw_127, dest_127) = make_valid_announce("test.hops.cap.a", PATHFINDER_M - 1);
        actor.on_inbound(InboundPacket {
            raw: raw_127,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        assert!(
            actor.path_table.get(&dest_127).is_none(),
            "raw 127-hop announce adjusts to 128 and must not be path-learned"
        );

        let (raw_126, dest_126) = make_valid_announce("test.hops.cap.b", PATHFINDER_M - 2);
        actor.on_inbound(InboundPacket {
            raw: raw_126,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        assert_eq!(
            actor.path_table.get(&dest_126).map(|e| e.hops),
            Some(PATHFINDER_M - 1),
            "raw 126-hop announce must still be path-learned"
        );
    }

    /// Python 1.3.8 Transport.py: mode-independent block when the
    /// destination is not instance-local and no next-hop interface exists.
    #[test]
    fn announce_broadcast_blocked_without_next_hop_interface_unless_local() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_transport_enabled = true;
        let (mut full, mut rx1) = make_test_interface("full");
        full.mode = InterfaceMode::Full;
        actor.interfaces.insert(1, full);
        let mut sent = [0usize; 5];

        let (raw, dest) = make_valid_announce("test.nexthop.gate", 1);
        actor.broadcast_announce_on_interfaces(&raw, None);
        assert_eq!(
            carried(&actor, 1, &mut rx1, &mut sent[1]),
            0,
            "non-local announce without a known path must not be rebroadcast"
        );

        actor.local_destinations.insert(dest);
        actor.broadcast_announce_on_interfaces(&raw, None);
        assert_eq!(
            carried(&actor, 1, &mut rx1, &mut sent[1]),
            1,
            "instance-local destinations are exempt from the next-hop gate"
        );
    }

    /// Python 1.3.8 Transport.py: internal-mode egress and
    /// announces_from_internal origin gating.
    #[test]
    fn internal_mode_announce_gating_matches_python_138() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_transport_enabled = true;

        let (mut boundary, _rx1) = make_test_interface("boundary");
        boundary.mode = InterfaceMode::Boundary;
        actor.interfaces.insert(1, boundary);
        let (mut internal_egress, mut rx2) = make_test_interface("internal_egress");
        internal_egress.mode = InterfaceMode::Internal;
        actor.interfaces.insert(2, internal_egress);
        let (mut full, mut rx3) = make_test_interface("full");
        full.mode = InterfaceMode::Full;
        actor.interfaces.insert(3, full);
        let mut sent = [0usize; 5];

        // Boundary-origin announce: blocked on internal egress, allowed on full.
        let (raw_b, dest_b) = make_valid_announce("test.internal.from_boundary", 1);
        actor.path_table.insert(
            dest_b,
            crate::path_table::PathEntry::new(None, 1, 1, InterfaceMode::Boundary),
        );
        actor.broadcast_announce_on_interfaces(&raw_b, None);
        assert_eq!(
            carried(&actor, 2, &mut rx2, &mut sent[2]),
            0,
            "internal egress must block boundary-origin announces"
        );
        assert_eq!(
            carried(&actor, 3, &mut rx3, &mut sent[3]),
            1,
            "full egress relays boundary-origin announces"
        );

        // Transport.py: a boundary origin with announces_to_internal
        // set passes internal egress.
        actor.interfaces.get_mut(&1).unwrap().announces_to_internal = Some(true);
        actor.broadcast_announce_on_interfaces(&raw_b, None);
        assert_eq!(carried(&actor, 2, &mut rx2, &mut sent[2]), 1);
        actor.interfaces.get_mut(&1).unwrap().announces_to_internal = None;
        sent[2] = 0;
        actor.interfaces.get_mut(&3).unwrap().announce_queue.clear();

        // Full-origin announce: allowed on internal egress.
        let (raw_f, dest_f) = make_valid_announce("test.internal.from_full", 1);
        actor.path_table.insert(
            dest_f,
            crate::path_table::PathEntry::new(None, 1, 3, InterfaceMode::Full),
        );
        actor.broadcast_announce_on_interfaces(&raw_f, None);
        assert_eq!(
            carried(&actor, 2, &mut rx2, &mut sent[2]),
            1,
            "internal egress relays full-origin announces"
        );

        // Mode-less origin (unregistered interface): blocked on internal
        // egress, allowed on full egress.
        let (raw_m, dest_m) = make_valid_announce("test.internal.modeless", 1);
        actor.path_table.insert(
            dest_m,
            crate::path_table::PathEntry::new(None, 1, 99, InterfaceMode::Full),
        );
        actor.broadcast_announce_on_interfaces(&raw_m, None);
        assert_eq!(
            carried(&actor, 2, &mut rx2, &mut sent[2]),
            1,
            "internal egress must block announces from mode-less interfaces"
        );
        assert_eq!(
            carried(&actor, 3, &mut rx3, &mut sent[3]),
            3,
            "full egress relays announces from mode-less interfaces"
        );

        // Local destination is exempt on internal egress even without a path.
        let (raw_l, dest_l) = make_valid_announce("test.internal.local", 0);
        actor.local_destinations.insert(dest_l);
        actor.broadcast_announce_on_interfaces(&raw_l, None);
        assert_eq!(
            carried(&actor, 2, &mut rx2, &mut sent[2]),
            2,
            "instance-local announces pass internal egress gating"
        );
    }

    /// Python 1.3.8 Transport.py: announces_from_internal=False on
    /// the egress interface blocks internal-origin announces, ordered before
    /// the egress-mode gates.
    #[test]
    fn announces_from_internal_false_blocks_internal_origin_rebroadcast() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_transport_enabled = true;

        let (mut internal_origin, _rx1) = make_test_interface("internal_origin");
        internal_origin.mode = InterfaceMode::Internal;
        actor.interfaces.insert(1, internal_origin);
        let (mut opted_out, mut rx2) = make_test_interface("opted_out");
        opted_out.mode = InterfaceMode::Full;
        opted_out.announces_from_internal = false;
        actor.interfaces.insert(2, opted_out);
        let (mut default_full, mut rx3) = make_test_interface("default_full");
        default_full.mode = InterfaceMode::Full;
        actor.interfaces.insert(3, default_full);
        let mut sent = [0usize; 5];

        let (raw, dest) = make_valid_announce("test.afi.origin", 1);
        actor.path_table.insert(
            dest,
            crate::path_table::PathEntry::new(None, 1, 1, InterfaceMode::Internal),
        );
        actor.broadcast_announce_on_interfaces(&raw, None);
        assert_eq!(
            carried(&actor, 2, &mut rx2, &mut sent[2]),
            0,
            "announces_from_internal=false must block internal-origin announces"
        );
        assert_eq!(
            carried(&actor, 3, &mut rx3, &mut sent[3]),
            1,
            "default announces_from_internal=true relays internal-origin announces"
        );

        // Instance-local destinations are exempt from the opt-out.
        let (raw_l, dest_l) = make_valid_announce("test.afi.local", 0);
        actor.local_destinations.insert(dest_l);
        actor.broadcast_announce_on_interfaces(&raw_l, None);
        assert_eq!(
            carried(&actor, 2, &mut rx2, &mut sent[2]),
            1,
            "local announces bypass the announces_from_internal opt-out"
        );
    }

    /// Python 1.3.8 Transport.py (commit 03ddb082): recursive_prs
    /// forces unknown-path discovery independent of interface mode; Internal
    /// joins DISCOVER_PATHS_FOR (Interface.py).
    #[test]
    fn recursive_prs_option_forces_unknown_path_discovery() {
        assert!(mode_discovers_unknown_paths(InterfaceMode::Internal));

        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.is_transport_enabled = true;

        let (mut full, _full_rx) = make_test_interface("full");
        full.mode = InterfaceMode::Full;
        actor.interfaces.insert(1, full);
        let (mut boundary, mut boundary_rx) = make_test_interface("boundary");
        boundary.mode = InterfaceMode::Boundary;
        actor.interfaces.insert(2, boundary);

        actor.handle_inbound_path_request(&make_path_request_payload([0x61; 16], None), 1);
        assert!(
            boundary_rx.try_recv().is_err(),
            "full mode without recursive_prs must not discover unknown paths"
        );

        actor.interfaces.get_mut(&1).unwrap().recursive_prs = true;
        actor.handle_inbound_path_request(&make_path_request_payload([0x62; 16], None), 1);
        assert!(
            boundary_rx.try_recv().is_ok(),
            "recursive_prs must force unknown-path discovery regardless of mode"
        );
    }

    #[test]
    fn a_path_entry_is_the_tables_own_row_or_none() {
        let (mut actor, _tx) = TransportActor::new();
        actor.interfaces.insert(1, make_test_interface("near").0);
        for byte in [0x41, 0x42] {
            actor.path_table.insert(
                [byte; 16],
                crate::path_table::PathEntry::new(None, 2, 1, InterfaceMode::Full),
            );
        }
        actor.path_table.get_mut(&[0x42; 16]).unwrap().expires = 1.0;
        let mut rows = |query| match actor.handle_query(query) {
            TransportQueryResponse::PathTable(rows) => rows,
            other => panic!("unexpected response: {other:?}"),
        };
        let table = rows(TransportQuery::GetPathTable);
        assert_eq!(table.len(), 1);
        assert_eq!(table[0].interface, "near");
        assert_eq!(
            rows(TransportQuery::GetPathEntry { dest: [0x41; 16] }),
            table
        );
        assert!(rows(TransportQuery::GetPathEntry { dest: [0x42; 16] }).is_empty());
        assert!(rows(TransportQuery::GetPathEntry { dest: [0x43; 16] }).is_empty());
    }

    /// Python 1.3.8 Transport.py: next_hop/next_hop_interface fall
    /// back to the transport identity / shared-instance interface for
    /// instance-local destinations.
    #[test]
    fn next_hop_rpc_falls_back_to_local_destinations() {
        let (mut actor, _tx) = TransportActor::new();
        actor.transport_identity_hash = Some([0x77; 16]);
        let dest = [0x71; 16];
        actor.local_destinations.insert(dest);

        match actor.handle_query(TransportQuery::GetNextHop { dest }) {
            TransportQueryResponse::HashResult(h) => assert_eq!(h, Some([0x77; 16])),
            other => panic!("unexpected response: {other:?}"),
        }
        // No shared-instance interface: interface queries stay empty.
        match actor.handle_query(TransportQuery::GetNextHopIfName { dest }) {
            TransportQueryResponse::StringResult(name) => assert_eq!(name, None),
            other => panic!("unexpected response: {other:?}"),
        }

        let (mut shared, _rx) = make_test_interface("shared_server");
        shared.role = InterfaceRole::SharedServer;
        shared.packet_capacity = crate::InterfacePacketCapacity::new(500, 500, true);
        actor.interfaces.insert(5, shared);
        match actor.handle_query(TransportQuery::GetNextHopIfName { dest }) {
            TransportQueryResponse::StringResult(name) => {
                assert_eq!(name.as_deref(), Some("shared_server"))
            }
            other => panic!("unexpected response: {other:?}"),
        }
        match actor.handle_query(TransportQuery::GetNextHopInterfaceId { dest }) {
            TransportQueryResponse::IntResult(id) => assert_eq!(id, 5),
            other => panic!("unexpected response: {other:?}"),
        }
        match actor.handle_query(TransportQuery::GetNextHopBitrate { dest }) {
            TransportQueryResponse::FloatResult(Some(bitrate)) => {
                assert_eq!(bitrate, 115_200.0)
            }
            other => panic!("unexpected response: {other:?}"),
        }
        match actor.handle_query(TransportQuery::GetNextHopHardwareMtu { dest }) {
            TransportQueryResponse::IntResult(mtu) => assert_eq!(mtu, 500),
            other => panic!("unexpected response: {other:?}"),
        }

        // Unknown non-local destinations still resolve to nothing.
        let unknown = [0x72; 16];
        match actor.handle_query(TransportQuery::GetNextHop { dest: unknown }) {
            TransportQueryResponse::HashResult(h) => assert_eq!(h, None),
            other => panic!("unexpected response: {other:?}"),
        }
        match actor.handle_query(TransportQuery::GetNextHopInterfaceId { dest: unknown }) {
            TransportQueryResponse::IntResult(id) => assert_eq!(id, -1),
            other => panic!("unexpected response: {other:?}"),
        }
        match actor.handle_query(TransportQuery::GetNextHopHardwareMtu { dest: unknown }) {
            TransportQueryResponse::IntResult(mtu) => assert_eq!(mtu, -1),
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[test]
    fn path_presence_and_hops_queries_ignore_expired_entries() {
        let (mut actor, _tx) = TransportActor::new();
        let live_dest = [0x81; 16];
        let expired_dest = [0x82; 16];
        actor.path_table.insert(
            live_dest,
            PathEntry::new(None, 7, 1, InterfaceMode::Gateway),
        );
        let mut expired = PathEntry::new(None, 9, 1, InterfaceMode::Gateway);
        expired.expires = crate::now_f64() - 1.0;
        actor.path_table.insert(expired_dest, expired);

        assert!(matches!(
            actor.handle_query(TransportQuery::HasPath { dest: live_dest }),
            TransportQueryResponse::BoolResult(true)
        ));
        assert!(matches!(
            actor.handle_query(TransportQuery::HopsTo { dest: live_dest }),
            TransportQueryResponse::IntResult(7)
        ));
        assert!(matches!(
            actor.handle_query(TransportQuery::HasPath { dest: expired_dest }),
            TransportQueryResponse::BoolResult(false)
        ));
        assert!(matches!(
            actor.handle_query(TransportQuery::HopsTo { dest: expired_dest }),
            TransportQueryResponse::IntResult(hops)
                if hops == i64::from(crate::constants::PATHFINDER_M)
        ));
    }

    /// Python 1.3.8 Transport.py: a cached announce that fails to unpack
    /// is a miss — no path response is synthesized from raw bytes.
    #[test]
    fn path_response_from_unparseable_cached_announce_is_a_miss() {
        let (actor, _tx) = TransportActor::new();

        assert!(
            actor
                .path_response_from_cached_announce(&[0x01, 0x02], [0xAA; 16], 1)
                .is_none(),
            "garbage cached bytes must not produce a path response"
        );

        let (raw_bad_hops, dest) = make_valid_announce("test.cache.badhops", PATHFINDER_M);
        assert!(
            actor
                .path_response_from_cached_announce(&raw_bad_hops, dest, 1)
                .is_none(),
            "cached announce with hops >= PATHFINDER_M must be treated as a miss"
        );

        let (raw_ok, dest_ok) = make_valid_announce("test.cache.ok", 1);
        assert!(
            actor
                .path_response_from_cached_announce(&raw_ok, dest_ok, 1)
                .is_some()
        );
    }

    fn make_path_request_payload(
        destination_hash: [u8; 16],
        requestor_transport_id: Option<[u8; 16]>,
    ) -> Vec<u8> {
        make_path_request_payload_with_tag(destination_hash, requestor_transport_id, [0xA5; 16])
    }

    fn make_path_request_payload_with_tag(
        destination_hash: [u8; 16],
        requestor_transport_id: Option<[u8; 16]>,
        tag: [u8; 16],
    ) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&destination_hash);
        if let Some(id) = requestor_transport_id {
            payload.extend_from_slice(&id);
        }
        payload.extend_from_slice(&tag);
        payload
    }

    fn prime_ingress_pr_burst(actor: &mut TransportActor, interface_id: InterfaceId) {
        let ingress = &mut actor
            .interfaces
            .get_mut(&interface_id)
            .expect("test interface should exist")
            .ingress;
        for _ in 0..=IC_DEQUE_MIN_SAMPLE {
            ingress.received_path_request();
        }
    }

    /// Answer the path requests a burst deferred, as the actor loop does.
    fn drain_ingress_limited(actor: &mut TransportActor) {
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        while let std::task::Poll::Ready((_, item)) =
            actor.inbound_rx.poll_recv(&mut cx, &actor.inbound_queues)
        {
            actor.handle_inbound_event(item);
        }
    }

    fn enable_and_prime_egress_pr_limit(actor: &mut TransportActor, interface_id: InterfaceId) {
        let ingress = &mut actor
            .interfaces
            .get_mut(&interface_id)
            .expect("test interface should exist")
            .ingress;
        *ingress = crate::ingress::IngressController::try_with_overrides(
            &crate::ingress::IngressOverrides {
                egress_control: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
        for _ in 0..EC_BURST_MIN_SAMPLES {
            ingress.sent_path_request();
        }
    }

    fn expired_link(
        destination_hash: [u8; 16],
        receiving_interface: InterfaceId,
        taken_hops: u8,
    ) -> crate::link_table::ExpiredLink {
        crate::link_table::ExpiredLink {
            next_hop: Some([0xAB; 16]),
            interface_id: 2,
            remaining_hops: 2,
            destination_hash,
            receiving_interface,
            taken_hops,
        }
    }

    #[test]
    fn path_request_payloads_use_python_default_lengths() {
        let destination = [0x11; 16];
        let requestor = [0x22; 16];

        let leaf = make_path_request_payload(destination, None);
        assert_eq!(leaf.len(), 32);
        assert_eq!(&leaf[..16], &destination);
        assert_eq!(&leaf[16..], &[0xA5; 16]);

        let transport = make_path_request_payload(destination, Some(requestor));
        assert_eq!(transport.len(), 48);
        assert_eq!(&transport[..16], &destination);
        assert_eq!(&transport[16..32], &requestor);
        assert_eq!(&transport[32..], &[0xA5; 16]);
    }

    #[test]
    fn on_path_request_broadcasts_python_sized_leaf_payload() {
        let (mut actor, _tx) = TransportActor::new();
        actor.stamp_policy.stamp_prs = false;
        let (gateway, mut gateway_rx) = make_test_interface("gateway");
        actor.interfaces.insert(1, gateway);

        let requested = [0x33; 16];
        actor.on_path_request(requested);

        let raw = gateway_rx
            .try_recv()
            .expect("path request should broadcast on outbound interface");
        let (header, offset) = rns_wire::header::PacketHeader::unpack(&raw).unwrap();
        assert_eq!(
            header.destination_hash,
            rns_identity::destination::Destination::hash_from_name_and_identity(
                "rnstransport.path.request",
                None
            )
        );
        let payload = &raw[offset..];
        // A bare actor has no transport identity; every runtime sets one.
        assert_eq!(payload.len(), 32);
        assert_eq!(&payload[..16], &requested);

        actor.transport_identity_hash = Some([0x44; 16]);
        actor.path_requests.clear();
        actor.on_path_request([0x34; 16]);
        let raw = gateway_rx.try_recv().expect("second path request");
        let (_, offset) = rns_wire::header::PacketHeader::unpack(&raw).unwrap();
        assert_eq!(raw.len() - offset, 48);
        assert_eq!(&raw[offset + 16..offset + 32], &[0x44; 16]);
    }

    #[test]
    fn path_request_options_attach_interface_tag_and_recursive_gate() {
        let (mut actor, _tx) = TransportActor::new();
        actor.stamp_policy.stamp_prs = false;
        let (first, mut first_rx) = make_test_interface("first");
        let (second, mut second_rx) = make_test_interface("second");
        actor.interfaces.insert(1, first);
        actor.interfaces.insert(2, second);

        let requested = [0x34; 16];
        let tag: Vec<u8> = (0..20).collect();
        actor.handle_message(TransportMessage::RequestPathWithOptions {
            destination_hash: requested,
            options: crate::messages::PathRequestOptions {
                on_interface: Some(2),
                tag: Some(tag.clone()),
                recursive: true,
            },
        });

        assert!(first_rx.try_recv().is_err());
        let raw = second_rx.try_recv().expect("attached path request");
        let (_, offset) = rns_wire::header::PacketHeader::unpack(&raw).unwrap();
        assert_eq!(&raw[offset..offset + 16], &requested);
        assert_eq!(&raw[offset + 16..], &tag[..16]);
        assert!(actor.interfaces[&2].announce_allowed_at > 0.0);
    }

    #[test]
    fn explicit_path_request_sends_even_when_path_is_known() {
        let (mut actor, _tx) = TransportActor::new();
        actor.stamp_policy.stamp_prs = false;
        let (gateway, mut gateway_rx) = make_test_interface("gateway");
        actor.interfaces.insert(1, gateway);

        let requested = [0x35; 16];
        actor.path_table.insert(
            requested,
            crate::path_table::PathEntry::new(None, 1, 1, InterfaceMode::Gateway),
        );

        actor.on_path_request(requested);

        let raw = gateway_rx
            .try_recv()
            .expect("explicit path refresh should still send");
        let (_, offset) = rns_wire::header::PacketHeader::unpack(&raw).unwrap();
        assert_eq!(&raw[offset..offset + 16], &requested);
    }

    #[test]
    fn await_path_requests_unknown_path_before_waiting() {
        let (mut actor, _tx) = TransportActor::new();
        actor.stamp_policy.stamp_prs = false;
        let (gateway, mut gateway_rx) = make_test_interface("gateway");
        actor.interfaces.insert(1, gateway);

        let requested = [0x34; 16];
        let (reply, _reply_rx) = tokio::sync::oneshot::channel();
        actor.handle_message(TransportMessage::AwaitPath {
            dest: requested,
            reply,
        });

        let raw = gateway_rx
            .try_recv()
            .expect("awaiting an unknown path should emit a path request");
        let (_, offset) = rns_wire::header::PacketHeader::unpack(&raw).unwrap();
        assert_eq!(&raw[offset..offset + 16], &requested);
        assert!(actor.path_waiters.contains_key(&requested));
    }

    #[test]
    fn transport_path_request_includes_identity_and_sixteen_byte_tag() {
        let (mut actor, _tx) = TransportActor::new();
        actor.stamp_policy.stamp_prs = false;
        actor.is_transport_enabled = true;
        actor.transport_identity_hash = Some([0x44; 16]);
        let (gateway, mut gateway_rx) = make_test_interface("gateway");
        actor.interfaces.insert(1, gateway);

        let requested = [0x55; 16];
        actor.on_path_request(requested);

        let raw = gateway_rx
            .try_recv()
            .expect("transport path request should broadcast on outbound interface");
        let (_, offset) = rns_wire::header::PacketHeader::unpack(&raw).unwrap();
        let payload = &raw[offset..];
        assert_eq!(payload.len(), 48);
        assert_eq!(&payload[..16], &requested);
        assert_eq!(&payload[16..32], &[0x44; 16]);
    }

    #[test]
    fn boundary_requester_searches_boundary_and_gateway_interfaces() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.is_transport_enabled = true;

        let (mut boundary, mut boundary_rx) = make_test_interface("boundary");
        boundary.mode = InterfaceMode::Boundary;
        actor.interfaces.insert(1, boundary);
        let (mut gateway, mut gateway_rx) = make_test_interface("gateway");
        gateway.mode = InterfaceMode::Gateway;
        actor.interfaces.insert(2, gateway);

        actor.handle_inbound_path_request(&make_path_request_payload([0x11; 16], None), 1);
        assert!(
            gateway_rx.try_recv().is_ok(),
            "a boundary requester searches gateway interfaces (Transport.py:3781-3783@1.6.0)"
        );

        actor.handle_inbound_path_request(&make_path_request_payload([0x22; 16], None), 2);
        assert!(
            boundary_rx.try_recv().is_ok(),
            "gateway interfaces should forward recursive unknown path discovery"
        );
    }

    #[test]
    fn gateway_mode_without_transport_does_not_relay_unknown_path_requests() {
        let (mut actor, _tx) = TransportActor::new();

        let (mut gateway, _gateway_rx) = make_test_interface("gateway");
        gateway.mode = InterfaceMode::Gateway;
        actor.interfaces.insert(1, gateway);
        let (boundary, mut boundary_rx) = make_test_interface("boundary");
        actor.interfaces.insert(2, boundary);

        actor.handle_inbound_path_request(&make_path_request_payload([0x33; 16], None), 1);

        assert!(
            boundary_rx.try_recv().is_err(),
            "gateway mode must not relay unknown path discovery unless transport is enabled"
        );
        assert!(
            actor.discovery_path_requests.is_empty(),
            "non-transport nodes must not track recursive discovery state"
        );
    }

    #[test]
    fn inbound_tagless_path_request_is_ignored() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_transport_enabled = true;

        let (mut gateway, _gateway_rx) = make_test_interface("gateway");
        gateway.mode = InterfaceMode::Gateway;
        gateway.ingress = crate::ingress::IngressController::disabled();
        actor.interfaces.insert(1, gateway);
        let (mut boundary, mut boundary_rx) = make_test_interface("boundary");
        boundary.mode = InterfaceMode::Boundary;
        actor.interfaces.insert(2, boundary);

        let requested = [0xD1; 16];
        actor.handle_inbound_path_request(&requested, 1);

        assert!(boundary_rx.try_recv().is_err());
        assert!(actor.discovery_pr_tags.is_empty());
        assert!(!actor.path_requests.contains_key(&requested));
    }

    #[test]
    fn inbound_path_request_dedupes_by_destination_and_tag() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.is_transport_enabled = true;

        let (mut gateway, _gateway_rx) = make_test_interface("gateway");
        gateway.mode = InterfaceMode::Gateway;
        gateway.ingress = crate::ingress::IngressController::disabled();
        actor.interfaces.insert(1, gateway);
        let (mut boundary, mut boundary_rx) = make_test_interface("boundary");
        boundary.mode = InterfaceMode::Boundary;
        actor.interfaces.insert(2, boundary);

        let requested = [0xD2; 16];
        let first = make_path_request_payload_with_tag(requested, None, [0xA5; 16]);
        actor.handle_inbound_path_request(&first, 1);
        boundary_rx
            .try_recv()
            .expect("first tagged request should be forwarded");

        actor.handle_inbound_path_request(&first, 1);
        assert!(
            boundary_rx.try_recv().is_err(),
            "duplicate destination+tag should be suppressed"
        );

        let mut first_key = [0u8; 32];
        first_key[..16].copy_from_slice(&requested);
        first_key[16..].copy_from_slice(&[0xA5; 16]);
        actor.discovery_pr_tags.clear();
        actor.discovery_pr_tags_prev.insert(first_key);
        actor.handle_inbound_path_request(&first, 1);
        assert!(
            boundary_rx.try_recv().is_err() && actor.discovery_pr_tags.is_empty(),
            "a tag in the previous generation is still a duplicate"
        );

        let second_tag = make_path_request_payload_with_tag(requested, None, [0xB6; 16]);
        actor.handle_inbound_path_request(&second_tag, 1);
        assert!(
            boundary_rx.try_recv().is_err(),
            "same destination with a new tag should not forward while discovery is already waiting"
        );
        assert_eq!(
            actor.discovery_pr_tags.len() + actor.discovery_pr_tags_prev.len(),
            2,
            "Python remembers the new tag even when the waiting destination suppresses forwarding"
        );

        actor
            .discovery_path_requests
            .get_mut(&requested)
            .expect("first forwarded request should create a waiting discovery entry")
            .timeout = 0.0;
        // The in-flight registration outlives the discovery entry (45 s).
        *actor.inflight_path_requests.get_mut(&requested).unwrap() -= 46.0;
        actor.on_tick();
        actor
            .interfaces
            .get_mut(&2)
            .expect("boundary interface should still exist")
            .announce_allowed_at = 0.0;

        let third_tag = make_path_request_payload_with_tag(requested, None, [0xC7; 16]);
        actor.handle_inbound_path_request(&third_tag, 1);
        boundary_rx.try_recv().expect(
            "same destination should forward again after the waiting discovery entry expires",
        );
        assert_eq!(
            actor.discovery_pr_tags.len() + actor.discovery_pr_tags_prev.len(),
            3
        );
    }

    /// Python 1.5 counts a path request only once its tag passes the
    /// duplicate gate (Transport.py), where 1.4 counted every one.
    #[test]
    fn duplicate_path_requests_do_not_count_toward_ingress_frequency() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.is_transport_enabled = true;

        let (mut gateway, _gateway_rx) = make_test_interface("gateway");
        gateway.mode = InterfaceMode::Gateway;
        actor.interfaces.insert(1, gateway);
        let (mut boundary, mut boundary_rx) = make_test_interface("boundary");
        boundary.mode = InterfaceMode::Boundary;
        actor.interfaces.insert(2, boundary);

        let requested = [0xD4; 16];
        let payload = make_path_request_payload_with_tag(requested, None, [0xAA; 16]);
        actor.handle_inbound_path_request(&payload, 1);
        boundary_rx
            .try_recv()
            .expect("first tagged request should be forwarded");

        actor.handle_inbound_path_request(&payload, 1);
        actor.handle_inbound_path_request(&payload, 1);

        assert!(boundary_rx.try_recv().is_err());
        assert_eq!(
            actor
                .interfaces
                .get(&1)
                .unwrap()
                .ingress
                .path_requests_received(),
            1,
            "duplicate tagged PRs neither forward nor count"
        );
    }

    #[test]
    fn pr_ingress_burst_blocks_only_unknown_recursive_forwarding() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_transport_enabled = true;

        let (mut gateway, _gateway_rx) = make_test_interface("gateway");
        gateway.mode = InterfaceMode::Gateway;
        actor.interfaces.insert(1, gateway);
        let (mut boundary, mut boundary_rx) = make_test_interface("boundary");
        boundary.mode = InterfaceMode::Boundary;
        actor.interfaces.insert(2, boundary);
        prime_ingress_pr_burst(&mut actor, 1);

        let requested = [0xE0; 16];
        actor.handle_inbound_path_request(&make_path_request_payload(requested, None), 1);
        drain_ingress_limited(&mut actor);

        assert!(
            boundary_rx.try_recv().is_err(),
            "PR burst on ingress interface must suppress unknown recursive forwarding"
        );
        assert!(
            !actor.discovery_path_requests.contains_key(&requested),
            "suppressed recursive PRs should not create waiting discovery entries"
        );
    }

    #[test]
    fn pr_ingress_burst_does_not_block_local_destination_response() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.is_transport_enabled = true;

        let (mut gateway, _gateway_rx) = make_test_interface("gateway");
        gateway.mode = InterfaceMode::Gateway;
        actor.interfaces.insert(1, gateway);
        prime_ingress_pr_burst(&mut actor, 1);

        let dest = [0xE1; 16];
        let tag = [0xE2; 16];
        let (event_tx, mut event_rx) = mpsc::channel(4);
        actor.local_destinations.insert(dest);
        actor.destination_channels.insert(dest, event_tx);

        actor.handle_inbound_path_request(&make_path_request_payload_with_tag(dest, None, tag), 1);
        drain_ingress_limited(&mut actor);

        let event = event_rx
            .try_recv()
            .expect("local destination should still be asked to announce");
        let crate::link_messages::DestinationEvent::AnnounceRequested(request) = event else {
            panic!("expected AnnounceRequested event");
        };
        assert!(request.path_response);
        assert_eq!(request.tag.as_deref(), Some(&tag[..]));
    }

    #[test]
    fn pr_ingress_burst_does_not_block_known_path_response() {
        let dir = std::env::temp_dir().join("rns_pr_burst_known_path");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.is_transport_enabled = true;
        actor.transport_identity_hash = Some([0x44; 16]);
        actor.storage_dir = Some(dir.clone());
        actor.kd.attach_storage(&dir);

        let (mut gateway, _gateway_rx) = make_test_interface("gateway");
        gateway.mode = InterfaceMode::Gateway;
        actor.interfaces.insert(1, gateway);
        let (next_hop_iface, _rx2) = make_test_interface("next_hop_iface");
        actor.interfaces.insert(2, next_hop_iface);
        prime_ingress_pr_burst(&mut actor, 1);

        let (raw, dest) = make_valid_announce("test.pr_burst.known_path", 1);
        let ph = rns_wire::hash::packet_hash(&raw, rns_wire::flags::HeaderType::Header1);
        crate::store::seed_cached_announce(&dir, &ph, &raw, None).unwrap();
        let mut path_entry =
            crate::path_table::PathEntry::new(Some([0xAB; 16]), 2, 2, InterfaceMode::Gateway);
        path_entry.packet_hash = Some(ph);
        actor.path_table.insert(dest, path_entry);
        actor.recent_announces.insert(
            dest,
            RecentAnnounce {
                dest_hash: dest,
                hops: 2,
                app_data: None,
                timestamp: now_f64(),
                public_key: None,
                ratchet: None,
                ratchet_received: None,
                packet_hash: Some(ph),
                is_path_response: false,
                retained: false,
                last_used: None,
                name_hash: [0u8; 10],
                stamp: None,
                stamp_value: 0.0,
                lr_cost: None,
                facts_known: true,
                emitted: None,
            },
        );

        actor.handle_inbound_path_request(&make_path_request_payload(dest, None), 1);
        drain_ingress_limited(&mut actor);

        let queued = actor
            .announce_table
            .get(&dest)
            .expect("known path response should still be queued during PR burst");
        assert!(queued.block_rebroadcast);
        assert_eq!(queued.attached_interface, Some(1));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pr_ingress_burst_does_not_block_local_client_forwarding() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.stamp_policy.stamp_prs = false;

        let (mut local_client, _local_rx) = make_test_interface("SharedInstanceServer/client_6");
        local_client.role = InterfaceRole::LocalClient;
        actor.interfaces.insert(1, local_client);
        let (gateway, mut gateway_rx) = make_test_interface("gateway");
        actor.interfaces.insert(2, gateway);
        prime_ingress_pr_burst(&mut actor, 1);

        let requested = [0xE3; 16];
        actor.handle_inbound_path_request(&make_path_request_payload(requested, None), 1);
        drain_ingress_limited(&mut actor);

        gateway_rx
            .try_recv()
            .expect("local-client PR forwarding must bypass ingress PR burst");
    }

    #[test]
    fn recursive_path_request_egress_limit_skips_only_limited_interface() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.is_transport_enabled = true;

        let (mut requestor, _requestor_rx) = make_test_interface("requestor");
        requestor.mode = InterfaceMode::Gateway;
        actor.interfaces.insert(1, requestor);
        let (limited, mut limited_rx) = make_test_interface("limited");
        actor.interfaces.insert(2, limited);
        let (open, mut open_rx) = make_test_interface("open");
        actor.interfaces.insert(3, open);
        enable_and_prime_egress_pr_limit(&mut actor, 2);

        actor.handle_inbound_path_request(&make_path_request_payload([0xE4; 16], None), 1);

        assert!(
            limited_rx.try_recv().is_err(),
            "egress-limited interface should be skipped"
        );
        open_rx
            .try_recv()
            .expect("non-limited outbound interface should still receive recursive PR");
    }

    #[test]
    fn recursive_path_request_egress_limit_is_inactive_by_default() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.is_transport_enabled = true;

        let (mut requestor, _requestor_rx) = make_test_interface("requestor");
        requestor.mode = InterfaceMode::Gateway;
        actor.interfaces.insert(1, requestor);
        let (mut outbound, mut outbound_rx) = make_test_interface("outbound");
        for _ in 0..EC_BURST_MIN_SAMPLES {
            outbound.ingress.sent_path_request();
        }
        actor.interfaces.insert(2, outbound);

        actor.handle_inbound_path_request(&make_path_request_payload([0xE5; 16], None), 1);

        outbound_rx
            .try_recv()
            .expect("default egress_control=false must not suppress recursive PRs");
    }

    #[test]
    fn recursive_path_request_skips_queued_announces_and_active_cap() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_transport_enabled = true;

        let (mut requestor, _requestor_rx) = make_test_interface("requestor");
        requestor.mode = InterfaceMode::Gateway;
        actor.interfaces.insert(1, requestor);
        let (mut queued, mut queued_rx) = make_test_interface("queued");
        queued
            .announce_queue
            .push(std::sync::Arc::new(crate::messages::QueuedAnnounce {
                destination_hash: [0xAA; 16],
                time: now_f64(),
                hops: 1,
                raw: Bytes::from_static(&[0x01, 0x02]),
            }));
        actor.interfaces.insert(2, queued);
        let (mut capped, mut capped_rx) = make_test_interface("capped");
        capped.announce_allowed_at = now_f64() + 60.0;
        actor.interfaces.insert(3, capped);

        actor.handle_inbound_path_request(&make_path_request_payload([0xE6; 16], None), 1);

        assert!(queued_rx.try_recv().is_err());
        assert!(capped_rx.try_recv().is_err());
    }

    #[test]
    fn recursive_path_request_updates_announce_cap_window() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.is_transport_enabled = true;

        let (mut requestor, _requestor_rx) = make_test_interface("requestor");
        requestor.mode = InterfaceMode::Gateway;
        actor.interfaces.insert(1, requestor);
        let (outbound, mut outbound_rx) = make_test_interface("outbound");
        actor.interfaces.insert(2, outbound);

        actor.handle_inbound_path_request(&make_path_request_payload([0xE7; 16], None), 1);

        outbound_rx
            .try_recv()
            .expect("recursive PR should be transmitted");
        assert!(
            actor.interfaces.get(&2).unwrap().announce_allowed_at > now_f64(),
            "recursive PR send should reserve announce-cap airtime"
        );
    }

    #[test]
    fn outgoing_path_request_frequency_counts_direct_forwarded_and_recursive_sends() {
        let (mut direct, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut direct);
        direct.stamp_policy.stamp_prs = false;
        let (direct_iface, mut direct_rx) = make_test_interface("direct");
        direct.interfaces.insert(1, direct_iface);
        direct.on_path_request([0x10; 16]);
        direct.on_path_request([0x11; 16]);
        direct_rx.try_recv().expect("first direct PR");
        direct_rx.try_recv().expect("second direct PR");
        assert!(
            direct
                .interfaces
                .get_mut(&1)
                .unwrap()
                .ingress
                .outgoing_pr_frequency(false)
                > 0.0
        );

        let (mut forwarded, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut forwarded);
        forwarded.stamp_policy.stamp_prs = false;
        let (mut local_client, _local_rx) = make_test_interface("SharedInstanceServer/client_7");
        local_client.role = InterfaceRole::LocalClient;
        forwarded.interfaces.insert(1, local_client);
        let (gateway, mut gateway_rx) = make_test_interface("gateway");
        forwarded.interfaces.insert(2, gateway);
        forwarded.handle_inbound_path_request(&make_path_request_payload([0x12; 16], None), 1);
        forwarded.handle_inbound_path_request(&make_path_request_payload([0x13; 16], None), 1);
        gateway_rx.try_recv().expect("first forwarded PR");
        gateway_rx.try_recv().expect("second forwarded PR");
        assert!(
            forwarded
                .interfaces
                .get_mut(&2)
                .unwrap()
                .ingress
                .outgoing_pr_frequency(false)
                > 0.0
        );

        let (mut recursive, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut recursive);
        recursive.stamp_policy.stamp_prs = false;
        recursive.is_transport_enabled = true;
        let (mut requestor, _requestor_rx) = make_test_interface("requestor");
        requestor.mode = InterfaceMode::Gateway;
        recursive.interfaces.insert(1, requestor);
        let (outbound, mut outbound_rx) = make_test_interface("outbound");
        recursive.interfaces.insert(2, outbound);
        recursive.handle_inbound_path_request(&make_path_request_payload([0x14; 16], None), 1);
        recursive
            .interfaces
            .get_mut(&2)
            .unwrap()
            .announce_allowed_at = 0.0;
        recursive.handle_inbound_path_request(&make_path_request_payload([0x15; 16], None), 1);
        outbound_rx.try_recv().expect("first recursive PR");
        outbound_rx.try_recv().expect("second recursive PR");
        assert!(
            recursive
                .interfaces
                .get_mut(&2)
                .unwrap()
                .ingress
                .outgoing_pr_frequency(false)
                > 0.0
        );
    }

    #[test]
    fn recursive_path_request_rewrites_requestor_transport_id() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.stamp_policy.stamp_prs = false;
        actor.is_transport_enabled = true;
        actor.transport_identity_hash = Some([0x44; 16]);

        let (mut gateway, _gateway_rx) = make_test_interface("gateway");
        gateway.mode = InterfaceMode::Gateway;
        actor.interfaces.insert(1, gateway);
        let (mut boundary, mut boundary_rx) = make_test_interface("boundary");
        boundary.mode = InterfaceMode::Boundary;
        actor.interfaces.insert(2, boundary);

        let requested = [0xD3; 16];
        let original_requestor = [0x99; 16];
        let tag = [0xC7; 16];
        let incoming = make_path_request_payload_with_tag(requested, Some(original_requestor), tag);
        actor.handle_inbound_path_request(&incoming, 1);

        let forwarded = boundary_rx
            .try_recv()
            .expect("recursive path request should be forwarded");
        let (_header, offset) = rns_wire::header::PacketHeader::unpack(&forwarded).unwrap();
        let payload = &forwarded[offset..];
        assert_eq!(payload.len(), 48);
        assert_eq!(&payload[..16], &requested);
        assert_eq!(
            &payload[16..32],
            &[0x44; 16],
            "recursive request must advertise this transport as requester"
        );
        assert_eq!(&payload[32..48], &tag);
    }

    #[test]
    fn local_destination_path_request_preserves_response_context() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        let (requestor, _requestor_rx) = make_test_interface("requestor");
        actor.interfaces.insert(1, requestor);

        let dest = [0xDA; 16];
        let (event_tx, mut event_rx) = mpsc::channel(4);
        actor.local_destinations.insert(dest);
        actor.destination_channels.insert(dest, event_tx);

        let tag = [0xDB; 16];
        actor.handle_inbound_path_request(&make_path_request_payload_with_tag(dest, None, tag), 1);

        let event = event_rx
            .try_recv()
            .expect("local path request should ask the destination to announce");
        let crate::link_messages::DestinationEvent::AnnounceRequested(request) = event else {
            panic!("expected AnnounceRequested event");
        };
        assert!(request.path_response);
        assert_eq!(request.tag.as_deref(), Some(&tag[..]));
        assert_eq!(request.attached_interface, Some(1));
    }

    #[test]
    fn outbound_attached_sends_only_to_target_interface() {
        let (mut actor, _tx) = TransportActor::new();
        let (iface_a, mut rx_a) = make_test_interface("a");
        actor.interfaces.insert(1, iface_a);
        let (iface_b, mut rx_b) = make_test_interface("b");
        actor.interfaces.insert(2, iface_b);

        let (raw, dest) = make_valid_announce("test.path_response.attached", 0);
        actor.handle_message(TransportMessage::OutboundAttached {
            request: OutboundRequest {
                raw: raw.clone(),
                destination_hash: dest,
            },
            interface_id: 2,
        });

        assert!(
            rx_a.try_recv().is_err(),
            "attached outbound packets must not broadcast to other interfaces"
        );
        assert_eq!(
            rx_b.try_recv()
                .expect("target interface should receive packet"),
            raw
        );
    }

    #[test]
    fn discovery_path_request_is_answered_by_later_matching_announce() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.is_transport_enabled = true;
        actor.transport_identity_hash = Some([0x44; 16]);

        let (mut requestor, mut requestor_rx) = make_test_interface("requestor");
        requestor.mode = InterfaceMode::Gateway;
        actor.interfaces.insert(1, requestor);
        let (mut boundary, mut boundary_rx) = make_test_interface("boundary");
        boundary.mode = InterfaceMode::Boundary;
        actor.interfaces.insert(2, boundary);

        let (announce_raw, dest) = make_valid_announce("test.discovery_path.later_announce", 1);
        let tag = [0xD8; 16];
        actor.handle_inbound_path_request(&make_path_request_payload_with_tag(dest, None, tag), 1);

        assert!(
            actor.discovery_path_requests.contains_key(&dest),
            "unknown recursive path requests must remember the requesting interface"
        );
        let forwarded = boundary_rx
            .try_recv()
            .expect("transport should recursively forward the path request");
        let (_forwarded_header, forwarded_offset) =
            rns_wire::header::PacketHeader::unpack(&forwarded).unwrap();
        assert_eq!(&forwarded[forwarded_offset..forwarded_offset + 16], &dest);

        actor.on_inbound(crate::messages::InboundPacket {
            raw: announce_raw.clone(),
            interface_id: 2,
            rssi: None,
            snr: None,
            q: None,
        });

        let response = requestor_rx
            .try_recv()
            .expect("matching announce should be returned to the original requester");
        let (response_header, response_offset) =
            rns_wire::header::PacketHeader::unpack(&response).unwrap();
        assert_eq!(response_header.destination_hash, dest);
        assert_eq!(
            response_header.context,
            rns_wire::context::PacketContext::PathResponse
        );
        assert_eq!(
            response_header.flags.header_type,
            rns_wire::flags::HeaderType::Header2
        );
        assert_eq!(response_header.transport_id, Some([0x44; 16]));

        let (_announce_header, announce_offset) =
            rns_wire::header::PacketHeader::unpack(&announce_raw).unwrap();
        assert_eq!(
            &response[response_offset..],
            &announce_raw[announce_offset..]
        );
        assert!(
            !actor.discovery_path_requests.contains_key(&dest),
            "a validated discovery response consumes its live requesters once"
        );
        assert!(
            actor.recent_announces[&dest].last_used.is_some(),
            "answering a discovery path request marks the destination used"
        );
    }

    #[test]
    fn discovery_path_requests_expire_on_maintenance_tick() {
        let (mut actor, _tx) = TransportActor::new();
        let requested = [0xD9; 16];
        let (interface, _rx) = make_test_interface("expired requester");
        actor.interfaces.insert(1, interface);
        let clock = crate::test_clock::Clock::at(now_f64());
        assert!(actor.begin_or_join_recursive_discovery(requested, 1, now_f64()));
        clock.set(actor.discovery_path_request(&requested).unwrap().deadline());

        actor.on_tick();

        assert!(
            !actor.discovery_path_requests.contains_key(&requested),
            "waiting discovery path requests should expire after PATH_REQUEST_TIMEOUT"
        );
    }

    #[test]
    fn pending_discovery_pr_queue_caps_at_32() {
        let (mut actor, _tx) = TransportActor::new();
        let now = now_f64();

        for value in 0u8..40 {
            actor.queue_discovery_path_request([value; 16], None, now);
        }

        assert_eq!(actor.pending_discovery_prs.len(), MAX_QUEUED_DISCOVERY_PRS);
        assert_eq!(
            actor
                .pending_discovery_prs
                .front()
                .unwrap()
                .destination_hash,
            [0x00; 16],
            "full queue should retain earlier entries and drop new excess entries"
        );
        assert_eq!(
            actor.pending_discovery_prs.back().unwrap().destination_hash,
            [31; 16]
        );
    }

    #[test]
    fn queued_discovery_prs_emit_at_throttle_cadence() {
        let (mut actor, _tx) = TransportActor::new();
        actor.stamp_policy.stamp_prs = false;
        let (iface, mut rx) = make_test_interface("gateway");
        actor.interfaces.insert(1, iface);
        let now = now_f64();

        actor.queue_discovery_path_request([0xA1; 16], None, now);
        actor.queue_discovery_path_request([0xA2; 16], None, now);

        actor.process_pending_discovery_path_requests(now + DISCOVERY_PR_TX_THROTTLE - 0.01);
        assert!(rx.try_recv().is_err());
        assert_eq!(actor.pending_discovery_prs.len(), 2);

        actor.process_pending_discovery_path_requests(now + DISCOVERY_PR_TX_THROTTLE);
        rx.try_recv()
            .expect("first queued discovery PR should transmit after throttle");
        assert_eq!(actor.pending_discovery_prs.len(), 1);

        actor.process_pending_discovery_path_requests(now + DISCOVERY_PR_TX_THROTTLE + 0.1);
        assert!(rx.try_recv().is_err());
        assert_eq!(actor.pending_discovery_prs.len(), 1);

        actor.process_pending_discovery_path_requests(now + DISCOVERY_PR_TX_THROTTLE * 2.0);
        rx.try_recv()
            .expect("second queued discovery PR should wait for the next throttle window");
        assert!(actor.pending_discovery_prs.is_empty());
    }

    #[test]
    fn queued_discovery_pr_skips_blocked_interface() {
        let (mut actor, _tx) = TransportActor::new();
        actor.stamp_policy.stamp_prs = false;
        let (iface_a, mut rx_a) = make_test_interface("a");
        actor.interfaces.insert(1, iface_a);
        let (iface_b, mut rx_b) = make_test_interface("b");
        actor.interfaces.insert(2, iface_b);
        let (iface_c, mut rx_c) = make_test_interface("c");
        actor.interfaces.insert(3, iface_c);
        let now = now_f64();

        actor.queue_discovery_path_request([0xB1; 16], Some(2), now);
        actor.process_pending_discovery_path_requests(now + DISCOVERY_PR_TX_THROTTLE);

        rx_a.try_recv()
            .expect("unblocked interface should receive queued discovery PR");
        assert!(
            rx_b.try_recv().is_err(),
            "blocked interface must be excluded from rediscovery"
        );
        rx_c.try_recv()
            .expect("other unblocked interface should receive queued discovery PR");
    }

    #[test]
    fn failed_link_missing_path_queues_rediscovery() {
        let (mut actor, _tx) = TransportActor::new();
        let dest = [0xB2; 16];

        actor.handle_expired_unvalidated_link(expired_link(dest, 1, 2), now_f64());

        assert_eq!(actor.pending_discovery_prs.len(), 1);
        assert_eq!(
            actor
                .pending_discovery_prs
                .front()
                .unwrap()
                .destination_hash,
            dest
        );
        assert_eq!(
            actor
                .pending_discovery_prs
                .front()
                .unwrap()
                .blocked_interface,
            None
        );
    }

    #[test]
    fn failed_link_taken_hops_zero_queues_when_not_recently_requested() {
        let (mut actor, _tx) = TransportActor::new();
        let dest = [0xB3; 16];
        actor.path_table.insert(
            dest,
            crate::path_table::PathEntry::new(Some([0xAA; 16]), 2, 2, InterfaceMode::Gateway),
        );
        let now = now_f64();

        actor.handle_expired_unvalidated_link(expired_link(dest, 1, 0), now);
        assert_eq!(actor.pending_discovery_prs.len(), 1);

        let (mut throttled, _tx) = TransportActor::new();
        throttled.path_table.insert(
            dest,
            crate::path_table::PathEntry::new(Some([0xAA; 16]), 2, 2, InterfaceMode::Gateway),
        );
        throttled.path_requests.insert(dest, now);
        throttled.handle_expired_unvalidated_link(expired_link(dest, 1, 0), now);
        assert!(
            throttled.pending_discovery_prs.is_empty(),
            "taken_hops=0 rediscovery should respect PATH_REQUEST_MI"
        );
    }

    #[test]
    fn failed_link_previous_one_hop_destination_marks_unresponsive() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_transport_enabled = true;
        let (mut gateway, _rx) = make_test_interface("gateway");
        gateway.mode = InterfaceMode::Gateway;
        actor.interfaces.insert(1, gateway);
        let dest = [0xB4; 16];
        actor.path_table.insert(
            dest,
            crate::path_table::PathEntry::new(None, 1, 1, InterfaceMode::Gateway),
        );

        actor.handle_expired_unvalidated_link(expired_link(dest, 1, 2), now_f64());

        let request = actor.pending_discovery_prs.front().unwrap();
        assert_eq!(request.destination_hash, dest);
        assert_eq!(request.blocked_interface, Some(1));
        assert_eq!(actor.path_table.get_state(&dest), PathState::Unresponsive);
    }

    #[test]
    fn failed_link_one_hop_initiator_marks_unresponsive() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_transport_enabled = true;
        let (mut gateway, _rx) = make_test_interface("gateway");
        gateway.mode = InterfaceMode::Gateway;
        actor.interfaces.insert(1, gateway);
        let dest = [0xB5; 16];
        actor.path_table.insert(
            dest,
            crate::path_table::PathEntry::new(Some([0xAA; 16]), 2, 2, InterfaceMode::Gateway),
        );

        actor.handle_expired_unvalidated_link(expired_link(dest, 1, 1), now_f64());

        let request = actor.pending_discovery_prs.front().unwrap();
        assert_eq!(request.destination_hash, dest);
        assert_eq!(request.blocked_interface, Some(1));
        assert_eq!(actor.path_table.get_state(&dest), PathState::Unresponsive);
    }

    #[test]
    fn failed_link_boundary_interface_does_not_mark_unresponsive() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_transport_enabled = true;
        let (mut boundary, _rx) = make_test_interface("boundary");
        boundary.mode = InterfaceMode::Boundary;
        actor.interfaces.insert(1, boundary);
        let dest = [0xB6; 16];
        actor.path_table.insert(
            dest,
            crate::path_table::PathEntry::new(None, 1, 1, InterfaceMode::Boundary),
        );

        actor.handle_expired_unvalidated_link(expired_link(dest, 1, 2), now_f64());

        assert_eq!(
            actor
                .pending_discovery_prs
                .front()
                .unwrap()
                .blocked_interface,
            Some(1)
        );
        assert_eq!(actor.path_table.get_state(&dest), PathState::Unknown);
    }

    #[test]
    fn non_transport_leaf_expires_current_path_before_rediscovery() {
        let (mut actor, _tx) = TransportActor::new();
        let dest = [0xB7; 16];
        actor.path_table.insert(
            dest,
            crate::path_table::PathEntry::new(None, 1, 1, InterfaceMode::Gateway),
        );

        actor.handle_expired_unvalidated_link(expired_link(dest, 1, 2), now_f64());

        assert!(!actor.path_table.has_path(&dest));
        assert_eq!(actor.pending_discovery_prs.len(), 1);
    }

    #[test]
    fn path_request_markers_survive_30s_and_expire_after_45s() {
        let (mut actor, _tx) = TransportActor::new();
        let keep = [0xB8; 16];
        let expire = [0xB9; 16];
        let now = now_f64();
        actor.path_requests.insert(keep, now - 44.0);
        actor.path_requests.insert(expire, now - 46.0);

        actor.on_tick();

        assert!(actor.path_requests.contains_key(&keep));
        assert!(!actor.path_requests.contains_key(&expire));
    }

    #[test]
    fn known_path_request_does_not_answer_requestor_next_hop() {
        let dir = std::env::temp_dir().join("rns_path_request_next_hop");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.is_transport_enabled = true;
        actor.transport_identity_hash = Some([0x44; 16]);
        actor.storage_dir = Some(dir.clone());
        actor.kd.attach_storage(&dir);

        let (requestor, mut requestor_rx) = make_test_interface("requestor");
        actor.interfaces.insert(1, requestor);
        let (next_hop_iface, _rx2) = make_test_interface("next_hop_iface");
        actor.interfaces.insert(2, next_hop_iface);

        let next_hop = [0xAB; 16];
        let (raw, dest) = make_valid_announce("test.path.request.next_hop", 1);
        let ph = rns_wire::hash::packet_hash(&raw, rns_wire::flags::HeaderType::Header1);
        crate::store::seed_cached_announce(&dir, &ph, &raw, None).unwrap();
        let mut path_entry =
            crate::path_table::PathEntry::new(Some(next_hop), 2, 2, InterfaceMode::Gateway);
        path_entry.packet_hash = Some(ph);
        actor.path_table.insert(dest, path_entry);
        actor.recent_announces.insert(
            dest,
            RecentAnnounce {
                dest_hash: dest,
                hops: 2,
                app_data: None,
                timestamp: now_f64(),
                public_key: None,
                ratchet: None,
                ratchet_received: None,
                packet_hash: Some(ph),
                is_path_response: false,
                retained: false,
                last_used: None,
                name_hash: [0u8; 10],
                stamp: None,
                stamp_value: 0.0,
                lr_cost: None,
                facts_known: true,
                emitted: None,
            },
        );

        actor.handle_inbound_path_request(&make_path_request_payload(dest, Some(next_hop)), 1);
        assert!(
            requestor_rx.try_recv().is_err(),
            "must not answer a path request when the requestor is our next hop"
        );
        assert!(actor.recent_announces[&dest].last_used.is_none());

        actor.handle_inbound_path_request(
            &make_path_request_payload_with_tag(dest, Some([0xCD; 16]), [0xB6; 16]),
            1,
        );
        assert!(
            requestor_rx.try_recv().is_err(),
            "known path responses should be grace-queued, not sent immediately"
        );
        let queued = actor
            .announce_table
            .get(&dest)
            .expect("known path response should be queued");
        assert!(queued.block_rebroadcast);
        assert_eq!(queued.attached_interface, Some(1));
        assert!(
            actor.recent_announces[&dest].last_used.is_some(),
            "answering a path request marks the destination used"
        );

        actor.flush_pending_announces();
        let response = requestor_rx
            .try_recv()
            .expect("non-looping requestor should receive a path response");
        assert!(actor.announce_table.get(&dest).is_none());
        let (header, _) = rns_wire::header::PacketHeader::unpack(&response).unwrap();
        assert_eq!(
            header.context,
            rns_wire::context::PacketContext::PathResponse
        );
        assert_eq!(
            header.flags.header_type,
            rns_wire::flags::HeaderType::Header2
        );
        assert_eq!(header.transport_id, Some([0x44; 16]));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A known path whose announce cannot be read is answered by ignoring the
    /// request (Transport.path_request): no search, nothing left in flight, so
    /// the next request reads the cache again.
    #[test]
    fn uncached_known_path_is_ignored_without_holding_the_in_flight_gate() {
        for mode in [InterfaceMode::Gateway, InterfaceMode::Full] {
            let dir = std::env::temp_dir().join(format!("rns_path_request_cache_miss_{mode:?}"));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();

            let (mut actor, _tx) = TransportActor::new();
            without_stamp_enforcement(&mut actor);
            actor.is_transport_enabled = true;
            actor.transport_identity_hash = Some([0x44; 16]);
            actor.storage_dir = Some(dir.clone());
            actor.kd.attach_storage(&dir);

            let (mut requestor, _requestor_rx) = make_test_interface("requestor");
            requestor.mode = mode;
            requestor.ingress = crate::ingress::IngressController::disabled();
            actor.interfaces.insert(1, requestor);
            let (mut boundary, mut boundary_rx) = make_test_interface("boundary");
            boundary.mode = InterfaceMode::Boundary;
            actor.interfaces.insert(2, boundary);

            let (raw, dest) = make_valid_announce("test.path.request.cache_miss", 1);
            let ph = rns_wire::hash::packet_hash(&raw, rns_wire::flags::HeaderType::Header1);
            let mut path_entry =
                crate::path_table::PathEntry::new(Some([0xAB; 16]), 2, 2, InterfaceMode::Full);
            path_entry.packet_hash = Some(ph);
            actor.path_table.insert(dest, path_entry);
            let request =
                |tag: u8| make_path_request_payload_with_tag(dest, Some([0xCD; 16]), [tag; 16]);

            for tag in [0xA1, 0xB2] {
                actor.handle_inbound_path_request(&request(tag), 1);
                assert!(boundary_rx.try_recv().is_err(), "{mode:?}");
                assert!(actor.announce_table.get(&dest).is_none(), "{mode:?}");
                assert!(
                    !actor.discovery_path_requests.contains_key(&dest),
                    "{mode:?}"
                );
                assert!(
                    !actor.inflight_path_requests.contains_key(&dest),
                    "{mode:?}"
                );
            }

            crate::store::seed_cached_announce(&dir, &ph, &raw, None).unwrap();
            actor.handle_inbound_path_request(&request(0xC3), 1);
            let entry = actor
                .announce_table
                .get(&dest)
                .expect("answered once readable");
            assert_eq!(entry.retries, PATHFINDER_R, "{mode:?}");

            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Transport.py queues a path response with `PATHFINDER_R` retries, so
    /// hearing other nodes answer first cancels it.
    #[test]
    fn overheard_answers_cancel_a_queued_path_response() {
        for (copies, raw_hops) in [(2u8, 2u8), (1, 3)] {
            let dir =
                std::env::temp_dir().join(format!("rns_path_response_cancel_{copies}_{raw_hops}"));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();

            let (mut actor, _tx) = TransportActor::new();
            without_stamp_enforcement(&mut actor);
            actor.is_transport_enabled = true;
            actor.transport_identity_hash = Some([0x44; 16]);
            actor.storage_dir = Some(dir.clone());
            actor.kd.attach_storage(&dir);
            let (requestor, _requestor_rx) = make_test_interface("requestor");
            actor.interfaces.insert(1, requestor);
            let (next_hop_iface, _rx2) = make_test_interface("next_hop_iface");
            actor.interfaces.insert(2, next_hop_iface);

            let (raw, dest) = make_valid_announce("test.path.response.cancel", 1);
            let ph = rns_wire::hash::packet_hash(&raw, rns_wire::flags::HeaderType::Header1);
            crate::store::seed_cached_announce(&dir, &ph, &raw, None).unwrap();
            let mut path_entry =
                crate::path_table::PathEntry::new(Some([0xAB; 16]), 2, 2, InterfaceMode::Gateway);
            path_entry.packet_hash = Some(ph);
            // The path came from this announce, so the copies heard below are replays.
            let blob_at = rns_wire::constants::HEADER_MINSIZE + 64 + 10;
            path_entry.add_random_blob(raw[blob_at..blob_at + 10].try_into().unwrap());
            actor.path_table.insert(dest, path_entry);

            actor.handle_inbound_path_request(&make_path_request_payload(dest, None), 1);
            assert!(actor.announce_table.get(&dest).is_some());

            for relay in 0..copies {
                let mut heard = vec![raw[0] | 0x50, raw_hops];
                heard.extend_from_slice(&[0x60 + relay; 16]);
                heard.extend_from_slice(&raw[2..]);
                actor.on_inbound(InboundPacket {
                    raw: Bytes::from(heard),
                    interface_id: 1,
                    rssi: None,
                    snr: None,
                    q: None,
                });
            }
            assert!(
                actor.announce_table.get(&dest).is_none(),
                "copies={copies} raw_hops={raw_hops}"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A requester repeating faster than the grace still gets an answer: the
    /// queued answer keeps its time instead of restarting the grace.
    #[test]
    fn repeated_path_requests_do_not_postpone_the_answer() {
        let dir = std::env::temp_dir().join("rns_path_response_repeat");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.is_transport_enabled = true;
        actor.transport_identity_hash = Some([0x44; 16]);
        actor.storage_dir = Some(dir.clone());
        actor.kd.attach_storage(&dir);
        let (mut requestor, mut requestor_rx) = make_test_interface("requestor");
        requestor.ingress = crate::ingress::IngressController::disabled();
        actor.interfaces.insert(1, requestor);
        let (next_hop_iface, _rx2) = make_test_interface("next_hop_iface");
        actor.interfaces.insert(2, next_hop_iface);

        let (raw, dest) = make_valid_announce("test.path.response.repeat", 1);
        let ph = rns_wire::hash::packet_hash(&raw, rns_wire::flags::HeaderType::Header1);
        crate::store::seed_cached_announce(&dir, &ph, &raw, None).unwrap();
        let mut path_entry =
            crate::path_table::PathEntry::new(Some([0xAB; 16]), 2, 2, InterfaceMode::Gateway);
        path_entry.packet_hash = Some(ph);
        actor.path_table.insert(dest, path_entry);

        // Requests every 0.5 s, ticks every 0.25 s: no tick falls inside a
        // restarted 0.4 s grace.
        let start = now_f64();
        let clock = crate::test_clock::Clock::at(start);
        actor.last_announces_check = start;
        let mut answered = false;
        for step in 0..=80u8 {
            clock.set(start + f64::from(step) * 0.05);
            if step % 10 == 0 {
                let tag = [step.wrapping_add(1); 16];
                actor.handle_inbound_path_request(
                    &make_path_request_payload_with_tag(dest, None, tag),
                    1,
                );
            }
            if step % 5 == 0 {
                actor.on_tick();
            }
            while let Ok(sent) = requestor_rx.try_recv() {
                let (header, _) = rns_wire::header::PacketHeader::unpack(&sent).unwrap();
                answered |= header.destination_hash == dest
                    && header.context == rns_wire::context::PacketContext::PathResponse;
            }
            if answered {
                break;
            }
        }
        assert!(answered, "a path response reaches the requester");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn known_path_response_restores_displaced_announce() {
        let dir = std::env::temp_dir().join("rns_path_request_held");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.is_transport_enabled = true;
        actor.transport_identity_hash = Some([0x44; 16]);
        actor.storage_dir = Some(dir.clone());
        actor.kd.attach_storage(&dir);

        let (requestor, mut requestor_rx) = make_test_interface("requestor");
        actor.interfaces.insert(1, requestor);
        let (next_hop_iface, _rx2) = make_test_interface("next_hop_iface");
        actor.interfaces.insert(2, next_hop_iface);

        let (raw, dest) = make_valid_announce("test.path.request.held", 1);
        let ph = rns_wire::hash::packet_hash(&raw, rns_wire::flags::HeaderType::Header1);
        crate::store::seed_cached_announce(&dir, &ph, &raw, None).unwrap();
        let mut path_entry =
            crate::path_table::PathEntry::new(Some([0xAB; 16]), 2, 2, InterfaceMode::Gateway);
        path_entry.packet_hash = Some(ph);
        actor.path_table.insert(dest, path_entry);
        actor.recent_announces.insert(
            dest,
            RecentAnnounce {
                dest_hash: dest,
                hops: 2,
                app_data: None,
                timestamp: now_f64(),
                public_key: None,
                ratchet: None,
                ratchet_received: None,
                packet_hash: Some(ph),
                is_path_response: false,
                retained: false,
                last_used: None,
                name_hash: [0u8; 10],
                stamp: None,
                stamp_value: 0.0,
                lr_cost: None,
                facts_known: true,
                emitted: None,
            },
        );

        let held_raw = vec![0xAA, 0xBB, 0xCC];
        actor.announce_table.insert(
            dest,
            crate::announce::AnnounceEntry {
                timestamp: now_f64(),
                retransmit_timeout: now_f64() + 10.0,
                retries: 0,
                hops: 1,
                packet_raw: held_raw.clone(),
                local_rebroadcasts: 0,
                block_rebroadcast: false,
                attached_interface: None,
                source_interface: Some(2),
                packet_hash: [0; 32],
                dedup_interfaces: Vec::new(),
            },
        );

        actor.handle_inbound_path_request(&make_path_request_payload(dest, None), 1);

        let queued_response = actor
            .announce_table
            .get(&dest)
            .expect("path response should temporarily occupy announce table");
        assert!(queued_response.block_rebroadcast);
        assert_eq!(queued_response.attached_interface, Some(1));
        assert!(
            actor.held_announces.contains_key(&dest),
            "normal queued announce should be held while path response is served"
        );

        actor.flush_pending_announces();
        requestor_rx
            .try_recv()
            .expect("requestor should receive queued path response");

        let restored = actor
            .announce_table
            .get(&dest)
            .expect("held normal announce should be restored after path response send");
        assert!(!restored.block_rebroadcast);
        assert_eq!(restored.packet_raw, held_raw);
        assert!(!actor.held_announces.contains_key(&dest));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn known_path_request_not_answered_on_same_roaming_interface() {
        let dir = std::env::temp_dir().join("rns_path_request_roaming");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (mut actor, _tx) = TransportActor::new();
        actor.is_transport_enabled = true;
        // Cached announce is fully available — only the roaming rule may block.
        actor.storage_dir = Some(dir.clone());
        actor.kd.attach_storage(&dir);

        let (mut roaming, mut roaming_rx) = make_test_interface("roaming");
        roaming.mode = InterfaceMode::Roaming;
        actor.interfaces.insert(1, roaming);

        let (raw, dest) = make_valid_announce("test.path.request.roaming", 1);
        let ph = rns_wire::hash::packet_hash(&raw, rns_wire::flags::HeaderType::Header1);
        crate::store::seed_cached_announce(&dir, &ph, &raw, None).unwrap();
        let mut path_entry = crate::path_table::PathEntry::new(None, 1, 1, InterfaceMode::Roaming);
        path_entry.packet_hash = Some(ph);
        actor.path_table.insert(dest, path_entry);
        actor.recent_announces.insert(
            dest,
            RecentAnnounce {
                dest_hash: dest,
                hops: 1,
                app_data: None,
                timestamp: now_f64(),
                public_key: None,
                ratchet: None,
                ratchet_received: None,
                packet_hash: Some(ph),
                is_path_response: false,
                retained: false,
                last_used: None,
                name_hash: [0u8; 10],
                stamp: None,
                stamp_value: 0.0,
                lr_cost: None,
                facts_known: true,
                emitted: None,
            },
        );

        actor.handle_inbound_path_request(&make_path_request_payload(dest, None), 1);
        assert!(
            roaming_rx.try_recv().is_err(),
            "roaming interface should not answer with a path learned on itself"
        );
        assert!(
            actor.announce_table.get(&dest).is_none(),
            "roaming rule must block the queued path response, not just the send"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn local_client_announce_rebroadcasts_without_transport_mode() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.transport_identity_hash = Some([0x44; 16]);

        let (mut local_client, mut local_rx) = make_test_interface("SharedInstanceServer/client_2");
        local_client.role = InterfaceRole::LocalClient;
        actor.interfaces.insert(1, local_client);
        let (gateway, mut gateway_rx) = make_test_interface("gateway");
        actor.interfaces.insert(2, gateway);

        let (raw, _dest) = make_valid_announce("test.shared.local_announce", 0);
        actor.on_inbound(crate::messages::InboundPacket {
            raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        actor.on_tick();

        assert!(
            local_rx.try_recv().is_err(),
            "local-client announce must not echo back to its origin"
        );
        let forwarded = gateway_rx
            .try_recv()
            .expect("local-client announce should be sent to external interfaces");
        let (header, _) = rns_wire::header::PacketHeader::unpack(&forwarded).unwrap();
        assert_eq!(
            header.flags.packet_type,
            rns_wire::flags::PacketType::Announce
        );
        assert_eq!(header.hops, 0);
    }

    #[test]
    fn external_announce_replays_to_local_client_with_transport_identity() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.transport_identity_hash = Some([0x55; 16]);

        let (external, _external_rx) = make_test_interface("external");
        actor.interfaces.insert(1, external);
        let (mut local_client, mut local_rx) = make_test_interface("SharedInstanceServer/client_3");
        local_client.role = InterfaceRole::LocalClient;
        actor.interfaces.insert(2, local_client);

        let (raw, dest) = make_valid_announce("test.shared.external_announce", 1);
        actor.on_inbound(crate::messages::InboundPacket {
            raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        let replay = local_rx
            .try_recv()
            .expect("external announce should be replayed to local clients");
        let (header, _) = rns_wire::header::PacketHeader::unpack(&replay).unwrap();
        assert_eq!(header.destination_hash, dest);
        assert_eq!(
            header.flags.header_type,
            rns_wire::flags::HeaderType::Header2
        );
        assert_eq!(header.transport_id, Some([0x55; 16]));
        assert_eq!(header.context, rns_wire::context::PacketContext::None);
    }

    #[test]
    fn local_client_path_request_forwards_without_transport_mode() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.stamp_policy.stamp_prs = false;
        let (mut local_client, _local_rx) = make_test_interface("SharedInstanceServer/client_4");
        local_client.role = InterfaceRole::LocalClient;
        actor.interfaces.insert(1, local_client);
        let (gateway, mut gateway_rx) = make_test_interface("gateway");
        actor.interfaces.insert(2, gateway);

        let requested = [0x33; 16];
        actor.handle_inbound_path_request(&make_path_request_payload(requested, None), 1);

        let forwarded = gateway_rx
            .try_recv()
            .expect("shared instance must forward local-client path requests");
        let (header, offset) = rns_wire::header::PacketHeader::unpack(&forwarded).unwrap();
        assert_eq!(
            header.destination_hash,
            rns_identity::destination::Destination::hash_from_name_and_identity(
                "rnstransport.path.request",
                None
            )
        );
        assert_eq!(&forwarded[offset..offset + 16], &requested);
    }

    #[test]
    fn external_path_request_for_local_client_round_trips_path_response() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.transport_identity_hash = Some([0x66; 16]);

        let (mut local_client, mut local_rx) = make_test_interface("SharedInstanceServer/client_5");
        local_client.role = InterfaceRole::LocalClient;
        actor.interfaces.insert(1, local_client);
        let (external, mut external_rx) = make_test_interface("external");
        actor.interfaces.insert(2, external);

        let (raw, dest) = make_valid_announce("test.shared.local_path_response", 0);
        actor.path_table.insert(
            dest,
            crate::path_table::PathEntry::new(None, 0, 1, InterfaceMode::Gateway),
        );

        actor.recent_announces.insert(
            dest,
            RecentAnnounce {
                dest_hash: dest,
                hops: 0,
                app_data: None,
                timestamp: now_f64(),
                public_key: None,
                ratchet: None,
                ratchet_received: None,
                packet_hash: None,
                is_path_response: false,
                retained: false,
                last_used: None,
                name_hash: [0u8; 10],
                stamp: None,
                stamp_value: 0.0,
                lr_cost: None,
                facts_known: true,
                emitted: None,
            },
        );

        actor.handle_inbound_path_request(&make_path_request_payload(dest, None), 2);
        assert!(
            actor.pending_local_path_requests.contains_key(&dest),
            "external request for a local-client destination should be tracked"
        );
        assert!(
            actor.recent_announces[&dest].last_used.is_some(),
            "a path request for a local client's destination marks it used"
        );
        assert!(
            local_rx.try_recv().is_ok(),
            "external path request should be forwarded to local clients"
        );

        let mut response_raw = raw.to_vec();
        response_raw[rns_wire::constants::HEADER_MINSIZE - 1] =
            rns_wire::context::PacketContext::PathResponse.to_byte();
        actor.on_inbound(crate::messages::InboundPacket {
            raw: Bytes::from(response_raw),
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        assert!(
            external_rx.try_recv().is_err(),
            "the path response is not sent straight to the requester"
        );
        assert!(!actor.pending_local_path_requests.contains_key(&dest));
        actor.last_announces_check = 0.0;
        actor.on_tick();
        let response = external_rx
            .try_recv()
            .expect("the announce table answers the requester");
        let (header, _) = rns_wire::header::PacketHeader::unpack(&response).unwrap();
        assert_eq!(header.destination_hash, dest);
        assert_eq!(
            header.context,
            rns_wire::context::PacketContext::PathResponse
        );
        assert_eq!(
            header.flags.header_type,
            rns_wire::flags::HeaderType::Header2
        );
        assert_eq!(header.transport_id, Some([0x66; 16]));
    }

    #[test]
    fn shared_connection_lost_clears_state_without_deregistering_peer() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_shared_instance = true;

        let (mut shared_peer, _rx) = make_test_interface("SharedInstanceClient");
        shared_peer.role = InterfaceRole::SharedInstancePeer;
        shared_peer.online = Some(Arc::new(AtomicBool::new(false)));
        actor.interfaces.insert(1, shared_peer);
        actor.path_table.insert(
            [0x11; 16],
            crate::path_table::PathEntry::new(None, 1, 1, InterfaceMode::Gateway),
        );
        actor.reverse_table.insert([0x22; 16], 1, None);
        actor.pending_local_path_requests.insert([0x33; 16], 1);
        let link_id = [0x34; 16];
        let (lifecycle_tx, mut lifecycle_rx) = mpsc::unbounded_channel();
        assert_eq!(
            actor.bind_link_endpoint(
                LinkEndpointBinding {
                    interface_owner: actor.interfaces.get(&(1)).map(|entry| entry.owner.id()),

                    link_id,
                    interface_id: 1,
                    role: LinkEndpointRole::Initiator,
                },
                lifecycle_tx,
            ),
            crate::messages::LinkEndpointBindResult::Bound
        );

        actor.handle_message(owned_event(
            &actor,
            1,
            TransportMessage::SharedConnectionLost,
        ));

        assert!(!actor.is_shared_instance);
        assert!(actor.shared_instance_client_mode);
        assert!(
            actor.interfaces.contains_key(&1),
            "connection-loss events should suspend shared routing without deleting the peer"
        );
        assert!(actor.path_table.is_empty());
        assert!(actor.reverse_table.is_empty());
        assert!(actor.pending_local_path_requests.is_empty());
        assert_eq!(
            lifecycle_rx.try_recv().unwrap().reason,
            LinkEndpointTerminalReason::InterfaceOffline
        );
        assert!(lifecycle_rx.try_recv().is_err());
    }

    #[test]
    fn shared_instance_peer_deregister_clears_shared_route_state() {
        let (mut actor, _tx) = TransportActor::new();
        actor.is_shared_instance = true;

        let (mut shared_peer, _rx) = make_test_interface("SharedInstanceClient");
        shared_peer.role = InterfaceRole::SharedInstancePeer;
        actor.interfaces.insert(1, shared_peer);
        actor.path_table.insert(
            [0x11; 16],
            crate::path_table::PathEntry::new(None, 1, 1, InterfaceMode::Gateway),
        );
        actor.reverse_table.insert([0x22; 16], 1, None);
        actor.pending_local_path_requests.insert([0x33; 16], 1);

        actor.handle_message(owned_event(
            &actor,
            1,
            TransportMessage::DeregisterInterface { id: 1 },
        ));

        assert!(!actor.is_shared_instance);
        assert!(actor.path_table.is_empty());
        assert!(actor.reverse_table.is_empty());
        assert!(actor.pending_local_path_requests.is_empty());
    }

    /// Build a valid announce on `app_name` from the supplied identity. Returns
    /// `(raw_packet, dest_hash)`. Used by the aspect-filter dispatch tests so
    /// one identity can announce under several aspects within a single test.
    fn make_announce_for(
        identity: &rns_identity::identity::Identity,
        app_name: &str,
        hops: u8,
    ) -> (Bytes, [u8; 16]) {
        make_announce_for_context(
            identity,
            app_name,
            hops,
            rns_wire::context::PacketContext::None,
        )
    }

    fn make_announce_for_context(
        identity: &rns_identity::identity::Identity,
        app_name: &str,
        hops: u8,
        context: rns_wire::context::PacketContext,
    ) -> (Bytes, [u8; 16]) {
        let dest_hash = rns_identity::destination::Destination::hash_from_name_and_identity(
            app_name,
            Some(&identity.hash),
        );
        let announce_data =
            rns_identity::announce::AnnounceData::create(identity, app_name, None, None).unwrap();
        let payload = announce_data.pack();

        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Single,
                packet_type: rns_wire::flags::PacketType::Announce,
            },
            hops,
            transport_id: None,
            destination_hash: dest_hash,
            context,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&payload);
        (Bytes::from(raw), dest_hash)
    }

    #[test]
    fn dispatch_with_no_filter_receives_all() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        let (mut entry, _rx) = make_test_interface("test_iface");
        entry.ingress = crate::ingress::IngressController::disabled();
        actor.interfaces.insert(1, entry);

        let (htx, mut hrx) = mpsc::channel(8);
        actor.announce_handlers.push(AnnounceHandlerRegistration {
            id: crate::messages::AnnounceHandlerId(0),
            ownership: AnnounceHandlerOwnership::Subscription,
            aspect_filter: None,
            receive_path_responses: false,
            tx: htx,
            dropped_events: Arc::new(AtomicU64::new(0)),
            paused: Arc::new(AtomicBool::new(false)),
        });

        let identity = rns_identity::identity::Identity::new();
        for aspect in &["lxmf.delivery", "lxmf.propagation", "nomadnetwork.node"] {
            let (raw, _dh) = make_announce_for(&identity, aspect, 1);
            actor.on_inbound(crate::messages::InboundPacket {
                raw,
                interface_id: 1,
                rssi: None,
                snr: None,
                q: None,
            });
        }

        let mut received = 0;
        while hrx.try_recv().is_ok() {
            received += 1;
        }
        assert_eq!(received, 3, "None-filter handler must receive all aspects");
    }

    #[test]
    fn own_announce_is_validated_and_remembered_without_a_path() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        let (mut entry, _rx) = make_test_interface("test_iface");
        entry.ingress = crate::ingress::IngressController::disabled();
        actor.interfaces.insert(1, entry);
        let identity = rns_identity::identity::Identity::new();
        let (raw, dest_hash) = make_announce_for(&identity, "own.app", 1);
        actor.local_destinations.insert(dest_hash);

        let mut forged = raw.to_vec();
        let last = forged.len() - 1;
        forged[last] ^= 0x01;
        for raw in [Bytes::from(forged), raw] {
            actor.on_inbound(crate::messages::InboundPacket {
                raw,
                interface_id: 1,
                rssi: None,
                snr: None,
                q: None,
            });
        }

        assert_eq!(actor.interfaces[&1].protocol_violations, 1);
        assert!(actor.recent_announces.contains_key(&dest_hash));
        assert!(actor.path_table.get(&dest_hash).is_none());
    }

    #[test]
    fn bounded_announce_subscription_counts_drops_and_reaps_closed_receiver() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        let (mut entry, _rx) = make_test_interface("test_iface");
        entry.ingress = crate::ingress::IngressController::disabled();
        actor.interfaces.insert(1, entry);

        let (callback_tx, callback_rx) = mpsc::channel(1);
        let dropped_events = Arc::new(AtomicU64::new(0));
        let (result_tx, mut result_rx) = tokio::sync::oneshot::channel();
        actor.handle_message(TransportMessage::RegisterAnnounceSubscription {
            aspect_filter: Some("test.subscription".into()),
            receive_path_responses: false,
            callback_tx,
            dropped_events: Arc::clone(&dropped_events),
            paused: Arc::new(AtomicBool::new(false)),
            result_tx,
        });
        let _id = result_rx.try_recv().unwrap();

        for _ in 0..2 {
            let identity = rns_identity::identity::Identity::new();
            let (raw, _) = make_announce_for(&identity, "test.subscription", 1);
            actor.on_inbound(crate::messages::InboundPacket {
                raw,
                interface_id: 1,
                rssi: None,
                snr: None,
                q: None,
            });
        }
        assert_eq!(dropped_events.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(actor.announce_handlers.len(), 1);

        drop(callback_rx);
        let identity = rns_identity::identity::Identity::new();
        let (raw, _) = make_announce_for(&identity, "test.subscription", 1);
        actor.on_inbound(crate::messages::InboundPacket {
            raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        assert!(actor.announce_handlers.is_empty());
    }

    #[test]
    fn dispatch_with_filter_only_matching_aspect() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        let (entry, _rx) = make_test_interface("test_iface");
        actor.interfaces.insert(1, entry);

        let (htx, mut hrx) = mpsc::channel(8);
        actor.announce_handlers.push(AnnounceHandlerRegistration {
            id: crate::messages::AnnounceHandlerId(0),
            ownership: AnnounceHandlerOwnership::Subscription,
            aspect_filter: Some("lxmf.delivery".to_string()),
            receive_path_responses: false,
            tx: htx,
            dropped_events: Arc::new(AtomicU64::new(0)),
            paused: Arc::new(AtomicBool::new(false)),
        });

        let identity = rns_identity::identity::Identity::new();
        let (raw_delivery, dh_delivery) = make_announce_for(&identity, "lxmf.delivery", 1);
        let (raw_prop, _) = make_announce_for(&identity, "lxmf.propagation", 1);
        let (raw_nomad, _) = make_announce_for(&identity, "nomadnetwork.node", 1);

        for raw in [raw_delivery, raw_prop, raw_nomad] {
            actor.on_inbound(crate::messages::InboundPacket {
                raw,
                interface_id: 1,
                rssi: None,
                snr: None,
                q: None,
            });
        }

        let mut events = Vec::new();
        while let Ok(ev) = hrx.try_recv() {
            events.push(ev);
        }
        assert_eq!(
            events.len(),
            1,
            "filtered handler must only receive matching aspect"
        );
        assert_eq!(events[0].destination_hash, dh_delivery);
        assert_eq!(
            events[0].name_hash,
            rns_identity::name_hash::name_hash("lxmf.delivery")
        );
    }

    #[test]
    fn multiple_handlers_independent_filters() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        let (entry, _rx) = make_test_interface("test_iface");
        actor.interfaces.insert(1, entry);

        let (h_del_tx, mut h_del_rx) = mpsc::channel(8);
        let (h_prop_tx, mut h_prop_rx) = mpsc::channel(8);
        actor.announce_handlers.push(AnnounceHandlerRegistration {
            id: crate::messages::AnnounceHandlerId(0),
            ownership: AnnounceHandlerOwnership::Subscription,
            aspect_filter: Some("lxmf.delivery".to_string()),
            receive_path_responses: false,
            tx: h_del_tx,
            dropped_events: Arc::new(AtomicU64::new(0)),
            paused: Arc::new(AtomicBool::new(false)),
        });
        actor.announce_handlers.push(AnnounceHandlerRegistration {
            id: crate::messages::AnnounceHandlerId(1),
            ownership: AnnounceHandlerOwnership::Subscription,
            aspect_filter: Some("lxmf.propagation".to_string()),
            receive_path_responses: false,
            tx: h_prop_tx,
            dropped_events: Arc::new(AtomicU64::new(0)),
            paused: Arc::new(AtomicBool::new(false)),
        });

        let identity = rns_identity::identity::Identity::new();
        let (raw_delivery, dh_delivery) = make_announce_for(&identity, "lxmf.delivery", 1);
        let (raw_prop, dh_prop) = make_announce_for(&identity, "lxmf.propagation", 1);

        for raw in [raw_delivery, raw_prop] {
            actor.on_inbound(crate::messages::InboundPacket {
                raw,
                interface_id: 1,
                rssi: None,
                snr: None,
                q: None,
            });
        }

        let del_events: Vec<_> = std::iter::from_fn(|| h_del_rx.try_recv().ok()).collect();
        let prop_events: Vec<_> = std::iter::from_fn(|| h_prop_rx.try_recv().ok()).collect();

        assert_eq!(del_events.len(), 1, "delivery handler sees one event");
        assert_eq!(del_events[0].destination_hash, dh_delivery);
        assert_eq!(prop_events.len(), 1, "propagation handler sees one event");
        assert_eq!(prop_events[0].destination_hash, dh_prop);
    }

    #[test]
    fn path_response_handler_requires_opt_in() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        let (entry, _rx) = make_test_interface("test_iface");
        actor.interfaces.insert(1, entry);

        let (default_tx, mut default_rx) = mpsc::channel(8);
        actor.announce_handlers.push(AnnounceHandlerRegistration {
            id: crate::messages::AnnounceHandlerId(0),
            ownership: AnnounceHandlerOwnership::Subscription,
            aspect_filter: None,
            receive_path_responses: false,
            tx: default_tx,
            dropped_events: Arc::new(AtomicU64::new(0)),
            paused: Arc::new(AtomicBool::new(false)),
        });
        let (opt_in_tx, mut opt_in_rx) = mpsc::channel(8);
        actor.announce_handlers.push(AnnounceHandlerRegistration {
            id: crate::messages::AnnounceHandlerId(1),
            ownership: AnnounceHandlerOwnership::Subscription,
            aspect_filter: None,
            receive_path_responses: true,
            tx: opt_in_tx,
            dropped_events: Arc::new(AtomicU64::new(0)),
            paused: Arc::new(AtomicBool::new(false)),
        });

        let identity = rns_identity::identity::Identity::new();
        let (raw, dest_hash) = make_announce_for_context(
            &identity,
            "test.path_response.handler",
            1,
            rns_wire::context::PacketContext::PathResponse,
        );
        let expected_hash = rns_wire::hash::packet_hash(&raw, rns_wire::flags::HeaderType::Header1);
        let expected_emitted = announce_emitted_from_raw(&raw).unwrap();
        actor.on_inbound(crate::messages::InboundPacket {
            raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        assert!(
            default_rx.try_recv().is_err(),
            "path responses must not reach default handlers"
        );
        let event = opt_in_rx
            .try_recv()
            .expect("opt-in handler should receive path response");
        assert_eq!(event.destination_hash, dest_hash);
        assert_eq!(event.announce_packet_hash, expected_hash);
        assert!(event.is_path_response);
        assert_eq!(event.emitted, expected_emitted);
    }

    #[test]
    fn handler_event_carries_the_stamped_emission_time() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        let (entry, _rx) = make_test_interface("test_iface");
        actor.interfaces.insert(1, entry);

        let (htx, mut hrx) = mpsc::channel(8);
        actor.announce_handlers.push(AnnounceHandlerRegistration {
            id: crate::messages::AnnounceHandlerId(0),
            ownership: AnnounceHandlerOwnership::Subscription,
            aspect_filter: None,
            receive_path_responses: false,
            tx: htx,
            dropped_events: Arc::new(AtomicU64::new(0)),
            paused: Arc::new(AtomicBool::new(false)),
        });

        let emitted = 1_700_000_000;
        let identity = rns_identity::identity::Identity::new();
        let (raw, _) = make_announce_for_with_random_blob(
            &identity,
            "test.emitted",
            1,
            random_blob(0x33, emitted),
        );
        actor.on_inbound(crate::messages::InboundPacket {
            raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        assert_eq!(hrx.try_recv().unwrap().emitted, emitted);
    }

    /// Once the path is gone an older announce is accepted again (Transport.py)
    /// and refreshes the cache, so the entry carries its own, older emission.
    #[test]
    fn cached_announce_reports_the_emission_of_the_packet_that_refreshed_it() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        let (entry, _rx) = make_test_interface("test_iface");
        actor.interfaces.insert(1, entry);
        let identity = rns_identity::identity::Identity::new();
        for (prefix, emitted) in [(0x41, 1_700_000_100), (0x42, 1_700_000_000)] {
            let (raw, dest_hash) = make_announce_for_with_random_blob(
                &identity,
                "test.emitted",
                1,
                random_blob(prefix, emitted),
            );
            actor.on_inbound(crate::messages::InboundPacket {
                raw,
                interface_id: 1,
                rssi: None,
                snr: None,
                q: None,
            });
            let crate::messages::TransportQueryResponse::Announces(entries) =
                actor.handle_query(crate::messages::TransportQuery::GetRecentAnnounces)
            else {
                panic!("expected Announces");
            };
            let cached = entries.iter().find(|e| e.dest_hash == dest_hash).unwrap();
            assert_eq!(cached.emitted, Some(emitted));
            actor.path_table.remove(&dest_hash);
        }
    }

    #[test]
    fn path_response_bypasses_announce_rate_limit() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.is_transport_enabled = true;

        let (mut entry, _rx) = make_test_interface("limited_iface");
        entry.announce_rate_target = Some(999.0);
        entry.announce_rate_grace = Some(0);
        entry.announce_rate_penalty = Some(60.0);
        actor.interfaces.insert(1, entry);

        let (handler_tx, mut handler_rx) = mpsc::channel(8);
        actor.announce_handlers.push(AnnounceHandlerRegistration {
            id: crate::messages::AnnounceHandlerId(0),
            ownership: AnnounceHandlerOwnership::Subscription,
            aspect_filter: None,
            receive_path_responses: true,
            tx: handler_tx,
            dropped_events: Arc::new(AtomicU64::new(0)),
            paused: Arc::new(AtomicBool::new(false)),
        });

        let identity = rns_identity::identity::Identity::new();
        let (raw, dest_hash) = make_announce_for_context(
            &identity,
            "test.path_response.rate",
            1,
            rns_wire::context::PacketContext::PathResponse,
        );
        assert!(
            !actor
                .rate_table
                .check_interface_rate(dest_hash, 999.0, 0, 60.0)
        );
        assert!(
            actor
                .rate_table
                .check_interface_rate(dest_hash, 999.0, 0, 60.0),
            "precondition: destination is rate-blocked before path response arrives"
        );

        actor.on_inbound(crate::messages::InboundPacket {
            raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        assert!(
            actor.path_table.has_path(&dest_hash),
            "path response must still teach the path while rate-blocked"
        );
        assert!(
            actor.recent_announces.contains_key(&dest_hash),
            "path response must still update announce cache while rate-blocked"
        );
        assert!(
            actor.announce_table.get(&dest_hash).is_none(),
            "path responses are not queued for normal rebroadcast"
        );
        assert!(
            handler_rx.try_recv().unwrap().is_path_response,
            "opt-in handlers still receive rate-blocked path responses"
        );
    }

    #[test]
    fn rate_limited_live_announce_still_learns_but_does_not_rebroadcast() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        actor.is_transport_enabled = true;

        let (mut entry, _rx) = make_test_interface("limited_iface");
        entry.announce_rate_target = Some(999.0);
        entry.announce_rate_grace = Some(0);
        entry.announce_rate_penalty = Some(60.0);
        actor.interfaces.insert(1, entry);

        let identity = rns_identity::identity::Identity::new();
        let (first_raw, dest_hash) =
            make_announce_for_with_random_blob(&identity, "test.live.rate", 1, random_blob(1, 1));
        actor.on_inbound(crate::messages::InboundPacket {
            raw: first_raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        actor.announce_table.remove(&dest_hash);

        let (second_raw, _) =
            make_announce_for_with_random_blob(&identity, "test.live.rate", 1, random_blob(2, 2));
        actor.on_inbound(crate::messages::InboundPacket {
            raw: second_raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        assert!(
            actor.path_table.has_path(&dest_hash),
            "rate-blocked live announce must still update path state"
        );
        assert!(
            actor.recent_announces.contains_key(&dest_hash),
            "rate-blocked live announce must still update recent announce state"
        );
        assert!(
            actor.announce_table.get(&dest_hash).is_none(),
            "rate-blocked live announce must not be queued for rebroadcast"
        );
    }

    #[test]
    fn recent_announces_carry_name_hash() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        let (entry, _rx) = make_test_interface("test_iface");
        actor.interfaces.insert(1, entry);

        let identity = rns_identity::identity::Identity::new();
        let (raw, dh) = make_announce_for(&identity, "lxmf.delivery", 2);
        actor.on_inbound(crate::messages::InboundPacket {
            raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });

        let entry = actor
            .recent_announces
            .get(&dh)
            .expect("announce must be cached");
        assert_eq!(
            entry.name_hash,
            rns_identity::name_hash::name_hash("lxmf.delivery"),
            "RecentAnnounce.name_hash must match SHA-256(app_name)[:10]"
        );

        match actor.handle_query(crate::messages::TransportQuery::GetRecentAnnounces) {
            crate::messages::TransportQueryResponse::Announces(entries) => {
                let rpc_entry = entries
                    .iter()
                    .find(|entry| entry.dest_hash == dh)
                    .expect("announce must be exposed over RPC");
                assert_eq!(
                    rpc_entry.name_hash,
                    rns_identity::name_hash::name_hash("lxmf.delivery"),
                    "AnnounceRpcEntry.name_hash must preserve the cached aspect hash"
                );
            }
            other => panic!("expected Announces response, got {other:?}"),
        }
    }

    #[test]
    fn recall_destination_is_keyed_and_does_not_touch_lifetime() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        let (entry, _rx) = make_test_interface("test_iface");
        actor.interfaces.insert(1, entry);

        let identity = rns_identity::identity::Identity::new();
        let (raw, dest_hash) = make_announce_for(&identity, "lxmf.delivery", 3);
        actor.on_inbound(crate::messages::InboundPacket {
            raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        let cached = actor.recent_announces.get_mut(&dest_hash).unwrap();
        cached.app_data = Some(b"display name".to_vec());
        cached.ratchet = Some([0x5A; 32]);
        let timestamp = cached.timestamp;
        let hops = cached.hops;
        assert_eq!(cached.last_used, None);
        actor.state_dirty = false;

        match actor
            .handle_query(crate::messages::TransportQuery::RecallDestination { dest: dest_hash })
        {
            crate::messages::TransportQueryResponse::RecalledDestination(Some(entry)) => {
                assert_eq!(entry.dest_hash, dest_hash);
                assert_eq!(entry.public_key, identity.get_public_key());
                assert_eq!(entry.app_data.as_deref(), Some(b"display name".as_slice()));
                assert_eq!(entry.ratchet, Some([0x5A; 32]));
                assert_eq!(entry.hops, hops);
                assert_eq!(entry.timestamp, timestamp);
            }
            other => panic!("expected recalled destination, got {other:?}"),
        }

        assert_eq!(actor.recent_announces[&dest_hash].last_used, None);
        assert!(!actor.state_dirty, "read-only recall must not dirty state");
        assert!(matches!(
            actor.handle_query(crate::messages::TransportQuery::RecallDestination {
                dest: [0xFF; 16]
            }),
            crate::messages::TransportQueryResponse::RecalledDestination(None)
        ));
    }

    #[test]
    fn drop_recent_announces_clears_cached_snapshots() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        let (entry, _rx) = make_test_interface("test_iface");
        actor.interfaces.insert(1, entry);

        let identity = rns_identity::identity::Identity::new();
        let (raw, dh) = make_announce_for(&identity, "lxmf.delivery", 2);
        actor.on_inbound(crate::messages::InboundPacket {
            raw,
            interface_id: 1,
            rssi: None,
            snr: None,
            q: None,
        });
        assert!(actor.recent_announces.contains_key(&dh));

        match actor.handle_query(crate::messages::TransportQuery::DropRecentAnnounces) {
            crate::messages::TransportQueryResponse::IntResult(n) => assert_eq!(n, 1),
            other => panic!("expected IntResult response, got {other:?}"),
        }
        assert!(actor.recent_announces.is_empty());
        assert!(!actor.state_dirty);
    }

    #[test]
    fn drop_path_table_clears_routes_and_pending_path_state() {
        let (mut actor, _tx) = TransportActor::new();
        let dest = [0xAB; 16];
        actor.path_table.insert(
            dest,
            PathEntry::new(Some([0xCD; 16]), 3, 7, InterfaceMode::Full),
        );
        actor
            .pending_path_entries
            .push(crate::persistence::PersistedPathEntry {
                used: None,
                destination_hash: vec![0x11; 16],
                timestamp: 1.0,
                next_hop: None,
                hops: 1,
                expires: 2.0,
                random_blobs: Vec::new(),
                interface_id: 7,
                interface_name: Some("missing".into()),
                interface_hash: None,
                packet_hash: None,
            });
        actor.pending_local_path_requests.insert(dest, 7);
        actor
            .pending_discovery_prs
            .push_back(PendingDiscoveryPathRequest {
                destination_hash: dest,
                blocked_interface: Some(7),
            });

        match actor.handle_query(crate::messages::TransportQuery::DropPathTable) {
            crate::messages::TransportQueryResponse::IntResult(n) => assert_eq!(n, 1),
            other => panic!("expected IntResult response, got {other:?}"),
        }
        assert!(actor.path_table.is_empty());
        assert!(actor.pending_path_entries.is_empty());
        assert!(actor.pending_local_path_requests.is_empty());
        assert!(actor.pending_discovery_prs.is_empty());
        assert!(!actor.state_dirty);
    }

    /// Helper: insert a synthetic recent_announce for `(dest_hash, identity)`.
    fn insert_announce_for(
        actor: &mut TransportActor,
        dest_hash: [u8; 16],
        identity: &rns_identity::identity::Identity,
    ) {
        actor.recent_announces.insert(
            dest_hash,
            RecentAnnounce {
                dest_hash,
                hops: 1,
                app_data: None,
                timestamp: 1.0,
                public_key: Some(identity.get_public_key()),
                ratchet: None,
                ratchet_received: None,
                packet_hash: None,
                is_path_response: false,
                retained: false,
                last_used: None,
                name_hash: [0; 10],
                stamp: None,
                stamp_value: 0.0,
                lr_cost: None,
                facts_known: true,
                emitted: None,
            },
        );
    }

    #[test]
    fn resolve_identity_hash_dest_branch() {
        let (mut actor, _tx) = TransportActor::new();
        let identity = rns_identity::identity::Identity::new();
        let dest_hash = [0xA1; 16];
        insert_announce_for(&mut actor, dest_hash, &identity);

        let resp = actor.handle_query(crate::messages::TransportQuery::ResolveIdentityHash {
            input: dest_hash,
        });
        match resp {
            crate::messages::TransportQueryResponse::HashResult(Some(h)) => {
                assert_eq!(h, identity.hash);
            }
            other => panic!("expected HashResult(Some(_)), got {other:?}"),
        }
    }

    #[test]
    fn resolve_identity_hash_identity_branch() {
        let (mut actor, _tx) = TransportActor::new();
        let identity = rns_identity::identity::Identity::new();
        insert_announce_for(&mut actor, [0xB2; 16], &identity);

        // Input IS already the identity hash.
        let resp = actor.handle_query(crate::messages::TransportQuery::ResolveIdentityHash {
            input: identity.hash,
        });
        match resp {
            crate::messages::TransportQueryResponse::HashResult(Some(h)) => {
                assert_eq!(h, identity.hash);
            }
            other => panic!("expected HashResult(Some(_)), got {other:?}"),
        }
    }

    #[test]
    fn resolve_identity_hash_unknown() {
        let (mut actor, _tx) = TransportActor::new();
        let resp = actor.handle_query(crate::messages::TransportQuery::ResolveIdentityHash {
            input: [0xCC; 16],
        });
        assert!(matches!(
            resp,
            crate::messages::TransportQueryResponse::HashResult(None)
        ));
    }

    #[test]
    fn filter_blackholed_dests_returns_only_blackholed() {
        let (mut actor, _tx) = TransportActor::new();
        let blocked = rns_identity::identity::Identity::new();
        let allowed = rns_identity::identity::Identity::new();
        let dest_blocked = [0xA1; 16];
        let dest_allowed = [0xA2; 16];
        let dest_unknown = [0xA3; 16];
        insert_announce_for(&mut actor, dest_blocked, &blocked);
        insert_announce_for(&mut actor, dest_allowed, &allowed);
        actor.blackhole_table.add(blocked.hash, None);

        let resp = actor.handle_query(crate::messages::TransportQuery::FilterBlackholedDests {
            dests: vec![dest_blocked, dest_allowed, dest_unknown],
        });
        match resp {
            crate::messages::TransportQueryResponse::BlackholedDests(v) => {
                assert_eq!(v, vec![dest_blocked]);
            }
            other => panic!("expected BlackholedDests, got {other:?}"),
        }
    }

    #[test]
    fn blackhole_identity_scrubs_path_table() {
        let (mut actor, _tx) = TransportActor::new();
        without_stamp_enforcement(&mut actor);
        let identity = rns_identity::identity::Identity::new();
        let other = rns_identity::identity::Identity::new();
        let (raw_a, dest_a) = make_announce_for(&identity, "lxmf.delivery", 2);
        let (raw_b, dest_b) = make_announce_for(&identity, "lxmf.propagation", 2);
        let (raw_c, dest_c) = make_announce_for(&other, "lxmf.delivery", 2);

        actor.is_transport_enabled = true;
        let (mut entry, _rx) = make_test_interface("scrub_iface");
        entry.ingress = crate::ingress::IngressController::disabled();
        actor.interfaces.insert(1, entry);

        for raw in [raw_a, raw_b, raw_c] {
            actor.on_inbound(crate::messages::InboundPacket {
                raw,
                interface_id: 1,
                rssi: None,
                snr: None,
                q: None,
            });
        }
        assert!(actor.path_table.has_path(&dest_a));
        assert!(actor.path_table.has_path(&dest_b));
        assert!(actor.path_table.has_path(&dest_c));

        let resp = actor.handle_query(crate::messages::TransportQuery::BlackholeIdentity {
            hash: identity.hash,
            ttl: None,
            reason: crate::blackhole::BlackholeReason::Manual,
            reason_label: None,
        });
        assert!(matches!(
            resp,
            crate::messages::TransportQueryResponse::OptBoolResult(Some(true))
        ));

        // Both destinations belonging to `identity` are scrubbed; `other` survives.
        assert!(!actor.path_table.has_path(&dest_a));
        assert!(!actor.path_table.has_path(&dest_b));
        assert!(actor.path_table.has_path(&dest_c));
    }

    #[test]
    fn manifest_publishes_entries_without_an_announce() {
        let (mut actor, _tx) = TransportActor::new();
        let verified = rns_identity::identity::Identity::new();
        let unannounced = [0xFE; 16];
        insert_announce_for(&mut actor, [0xA1; 16], &verified);
        actor.blackhole_table.add(verified.hash, None);
        actor.blackhole_table.add(unannounced, None);

        let payload =
            match actor.handle_query(crate::messages::TransportQuery::BuildBlackholeManifest {
                publisher: [0x99; 16],
            }) {
                crate::messages::TransportQueryResponse::Data(p) => p,
                other => panic!("expected Data manifest, got {other:?}"),
            };
        let decoded =
            crate::discovery::decode_published_manifest(&payload, [0x99; 16].into()).unwrap();
        assert_eq!(decoded.len(), 2);
    }

    #[test]
    fn get_blackholed_identities_decorates_verified_flag() {
        let (mut actor, _tx) = TransportActor::new();
        let known = rns_identity::identity::Identity::new();
        insert_announce_for(&mut actor, [0xA1; 16], &known);
        actor.blackhole_table.add(known.hash, None);
        actor.blackhole_table.add([0xFE; 16], None);

        let entries =
            match actor.handle_query(crate::messages::TransportQuery::GetBlackholedIdentities) {
                crate::messages::TransportQueryResponse::BlackholeList(v) => v,
                other => panic!("expected BlackholeList, got {other:?}"),
            };
        assert_eq!(entries.len(), 2);
        for e in entries {
            if e.identity_hash == known.hash {
                assert!(e.verified, "known identity should be verified");
            } else {
                assert!(!e.verified, "unknown identity must not be verified");
            }
        }
    }

    #[test]
    fn purge_unverified_blackholes_drops_only_unverified() {
        let (mut actor, _tx) = TransportActor::new();
        let known = rns_identity::identity::Identity::new();
        insert_announce_for(&mut actor, [0xA1; 16], &known);
        actor.blackhole_table.add_with_reason(
            known.hash,
            None,
            crate::blackhole::BlackholeReason::Manual,
        );
        actor.blackhole_table.add_with_reason(
            [0xFE; 16],
            None,
            crate::blackhole::BlackholeReason::Manual,
        );
        // Non-Manual entries are not affected by PurgeUnverifiedBlackholes regardless
        // of verification state — they're managed by ClearSystemBlackholes.
        actor.blackhole_table.add_with_reason(
            [0xFD; 16],
            None,
            crate::blackhole::BlackholeReason::RateLimit,
        );

        let resp = actor.handle_query(crate::messages::TransportQuery::PurgeUnverifiedBlackholes);
        let purged = match resp {
            crate::messages::TransportQueryResponse::IntResult(n) => n,
            other => panic!("expected IntResult, got {other:?}"),
        };
        assert_eq!(purged, 1);
        assert!(actor.blackhole_table.is_blackholed(&known.hash));
        assert!(!actor.blackhole_table.is_blackholed(&[0xFE; 16]));
        assert!(actor.blackhole_table.is_blackholed(&[0xFD; 16]));
    }
}
