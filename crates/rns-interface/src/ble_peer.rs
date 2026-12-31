//! BLE peer interface with a central (scanner/GATT client) role and an
//! optional peripheral (advertiser/GATT server) role. Peripheral startup
//! failure leaves the central role running.
//!
//! ## GATT
//!
//! - Service: `13370001-c7cb-4de2-98de-5d87fa06443d`
//! - RX:      `13370002-…` (peer writes here)
//! - TX:      `13370003-…` (peer subscribes to notifications)
//!
//! Peer identity binds only from directly-originated, signature-verified LXMF
//! delivery announces. There is no ID characteristic: a statically readable
//! identity hash was a tracking vector that defeated BLE MAC rotation.
//!
//! ## Fragmentation
//!
//! Packets larger than one frame (ATT MTU − 3), and small packets whose first
//! byte would collide with START / CONTINUE / END frame tags, use a 5-byte
//! header `[type:1][seq:2-BE][total:2-BE]`. Small ambiguous packets are encoded
//! as a two-frame START/END sequence instead of LONE so older reassemblers can
//! still decode them. Each (peer, role) stream holds one packet in progress:
//! START always begins a new one, other fragments must follow in order, and a
//! packet is dropped after 30 s or past twice the interface MTU.
//!
//! On the btleplug central backend (Linux/Windows), 15 seconds without a
//! notification triggers a one-byte keepalive write. Three consecutive failed
//! writes end the peer reader loop; a successful write or a nonempty matching
//! notification resets the failure count. Central connections are capped at
//! seven peers.

use rns_transport::messages::{InterfacePacketCapacity, InterfaceTransportSender};
#[cfg(any(test, all(feature = "ble", target_os = "windows")))]
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::traits::{
    InterfaceDirection, InterfaceError, InterfaceHandle, InterfaceId, InterfaceMode,
};
use rns_transport::messages::TransportMessage;

use crate::LockUnpoisoned;

// Peer writes RX, we notify TX. ID chars are legacy — no longer registered.
pub const RATSPEAK_SERVICE_UUID: Uuid = Uuid::from_u128(0x13370001_c7cb_4de2_98de_5d87fa06443d);
pub const RATSPEAK_RX_UUID: Uuid = Uuid::from_u128(0x13370002_c7cb_4de2_98de_5d87fa06443d);
pub const RATSPEAK_TX_UUID: Uuid = Uuid::from_u128(0x13370003_c7cb_4de2_98de_5d87fa06443d);
pub const RATSPEAK_ID_UUID: Uuid = Uuid::from_u128(0x13370004_c7cb_4de2_98de_5d87fa06443d);

pub const MAX_PEERS: usize = 7;
/// Maximum accepted fragment count in a received header. This bounds the
/// number of reassembly slots allocated from `total`; it does not independently
/// bound the size of each fragment or total buffered bytes.
pub const MAX_FRAGMENTS: u16 = 64;
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
pub const KEEPALIVE_MAX_MISSES: u32 = 3;
pub const FRAGMENT_TIMEOUT: Duration = Duration::from_secs(30);
pub const MIN_RSSI: i16 = -85;
pub const SCAN_ACTIVE_INTERVAL: Duration = Duration::from_secs(5);
/// How often the Linux and Windows Central role looks again for a missing adapter.
#[cfg(all(
    feature = "ble",
    not(any(target_os = "android", target_os = "ios", target_os = "macos"))
))]
const ADAPTER_RETRY_INTERVAL: Duration = Duration::from_secs(15);
pub const SCAN_IDLE_INTERVAL: Duration = Duration::from_secs(30);
pub const BLE_FRAGMENT_PACING: Duration = Duration::from_millis(8);
/// Timeout applied while awaiting a single btleplug fragment write. A timeout
/// lets the per-peer writer stop waiting for that operation.
pub const PEER_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Failure or short-session count that triggers reconnect backoff.
pub const RECONNECT_BACKOFF_FAILURES: u32 = 3;
pub const RECONNECT_BACKOFF_DURATION: Duration = Duration::from_secs(300);
pub const RECONNECT_PRUNE_AFTER: Duration = Duration::from_secs(600);

/// `(disconnect_time, consecutive_failure_count)` keyed by BLE scan address.
pub type RecentlyDisconnected = Arc<std::sync::Mutex<HashMap<String, (Instant, u32)>>>;

pub fn new_recently_disconnected() -> RecentlyDisconnected {
    Arc::new(std::sync::Mutex::new(HashMap::new()))
}

/// Seeded entries start at `(now, 0)` — candidate, not in backoff.
pub fn seed_recently_disconnected(map: &RecentlyDisconnected, addresses: Vec<String>) {
    if addresses.is_empty() {
        return;
    }
    if let Ok(mut guard) = map.lock() {
        let now = Instant::now();
        for address in addresses {
            // Windows scans emit canonical MACs. Normalize persisted route
            // hints too, so case changes cannot split connection/backoff keys.
            #[cfg(target_os = "windows")]
            let address =
                crate::ble_connect::known_address(&address).map_or(address, |mac| mac.to_string());
            if !address.is_empty() {
                guard.entry(address).or_insert((now, 0));
            }
        }
    }
}

/// Return whether the input contains exactly 16 bytes and is not all zero.
pub fn is_valid_identity_hash(bytes: &[u8]) -> bool {
    bytes.len() == 16 && bytes.iter().any(|b| *b != 0)
}

/// Long enough to absorb transport store-and-forward jitter; short enough
/// that legitimate retransmits eventually reach the original sender.
pub const ANTI_LOOP_TTL: Duration = Duration::from_secs(30);

/// `payload_hash → (sources, last_seen)`. Records allow fan-out to skip peers
/// that recently supplied the same packet.
pub type AntiLoopMap =
    Arc<std::sync::Mutex<HashMap<u64, (std::collections::HashSet<String>, Instant)>>>;

pub fn new_anti_loop_map() -> AntiLoopMap {
    Arc::new(std::sync::Mutex::new(HashMap::new()))
}

fn payload_hash(data: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    data.hash(&mut h);
    h.finish()
}

#[cfg(any(test, target_os = "android"))]
fn parse_newline_addresses(raw: &str) -> Vec<String> {
    raw.lines()
        .map(str::trim)
        .filter(|address| !address.is_empty())
        .map(str::to_string)
        .collect()
}

#[cfg(any(test, not(any(target_os = "ios", target_os = "macos"))))]
fn should_pace_after_fragment(index: usize, total: usize) -> bool {
    index < total.saturating_sub(1)
}

#[cfg(not(any(target_os = "android", target_os = "ios", target_os = "macos")))]
async fn pace_after_ble_fragment(index: usize, total: usize) {
    if should_pace_after_fragment(index, total) {
        tokio::time::sleep(BLE_FRAGMENT_PACING).await;
    }
}

#[cfg(target_os = "android")]
fn sleep_after_ble_fragment_blocking(index: usize, total: usize) {
    if should_pace_after_fragment(index, total) {
        std::thread::sleep(BLE_FRAGMENT_PACING);
    }
}

/// A second call from the same source within `ANTI_LOOP_TTL` refreshes the timestamp.
pub fn anti_loop_record(map: &AntiLoopMap, source: String, payload: &[u8]) {
    let h = payload_hash(payload);
    if let Ok(mut g) = map.lock() {
        let entry = g
            .entry(h)
            .or_insert_with(|| (std::collections::HashSet::new(), Instant::now()));
        entry.0.insert(source);
        entry.1 = Instant::now();
    }
}

/// Return false when an unexpired cache entry for the payload hash includes
/// `dest`. Missing entries and a poisoned cache lock allow sending.
pub fn anti_loop_should_send(map: &AntiLoopMap, dest: &str, payload: &[u8]) -> bool {
    let h = payload_hash(payload);
    if let Ok(g) = map.lock()
        && let Some((srcs, t)) = g.get(&h)
        && t.elapsed() < ANTI_LOOP_TTL
        && srcs.contains(dest)
    {
        return false;
    }
    true
}

pub fn anti_loop_prune(map: &AntiLoopMap) {
    if let Ok(mut g) = map.lock() {
        g.retain(|_, (_, t)| t.elapsed() < ANTI_LOOP_TTL);
    }
}

/// Mobile peers can briefly hold both central and peripheral roles during a
/// connection race or reconnect. Only the packet-source anti-loop may suppress
/// the peripheral leg: native central APIs acknowledge local queue insertion,
/// not delivery of the current packet to the peer.
#[cfg(any(test, target_os = "android", target_os = "ios", target_os = "macos"))]
fn mobile_peripheral_fanout_allowed(anti_loop_allows: bool) -> bool {
    anti_loop_allows
}

/// Returns the LXMF delivery destination of a directly-originated, signed
/// announce. Relayed announces cannot identify the adjacent BLE peer: on a
/// multipoint interface the same packet is deliberately fanned back out to
/// other peers, including a second central/peripheral leg to the originator.
fn verified_direct_lxmf_announce_destination_hex(raw: &[u8]) -> Option<String> {
    let (header, payload_offset) = rns_wire::header::PacketHeader::unpack(raw).ok()?;
    if header.flags.packet_type != rns_wire::flags::PacketType::Announce || header.hops != 0 {
        return None;
    }
    let payload = raw.get(payload_offset..)?;
    let announce =
        rns_identity::announce::AnnounceData::unpack(payload, header.flags.context_flag).ok()?;
    let identity = announce.verify_signature(&header.destination_hash).ok()?;
    let delivery_destination = rns_identity::destination::Destination::hash_from_name_and_identity(
        "lxmf.delivery",
        Some(&identity.hash),
    );
    if header.destination_hash != delivery_destination {
        return None;
    }
    Some(hex::encode(header.destination_hash))
}

fn reconnect_in_backoff(map: &RecentlyDisconnected, address: &str) -> bool {
    if in_churn_backoff(address) {
        return true;
    }
    if let Ok(guard) = map.lock()
        && let Some((when, fails)) = guard.get(address)
    {
        return *fails >= RECONNECT_BACKOFF_FAILURES && when.elapsed() < RECONNECT_BACKOFF_DURATION;
    }
    false
}

fn record_disconnect(map: &RecentlyDisconnected, address: &str) {
    if address.is_empty() {
        return;
    }
    note_peer_disconnected(address);
    if let Ok(mut guard) = map.lock() {
        guard
            .entry(address.to_string())
            .and_modify(|(when, _)| *when = Instant::now())
            .or_insert((Instant::now(), 0));
    }
}

fn record_reconnect_failure(map: &RecentlyDisconnected, address: &str) {
    if address.is_empty() {
        return;
    }
    if let Ok(mut guard) = map.lock() {
        guard
            .entry(address.to_string())
            .and_modify(|(when, fails)| {
                *when = Instant::now();
                *fails = fails.saturating_add(1);
            })
            .or_insert((Instant::now(), 1));
    }
}

fn record_reconnect_success(map: &RecentlyDisconnected, address: &str) {
    note_peer_connected(address);
    if let Ok(mut guard) = map.lock() {
        guard.remove(address);
    }
}

/// iOS-rotated CBPeripheral.identifier whose advertising address moved —
/// seed at the backoff threshold so later scan cycles skip it instead of
/// burning another 5s connect timeout. Apple-only because the caller path
/// is gated on Apple BLE central plumbing (`ble_central_apple_connect`).
#[cfg(all(feature = "ble", any(target_os = "ios", target_os = "macos")))]
fn record_connect_timeout_ghost(map: &RecentlyDisconnected, address: &str) {
    if let Ok(mut guard) = map.lock() {
        guard.insert(
            address.to_string(),
            (Instant::now(), RECONNECT_BACKOFF_FAILURES),
        );
    }
}

/// Drop the entry on RPA-rotation disconnects so the next scan reconnects
/// without backoff drag. Apple-only — RPA rotation is a CoreBluetooth
/// concept (`DisconnectReason::Rotation`).
#[cfg(all(feature = "ble", any(target_os = "ios", target_os = "macos")))]
fn record_rotation_disconnect(map: &RecentlyDisconnected, address: &str) {
    if let Ok(mut guard) = map.lock() {
        guard.remove(address);
    }
}

fn prune_recently_disconnected(map: &RecentlyDisconnected) {
    prune_churn_track();
    if let Ok(mut guard) = map.lock() {
        guard.retain(|_, (when, _)| when.elapsed() < RECONNECT_PRUNE_AFTER);
    }
}

/// A connect that survives at least this long is a healthy session and resets
/// the churn counter; a drop sooner is counted as a flap. Longer than
/// `KEEPALIVE_INTERVAL` so at least one keepalive must have succeeded.
const CHURN_MIN_STABLE: Duration = Duration::from_secs(20);

/// `(connected_at, flap_count, last_update)` keyed by BLE address. Separate
/// from `RecentlyDisconnected` because a successful connect clears that map's
/// failure count — so connect-then-drop flapping never accumulated backoff
/// there. This counter survives connects and only resets on a stable session.
type ChurnEntry = (Option<Instant>, u32, Instant);

fn churn_track() -> &'static std::sync::Mutex<HashMap<String, ChurnEntry>> {
    static CHURN: std::sync::OnceLock<std::sync::Mutex<HashMap<String, ChurnEntry>>> =
        std::sync::OnceLock::new();
    CHURN.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn note_peer_connected(address: &str) {
    if address.is_empty() {
        return;
    }
    if let Ok(mut g) = churn_track().lock() {
        let e = g
            .entry(address.to_string())
            .or_insert((None, 0, Instant::now()));
        e.0 = Some(Instant::now());
        e.2 = Instant::now();
    }
}

fn note_peer_disconnected(address: &str) {
    if address.is_empty() {
        return;
    }
    if let Ok(mut g) = churn_track().lock()
        && let Some(e) = g.get_mut(address)
    {
        // Only count as a flap when we know it connected recently; a
        // missing connect stamp defaults to "stable" so a missed
        // note_peer_connected can never manufacture wrongful backoff.
        let flapped = e.0.is_some_and(|t| t.elapsed() < CHURN_MIN_STABLE);
        e.1 = if flapped { e.1.saturating_add(1) } else { 0 };
        e.0 = None;
        e.2 = Instant::now();
    }
}

fn in_churn_backoff(address: &str) -> bool {
    if let Ok(g) = churn_track().lock()
        && let Some((_, count, last)) = g.get(address)
    {
        return *count >= RECONNECT_BACKOFF_FAILURES && last.elapsed() < RECONNECT_BACKOFF_DURATION;
    }
    false
}

fn prune_churn_track() {
    if let Ok(mut g) = churn_track().lock() {
        g.retain(|_, (_, _, last)| last.elapsed() < RECONNECT_PRUNE_AFTER);
    }
}

/// True if any entry is still "wanted" — not pruned and not in backoff.
fn has_wanted_reconnects(map: &RecentlyDisconnected) -> bool {
    if let Ok(guard) = map.lock() {
        guard.iter().any(|(_, (when, fails))| {
            when.elapsed() < RECONNECT_PRUNE_AFTER
                && (*fails < RECONNECT_BACKOFF_FAILURES
                    || when.elapsed() >= RECONNECT_BACKOFF_DURATION)
        })
    } else {
        false
    }
}

/// Whether a scan saw a peer the connect loop would try: a free slot, and a
/// peer linked neither way and not in reconnect backoff. Pass only addresses
/// that clear the connect loop's RSSI gate, so the active scan rate is held
/// only for peers it can act on.
fn has_connect_candidate<'a>(
    mut scanned: impl Iterator<Item = &'a str>,
    connected: &HashMap<String, Arc<AtomicBool>>,
    linked_to_us: &[String],
    recently_disc: &RecentlyDisconnected,
) -> bool {
    connected.len() < max_peers()
        && scanned.any(|address| {
            !connected.contains_key(address)
                && !linked_to_us.iter().any(|peer| peer == address)
                && !reconnect_in_backoff(recently_disc, address)
        })
}

/// Interval used for background scans with `mobile-throttle`.
pub const SCAN_BACKGROUND_INTERVAL: Duration = Duration::from_secs(60);

/// Exits early on a `wake` notify, which the owner sends after each change
/// of `foreground`. The wait registers before the foreground check, so a
/// resume between the scan and this sleep is not lost.
async fn scan_sleep(
    total: Duration,
    foreground: &Arc<AtomicBool>,
    was_foreground: bool,
    wake: &Arc<tokio::sync::Notify>,
) {
    let notified = wake.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    if !was_foreground && foreground.load(Ordering::Relaxed) {
        return;
    }
    tokio::select! {
        _ = tokio::time::sleep(total) => {}
        _ = notified => {}
    }
}

/// Requested ATT MTU. The platform may negotiate a smaller value.
pub const TARGET_MTU: u16 = 517;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FragmentType {
    Lone = 0x00,
    Start = 0x01,
    Continue = 0x02,
    End = 0x03,
}

impl FragmentType {
    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x00 => Some(Self::Lone),
            0x01 => Some(Self::Start),
            0x02 => Some(Self::Continue),
            0x03 => Some(Self::End),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BlePeer {
    /// Legacy identity field, empty in scan results. Live identity resolution is
    /// reported by [`BlePeerEvent::IdentityResolved`] as an LXMF delivery address.
    pub identity_hash: String,
    /// Platform scan address or identifier; it may change across rediscovery.
    pub ble_address: String,
    pub rssi: i16,
    pub protocol: PeerProtocol,
    pub connected: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum PeerProtocol {
    Ratspeak,
}

/// Surfaces as `ble_peer_*` events for embedding UIs.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BlePeerEvent {
    Discovered {
        address: String,
        rssi: i16,
        protocol: PeerProtocol,
    },
    Connected {
        address: String,
        identity_hash: String,
        protocol: PeerProtocol,
    },
    Disconnected {
        address: String,
        reason: String,
    },
    /// Notify pipe wired — subscribed-to-TX completed on either side.
    /// Embedding UIs can fire an immediate announce on this so identity
    /// exchange happens on first contact rather than waiting for auto-announce.
    SubscribeReady {
        address: String,
    },
    /// Verified LXMF delivery destination learned from a directly-originated
    /// signed Reticulum announce. Repeated observations may be emitted so the
    /// embedding owner can bind them to its live connection generation and
    /// dedup central/peripheral views of the same device.
    IdentityResolved {
        address: String,
        identity_hash: String,
    },
    RssiUpdate {
        address: String,
        rssi: i16,
    },
    /// Peripheral role failed to start (e.g. an adapter without it). Mesh
    /// continues central-only.
    PeripheralUnavailable {
        reason: String,
    },
    StatusChanged {
        state: PeerState,
        peer_count: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerState {
    Off,
    Starting,
    On,
    PermissionNeeded,
    BluetoothOff,
    Unavailable,
}

/// Lets sync JNI/ObjC callbacks publish without threading senders through
/// every site. Replaced at each spawn.
static EVENT_DISPATCH: std::sync::OnceLock<std::sync::RwLock<Option<mpsc::Sender<BlePeerEvent>>>> =
    std::sync::OnceLock::new();

fn event_dispatch_slot() -> &'static std::sync::RwLock<Option<mpsc::Sender<BlePeerEvent>>> {
    EVENT_DISPATCH.get_or_init(|| std::sync::RwLock::new(None))
}

/// Replaces any previous installation.
pub fn install_event_dispatcher(tx: mpsc::Sender<BlePeerEvent>) {
    if let Ok(mut slot) = event_dispatch_slot().write() {
        *slot = Some(tx);
    }
}

pub fn clear_event_dispatcher() {
    if let Ok(mut slot) = event_dispatch_slot().write() {
        *slot = None;
    }
}

/// `try_send` — sync callbacks must not block. A drop here means the relay
/// channel is full, which on tight Rust scan loops (Windows central path)
/// can happen during burst events. Log so we see it instead of state silently
/// going stale (e.g. UI stuck "Scanning…" because a Connected was dropped).
pub(crate) fn dispatch_event(event: BlePeerEvent) {
    let Ok(slot) = event_dispatch_slot().read() else {
        return;
    };
    match slot.as_ref() {
        Some(tx) => {
            if let Err(e) = tx.try_send(event) {
                tracing::warn!(
                    error = %e,
                    "BLE peer event dispatch dropped — relay channel full or closed"
                );
            }
        }
        // Headless (rnsd-rs): the log is the only place these show.
        None => log_undispatched(&event),
    }
}

fn log_undispatched(event: &BlePeerEvent) {
    match event {
        BlePeerEvent::Connected { address, .. } => {
            tracing::info!(peer = %address, "Bluetooth Peer: connected")
        }
        BlePeerEvent::Disconnected { address, reason } => {
            tracing::info!(peer = %address, %reason, "Bluetooth Peer: disconnected")
        }
        BlePeerEvent::PeripheralUnavailable { reason } => tracing::info!(
            %reason,
            "Bluetooth Peer: GATT server unavailable, connecting out only"
        ),
        BlePeerEvent::StatusChanged { state, peer_count } => {
            tracing::info!(?state, peer_count, "Bluetooth Peer: status")
        }
        BlePeerEvent::IdentityResolved {
            address,
            identity_hash,
        } => {
            tracing::debug!(peer = %address, identity = %identity_hash, "Bluetooth Peer: identity")
        }
        BlePeerEvent::Discovered { .. }
        | BlePeerEvent::SubscribeReady { .. }
        | BlePeerEvent::RssiUpdate { .. } => {}
    }
}

/// One role's view of the radio. `None` in [`RadioHealth`] means the role
/// isn't running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // Off/PermissionNeeded/Unavailable are reported by the platform supervisors.
pub(crate) enum RoleRadio {
    Ready,
    Off,
    PermissionNeeded,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum Role {
    Central,
    Peripheral,
}

/// What both roles and the peer count say; the only source of `StatusChanged`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RadioHealth {
    central: Option<RoleRadio>,
    peripheral: Option<RoleRadio>,
    /// Links we opened.
    peers: usize,
    /// Centrals subscribed to our GATT server.
    subscribers: usize,
}

impl RadioHealth {
    const fn starting() -> Self {
        Self {
            central: Some(RoleRadio::Ready),
            peripheral: Some(RoleRadio::Ready),
            peers: 0,
            subscribers: 0,
        }
    }

    /// Both directions; a device linked both ways counts twice.
    fn total(&self) -> usize {
        self.peers + self.subscribers
    }
}

/// The interface's peer count for stats, read without a lock on the
/// transport actor.
static PEER_TOTAL: AtomicU64 = AtomicU64::new(0);

/// A radio that is off or needs permission outranks the peer count.
fn peer_state(health: &RadioHealth) -> PeerState {
    let roles = [health.central, health.peripheral];
    let running = roles.iter().flatten();
    if running.clone().any(|r| *r == RoleRadio::Off) {
        PeerState::BluetoothOff
    } else if running.clone().any(|r| *r == RoleRadio::PermissionNeeded) {
        PeerState::PermissionNeeded
    } else if running.clone().count() > 0 && running.clone().all(|r| *r == RoleRadio::Unavailable) {
        PeerState::Unavailable
    } else if health.total() > 0 {
        PeerState::On
    } else {
        PeerState::Starting
    }
}

type HealthSlot = std::sync::Mutex<(RadioHealth, Option<(PeerState, usize)>)>;

fn health_slot() -> &'static HealthSlot {
    static HEALTH: std::sync::OnceLock<HealthSlot> = std::sync::OnceLock::new();
    HEALTH.get_or_init(|| std::sync::Mutex::new((RadioHealth::starting(), None)))
}

/// Apply `update`, then publish only if the state or peer count changed.
fn update_health(update: impl FnOnce(&mut RadioHealth)) {
    let publish = {
        let mut slot = health_slot().lock_unpoisoned();
        update(&mut slot.0);
        PEER_TOTAL.store(slot.0.total() as u64, Ordering::Relaxed);
        let next = (peer_state(&slot.0), slot.0.total());
        (slot.1 != Some(next)).then(|| {
            slot.1 = Some(next);
            next
        })
    };
    if let Some((state, peers)) = publish {
        dispatch_status_changed(state, peers);
    }
}

fn report_peers(peers: usize) {
    update_health(|health| health.peers = peers);
}

fn report_subscribers(subscribers: usize) {
    update_health(|health| health.subscribers = subscribers);
}

/// A role the session runs without (`advertise = no`, `connect = no`) stays
/// `None` whatever its platform code reports.
#[allow(dead_code)] // Called by the platform supervisors.
pub(crate) fn report_role(role: Role, radio: Option<RoleRadio>) {
    let radio = radio.filter(|_| role_enabled(role));
    update_health(|health| match role {
        Role::Central => health.central = radio,
        Role::Peripheral => health.peripheral = radio,
    });
}

/// What a role saw when it looked at the radio.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(any(test, target_os = "linux", target_os = "windows")),
    allow(dead_code)
)]
enum RadioProbe {
    Missing,
    Off,
    On,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(any(test, target_os = "linux", target_os = "windows")),
    allow(dead_code)
)]
enum RadioAction {
    Run,
    PowerOn,
    Wait(RoleRadio),
}

/// Owner rule for switching the radio on: a role may do it when the session
/// starts or an adapter has just appeared, never after someone switched the
/// radio off while Bluetooth Peer ran. Platforms that can't power the radio
/// start with `may_power` false.
#[cfg_attr(
    not(any(test, target_os = "linux", target_os = "windows")),
    allow(dead_code)
)]
struct PowerRule {
    may_power: bool,
}

#[cfg_attr(
    not(any(test, target_os = "linux", target_os = "windows")),
    allow(dead_code)
)]
impl PowerRule {
    fn new(can_power: bool) -> Self {
        Self {
            may_power: can_power,
        }
    }

    fn on_probe(&mut self, probe: RadioProbe, can_power: bool) -> RadioAction {
        match probe {
            RadioProbe::Missing => {
                self.may_power = can_power;
                RadioAction::Wait(RoleRadio::Unavailable)
            }
            RadioProbe::Off if self.may_power => {
                self.may_power = false;
                RadioAction::PowerOn
            }
            RadioProbe::Off => RadioAction::Wait(RoleRadio::Off),
            RadioProbe::On => {
                self.may_power = false;
                RadioAction::Run
            }
        }
    }
}

fn reset_health() {
    let settings = settings();
    let mut health = RadioHealth::starting();
    health.central = health.central.filter(|_| settings.connect);
    health.peripheral = health.peripheral.filter(|_| settings.advertise);
    *health_slot().lock_unpoisoned() = (health, None);
    update_health(|_| {});
}

fn dispatch_status_changed(state: PeerState, peer_count: usize) {
    // Keep the transport-shared online flag in step with real interface state
    // so a dead/Off/BluetoothOff radio stops being handed outbound packets.
    interface_online_flag().store(
        matches!(state, PeerState::On | PeerState::Starting),
        Ordering::SeqCst,
    );
    dispatch_event(BlePeerEvent::StatusChanged { state, peer_count });
}

/// `false` means the radio truly stops, not just the TX channel dropping.
static BLE_PEER_RUNNING: std::sync::OnceLock<Arc<AtomicBool>> = std::sync::OnceLock::new();

pub(crate) fn running_flag() -> Arc<AtomicBool> {
    BLE_PEER_RUNNING
        .get_or_init(|| Arc::new(AtomicBool::new(false)))
        .clone()
}

/// The one live session in this process. Its `online` flag is the interface
/// handle's `online`: per session, so a stale handle's teardown can be told
/// apart from the live one's, and marking it offline can't touch a newer one.
struct Session {
    online: Arc<AtomicBool>,
}

fn session_slot() -> &'static std::sync::Mutex<Option<Session>> {
    static SESSION: std::sync::OnceLock<std::sync::Mutex<Option<Session>>> =
        std::sync::OnceLock::new();
    SESSION.get_or_init(|| std::sync::Mutex::new(None))
}

/// Held by every stop, and by spawn while it claims the session, so a spawn
/// waits for an in-flight stop instead of racing it.
fn lifecycle_lock() -> &'static tokio::sync::Mutex<()> {
    static LIFECYCLE: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LIFECYCLE.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// The peripheral role's start-up task. It runs outside the lifecycle lock;
/// stop joins it before tearing the peripheral down.
fn peripheral_start_slot() -> &'static std::sync::Mutex<Option<tokio::task::JoinHandle<()>>> {
    static START: std::sync::OnceLock<std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>> =
        std::sync::OnceLock::new();
    START.get_or_init(|| std::sync::Mutex::new(None))
}

const PERIPHERAL_START_JOIN_TIMEOUT: Duration = Duration::from_secs(15);

fn interface_online_flag() -> Arc<AtomicBool> {
    session_slot()
        .lock_unpoisoned()
        .as_ref()
        .map(|session| session.online.clone())
        .unwrap_or_else(|| Arc::new(AtomicBool::new(false)))
}

static BLE_PEER_GENERATION: std::sync::OnceLock<AtomicU64> = std::sync::OnceLock::new();
type BlePeerChildTask = (u64, tokio::task::JoinHandle<()>);
type BlePeerChildTasks = std::sync::Mutex<Vec<BlePeerChildTask>>;
static BLE_PEER_CHILD_TASKS: std::sync::OnceLock<BlePeerChildTasks> = std::sync::OnceLock::new();

fn generation_counter() -> &'static AtomicU64 {
    BLE_PEER_GENERATION.get_or_init(|| AtomicU64::new(0))
}

fn child_tasks() -> &'static BlePeerChildTasks {
    BLE_PEER_CHILD_TASKS.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

fn already_running() -> InterfaceError {
    InterfaceError::Io(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "Bluetooth Peer is already running in this process",
    ))
}

/// Take an empty slot, whatever owns a full one: interface ids are per
/// runtime, so no id can safely re-enter.
fn claim_session(
    slot: &std::sync::Mutex<Option<Session>>,
) -> Result<Arc<AtomicBool>, InterfaceError> {
    let mut slot = slot.lock_unpoisoned();
    if slot.is_some() {
        return Err(already_running());
    }
    let online = Arc::new(AtomicBool::new(false));
    *slot = Some(Session {
        online: online.clone(),
    });
    Ok(online)
}

fn session_owned_by(slot: &std::sync::Mutex<Option<Session>>, online: &Arc<AtomicBool>) -> bool {
    slot.lock_unpoisoned()
        .as_ref()
        .is_some_and(|session| Arc::ptr_eq(&session.online, online))
}

/// Claim the process's one session, or refuse whatever owns it now.
fn begin_ble_peer_session() -> Result<(u64, Arc<AtomicBool>), InterfaceError> {
    let online = claim_session(session_slot())?;
    let generation = generation_counter().fetch_add(1, Ordering::SeqCst) + 1;
    running_flag().store(true, Ordering::SeqCst);
    Ok((generation, online))
}

fn invalidate_ble_peer_session() -> u64 {
    running_flag().store(false, Ordering::SeqCst);
    generation_counter().fetch_add(1, Ordering::SeqCst) + 1
}

fn generation_is_current(generation: u64) -> bool {
    running_flag().load(Ordering::SeqCst)
        && generation_counter().load(Ordering::SeqCst) == generation
}

fn track_child_task(generation: u64, handle: tokio::task::JoinHandle<()>) {
    if let Ok(mut tasks) = child_tasks().lock() {
        // Drop handles for per-peer tasks that already finished (reconnect
        // churn spawns a fresh read/write pair per connect); otherwise the
        // vec grows unbounded for the life of the session.
        tasks.retain(|(_, h)| !h.is_finished());
        tasks.push((generation, handle));
    } else {
        handle.abort();
    }
}

fn abort_ble_peer_child_tasks() {
    if let Ok(mut tasks) = child_tasks().lock() {
        for (_, task) in tasks.drain(..) {
            task.abort();
        }
    }
}

/// The inbound channel carries frames from both roles (on Apple and Android
/// the client role pushes into it too), so it lives for the whole session.
fn reset_session_inbound_channel() {
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    apple_peripheral::reset_inbound_channel();
    #[cfg(target_os = "android")]
    android_peripheral::reset_inbound_channel();
    #[cfg(target_os = "linux")]
    linux_peripheral::reset_inbound_channel();
    #[cfg(target_os = "windows")]
    windows_peripheral::reset_inbound_channel();
}

fn clear_session_inbound_channel() {
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    apple_peripheral::clear_inbound_channel();
    #[cfg(target_os = "android")]
    android_peripheral::clear_inbound_channel();
    #[cfg(target_os = "linux")]
    linux_peripheral::clear_inbound_channel();
    #[cfg(target_os = "windows")]
    windows_peripheral::clear_inbound_channel();
}

async fn stop_central_connections() {
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    crate::ble_central_apple_connect::disconnect_all();

    #[cfg(target_os = "android")]
    {
        // JNI disconnect-all can block; keep it off the async runtime thread.
        let _ = tokio::task::spawn_blocking(android_peripheral::peer_client_disconnect_all).await;
    }

    #[cfg(all(
        feature = "ble",
        not(any(target_os = "android", target_os = "ios", target_os = "macos"))
    ))]
    disconnect_central_peripherals().await;
}

/// Request disconnection of one central-role mesh peer through the platform
/// backend. Subsequent cleanup and reconnect bookkeeping are backend-specific.
pub async fn disconnect_mesh_peer(address: &str) {
    #[cfg(target_os = "android")]
    {
        let addr = address.to_string();
        let _ = tokio::task::spawn_blocking(move || disconnect_android_peer(&addr)).await;
    }
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    crate::ble_central_apple_connect::disconnect_peer(address);
    #[cfg(all(
        feature = "ble",
        not(any(target_os = "android", target_os = "ios", target_os = "macos"))
    ))]
    {
        let connection_id = central_peripherals()
            .lock()
            .ok()
            .and_then(|reg| reg.get(address).map(|entry| entry.connection_id));
        if let Some(connection_id) = connection_id
            && disconnect_central_peripheral(address, connection_id).await
        {
            // The read loop then finds the entry gone and stays quiet, so report it here.
            dispatch_event(BlePeerEvent::Disconnected {
                address: address.to_string(),
                reason: "disconnect requested".into(),
            });
        }
    }
    #[cfg(not(any(
        target_os = "android",
        target_os = "ios",
        target_os = "macos",
        feature = "ble"
    )))]
    let _ = address;
}

/// Stop whatever Bluetooth Peer session is running, if any. Caller must still
/// `DeregisterInterface` on the transport actor to drop paths and remove the
/// interface entry.
pub async fn stop_ble_peer_interface() {
    let _lifecycle = lifecycle_lock().lock().await;
    stop_session_locked().await;
}

/// Stop the session only if `online` is its interface handle's flag, so the
/// teardown of a stale handle can't stop a newer session.
pub async fn stop_ble_peer_session(online: &Arc<AtomicBool>) {
    let _lifecycle = lifecycle_lock().lock().await;
    if session_owned_by(session_slot(), online) {
        stop_session_locked().await;
    } else {
        tracing::debug!("stop_ble_peer_session: handle no longer owns the session");
    }
}

async fn stop_session_locked() {
    tracing::info!("stop_ble_peer_interface: signalling shutdown + stopping peripheral");
    let generation = invalidate_ble_peer_session();

    // Let an in-flight peripheral start finish (bounded) so it can't publish
    // a GATT server or advertiser after the teardown below.
    let start = peripheral_start_slot().lock_unpoisoned().take();
    if let Some(mut start) = start
        && tokio::time::timeout(PERIPHERAL_START_JOIN_TIMEOUT, &mut start)
            .await
            .is_err()
    {
        tracing::warn!("BLE peer: peripheral start still running at stop; aborting it");
        start.abort();
    }

    stop_central_connections().await;
    abort_ble_peer_child_tasks();

    // A scan aborted mid-cycle leaves the Apple central lifecycle stuck in
    // Scanning, so the next enable's start_scan is rejected and the central
    // role stays dead until process restart. Reset it here — stop_scan is a
    // no-op when already idle and keeps the manager alive for reuse (releasing
    // it per-toggle trips the macOS alloc-cycle Unsupported bug).
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    if let Err(e) = crate::ble_central_apple::stop_scan().await {
        tracing::warn!(error = %e, "BLE peer: apple central stop_scan during teardown");
    }

    if let Err(e) = stop_peripheral().await {
        tracing::warn!(error = %e, "BLE peer: stop_peripheral failed during teardown");
    } else {
        tracing::info!("stop_ble_peer_interface: peripheral stopped");
    }
    clear_session_inbound_channel();
    dispatch_status_changed(PeerState::Off, 0);
    clear_event_dispatcher();
    *session_slot().lock_unpoisoned() = None;
    tracing::info!(generation, "stop_ble_peer_interface: done");
}

#[derive(Debug, Clone)]
pub struct BlePeerConfig {
    pub name: String,
    #[deprecated(
        since = "1.5.3",
        note = "unused: no platform serves the identity over GATT; peers learn it from signed announces"
    )]
    pub identity_hash: Vec<u8>,
    pub mode: InterfaceMode,
    /// Run the GATT server and advertise. Default true.
    pub advertise: bool,
    /// Scan for peers and connect out. Default true.
    pub connect: bool,
    /// Most outgoing links. Default [`MAX_PEERS`].
    pub max_peers: usize,
    /// Ignore peers heard weaker than this (dBm). `None` keeps the platform
    /// default: [`MIN_RSSI`] on Apple and Android, no floor on Linux and Windows.
    pub min_rssi: Option<i16>,
    /// Linux adapter name such as `hci1`; `None` picks `hci0`, else the lowest
    /// name. Ignored on other platforms.
    pub adapter: Option<String>,
}

impl BlePeerConfig {
    /// Gateway, as upstream configures a discoverable attach point: a transport
    /// node then looks up paths its BLE peers ask for and does not know.
    #[allow(deprecated)]
    pub fn new(name: &str, identity_hash: Vec<u8>) -> Self {
        Self {
            name: name.to_string(),
            identity_hash,
            mode: InterfaceMode::Gateway,
            advertise: true,
            connect: true,
            max_peers: MAX_PEERS,
            min_rssi: None,
            adapter: None,
        }
    }
}

/// The running session's options, read by the platform loops.
#[derive(Debug, Clone)]
struct SessionSettings {
    advertise: bool,
    connect: bool,
    max_peers: usize,
    min_rssi: Option<i16>,
    adapter: Option<String>,
}

impl SessionSettings {
    const DEFAULT: Self = Self {
        advertise: true,
        connect: true,
        max_peers: MAX_PEERS,
        min_rssi: None,
        adapter: None,
    };
}

fn session_settings() -> &'static std::sync::RwLock<SessionSettings> {
    static SETTINGS: std::sync::RwLock<SessionSettings> =
        std::sync::RwLock::new(SessionSettings::DEFAULT);
    &SETTINGS
}

fn settings() -> SessionSettings {
    session_settings()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

fn max_peers() -> usize {
    settings().max_peers
}

/// The configured floor, else [`MIN_RSSI`] where the platform has always
/// applied it.
#[cfg_attr(
    not(any(test, target_os = "android", target_os = "ios", target_os = "macos")),
    allow(dead_code)
)]
fn rssi_floor() -> Option<i16> {
    settings().min_rssi.or(cfg!(any(
        test,
        target_os = "android",
        target_os = "ios",
        target_os = "macos"
    ))
    .then_some(MIN_RSSI))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn adapter_name() -> Option<String> {
    settings().adapter
}

fn role_enabled(role: Role) -> bool {
    let settings = settings();
    match role {
        Role::Central => settings.connect,
        Role::Peripheral => settings.advertise,
    }
}

const FRAGMENT_HEADER_LEN: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FragmentHeader {
    kind: FragmentType,
    seq: u16,
    total: u16,
}

/// Most bytes one packet may reassemble to: twice the interface MTU, which
/// leaves room for IFAC and framing slack.
const REASSEMBLY_BYTE_CAP: usize = 2 * 500;
/// Open packets kept for peers writing to our GATT server. Those writers are
/// unauthenticated and unbounded in number; the client side is bounded by the
/// connection cap and is never evicted for them.
const SERVER_STREAM_CAP: usize = 16;

/// One stream's packet in progress. A sender never interleaves packets on a
/// stream, so there is at most one, and its fragments arrive in order.
#[derive(Debug)]
struct PartialSet {
    total: u16,
    next_seq: u16,
    data: Vec<u8>,
    started: Instant,
}

type FragmentReassembly = Option<PartialSet>;

fn raw_packet_needs_fragment_envelope(data: &[u8]) -> bool {
    matches!(
        data.first().copied(),
        Some(x)
            if x == FragmentType::Start as u8
                || x == FragmentType::Continue as u8
                || x == FragmentType::End as u8
    )
}

fn make_fragment(kind: FragmentType, seq: u16, total: u16, payload: &[u8]) -> Vec<u8> {
    let mut frag = Vec::with_capacity(FRAGMENT_HEADER_LEN + payload.len());
    frag.push(kind as u8);
    frag.extend_from_slice(&seq.to_be_bytes());
    frag.extend_from_slice(&total.to_be_bytes());
    frag.extend_from_slice(payload);
    frag
}

fn parse_fragment_header(data: &[u8]) -> Option<FragmentHeader> {
    if data.len() < FRAGMENT_HEADER_LEN {
        return None;
    }

    let kind = FragmentType::from_byte(data[0])?;
    if kind == FragmentType::Lone {
        // Reticulum DATA packets commonly start with 0x00. This transport no
        // longer emits explicit LONE frames, so preserve 0x00 as legacy raw
        // packet data and only parse START/CONTINUE/END envelopes.
        return None;
    }

    let seq = u16::from_be_bytes([data[1], data[2]]);
    let total = u16::from_be_bytes([data[3], data[4]]);
    if total == 0 || total > MAX_FRAGMENTS || seq >= total {
        return None;
    }

    let valid = match kind {
        FragmentType::Lone => false,
        FragmentType::Start => seq == 0 && total >= 2,
        FragmentType::Continue => total >= 3 && seq > 0 && seq < total - 1,
        FragmentType::End => total >= 2 && seq == total - 1,
    };
    valid.then_some(FragmentHeader { kind, seq, total })
}

/// Split a packet into frames of at most `frame_limit` bytes: the link's
/// write or notification payload size (ATT MTU − 3).
pub fn fragment_packet(data: &[u8], frame_limit: usize) -> Vec<Vec<u8>> {
    let payload_mtu = frame_limit.saturating_sub(FRAGMENT_HEADER_LEN);
    if payload_mtu == 0 {
        return vec![data.to_vec()];
    }

    // Raw packets beginning with 0x01/0x02/0x03 collide with START/CONTINUE/END
    // frame tags. Direct LXMF LinkRequests are Header1 packets whose first byte
    // is 0x02, so they must be enveloped even when they fit in a single ATT
    // write. Use a two-frame START/END sequence instead of a LONE frame so
    // peers with the older reassembler can still decode the packet.
    if data.len() <= frame_limit && !raw_packet_needs_fragment_envelope(data) {
        return vec![data.to_vec()];
    }

    let chunks: Vec<&[u8]> = data.chunks(payload_mtu).collect();
    if chunks.len() == 1 {
        return vec![
            make_fragment(FragmentType::Start, 0, 2, chunks[0]),
            make_fragment(FragmentType::End, 1, 2, &[]),
        ];
    }

    let total = chunks.len() as u16;
    let mut fragments = Vec::with_capacity(chunks.len());

    for (i, chunk) in chunks.iter().enumerate() {
        let ftype = if i == 0 {
            FragmentType::Start
        } else if i == chunks.len() - 1 {
            FragmentType::End
        } else {
            FragmentType::Continue
        };

        let seq = i as u16;
        fragments.push(make_fragment(ftype, seq, total, chunk));
    }

    fragments
}

pub fn reassemble_fragments(fragments: &[Vec<u8>]) -> Option<Vec<u8>> {
    if fragments.is_empty() {
        return None;
    }

    let mut total: Option<u16> = None;
    let mut parts: Vec<Option<&[u8]>> = Vec::new();
    for frag in fragments {
        let header = parse_fragment_header(frag)?;
        if total.is_some_and(|expected| expected != header.total) {
            return None;
        }
        if total.is_none() {
            total = Some(header.total);
            parts.resize(header.total as usize, None);
        }
        let slot = parts.get_mut(header.seq as usize)?;
        if slot.is_some() {
            return None;
        }
        *slot = Some(&frag[FRAGMENT_HEADER_LEN..]);
    }

    let mut result = Vec::new();
    for part in parts {
        result.extend_from_slice(part?);
    }
    Some(result)
}

/// Feed one frame of a stream; returns a complete packet when there is one.
fn consume_ble_frame(data: Vec<u8>, reassembly: &mut FragmentReassembly) -> Option<Vec<u8>> {
    expire_partial(reassembly);
    let Some(header) = parse_fragment_header(&data) else {
        // An unframed packet means the sender finished or abandoned any
        // packet in progress.
        *reassembly = None;
        return Some(data);
    };
    let payload = &data[FRAGMENT_HEADER_LEN..];

    if header.kind == FragmentType::Start {
        // Always a new packet: a lost tail must not take this one with it.
        *reassembly = (payload.len() <= REASSEMBLY_BYTE_CAP).then(|| PartialSet {
            total: header.total,
            next_seq: 1,
            data: payload.to_vec(),
            started: Instant::now(),
        });
        return None;
    }

    let in_order = reassembly
        .as_ref()
        .is_some_and(|set| set.total == header.total && set.next_seq == header.seq);
    if !in_order {
        // CONTINUE/END can't begin a packet on an ordered characteristic, so
        // this is a legacy raw packet (an old raw LinkRequest starts 0x02).
        *reassembly = None;
        return Some(data);
    }
    let set = reassembly.as_mut()?;
    if set.data.len() + payload.len() > REASSEMBLY_BYTE_CAP {
        *reassembly = None;
        return None;
    }
    set.data.extend_from_slice(payload);
    set.next_seq += 1;
    if header.kind == FragmentType::End {
        return reassembly.take().map(|set| set.data);
    }
    None
}

fn expire_partial(reassembly: &mut FragmentReassembly) {
    if reassembly
        .as_ref()
        .is_some_and(|set| set.started.elapsed() >= FRAGMENT_TIMEOUT)
    {
        *reassembly = None;
    }
}

/// Open packets for every (peer, role) stream of one inbound channel. The
/// bool is `true` for frames from peers we connected to (client role).
#[derive(Default)]
struct PeerReassembly {
    streams: HashMap<(String, bool), PartialSet>,
}

impl PeerReassembly {
    fn consume(&mut self, peer: &str, central: bool, data: Vec<u8>) -> Option<Vec<u8>> {
        let key = (peer.to_string(), central);
        let mut partial = self.streams.remove(&key);
        let complete = consume_ble_frame(data, &mut partial);
        if let Some(set) = partial {
            if !central {
                self.make_room_for_server_stream();
            }
            self.streams.insert(key, set);
        }
        complete
    }

    fn make_room_for_server_stream(&mut self) {
        let server = self.streams.keys().filter(|(_, central)| !central).count();
        if server < SERVER_STREAM_CAP {
            return;
        }
        if let Some(oldest) = self
            .streams
            .iter()
            .filter(|((_, central), _)| !central)
            .min_by_key(|(_, set)| set.started)
            .map(|(key, _)| key.clone())
        {
            self.streams.remove(&oldest);
        }
    }

    fn prune(&mut self) {
        self.streams
            .retain(|_, set| set.started.elapsed() < FRAGMENT_TIMEOUT);
    }
}

/// How long a write waits for the one before it.
#[cfg(any(test, all(feature = "ble", target_os = "windows")))]
const WRITE_HOLD: Duration = Duration::from_millis(500);

/// Puts writes to our GATT server back in the order they were sent. Windows
/// raises each on a thread of its own, so a packet's frames overtake each
/// other, and reassembly needs them in order.
#[cfg(any(test, all(feature = "ble", target_os = "windows")))]
#[derive(Default)]
struct WriteOrder {
    /// By the order Windows raised them, which is nearly the order sent.
    held: BTreeMap<u64, (String, Vec<u8>, Instant)>,
    /// The `(seq, total)` each peer's packet in progress needs next.
    open: HashMap<String, (u16, u16)>,
}

#[cfg(any(test, all(feature = "ble", target_os = "windows")))]
impl WriteOrder {
    fn hold(&mut self, ticket: u64, peer: String, data: Vec<u8>, now: Instant) {
        self.held.insert(ticket, (peer, data, now));
    }

    /// The next write in order, or one that has waited out [`WRITE_HOLD`].
    fn next(&mut self, now: Instant) -> Option<(String, Vec<u8>)> {
        let follows = |(peer, data, _): &(String, Vec<u8>, Instant)| {
            let frame = parse_fragment_header(data).filter(|h| h.kind != FragmentType::Start);
            self.open.get(peer).copied() == frame.map(|h| (h.seq, h.total))
        };
        let waited = |(_, _, since): &(String, Vec<u8>, Instant)| {
            now.saturating_duration_since(*since) >= WRITE_HOLD
        };
        let ticket = *self
            .held
            .iter()
            .find(|(_, write)| follows(write))
            .or_else(|| self.held.iter().find(|(_, write)| waited(write)))?
            .0;
        let (peer, data, _) = self.held.remove(&ticket)?;
        match parse_fragment_header(&data) {
            Some(h) if h.kind != FragmentType::End => {
                if self.open.len() >= SERVER_STREAM_CAP {
                    self.open.clear();
                }
                self.open.insert(peer.clone(), (h.seq + 1, h.total));
            }
            _ => {
                self.open.remove(&peer);
            }
        }
        Some((peer, data))
    }
}

/// 60s positive-ID cache for the btleplug scan path. WinRT's advertisement
/// parse is empirically eventually-consistent: the same iOS RPA can yield
/// services_count=1 in one 3s scan window and 0 in the next, even when iOS
/// is broadcasting continuously. Once we've classified an address as
/// a Ratspeak peer, remembering it for a TTL > the inter-scan gap means a
/// flaky parse on the next sighting doesn't kick the peer out of recognition.
/// 60s is comfortably less than iOS's ~15-minute RPA rotation window, so
/// stale entries can't false-positive a different device.
#[cfg(all(feature = "ble", not(any(target_os = "ios", target_os = "macos"))))]
const RECENT_PEER_TTL: Duration = Duration::from_secs(60);

#[cfg(all(feature = "ble", not(any(target_os = "ios", target_os = "macos"))))]
fn recent_ratspeak_cache() -> &'static std::sync::Mutex<HashMap<String, Instant>> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<HashMap<String, Instant>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

#[cfg(all(feature = "ble", not(any(target_os = "ios", target_os = "macos"))))]
fn recent_ratspeak_remember(address: &str) {
    if let Ok(mut cache) = recent_ratspeak_cache().lock() {
        cache.insert(address.to_string(), Instant::now());
    }
}

#[cfg(all(feature = "ble", not(any(target_os = "ios", target_os = "macos"))))]
fn recent_ratspeak_seen(address: &str) -> bool {
    recent_ratspeak_cache()
        .lock()
        .ok()
        .and_then(|cache| cache.get(address).copied())
        .is_some_and(|seen_at| seen_at.elapsed() < RECENT_PEER_TTL)
}

#[cfg(all(feature = "ble", not(any(target_os = "ios", target_os = "macos"))))]
fn recent_ratspeak_prune() {
    if let Ok(mut cache) = recent_ratspeak_cache().lock() {
        cache.retain(|_, seen_at| seen_at.elapsed() < RECENT_PEER_TTL);
    }
}

// Apple goes through `crate::ble_central_apple` for `AllowDuplicatesKey=YES`
// (btleplug doesn't expose it, so peers "disappear" after a couple minutes).
// Linux/Windows/Android stay on btleplug.

/// Scan for BLE mesh peers advertising the Ratspeak service.
///
/// On non-Apple platforms this creates a btleplug adapter for a one-off scan.
/// Scan-then-connect callers should use `scan_mesh_peers_shared` and pass the
/// same adapter to `connect_mesh_peer`. Apple uses the native CoreBluetooth
/// scan path.
pub async fn scan_mesh_peers(timeout_secs: u64) -> Result<Vec<BlePeer>, String> {
    #[cfg(all(feature = "ble", any(target_os = "ios", target_os = "macos")))]
    {
        apple_scan_mesh_peers(timeout_secs).await
    }

    #[cfg(all(feature = "ble", not(any(target_os = "ios", target_os = "macos"))))]
    {
        // On Android, btleplug must be initialized or global_adapter() will panic.
        #[cfg(target_os = "android")]
        if !crate::ble_rnode::is_btleplug_initialized() {
            return Err(
                "BLE not initialized on Android — grant Bluetooth permissions and restart".into(),
            );
        }

        let adapter = crate::ble_rnode::get_adapter()
            .await
            .map_err(|e| e.to_string())?;
        return scan_mesh_peers_shared(&adapter, timeout_secs).await;
    }

    #[cfg(not(feature = "ble"))]
    Err("BLE feature not enabled".into())
}

/// Scan for BLE mesh peers using a caller-provided adapter.
///
/// Scan with the adapter that will also be used for connect.
#[cfg(all(feature = "ble", not(any(target_os = "ios", target_os = "macos"))))]
pub async fn scan_mesh_peers_shared(
    adapter: &btleplug::platform::Adapter,
    timeout_secs: u64,
) -> Result<Vec<BlePeer>, String> {
    use btleplug::api::{Central, Peripheral as _, ScanFilter};

    // WinRT UUID filters miss real advertisements on common chipsets. Scan
    // unfiltered and classify service UUIDs ourselves so discovery is visible.
    adapter
        .start_scan(ScanFilter::default())
        .await
        .map_err(|e| format!("Scan failed: {e}"))?;

    tokio::time::sleep(Duration::from_secs(timeout_secs)).await;
    adapter.stop_scan().await.ok();

    let peripherals = adapter
        .peripherals()
        .await
        .map_err(|e| format!("Peripheral list failed: {e}"))?;

    recent_ratspeak_prune();

    let mut peers = Vec::new();
    for p in peripherals {
        let Ok(Some(props)) = p.properties().await else {
            continue;
        };
        // RSSI is display-only here. BlueZ/WinRT often omit RSSI on cached
        // peripherals, and service UUID plus link watchdogs are the real gates.
        // -100 is a UI sentinel for "Unknown".
        let rssi = props.rssi.unwrap_or(-100);
        let address_str = props.address.to_string();

        // WinRT populates `services` from the parsed advertisement payload,
        // but its parse is eventually-consistent and frequently empty.
        // `service_data` keys come from a separate parse path that often
        // succeeds when `services` is empty. Check both.
        let saw_ratspeak_now = props.services.contains(&RATSPEAK_SERVICE_UUID)
            || props.service_data.contains_key(&RATSPEAK_SERVICE_UUID);
        if saw_ratspeak_now {
            recent_ratspeak_remember(&address_str);
        }
        let from_cache = !saw_ratspeak_now && recent_ratspeak_seen(&address_str);
        let saw_ratspeak = saw_ratspeak_now || from_cache;

        tracing::info!(
            target: "ble_trace",
            step = "scan.peripheral_seen",
            address = %props.address,
            rssi,
            services_count = props.services.len(),
            service_data_keys = props.service_data.len(),
            saw_ratspeak,
            from_cache,
            local_name = ?props.local_name,
            "BLE scan peripheral seen"
        );

        // No RSSI floor — see the comment above where `rssi` is
        // captured. The UUID match below is the only connection gate.
        if !saw_ratspeak {
            continue;
        }

        peers.push(BlePeer {
            // Identity is learned from the first signed announce.
            identity_hash: String::new(),
            ble_address: address_str,
            rssi,
            protocol: PeerProtocol::Ratspeak,
            connected: false,
        });
    }
    Ok(peers)
}

/// Dedupes by peripheral identifier, keeps strongest RSSI.
#[cfg(all(feature = "ble", any(target_os = "ios", target_os = "macos")))]
async fn apple_scan_mesh_peers(timeout_secs: u64) -> Result<Vec<BlePeer>, String> {
    use crate::ble_central_apple;

    let services = vec![RATSPEAK_SERVICE_UUID];
    let mut rx = ble_central_apple::start_scan(services).await?;

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let mut seen: HashMap<String, BlePeer> = HashMap::new();

    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        let event = match tokio::time::timeout(remaining, rx.recv()).await {
            Err(_) | Ok(None) => break,
            Ok(Some(ev)) => ev,
        };
        merge_sighting(&mut seen, event);
    }

    // Best-effort — lifecycle rewinds on next toggle if this fails.
    if let Err(e) = ble_central_apple::stop_scan().await {
        tracing::warn!("Apple BLE scan teardown warning: {e}");
    }

    let peers: Vec<BlePeer> = seen.into_values().collect();
    tracing::info!(
        target: "ble_trace",
        step = "scan.cycle_summary",
        peer_count = peers.len(),
        peers = ?peers.iter().map(|p| format!("{}@{}dBm/{:?}", p.ble_address, p.rssi, p.protocol)).collect::<Vec<_>>(),
        "Apple BLE scan cycle complete"
    );
    Ok(peers)
}

/// Drops peers under the RSSI floor; keeps strongest RSSI per peer. Used by Apple's
/// `apple_scan_mesh_peers` (Apple-only) and by `sighting_tests` (all
/// platforms when `cfg(test, feature = "ble")`); on a Linux/Windows
/// release build neither caller is compiled, so the compiler reports
/// it dead — the allow keeps the function available for both contexts.
#[cfg(feature = "ble")]
#[allow(dead_code)]
fn merge_sighting(
    seen: &mut HashMap<String, BlePeer>,
    event: crate::ble_central_lifecycle::DiscoveryEvent,
) {
    use crate::ble_central_lifecycle::AdvertisedProtocol;

    if rssi_floor().is_some_and(|floor| event.rssi < floor) {
        return;
    }
    let protocol = match event.protocol {
        AdvertisedProtocol::Ratspeak => PeerProtocol::Ratspeak,
    };
    seen.entry(event.identifier.clone())
        .and_modify(|p| {
            if event.rssi > p.rssi {
                p.rssi = event.rssi;
            }
        })
        .or_insert_with(|| BlePeer {
            // Identity is learned from the first signed announce after a
            // GATT link opens.
            identity_hash: String::new(),
            ble_address: event.identifier.clone(),
            rssi: event.rssi,
            protocol,
            connected: false,
        });
}

#[cfg(all(test, feature = "ble"))]
mod sighting_tests {
    use super::*;
    use crate::ble_central_lifecycle::{AdvertisedProtocol, DiscoveryEvent};
    use std::time::Instant;

    fn mk(
        ident: &str,
        rssi: i16,
        protocol: AdvertisedProtocol,
        services: Vec<Uuid>,
    ) -> DiscoveryEvent {
        DiscoveryEvent {
            identifier: ident.into(),
            rssi,
            services,
            protocol,
            seen_at: Instant::now(),
        }
    }

    #[test]
    fn empty_input_produces_empty_map() {
        let seen: HashMap<String, BlePeer> = HashMap::new();
        assert_eq!(seen.len(), 0);
    }

    #[test]
    fn single_ratspeak_sighting_is_inserted() {
        let mut seen = HashMap::new();
        merge_sighting(
            &mut seen,
            mk(
                "AABB",
                -60,
                AdvertisedProtocol::Ratspeak,
                vec![RATSPEAK_SERVICE_UUID],
            ),
        );
        assert_eq!(seen.len(), 1);
        let p = seen.get("AABB").unwrap();
        assert_eq!(p.ble_address, "AABB");
        assert_eq!(p.rssi, -60);
        assert_eq!(p.protocol, PeerProtocol::Ratspeak);
        assert!(!p.connected);
        assert!(p.identity_hash.is_empty());
    }

    #[test]
    fn below_min_rssi_is_dropped() {
        let mut seen = HashMap::new();
        merge_sighting(
            &mut seen,
            mk(
                "AABB",
                MIN_RSSI - 1,
                AdvertisedProtocol::Ratspeak,
                vec![RATSPEAK_SERVICE_UUID],
            ),
        );
        assert!(seen.is_empty(), "weak sighting must not produce a peer");
    }

    #[test]
    fn rssi_strengthens_on_subsequent_sighting() {
        let mut seen = HashMap::new();
        merge_sighting(
            &mut seen,
            mk(
                "AABB",
                -80,
                AdvertisedProtocol::Ratspeak,
                vec![RATSPEAK_SERVICE_UUID],
            ),
        );
        merge_sighting(
            &mut seen,
            mk(
                "AABB",
                -55,
                AdvertisedProtocol::Ratspeak,
                vec![RATSPEAK_SERVICE_UUID],
            ),
        );
        assert_eq!(seen.get("AABB").unwrap().rssi, -55);
    }

    #[test]
    fn rssi_does_not_weaken_on_subsequent_sighting() {
        let mut seen = HashMap::new();
        merge_sighting(
            &mut seen,
            mk(
                "AABB",
                -55,
                AdvertisedProtocol::Ratspeak,
                vec![RATSPEAK_SERVICE_UUID],
            ),
        );
        merge_sighting(
            &mut seen,
            mk(
                "AABB",
                -85,
                AdvertisedProtocol::Ratspeak,
                vec![RATSPEAK_SERVICE_UUID],
            ),
        );
        assert_eq!(
            seen.get("AABB").unwrap().rssi,
            -55,
            "strongest RSSI must stick even after a weaker sighting"
        );
    }

    #[test]
    fn distinct_peers_each_get_their_own_entry() {
        let mut seen = HashMap::new();
        merge_sighting(
            &mut seen,
            mk(
                "AABB",
                -55,
                AdvertisedProtocol::Ratspeak,
                vec![RATSPEAK_SERVICE_UUID],
            ),
        );
        merge_sighting(
            &mut seen,
            mk(
                "CCDD",
                -70,
                AdvertisedProtocol::Ratspeak,
                vec![RATSPEAK_SERVICE_UUID],
            ),
        );
        assert_eq!(seen.len(), 2);
        assert_eq!(seen.get("AABB").unwrap().rssi, -55);
        assert_eq!(seen.get("CCDD").unwrap().rssi, -70);
    }

    #[test]
    fn at_exact_min_rssi_threshold_peer_is_kept() {
        let mut seen = HashMap::new();
        merge_sighting(
            &mut seen,
            mk(
                "AABB",
                MIN_RSSI,
                AdvertisedProtocol::Ratspeak,
                vec![RATSPEAK_SERVICE_UUID],
            ),
        );
        assert_eq!(seen.len(), 1, "peer at exactly MIN_RSSI must be kept");
    }
}

/// Called from `JNI_OnLoad`.
#[cfg(target_os = "android")]
pub fn init_android_jvm(vm: jni::JavaVM) {
    android_peripheral::init_jvm(vm);
}

pub async fn start_peripheral(identity_hash: &[u8]) -> Result<(), String> {
    start_peripheral_session(identity_hash, generation_counter().load(Ordering::SeqCst)).await
}

async fn start_peripheral_session(_identity_hash: &[u8], _generation: u64) -> Result<(), String> {
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    {
        apple_peripheral::start_advertising(_identity_hash, _generation).await
    }

    #[cfg(target_os = "android")]
    {
        android_peripheral::start_advertising(_generation).await
    }

    #[cfg(target_os = "linux")]
    {
        linux_peripheral::start_advertising(_generation).await
    }

    #[cfg(target_os = "windows")]
    {
        windows_peripheral::start_advertising(_generation).await
    }

    #[cfg(not(any(
        target_os = "ios",
        target_os = "macos",
        target_os = "android",
        target_os = "linux",
        target_os = "windows"
    )))]
    {
        tracing::warn!("BLE Peripheral not available on this platform");
        Err("BLE Peripheral not supported on this platform".into())
    }
}

pub async fn stop_peripheral() -> Result<(), String> {
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    {
        apple_peripheral::stop_advertising().await
    }

    #[cfg(target_os = "android")]
    {
        android_peripheral::stop_advertising().await
    }

    #[cfg(target_os = "linux")]
    {
        linux_peripheral::stop_advertising().await
    }

    #[cfg(target_os = "windows")]
    {
        windows_peripheral::stop_advertising().await
    }

    #[cfg(not(any(
        target_os = "ios",
        target_os = "macos",
        target_os = "android",
        target_os = "linux",
        target_os = "windows"
    )))]
    {
        Ok(())
    }
}

// Apple peripheral (CBPeripheralManager). State restoration is iOS-specific;
// macOS doesn't suspend processes the same way, so cold-rescan works there.

/// Funnels into the GATT-server reassembler so both directions share
/// the receive task while retaining separate GATT-role reassembly state.
#[cfg(any(target_os = "ios", target_os = "macos"))]
pub(crate) fn try_push_apple_inbound(peer: String, data: Vec<u8>) -> bool {
    apple_peripheral::try_push_inbound(peer, data)
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
mod apple_peripheral {
    use super::*;
    use crate::LockUnpoisoned;
    use crate::apple_objc::{cbuuid, nsarray, nsdata};
    use objc2::rc::{Allocated, Retained, autoreleasepool};
    use objc2::runtime::{AnyClass, AnyObject, ClassBuilder, Sel};
    use objc2::{msg_send, sel};
    use objc2_core_bluetooth::{
        CBPeripheralManagerOptionRestoreIdentifierKey,
        CBPeripheralManagerRestoredStateAdvertisementDataKey,
        CBPeripheralManagerRestoredStateServicesKey,
    };
    use objc2_foundation::NSString;
    use std::sync::OnceLock;

    /// 256 × ~200B ≈ 50KB — absorbs an LXMF burst (~40 frags) without OOM.
    const INBOUND_CAPACITY: usize = 256;

    type InboundFrame = (String, bool, Vec<u8>);
    type InboundSender = tokio::sync::mpsc::Sender<InboundFrame>;
    type InboundReceiver = tokio::sync::mpsc::Receiver<InboundFrame>;

    /// `peer_id` is `CBCentral.identifier.UUIDString` (or empty if unknown).
    static INBOUND_TX: OnceLock<std::sync::Mutex<Option<InboundSender>>> = OnceLock::new();
    static INBOUND_RX: OnceLock<std::sync::Mutex<Option<InboundReceiver>>> = OnceLock::new();

    fn inbound_tx_slot() -> &'static std::sync::Mutex<Option<InboundSender>> {
        INBOUND_TX.get_or_init(|| std::sync::Mutex::new(None))
    }

    fn inbound_rx_slot() -> &'static std::sync::Mutex<Option<InboundReceiver>> {
        INBOUND_RX.get_or_init(|| std::sync::Mutex::new(None))
    }

    pub(super) fn reset_inbound_channel() {
        let (tx, rx) = tokio::sync::mpsc::channel::<InboundFrame>(INBOUND_CAPACITY);
        {
            let mut slot = inbound_tx_slot().lock_unpoisoned();
            *slot = Some(tx);
        }
        {
            let mut slot = inbound_rx_slot().lock_unpoisoned();
            *slot = Some(rx);
        }
    }

    pub(super) fn clear_inbound_channel() {
        {
            let mut slot = inbound_tx_slot().lock_unpoisoned();
            *slot = None;
        }
        {
            let mut slot = inbound_rx_slot().lock_unpoisoned();
            *slot = None;
        }
    }

    fn inbound_sender() -> Option<InboundSender> {
        inbound_tx_slot().lock_unpoisoned().as_ref().cloned()
    }

    pub fn take_inbound_rx() -> Option<tokio::sync::mpsc::Receiver<(String, bool, Vec<u8>)>> {
        inbound_rx_slot().lock_unpoisoned().take()
    }

    pub(super) fn try_push_inbound(peer: String, data: Vec<u8>) -> bool {
        inbound_sender().is_some_and(|tx| tx.try_send((peer, true, data)).is_ok())
    }

    struct SendPtr(*mut AnyObject);
    unsafe impl Send for SendPtr {}
    unsafe impl Sync for SendPtr {}
    static MANAGER_PTR: OnceLock<std::sync::Mutex<SendPtr>> = OnceLock::new();

    /// The `OnceLock` can only be initialized once, so hold the manager pointer
    /// behind interior mutability — otherwise `set()` on a second enable cycle
    /// is a silent no-op, stranding notify_tx on the old (torn-down) manager
    /// and leaving the new one advertising unstoppably.
    fn manager_ptr_slot() -> &'static std::sync::Mutex<SendPtr> {
        MANAGER_PTR.get_or_init(|| std::sync::Mutex::new(SendPtr(std::ptr::null_mut())))
    }

    /// The delegate instance of the session's manager, as an address, and the
    /// session it belongs to. Each delegate callback checks `_this` against
    /// it, so a manager from an earlier session can't touch this one's state.
    static CURRENT_DELEGATE: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);
    /// The process's one peripheral manager's delegate. macOS reports a second
    /// CBPeripheralManager in a process as Unsupported, so the first is kept
    /// and reused by every session.
    static PERSISTENT_DELEGATE: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);
    static CURRENT_GENERATION: AtomicU64 = AtomicU64::new(0);

    fn is_current_delegate(this: *mut AnyObject) -> bool {
        !this.is_null()
            && CURRENT_DELEGATE.load(std::sync::atomic::Ordering::SeqCst) == this as usize
    }

    /// Install the session's manager if the session is still current; a stale
    /// worker gets its own manager back to tear down. Any predecessor that was
    /// never stopped is torn down fully, with the state that belonged to it.
    fn set_manager_ptr(mgr_raw: *mut AnyObject, generation: u64) -> bool {
        let mut pending = pending_notify_queue().lock_unpoisoned();
        let mut guard = manager_ptr_slot().lock_unpoisoned();
        if !generation_is_current(generation) {
            return false;
        }
        pending.queues.clear();
        pending.schedule.clear();
        pending.accepting = true;
        let prev = guard.0;
        *guard = SendPtr(mgr_raw);
        drop(guard);
        drop(pending);
        if !prev.is_null() {
            tracing::warn!("iOS BLE Peripheral: replacing a live manager without teardown");
            clear_session_state();
            unsafe { teardown_raw_manager(prev) };
        }
        true
    }

    /// Stop one manager and let it go. Touches only that manager, so a stale
    /// worker can call it without disturbing the current session. Balances
    /// the worker's `retain`; the original alloc reference stays (queued
    /// CoreBluetooth callbacks may still name it).
    unsafe fn teardown_raw_manager(mgr: *mut AnyObject) {
        if mgr.is_null() {
            return;
        }
        let _ = crate::apple_objc::catch_objc("tear down peripheral manager", || unsafe {
            autoreleasepool(|_| {
                let _: () = msg_send![mgr, stopAdvertising];
                let _: () = msg_send![mgr, removeAllServices];
                let _: () = msg_send![mgr, setDelegate: std::ptr::null::<AnyObject>()];
                let _: () = msg_send![mgr, release];
            });
        });
    }

    /// The state that belongs to the active manager: registered
    /// characteristics, subscribers, queued notifications, restored state.
    fn clear_session_state() {
        {
            let mut q = pending_notify_queue().lock_unpoisoned();
            q.queues.clear();
            q.schedule.clear();
        }
        drain_characteristic_registry();
        {
            let mut map = subscribed_centrals_map().lock_unpoisoned();
            for (_, ptr) in map.drain() {
                if !ptr.0.is_null() {
                    unsafe {
                        let _: () = msg_send![ptr.0, release];
                    }
                }
            }
        }
        central_subscribed_chars_map().lock_unpoisoned().clear();
        drop(restored_slot().lock_unpoisoned().take());
        SERVICES_ADDED_COUNT.store(0, std::sync::atomic::Ordering::SeqCst);
    }
    static DELEGATE_CLASS: OnceLock<&'static AnyClass> = OnceLock::new();

    static LIFECYCLE: OnceLock<crate::ble_peer_lifecycle::PeripheralLifecycle> = OnceLock::new();

    fn lifecycle() -> &'static crate::ble_peer_lifecycle::PeripheralLifecycle {
        LIFECYCLE.get_or_init(crate::ble_peer_lifecycle::PeripheralLifecycle::new)
    }

    /// Trace invalid transitions instead of panicking — BLE stacks deliver
    /// out-of-order callbacks occasionally.
    fn apply_event(
        event: crate::ble_peer_lifecycle::LifecycleEvent,
    ) -> Option<crate::ble_peer_lifecycle::PeripheralState> {
        match lifecycle().apply(event.clone()) {
            Ok(state) => {
                tracing::trace!(?event, ?state, "Apple BLE lifecycle");
                Some(state)
            }
            Err(err) => {
                tracing::warn!(?err, "Apple BLE lifecycle: rejected transition");
                None
            }
        }
    }

    /// Must stay stable across updates; changing forfeits
    /// previously-backgrounded GATT subscriptions.
    const PERIPHERAL_RESTORE_ID: &str = "org.ratspeak.ios.peripheral";

    const EXPECTED_SERVICE_COUNT: usize = 1;

    /// Reset on each start/stop so cycles don't leak stale acks.
    static SERVICES_ADDED_COUNT: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    /// Cleared by `stop_advertising` so a later PoweredOn recovery doesn't
    /// silently re-advertise after the user disabled BLE Mesh.
    static LAST_IDENTITY_HASH: OnceLock<std::sync::Mutex<Option<Vec<u8>>>> = OnceLock::new();

    fn last_identity_hash() -> &'static std::sync::Mutex<Option<Vec<u8>>> {
        LAST_IDENTITY_HASH.get_or_init(|| std::sync::Mutex::new(None))
    }

    fn cb_state_name(state: i64) -> &'static str {
        match state {
            0 => "Unknown",
            1 => "Resetting",
            2 => "Unsupported",
            3 => "Unauthorized",
            4 => "PoweredOff",
            5 => "PoweredOn",
            _ => "UnknownVariant",
        }
    }

    /// CB disconnects all centrals on PoweredOff but `didUnsubscribe`
    /// doesn't fire reliably across the transition — drain defensively.
    fn clear_subscribed_centrals_for_recovery() {
        let mut pending = pending_notify_queue().lock_unpoisoned();
        pending.queues.clear();
        pending.schedule.clear();
        {
            let mut map = subscribed_centrals_map().lock_unpoisoned();
            for (_, ptr) in map.drain() {
                if !ptr.0.is_null() {
                    unsafe {
                        let _: () = msg_send![ptr.0, release];
                    }
                }
            }
        }
        {
            let mut map = central_subscribed_chars_map().lock_unpoisoned();
            map.clear();
        }
    }

    fn drain_characteristic_registry() {
        {
            let mut map = characteristic_registry().lock_unpoisoned();
            for (_, ptr) in map.drain() {
                if !ptr.0.is_null() {
                    unsafe {
                        let _: () = msg_send![ptr.0, release];
                    }
                }
            }
        }
    }

    /// Must be stashed BEFORE manager construction so the first `PoweredOn`
    /// delegate callback (which races the worker thread) finds it. Calling
    /// `addService:` / `startAdvertising:` before PoweredOn is silently a
    /// no-op in CB.
    struct PendingAdvertise {
        identity_hash: Vec<u8>,
    }
    static PENDING_ADVERTISE: OnceLock<std::sync::Mutex<Option<PendingAdvertise>>> =
        OnceLock::new();

    fn pending_advertise() -> &'static std::sync::Mutex<Option<PendingAdvertise>> {
        PENDING_ADVERTISE.get_or_init(|| std::sync::Mutex::new(None))
    }

    /// The worker (not the delegate) runs `register_services_and_advertise`
    /// because objc2's debug class-verify panics when `msg_send` runs from
    /// CB's main dispatch queue in delegate context.
    type PoweredOnSignal = (usize, std::sync::mpsc::Sender<()>);
    static POWERED_ON_TX: OnceLock<std::sync::Mutex<Option<PoweredOnSignal>>> = OnceLock::new();

    /// The waiting worker's wake-up, tagged with its delegate so only its own
    /// manager's PoweredOn can wake it.
    fn powered_on_tx() -> &'static std::sync::Mutex<Option<PoweredOnSignal>> {
        POWERED_ON_TX.get_or_init(|| std::sync::Mutex::new(None))
    }

    /// What iOS handed back when it relaunched us for a Bluetooth event: our
    /// restored service (if it is exactly the current one), its TX
    /// characteristic (+1) and whether we were advertising. Adopted by the
    /// worker after PoweredOn, never acted on in the restore callback.
    struct Restored {
        current_schema: bool,
        tx: SendPtr,
        was_advertising: bool,
    }

    impl Drop for Restored {
        fn drop(&mut self) {
            if !self.tx.0.is_null() {
                unsafe {
                    let _: () = msg_send![self.tx.0, release];
                }
            }
        }
    }

    fn restored_slot() -> &'static std::sync::Mutex<Option<Restored>> {
        static RESTORED: OnceLock<std::sync::Mutex<Option<Restored>>> = OnceLock::new();
        RESTORED.get_or_init(|| std::sync::Mutex::new(None))
    }

    /// Each entry holds a +1 retain (released on unsubscribe / disconnect / drain).
    static SUBSCRIBED_CENTRALS: OnceLock<std::sync::Mutex<HashMap<String, SendPtr>>> =
        OnceLock::new();

    fn subscribed_centrals_map() -> &'static std::sync::Mutex<HashMap<String, SendPtr>> {
        SUBSCRIBED_CENTRALS.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
    }

    /// The TX characteristics each central subscribed to; the fan-out sends
    /// only to these.
    static CENTRAL_SUBSCRIBED_CHARS: OnceLock<
        std::sync::Mutex<HashMap<String, std::collections::HashSet<Uuid>>>,
    > = OnceLock::new();

    fn central_subscribed_chars_map()
    -> &'static std::sync::Mutex<HashMap<String, std::collections::HashSet<Uuid>>> {
        CENTRAL_SUBSCRIBED_CHARS.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
    }

    #[allow(dead_code)]
    pub fn subscribed_central_addresses() -> Vec<String> {
        subscribed_centrals_map()
            .lock_unpoisoned()
            .keys()
            .cloned()
            .collect()
    }

    pub fn subscribed_centrals_for_char(char_uuid: Uuid) -> Vec<String> {
        central_subscribed_chars_map()
            .lock_unpoisoned()
            .iter()
            .filter(|(_, chars)| chars.contains(&char_uuid))
            .map(|(id, _)| id.clone())
            .collect()
    }

    #[derive(Default)]
    struct NotifyState {
        accepting: bool,
        queues: HashMap<(String, Uuid), crate::ble_tx_queue::PacketQueue>,
        schedule: std::collections::VecDeque<(String, Uuid)>,
    }
    static PENDING_NOTIFY: OnceLock<std::sync::Mutex<NotifyState>> = OnceLock::new();

    fn pending_notify_queue() -> &'static std::sync::Mutex<NotifyState> {
        PENDING_NOTIFY.get_or_init(|| std::sync::Mutex::new(NotifyState::default()))
    }

    fn current_manager(ptr: *mut AnyObject) -> bool {
        !ptr.is_null() && manager_ptr_slot().lock_unpoisoned().0 == ptr
    }

    fn notification_capacity(peer: &str) -> Option<usize> {
        let map = subscribed_centrals_map().lock_unpoisoned();
        let central = map.get(peer)?;
        let value: usize = unsafe { msg_send![central.0, maximumUpdateValueLength] };
        Some(value.clamp(20, TARGET_MTU as usize))
    }

    // Round-robin complete packets. Keep a partially sent packet at the head
    // across readiness callbacks so one queue's fragment envelopes are never
    // interleaved with another's.
    fn drain_notifications(state: &mut NotifyState) {
        drain_notifications_with(state, |peer, characteristic, data| {
            notify_tx_inner(Some(peer), characteristic, data)
        });
    }

    fn drain_notifications_with(
        state: &mut NotifyState,
        mut send: impl FnMut(&str, Uuid, &[u8]) -> bool,
    ) {
        if !state.accepting {
            return;
        }
        while let Some(key) = state.schedule.front().cloned() {
            let Some(q) = state.queues.get_mut(&key) else {
                state.schedule.pop_front();
                continue;
            };
            let before = q.len();
            if !q.drain_one(|data| send(&key.0, key.1, data)) {
                break;
            }
            if q.len() < before {
                state.schedule.pop_front();
                if q.len() > 0 {
                    state.schedule.push_back(key);
                }
            }
        }
    }

    /// Returns empty string if input is null or extraction fails.
    unsafe fn nsstring_to_string(s: *mut AnyObject) -> String {
        if s.is_null() {
            return String::new();
        }
        unsafe {
            let utf8: *const std::ffi::c_char = msg_send![&*s, UTF8String];
            // 4 = NSUTF8StringEncoding
            let len: usize = msg_send![&*s, lengthOfBytesUsingEncoding: 4usize];
            if utf8.is_null() || len == 0 {
                return String::new();
            }
            let bytes = std::slice::from_raw_parts(utf8 as *const u8, len);
            String::from_utf8_lossy(bytes).into_owned()
        }
    }

    /// A CBAttribute's (service or characteristic) UUID.
    unsafe fn attribute_uuid(attribute: *mut AnyObject) -> Option<Uuid> {
        if attribute.is_null() {
            return None;
        }
        unsafe {
            let cb_uuid: *mut AnyObject = msg_send![&*attribute, UUID];
            if cb_uuid.is_null() {
                return None;
            }
            let string: *mut AnyObject = msg_send![&*cb_uuid, UUIDString];
            Uuid::parse_str(&nsstring_to_string(string)).ok()
        }
    }

    const ATT_SUCCESS: i64 = 0;
    const ATT_INVALID_OFFSET: i64 = 0x07;
    const ATT_UNLIKELY_ERROR: i64 = 0x0E;
    const ATT_INSUFFICIENT_RESOURCES: i64 = 0x11;

    /// The one answer for a batch of writes. Every frame is a whole value, so
    /// any offset is refused before anything is queued.
    fn plan_write_batch(offsets: &[usize], queued: bool, has_receiver: bool) -> i64 {
        if offsets.iter().any(|offset| *offset != 0) {
            ATT_INVALID_OFFSET
        } else if !has_receiver {
            ATT_UNLIKELY_ERROR
        } else if !queued {
            ATT_INSUFFICIENT_RESOURCES
        } else {
            ATT_SUCCESS
        }
    }

    unsafe fn central_identifier(req: *mut AnyObject) -> String {
        if req.is_null() {
            return String::new();
        }
        unsafe {
            let central: *mut AnyObject = msg_send![&*req, central];
            if central.is_null() {
                return String::new();
            }
            let identifier: *mut AnyObject = msg_send![&*central, identifier];
            if identifier.is_null() {
                return String::new();
            }
            let uuid_string: *mut AnyObject = msg_send![&*identifier, UUIDString];
            nsstring_to_string(uuid_string)
        }
    }

    fn get_delegate_class() -> &'static AnyClass {
        DELEGATE_CLASS.get_or_init(|| {
            let superclass = AnyClass::get(c"NSObject").unwrap();
            let mut builder = ClassBuilder::new(c"RatspeakBleDelegate", superclass).unwrap();

            extern "C" fn did_update_state(
                _this: *mut AnyObject,
                _sel: Sel,
                peripheral: *mut AnyObject,
            ) {
                if peripheral.is_null() || !is_current_delegate(_this) {
                    return;
                }
                let state: i64 = unsafe { msg_send![&*peripheral, state] };
                tracing::info!(
                    state,
                    name = cb_state_name(state),
                    "iOS BLE Peripheral: state update"
                );

                match state {
                    // 0=Unknown 1=Resetting 2=Unsupported 3=Unauthorized
                    // 4=PoweredOff 5=PoweredOn.
                    0 => {}

                    1 => {
                        apply_event(
                            crate::ble_peer_lifecycle::LifecycleEvent::PlatformUnavailable {
                                reason: "resetting".into(),
                            },
                        );
                        clear_subscribed_centrals_for_recovery();
                    }

                    2 => {
                        apply_event(
                            crate::ble_peer_lifecycle::LifecycleEvent::FatalError {
                                reason: "bluetooth unsupported".into(),
                            },
                        );
                    }

                    3 => {
                        apply_event(
                            crate::ble_peer_lifecycle::LifecycleEvent::FatalError {
                                reason: "bluetooth permission denied".into(),
                            },
                        );
                    }

                    // PoweredOff: keep manager around so the next PoweredOn
                    // can re-register. `stop_advertising` clears
                    // LAST_IDENTITY_HASH, so a user-stopped recovery is a no-op.
                    4 => {
                        apply_event(
                            crate::ble_peer_lifecycle::LifecycleEvent::PlatformUnavailable {
                                reason: "bluetooth off".into(),
                            },
                        );
                        clear_subscribed_centrals_for_recovery();
                    }

                    // PoweredOn: hand off to the waiting worker (initial
                    // path), or re-register from `LAST_IDENTITY_HASH` if the
                    // worker already exited (recovery path).
                    5 => {
                        // `take()` empties the slot so a subsequent PoweredOn
                        // takes the recovery branch.
                        let tx = {
                            let mut slot = powered_on_tx().lock_unpoisoned();
                            match slot.take() {
                                Some((delegate, tx)) if delegate == _this as usize => Some(tx),
                                other => {
                                    *slot = other;
                                    None
                                }
                            }
                        };
                        if let Some(tx) = tx {
                            if let Err(e) = tx.send(()) {
                                tracing::error!(
                                    "iOS BLE Peripheral: powered_on signal send err: {e}"
                                );
                                return;
                            }
                            tracing::info!(
                                "iOS BLE Peripheral: powered on (initial), releasing worker"
                            );
                            apply_event(
                                crate::ble_peer_lifecycle::LifecycleEvent::PlatformReady,
                            );
                            return;
                        }

                        // Recovery branch: re-register if the lifecycle was
                        // rewound to StartingWaitingPlatform and we still
                        // have a stashed identity hash.
                        let state = lifecycle().current();
                        let should_recover = matches!(
                            state,
                            crate::ble_peer_lifecycle::PeripheralState::StartingWaitingPlatform
                        );
                        if !should_recover {
                            tracing::info!(
                                ?state,
                                "iOS BLE Peripheral: powered on, no recovery needed"
                            );
                            return;
                        }
                        let Some(id_hash) = last_identity_hash().lock_unpoisoned().clone() else {
                            tracing::warn!(
                                "iOS BLE Peripheral: recovery-ready but LAST_IDENTITY_HASH unset"
                            );
                            return;
                        };
                        let mgr_lock = manager_ptr_slot();
                        let mgr_ptr = mgr_lock.lock_unpoisoned().0;
                        if mgr_ptr.is_null() {
                            tracing::warn!(
                                "iOS BLE Peripheral: recovery-ready but manager is null"
                            );
                            return;
                        }
                        apply_event(
                            crate::ble_peer_lifecycle::LifecycleEvent::PlatformReady,
                        );
                        // Drop stale retained characteristics so the new
                        // registry reflects fresh CBMutableCharacteristic
                        // pointers CB is about to hand us.
                        SERVICES_ADDED_COUNT
                            .store(0, std::sync::atomic::Ordering::SeqCst);
                        drain_characteristic_registry();
                        // Services must register off the main dispatch queue
                        // — objc2's debug class-verify rejects msg_send from
                        // main in delegate context.
                        //
                        // Cast to `usize` rather than capturing a `SendPtr`:
                        // edition-2021+ precise-capture would otherwise
                        // reduce the capture to the inner `*mut AnyObject`
                        // (not Send), defeating the wrapper.
                        let mgr_addr = mgr_ptr as usize;
                        let delegate_addr = _this as usize;
                        let generation =
                            CURRENT_GENERATION.load(std::sync::atomic::Ordering::SeqCst);
                        std::thread::spawn(move || unsafe {
                            let mgr = mgr_addr as *mut AnyObject;
                            // The session may have ended while this thread started.
                            if !generation_is_current(generation)
                                || !is_current_delegate(delegate_addr as *mut AnyObject)
                                || !current_manager(mgr)
                            {
                                return;
                            }
                            match crate::apple_objc::catch_objc("re-register services", || {
                                register_services_and_advertise(mgr, &id_hash)
                            })
                            .and_then(|done| done)
                            {
                                Ok(()) => tracing::info!(
                                    "iOS BLE Peripheral: recovery — re-registered services"
                                ),
                                Err(e) => {
                                    tracing::error!(
                                        "iOS BLE Peripheral: recovery register+advertise failed: {e}"
                                    );
                                    apply_event(
                                        crate::ble_peer_lifecycle::LifecycleEvent::PlatformUnavailable {
                                            reason: format!("recovery re-register failed: {e}"),
                                        },
                                    );
                                }
                            }
                        });
                    }

                    _ => {
                        tracing::warn!(
                            state,
                            "iOS BLE Peripheral: unknown CBManagerState variant"
                        );
                    }
                }
            }

            // Until this fires the lifecycle is StartingAdvertising;
            // `err` is null on success.
            extern "C" fn did_start_advertising(
                _this: *mut AnyObject,
                _sel: Sel,
                _peripheral: *mut AnyObject,
                err: *mut AnyObject,
            ) {
                if !is_current_delegate(_this) {
                    return;
                }
                if err.is_null() {
                    tracing::info!("iOS BLE Peripheral: advertising started");
                    apply_event(crate::ble_peer_lifecycle::LifecycleEvent::AdvertiseStarted);
                } else {
                    // Failure here is typically recoverable (user can toggle
                    // BT), so rewind to WaitingPlatform rather than Failed.
                    let reason = unsafe {
                        let desc: *mut AnyObject = msg_send![&*err, localizedDescription];
                        nsstring_to_string(desc)
                    };
                    tracing::warn!(
                        reason = %reason,
                        "iOS BLE Peripheral: startAdvertising error"
                    );
                    apply_event(crate::ble_peer_lifecycle::LifecycleEvent::PlatformUnavailable {
                        reason,
                    });
                }
            }

            extern "C" fn did_add_service(
                _this: *mut AnyObject,
                _sel: Sel,
                _p: *mut AnyObject,
                _s: *mut AnyObject,
                err: *mut AnyObject,
            ) {
                if !is_current_delegate(_this) {
                    return;
                }
                if err.is_null() {
                    tracing::info!("iOS BLE: service registered");
                    // Once every service is in, drive the lifecycle
                    // forward so AdvertiseStarted can legally follow.
                    let count = SERVICES_ADDED_COUNT
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                        + 1;
                    if count >= EXPECTED_SERVICE_COUNT {
                        apply_event(
                            crate::ble_peer_lifecycle::LifecycleEvent::ServicesAdded,
                        );
                    }
                } else {
                    tracing::warn!("iOS BLE: service registration failed");
                    let reason = unsafe {
                        let desc: *mut AnyObject = msg_send![&*err, localizedDescription];
                        nsstring_to_string(desc)
                    };
                    apply_event(crate::ble_peer_lifecycle::LifecycleEvent::PlatformUnavailable {
                        reason,
                    });
                }
            }

            /// One answer per batch, on its first request (Apple's rule). A
            /// frame that can't be queued is refused, never acknowledged.
            extern "C" fn did_receive_writes(
                _this: *mut AnyObject,
                _sel: Sel,
                peripheral: *mut AnyObject,
                requests: *mut AnyObject,
            ) {
                if peripheral.is_null() || requests.is_null() || !is_current_delegate(_this) {
                    return;
                }
                unsafe {
                    let count: usize = msg_send![&*requests, count];
                    if count == 0 {
                        return;
                    }
                    let mut frames = Vec::with_capacity(count);
                    let mut offsets = Vec::with_capacity(count);
                    for i in 0..count {
                        let req: *mut AnyObject = msg_send![&*requests, objectAtIndex: i];
                        if req.is_null() {
                            continue;
                        }
                        let offset: usize = msg_send![&*req, offset];
                        offsets.push(offset);
                        let value: *mut AnyObject = msg_send![&*req, value];
                        if value.is_null() {
                            continue;
                        }
                        let len: usize = msg_send![&*value, length];
                        let ptr: *const std::ffi::c_void = msg_send![&*value, bytes];
                        if !ptr.is_null() && len > 0 {
                            let data = std::slice::from_raw_parts(ptr as *const u8, len).to_vec();
                            frames.push((central_identifier(req), data));
                        }
                    }
                    let sender = inbound_sender();
                    let permits = sender
                        .as_ref()
                        .filter(|_| !frames.is_empty())
                        .and_then(|tx| tx.try_reserve_many(frames.len()).ok());
                    let result = plan_write_batch(
                        &offsets,
                        frames.is_empty() || permits.is_some(),
                        frames.is_empty() || sender.is_some(),
                    );
                    if result == ATT_SUCCESS
                        && let Some(permits) = permits
                    {
                        for (permit, (peer, data)) in permits.zip(frames) {
                            tracing::debug!(
                                target: "ble_trace",
                                step = "apple_peripheral.write_recv",
                                peer = %peer,
                                len = data.len(),
                                "Apple BLE peripheral: write received"
                            );
                            permit.send((peer, false, data));
                        }
                    } else if result != ATT_SUCCESS {
                        tracing::warn!(result, "Apple BLE peripheral: write batch refused");
                    }
                    let first: *mut AnyObject = msg_send![&*requests, objectAtIndex: 0usize];
                    if !first.is_null() {
                        let _: () = msg_send![&*peripheral,
                            respondToRequest: &*first, withResult: result];
                    }
                }
            }

            extern "C" fn did_subscribe(
                _this: *mut AnyObject,
                _sel: Sel,
                _peripheral: *mut AnyObject,
                central: *mut AnyObject,
                characteristic: *mut AnyObject,
            ) {
                if !is_current_delegate(_this) {
                    return;
                }
                let mut pending = pending_notify_queue().lock_unpoisoned();
                if !pending.accepting || !current_manager(_peripheral) || central.is_null() {
                    return;
                }
                unsafe {
                    let identifier: *mut AnyObject = msg_send![&*central, identifier];
                    if identifier.is_null() {
                        return;
                    }
                    let uuid_string: *mut AnyObject = msg_send![&*identifier, UUIDString];
                    let id = nsstring_to_string(uuid_string);
                    if id.is_empty() {
                        return;
                    }
                    let char_uuid = uuid_for_characteristic(characteristic);
                    let Some(uuid) = char_uuid else { return; };
                    pending.queues.entry((id.clone(), uuid)).or_default();
                    // First-ever subscribe per central also takes the +1
                    // retain that pairs with the release in did_unsubscribe.
                    let first_ever_sub_for_central = {
                        let mut chars_map = central_subscribed_chars_map().lock_unpoisoned();
                        let entry = chars_map.entry(id.clone()).or_default();
                        let first = entry.is_empty();
                        if let Some(u) = char_uuid {
                            entry.insert(u);
                        }
                        first
                    };
                    let mut map = subscribed_centrals_map().lock_unpoisoned();
                    let already_subscribed = map.contains_key(&id);
                    if !already_subscribed {
                        let _: *mut AnyObject = msg_send![&*central, retain];
                        map.insert(id.clone(), SendPtr(central));
                    }
                    drop(pending);
                    tracing::info!(peer = %id, ?char_uuid, "Apple BLE: central subscribed");
                    if first_ever_sub_for_central && !already_subscribed {
                        drop(map);
                        // Surface the subscribe as a connected peer for the
                        // UI cache. identity_hash is left blank until the
                        // announce resolves it.
                        super::dispatch_event(BlePeerEvent::Connected {
                            address: id.clone(),
                            identity_hash: String::new(),
                            protocol: PeerProtocol::Ratspeak,
                        });
                        super::dispatch_event(BlePeerEvent::SubscribeReady { address: id });
                    }
                }
            }

            // Unsubscribing from one of two subscribed chars does NOT
            // disconnect the peer (matches Android behavior); only when the
            // per-central set goes empty do we release + emit Disconnected.
            extern "C" fn did_unsubscribe(
                _this: *mut AnyObject,
                _sel: Sel,
                _peripheral: *mut AnyObject,
                central: *mut AnyObject,
                characteristic: *mut AnyObject,
            ) {
                if !is_current_delegate(_this) {
                    return;
                }
                let mut pending = pending_notify_queue().lock_unpoisoned();
                if !current_manager(_peripheral) || central.is_null() {
                    return;
                }
                unsafe {
                    let identifier: *mut AnyObject = msg_send![&*central, identifier];
                    if identifier.is_null() {
                        return;
                    }
                    let uuid_string: *mut AnyObject = msg_send![&*identifier, UUIDString];
                    let id = nsstring_to_string(uuid_string);
                    if id.is_empty() {
                        return;
                    }
                    let char_uuid = uuid_for_characteristic(characteristic);
                    let Some(uuid) = char_uuid else { return; };
                    pending.queues.remove(&(id.clone(), uuid));
                    pending.schedule.retain(|key| key != &(id.clone(), uuid));
                    let all_gone = {
                        let mut chars_map = central_subscribed_chars_map().lock_unpoisoned();
                        if let Some(u) = char_uuid
                            && let Some(set) = chars_map.get_mut(&id) {
                                set.remove(&u);
                            }
                        let empty = chars_map.get(&id).is_none_or(|s| s.is_empty());
                        if empty {
                            chars_map.remove(&id);
                        }
                        empty
                    };
                    tracing::info!(peer = %id, ?char_uuid, all_gone, "Apple BLE: central unsubscribed");
                    if all_gone {
                        let mut map = subscribed_centrals_map().lock_unpoisoned();
                        let was_subscribed = map.remove(&id).is_some_and(|ptr| {
                            let _: () = msg_send![ptr.0, release];
                            true
                        });
                        if was_subscribed {
                            drop(map);
                            drop(pending);
                            super::dispatch_event(BlePeerEvent::Disconnected {
                                address: id,
                                reason: "central unsubscribed".into(),
                            });
                        }
                    }
                }
            }

            extern "C" fn is_ready_to_update(
                _this: *mut AnyObject,
                _sel: Sel,
                peripheral: *mut AnyObject,
            ) {
                if !is_current_delegate(_this) {
                    return;
                }
                let mut state = pending_notify_queue().lock_unpoisoned();
                if current_manager(peripheral) {
                    drain_notifications(&mut state);
                }
            }

            // Fires BEFORE `peripheralManagerDidUpdateState:` when iOS
            // resurrects the process for a background BLE event. Only records
            // what was restored; the worker adopts it after PoweredOn.
            extern "C" fn will_restore_state(
                _this: *mut AnyObject,
                _sel: Sel,
                _peripheral: *mut AnyObject,
                dict: *mut AnyObject,
            ) {
                if dict.is_null() || !is_current_delegate(_this) {
                    return;
                }
                unsafe {
                    let services: *mut AnyObject = msg_send![&*dict,
                        objectForKey: CBPeripheralManagerRestoredStateServicesKey];
                    let ad_data: *mut AnyObject = msg_send![&*dict,
                        objectForKey: CBPeripheralManagerRestoredStateAdvertisementDataKey];
                    let service_count: usize = if services.is_null() {
                        0
                    } else {
                        msg_send![&*services, count]
                    };
                    tracing::info!(
                        target: "ble_trace",
                        step = "peripheral.will_restore_state",
                        service_count,
                        has_ad_data = !ad_data.is_null(),
                        "iOS BLE Peripheral: willRestoreState"
                    );
                    if service_count == 0 {
                        return;
                    }
                    let mut tx: *mut AnyObject = std::ptr::null_mut();
                    let mut has_rx = false;
                    let mut ours = 0usize;
                    for i in 0..service_count {
                        let svc: *mut AnyObject = msg_send![&*services, objectAtIndex: i];
                        if attribute_uuid(svc) != Some(RATSPEAK_SERVICE_UUID) {
                            continue;
                        }
                        ours += 1;
                        let chars: *mut AnyObject = msg_send![&*svc, characteristics];
                        let cc: usize = if chars.is_null() { 0 } else { msg_send![&*chars, count] };
                        for j in 0..cc {
                            let ch: *mut AnyObject = msg_send![&*chars, objectAtIndex: j];
                            match attribute_uuid(ch) {
                                Some(uuid) if uuid == RATSPEAK_TX_UUID => tx = ch,
                                Some(uuid) if uuid == RATSPEAK_RX_UUID => has_rx = true,
                                _ => {}
                            }
                        }
                    }
                    let current_schema = service_count == 1 && ours == 1 && has_rx && !tx.is_null();
                    if !tx.is_null() {
                        // Outlive the autorelease-pool drain; `Restored` owns it.
                        let _: *mut AnyObject = msg_send![tx, retain];
                    }
                    *restored_slot().lock_unpoisoned() = Some(Restored {
                        current_schema,
                        tx: SendPtr(tx),
                        was_advertising: !ad_data.is_null(),
                    });
                }
            }

            unsafe {
                builder.add_method(
                    sel!(peripheralManagerDidUpdateState:),
                    did_update_state as extern "C" fn(*mut AnyObject, Sel, *mut AnyObject),
                );
                builder.add_method(
                    sel!(peripheralManagerDidStartAdvertising:error:),
                    did_start_advertising
                        as extern "C" fn(
                            *mut AnyObject,
                            Sel,
                            *mut AnyObject,
                            *mut AnyObject,
                        ),
                );
                builder.add_method(
                    sel!(peripheralManager:didAddService:error:),
                    did_add_service
                        as extern "C" fn(
                            *mut AnyObject,
                            Sel,
                            *mut AnyObject,
                            *mut AnyObject,
                            *mut AnyObject,
                        ),
                );
                builder.add_method(
                    sel!(peripheralManager:didReceiveWriteRequests:),
                    did_receive_writes
                        as extern "C" fn(*mut AnyObject, Sel, *mut AnyObject, *mut AnyObject),
                );
                builder.add_method(
                    sel!(peripheralManager:central:didSubscribeToCharacteristic:),
                    did_subscribe
                        as extern "C" fn(
                            *mut AnyObject,
                            Sel,
                            *mut AnyObject,
                            *mut AnyObject,
                            *mut AnyObject,
                        ),
                );
                builder.add_method(
                    sel!(peripheralManager:central:didUnsubscribeFromCharacteristic:),
                    did_unsubscribe
                        as extern "C" fn(
                            *mut AnyObject,
                            Sel,
                            *mut AnyObject,
                            *mut AnyObject,
                            *mut AnyObject,
                        ),
                );
                builder.add_method(
                    sel!(peripheralManagerIsReadyToUpdateSubscribers:),
                    is_ready_to_update
                        as extern "C" fn(*mut AnyObject, Sel, *mut AnyObject),
                );
                builder.add_method(
                    sel!(peripheralManager:willRestoreState:),
                    will_restore_state
                        as extern "C" fn(
                            *mut AnyObject,
                            Sel,
                            *mut AnyObject,
                            *mut AnyObject,
                        ),
                );
            }

            builder.register()
        })
    }

    /// Atomically admit a complete packet for one live subscription. A full
    /// queue refuses this packet without evicting any previously accepted frame.
    pub fn notify_packet(peer: &str, char_uuid: Uuid, data: &[u8], generation: u64) -> bool {
        let mut state = pending_notify_queue().lock_unpoisoned();
        if !state.accepting || !generation_is_current(generation) {
            return false;
        }
        let Some(capacity) = notification_capacity(peer) else {
            return false;
        };
        let Some(queue) = state.queues.get_mut(&(peer.to_string(), char_uuid)) else {
            return false;
        };
        let was_empty = queue.len() == 0;
        let admitted = queue.enqueue(fragment_packet(data, capacity));
        if admitted && was_empty {
            state.schedule.push_back((peer.to_string(), char_uuid));
        }
        drain_notifications(&mut state);
        if let Some(queue) = state.queues.get_mut(&(peer.to_string(), char_uuid)) {
            queue.report("apple_peripheral", capacity);
        }
        admitted
    }

    /// Returns the raw `updateValue:` result without touching the retry
    /// queue, so it's safe to call from the is-ready-to-update flush loop.
    fn notify_tx_inner(to_peer: Option<&str>, char_uuid: Uuid, data: &[u8]) -> bool {
        let mgr_lock = manager_ptr_slot();
        let mgr = mgr_lock.lock_unpoisoned().0;
        if mgr.is_null() {
            tracing::warn!("Apple BLE notify_tx: manager null");
            return false;
        }
        let char_ptr = match characteristic_for_uuid(char_uuid) {
            Some(p) => p,
            None => {
                tracing::warn!(%char_uuid, "Apple BLE notify_tx: characteristic not registered");
                return false;
            }
        };
        autoreleasepool(|_| unsafe {
            let payload = nsdata(data);
            let centrals = match to_peer {
                Some(peer_id) => {
                    let map = subscribed_centrals_map().lock_unpoisoned();
                    let Some(central) = map.get(peer_id) else {
                        tracing::warn!(peer = %peer_id, "Apple BLE notify_tx: peer not in subscribed map");
                        return false;
                    };
                    Some(nsarray(&[&*central.0]))
                }
                None => None,
            };
            let ok: bool = msg_send![
                mgr,
                updateValue: &*payload,
                forCharacteristic: char_ptr,
                onSubscribedCentrals: centrals.as_deref(),
            ];
            ok
        })
    }

    // We only need the TX chars from notify_tx, but the registry is keyed
    // by UUID for symmetry.
    static CHARACTERISTIC_REGISTRY: OnceLock<std::sync::Mutex<HashMap<Uuid, SendPtr>>> =
        OnceLock::new();

    fn characteristic_registry() -> &'static std::sync::Mutex<HashMap<Uuid, SendPtr>> {
        CHARACTERISTIC_REGISTRY.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
    }

    /// Takes ownership of one retain on `ptr`, and releases any pointer it
    /// replaces.
    fn register_characteristic(uuid: Uuid, ptr: *mut AnyObject) {
        let mut map = characteristic_registry().lock_unpoisoned();
        // Release the old retain even if it is the same object: the caller
        // brought a fresh one.
        if let Some(old) = map.insert(uuid, SendPtr(ptr))
            && !old.0.is_null()
        {
            unsafe {
                let _: () = msg_send![old.0, release];
            }
        }
    }

    fn characteristic_for_uuid(uuid: Uuid) -> Option<*mut AnyObject> {
        let map = characteristic_registry().lock_unpoisoned();
        map.get(&uuid).map(|p| p.0)
    }

    /// Reverse of `characteristic_for_uuid`; lets the subscribe delegate
    /// avoid bouncing through `CBCharacteristic.UUID.UUIDString` on the
    /// main queue.
    fn uuid_for_characteristic(ptr: *mut AnyObject) -> Option<Uuid> {
        if ptr.is_null() {
            return None;
        }
        let map = characteristic_registry().lock_unpoisoned();
        map.iter()
            .find(|(_, sp)| sp.0 == ptr)
            .map(|(uuid, _)| *uuid)
    }

    pub async fn start_advertising(identity_hash: &[u8], generation: u64) -> Result<(), String> {
        // Drive the lifecycle BEFORE any side effects.
        apply_event(crate::ble_peer_lifecycle::LifecycleEvent::StartRequested);
        SERVICES_ADDED_COUNT.store(0, std::sync::atomic::Ordering::SeqCst);

        let id_hash = identity_hash.to_vec();
        // Stash for the PoweredOff → PoweredOn recovery path in
        // `did_update_state` (cleared by `stop_advertising`).
        {
            let mut g = last_identity_hash().lock_unpoisoned();
            *g = Some(id_hash.clone());
        }

        // Stash pending + signal sender BEFORE creating the manager —
        // `peripheralManagerDidUpdateState:` fires on the main queue and
        // can race ahead of our worker thread. If either is still None when
        // PoweredOn lands, services never register.
        *pending_advertise().lock_unpoisoned() = Some(PendingAdvertise {
            identity_hash: id_hash.clone(),
        });

        let (signal_tx, signal_rx) = std::sync::mpsc::channel::<()>();

        let existing = SendPtr(manager_ptr_slot().lock_unpoisoned().0);
        if !existing.0.is_null() {
            let delegate = PERSISTENT_DELEGATE.load(std::sync::atomic::Ordering::SeqCst);
            CURRENT_GENERATION.store(generation, std::sync::atomic::Ordering::SeqCst);
            CURRENT_DELEGATE.store(delegate, std::sync::atomic::Ordering::SeqCst);
            {
                let mut pending = pending_notify_queue().lock_unpoisoned();
                pending.queues.clear();
                pending.schedule.clear();
                pending.accepting = true;
            }
            *powered_on_tx().lock_unpoisoned() = Some((delegate, signal_tx));
            std::thread::spawn(move || unsafe {
                let mgr = existing;
                let state: i64 = msg_send![mgr.0, state];
                if state == 5 {
                    // Already on: no state callback will come.
                    powered_on_tx().lock_unpoisoned().take();
                    apply_event(crate::ble_peer_lifecycle::LifecycleEvent::PlatformReady);
                } else if let Err(e) = signal_rx.recv_timeout(std::time::Duration::from_secs(10)) {
                    tracing::error!("iOS BLE Peripheral: timed out waiting for PoweredOn: {e}");
                    *pending_advertise().lock_unpoisoned() = None;
                    return;
                }
                tracing::info!("iOS BLE Peripheral: reusing the process's manager");
                finish_start(mgr.0, generation);
            });
            return Ok(());
        }

        // Dedicated thread (detached): sidesteps Send issues with raw ObjC
        // pointers, and keeps register_services_and_advertise off the main
        // queue (objc2's debug class-verify panics when msg_send runs from
        // CB's main dispatch queue in delegate context).
        std::thread::spawn(move || unsafe {
            let delegate_cls = get_delegate_class();
            let delegate_raw: *mut AnyObject = msg_send![delegate_cls, alloc];
            let delegate_raw: *mut AnyObject = msg_send![delegate_raw, init];
            if !generation_is_current(generation) {
                return;
            }
            // The token goes in before the manager exists: its first
            // callbacks (restore, state) race this thread.
            CURRENT_GENERATION.store(generation, std::sync::atomic::Ordering::SeqCst);
            CURRENT_DELEGATE.store(delegate_raw as usize, std::sync::atomic::Ordering::SeqCst);
            *powered_on_tx().lock_unpoisoned() = Some((delegate_raw as usize, signal_tx));

            let Some(mgr_cls) = AnyClass::get(c"CBPeripheralManager") else {
                tracing::error!("iOS BLE Peripheral: CBPeripheralManager class not found");
                return;
            };
            // RestoreIdentifierKey lets iOS resurrect this peripheral for a
            // background BLE event after the process is killed, where the
            // bundle allows it.
            let opts: *mut AnyObject = if crate::apple_objc::may_restore("bluetooth-peripheral") {
                let dict_cls =
                    AnyClass::get(c"NSDictionary").expect("NSDictionary must exist at runtime");
                let id = NSString::from_str(PERIPHERAL_RESTORE_ID);
                msg_send![dict_cls,
                    dictionaryWithObject: &*id,
                    forKey: CBPeripheralManagerOptionRestoreIdentifierKey]
            } else {
                std::ptr::null_mut()
            };
            let created = crate::apple_objc::catch_objc("CBPeripheralManager init", || {
                let mgr_raw: *mut AnyObject = msg_send![mgr_cls, alloc];
                let mgr_raw: *mut AnyObject = msg_send![mgr_raw,
                    initWithDelegate: delegate_raw,
                    queue: std::ptr::null::<AnyObject>(),
                    options: opts,
                ];
                mgr_raw
            });
            let mgr_raw = match created {
                Ok(mgr) if !mgr.is_null() => mgr,
                failed => {
                    let reason = failed
                        .err()
                        .unwrap_or_else(|| "CBPeripheralManager init returned nil".into());
                    tracing::error!("iOS BLE Peripheral: {reason}");
                    {
                        let mut g = pending_advertise().lock_unpoisoned();
                        *g = None;
                    }
                    apply_event(crate::ble_peer_lifecycle::LifecycleEvent::FatalError { reason });
                    return;
                }
            };
            // `retain` returns `id`; binding as `*mut AnyObject` avoids
            // objc2's debug class-verify tripping on KVO-swizzled subclasses
            // like `NSKVONotifying_CBPeripheralManager`.
            let _: *mut AnyObject = msg_send![mgr_raw, retain];

            if !set_manager_ptr(mgr_raw, generation) {
                tracing::info!("iOS BLE Peripheral: session ended during start; releasing manager");
                teardown_raw_manager(mgr_raw);
                return;
            }
            PERSISTENT_DELEGATE.store(delegate_raw as usize, std::sync::atomic::Ordering::SeqCst);
            tracing::info!("iOS BLE Peripheral: manager created, waiting for PoweredOn");

            // 10s safety net; CB normally reports state within ~100ms.
            match signal_rx.recv_timeout(std::time::Duration::from_secs(10)) {
                Ok(()) => {}
                Err(e) => {
                    tracing::error!("iOS BLE Peripheral: timed out waiting for PoweredOn: {e}");
                    *pending_advertise().lock_unpoisoned() = None;
                    if generation_is_current(generation) && current_manager(mgr_raw) {
                        *restored_slot().lock_unpoisoned() = None;
                    }
                    return;
                }
            }

            finish_start(mgr_raw, generation);
        });

        Ok(())
    }

    /// After PoweredOn: adopt what iOS restored, or register and advertise.
    unsafe fn finish_start(mgr_raw: *mut AnyObject, generation: u64) {
        // On subsequent Bluetooth-cycled PoweredOn firings there will
        // be nothing to do.
        let pending = pending_advertise().lock_unpoisoned().take();
        let Some(pending) = pending else {
            tracing::info!("iOS BLE Peripheral: pending was already taken, skipping");
            return;
        };
        if !generation_is_current(generation) || !current_manager(mgr_raw) {
            return;
        }

        let restored = restored_slot().lock_unpoisoned().take();
        match crate::apple_objc::catch_objc("register services and advertise", || unsafe {
            match restored {
                Some(restored) if restored.current_schema => {
                    adopt_restored(mgr_raw, restored);
                    Ok(())
                }
                stale => {
                    if stale.is_some() {
                        // An older schema (e.g. a pre-1.5.3 Columba service).
                        let _: () = msg_send![mgr_raw, removeAllServices];
                    }
                    drop(stale);
                    register_services_and_advertise(mgr_raw, &pending.identity_hash)
                }
            }
        })
        .and_then(|done| done)
        {
            Ok(()) => {
                tracing::info!("iOS BLE Peripheral: powered on, registering services + advertising")
            }
            Err(e) => tracing::error!("iOS BLE Peripheral: register+advertise failed: {e}"),
        }
    }

    /// Take over a service iOS restored: register its TX characteristic,
    /// read the centrals subscribed to it now (not at restore time, so one
    /// that unsubscribed since isn't re-added), and resume advertising.
    unsafe fn adopt_restored(mgr: *mut AnyObject, mut restored: Restored) {
        let tx = std::mem::replace(&mut restored.tx, SendPtr(std::ptr::null_mut()));
        let was_advertising = restored.was_advertising;
        drop(restored);
        let mut subscribers = Vec::new();
        {
            // Same lock order as did_subscribe: callbacks wait here.
            let mut pending = pending_notify_queue().lock_unpoisoned();
            register_characteristic(RATSPEAK_TX_UUID, tx.0);
            unsafe {
                autoreleasepool(|_| {
                    let centrals: *mut AnyObject = msg_send![tx.0, subscribedCentrals];
                    let count: usize = if centrals.is_null() {
                        0
                    } else {
                        msg_send![&*centrals, count]
                    };
                    let mut chars_map = central_subscribed_chars_map().lock_unpoisoned();
                    let mut map = subscribed_centrals_map().lock_unpoisoned();
                    for i in 0..count {
                        let central: *mut AnyObject = msg_send![&*centrals, objectAtIndex: i];
                        if central.is_null() {
                            continue;
                        }
                        let identifier: *mut AnyObject = msg_send![&*central, identifier];
                        if identifier.is_null() {
                            continue;
                        }
                        let string: *mut AnyObject = msg_send![&*identifier, UUIDString];
                        let id = nsstring_to_string(string);
                        if id.is_empty() || map.contains_key(&id) {
                            continue;
                        }
                        let _: *mut AnyObject = msg_send![central, retain];
                        map.insert(id.clone(), SendPtr(central));
                        chars_map
                            .entry(id.clone())
                            .or_default()
                            .insert(RATSPEAK_TX_UUID);
                        pending
                            .queues
                            .entry((id.clone(), RATSPEAK_TX_UUID))
                            .or_default();
                        subscribers.push(id);
                    }
                });
            }
        }
        tracing::info!(
            subscribers = subscribers.len(),
            was_advertising,
            "iOS BLE Peripheral: adopted restored service"
        );
        apply_event(crate::ble_peer_lifecycle::LifecycleEvent::ServicesAdded);
        let advertising: bool = unsafe { msg_send![mgr, isAdvertising] };
        if advertising {
            apply_event(crate::ble_peer_lifecycle::LifecycleEvent::AdvertiseStarted);
        } else {
            unsafe { start_advertising_service(mgr) };
        }
        for id in subscribers {
            super::dispatch_event(BlePeerEvent::Connected {
                address: id.clone(),
                identity_hash: String::new(),
                protocol: PeerProtocol::Ratspeak,
            });
            super::dispatch_event(BlePeerEvent::SubscribeReady { address: id });
        }
    }

    /// Advertise the Ratspeak service UUID (the only one that fits).
    unsafe fn start_advertising_service(mgr: *mut AnyObject) {
        autoreleasepool(|_| unsafe {
            let Some(dict_cls) = AnyClass::get(c"NSDictionary") else {
                return;
            };
            let ad_key = NSString::from_str("kCBAdvDataServiceUUIDs");
            let uuid_arr = nsarray(&[&*cbuuid(&RATSPEAK_SERVICE_UUID)]);
            let ad_dict: *mut AnyObject = msg_send![dict_cls,
                dictionaryWithObject: &*uuid_arr, forKey: &*ad_key];
            let _: () = msg_send![mgr, startAdvertising: ad_dict];
        });
    }

    unsafe fn register_services_and_advertise(
        mgr_raw: *mut AnyObject,
        id_hash: &[u8],
    ) -> Result<(), String> {
        autoreleasepool(|_| unsafe {
            let gatt = build_gatt_services()?;
            // The registry owns these +1s until it is drained.
            register_characteristic(RATSPEAK_TX_UUID, Retained::into_raw(gatt.ratspeak_tx));
            // The manager retains the service.
            let _: () = msg_send![mgr_raw, addService: &*gatt.ratspeak];
            start_advertising_service(mgr_raw);

            tracing::info!(
                target: "ble_trace",
                step = "peripheral.advertise_started",
                advertised_uuid = %RATSPEAK_SERVICE_UUID,
                identity_hash_bytes = id_hash.len(),
                "Apple BLE Peripheral: advertising started"
            );
            Ok(())
        })
    }

    struct GattServices {
        ratspeak: Retained<AnyObject>,
        ratspeak_tx: Retained<AnyObject>,
    }

    /// Call inside `autoreleasepool`: the CBUUIDs autorelease. No static ID
    /// characteristic: it exposed a MAC-rotation-stable identity read to any
    /// connecting scanner (a tracking vector) and was never read by this
    /// stack — identity is learned from signed announces instead.
    unsafe fn build_gatt_services() -> Result<GattServices, String> {
        let char_cls =
            AnyClass::get(c"CBMutableCharacteristic").ok_or("CBMutableCharacteristic not found")?;
        let svc_cls = AnyClass::get(c"CBMutableService").ok_or("CBMutableService not found")?;
        // RX: write + writeNoResponse, writeable. TX: read + notify, readable.
        let characteristic = |uuid: &Uuid, properties: u64, permissions: u64| unsafe {
            let obj: Allocated<AnyObject> = msg_send![char_cls, alloc];
            let obj: Retained<AnyObject> = msg_send![obj,
                initWithType: &*cbuuid(uuid), properties: properties,
                value: std::ptr::null::<AnyObject>(), permissions: permissions];
            obj
        };
        let service = |uuid: &Uuid, primary: bool, rx: &AnyObject, tx: &AnyObject| unsafe {
            let obj: Allocated<AnyObject> = msg_send![svc_cls, alloc];
            let obj: Retained<AnyObject> =
                msg_send![obj, initWithType: &*cbuuid(uuid), primary: primary];
            let chars = nsarray(&[rx, tx]);
            let _: () = msg_send![&*obj, setCharacteristics: &*chars];
            obj
        };
        let rx = characteristic(&RATSPEAK_RX_UUID, 0x0C, 0x02);
        let ratspeak_tx = characteristic(&RATSPEAK_TX_UUID, 0x12, 0x01);
        let ratspeak = service(&RATSPEAK_SERVICE_UUID, true, &rx, &ratspeak_tx);
        Ok(GattServices {
            ratspeak,
            ratspeak_tx,
        })
    }

    /// Stop advertising (polling `isAdvertising` until the radio confirms),
    /// remove services and release retained state, whatever the lifecycle
    /// says. The manager and its delegate stay for the next session: macOS
    /// reports any later CBPeripheralManager in the process as Unsupported.
    /// Callbacks are ignored until a session starts again.
    pub async fn stop_advertising() -> Result<(), String> {
        // Callbacks from this session's manager are ignored from here on.
        CURRENT_DELEGATE.store(0, std::sync::atomic::Ordering::SeqCst);
        {
            let mut pending = pending_notify_queue().lock_unpoisoned();
            pending.accepting = false;
            pending.queues.clear();
            pending.schedule.clear();
        }
        use crate::ble_peer_lifecycle::{LifecycleEvent, PeripheralState};
        let state = lifecycle().current();
        if !matches!(
            state,
            PeripheralState::Idle | PeripheralState::Stopped | PeripheralState::Failed
        ) {
            apply_event(LifecycleEvent::StopRequested);
        }
        *pending_advertise().lock_unpoisoned() = None;
        // Dropping the sender wakes the worker's recv_timeout as a cancel.
        *powered_on_tx().lock_unpoisoned() = None;
        // A later OS-initiated PoweredOn must not re-advertise.
        *last_identity_hash().lock_unpoisoned() = None;

        let mgr_ptr = manager_ptr_slot().lock_unpoisoned().0;
        let mgr_send = SendPtr(mgr_ptr);
        if !mgr_send.0.is_null() {
            let advertising: bool = unsafe { msg_send![mgr_send.0, isAdvertising] };
            if advertising {
                autoreleasepool(|_| unsafe {
                    let _: () = msg_send![mgr_send.0, stopAdvertising];
                });
                // CB has no didStopAdvertising callback — poll `isAdvertising`.
                // The radio flips within ~20ms; 1s covers contended radios.
                const POLL_INTERVAL_MS: u64 = 50;
                const POLL_ITERATIONS: u32 = 20;
                let mut confirmed = false;
                for _ in 0..POLL_ITERATIONS {
                    let advertising: bool = unsafe { msg_send![mgr_send.0, isAdvertising] };
                    if !advertising {
                        confirmed = true;
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(POLL_INTERVAL_MS)).await;
                }
                if !confirmed {
                    tracing::warn!(
                        "iOS BLE Peripheral: isAdvertising still true after {} ms; proceeding with teardown",
                        POLL_INTERVAL_MS * u64::from(POLL_ITERATIONS)
                    );
                }
            }
            // The manager stays for the next session; a new one would be
            // Unsupported on macOS.
            let _ = crate::apple_objc::catch_objc("remove peripheral services", || unsafe {
                autoreleasepool(|_| {
                    let _: () = msg_send![mgr_send.0, removeAllServices];
                })
            });
            clear_session_state();
        } else {
            clear_session_state();
        }
        if lifecycle().current() == PeripheralState::StoppingAdvertisement {
            apply_event(LifecycleEvent::AdvertiseStopped);
        }
        if lifecycle().current() == PeripheralState::StoppingRemovingServices {
            apply_event(LifecycleEvent::ServicesRemoved);
        }
        if matches!(
            lifecycle().current(),
            PeripheralState::Stopped | PeripheralState::Failed
        ) {
            apply_event(LifecycleEvent::Reset);
        }
        tracing::info!("iOS BLE Peripheral: teardown complete");
        Ok(())
    }
    #[cfg(test)]
    mod notify_tests {
        use super::*;
        #[test]
        fn gatt_services_hold_no_extra_retains() {
            assert!(crate::apple_objc::tests::freed_on_drop(|| {
                autoreleasepool(|_| {
                    let g = unsafe { build_gatt_services() }.unwrap();
                    vec![g.ratspeak, g.ratspeak_tx]
                })
            }));
        }
        #[test]
        fn only_the_current_delegate_is_heard() {
            use std::sync::atomic::Ordering::SeqCst;
            let mine = 0x1000usize as *mut AnyObject;
            let stale = 0x2000usize as *mut AnyObject;
            let before = CURRENT_DELEGATE.swap(mine as usize, SeqCst);
            assert!(is_current_delegate(mine));
            assert!(!is_current_delegate(stale));
            CURRENT_DELEGATE.store(0, SeqCst);
            // After stop nothing is current, not even a null `_this`.
            assert!(!is_current_delegate(mine));
            assert!(!is_current_delegate(std::ptr::null_mut()));
            CURRENT_DELEGATE.store(before, SeqCst);
        }

        #[test]
        fn a_write_batch_gets_one_honest_answer() {
            assert_eq!(plan_write_batch(&[0, 0], true, true), ATT_SUCCESS);
            assert_eq!(plan_write_batch(&[0, 4], true, true), ATT_INVALID_OFFSET);
            assert_eq!(
                plan_write_batch(&[0], false, true),
                ATT_INSUFFICIENT_RESOURCES
            );
            assert_eq!(plan_write_batch(&[0], false, false), ATT_UNLIKELY_ERROR);
            // An offset is refused before anything else is considered.
            assert_eq!(plan_write_batch(&[1], false, false), ATT_INVALID_OFFSET);
        }

        #[test]
        fn a_replaced_registry_entry_is_released() {
            assert!(crate::apple_objc::tests::freed_on_drop(|| {
                autoreleasepool(|_| {
                    let g = unsafe { build_gatt_services() }.unwrap();
                    let replacement = unsafe { build_gatt_services() }.unwrap();
                    let first = Retained::into_raw(g.ratspeak_tx);
                    let second = Retained::into_raw(replacement.ratspeak_tx);
                    // Probe references, then hand the registry each +1.
                    let first_probe = unsafe { Retained::retain(first) }.unwrap();
                    let second_probe = unsafe { Retained::retain(second) }.unwrap();
                    register_characteristic(Uuid::nil(), first);
                    // A different object takes the slot; the first is released.
                    register_characteristic(Uuid::nil(), second);
                    let held = characteristic_registry()
                        .lock_unpoisoned()
                        .remove(&Uuid::nil())
                        .unwrap();
                    unsafe {
                        let _: () = msg_send![held.0, release];
                    }
                    vec![g.ratspeak, replacement.ratspeak, first_probe, second_probe]
                })
            }));
        }

        #[test]
        fn readiness_keeps_partial_packet_first_across_queues() {
            let mut state = NotifyState {
                accepting: true,
                ..Default::default()
            };
            for (peer, first) in [("a", 0), ("b", 3)] {
                let key = (peer.to_string(), RATSPEAK_TX_UUID);
                let mut q = crate::ble_tx_queue::PacketQueue::default();
                assert!(q.enqueue(vec![vec![first], vec![first + 1], vec![first + 2]]));
                state.queues.insert(key.clone(), q);
                state.schedule.push_back(key);
            }
            let mut sent = Vec::new();
            drain_notifications_with(&mut state, |_, _, frame| {
                if frame == [1] {
                    return false;
                }
                sent.push(frame[0]);
                true
            });
            assert_eq!(sent, [0]);
            drain_notifications_with(&mut state, |_, _, frame| {
                sent.push(frame[0]);
                true
            });
            assert_eq!(sent, [0, 1, 2, 3, 4, 5]);
            assert!(state.schedule.is_empty());
            state.accepting = false;
            drain_notifications_with(&mut state, |_, _, _| panic!("retired notification"));
        }
    }
}

// ---------------------------------------------------------------------------
// Android Peripheral (JNI to BluetoothGattServer)
// ---------------------------------------------------------------------------

/// Public wrapper so callers can tear down a single Android peer connection
/// without reaching into the private `android_peripheral` module.
#[cfg(target_os = "android")]
pub fn disconnect_android_peer(address: &str) {
    android_peripheral::peer_client_disconnect(address);
}

#[cfg(target_os = "android")]
pub fn android_ble_peer_availability_json() -> Result<String, String> {
    android_peripheral::ble_peer_availability_json()
}

#[cfg(target_os = "android")]
mod android_peripheral {
    use super::*;
    use jni::JavaVM;
    use jni::objects::{GlobalRef, JObject, JValue};
    use std::sync::OnceLock;

    static JAVA_VM: OnceLock<JavaVM> = OnceLock::new();
    static ADVERTISER_REF: OnceLock<std::sync::Mutex<Option<GlobalRef>>> = OnceLock::new();
    static CALLBACK_REF: OnceLock<std::sync::Mutex<Option<GlobalRef>>> = OnceLock::new();

    fn advertiser_slot() -> &'static std::sync::Mutex<Option<GlobalRef>> {
        ADVERTISER_REF.get_or_init(|| std::sync::Mutex::new(None))
    }

    fn callback_slot() -> &'static std::sync::Mutex<Option<GlobalRef>> {
        CALLBACK_REF.get_or_init(|| std::sync::Mutex::new(None))
    }

    /// Registry of per-peer `online` flags so the JNI disconnect callback can
    /// flip them without holding a direct handle to the Tokio task that owns
    /// the connection. The Android central task registers each peer's flag at
    /// connect time and unregisters on cleanup.
    static PEER_ONLINE: OnceLock<std::sync::Mutex<HashMap<String, Arc<AtomicBool>>>> =
        OnceLock::new();

    fn peer_online_map() -> &'static std::sync::Mutex<HashMap<String, Arc<AtomicBool>>> {
        PEER_ONLINE.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
    }

    /// Register an `online` flag the JNI disconnect callback can flip. Called
    /// by the Android central task after a successful peer client connect.
    pub fn register_peer_online(address: String, flag: Arc<AtomicBool>) {
        if let Ok(mut g) = peer_online_map().lock() {
            g.insert(address, flag);
        }
    }

    /// Remove `address` only while it still holds `flag`: a later attempt
    /// for the same address may already own the entry.
    pub fn unregister_peer_online(address: &str, flag: &Arc<AtomicBool>) {
        super::remove_flag_if_same(&mut peer_online_map().lock_unpoisoned(), address, flag);
    }

    fn signal_peer_offline(address: &str) {
        if let Ok(g) = peer_online_map().lock()
            && let Some(flag) = g.get(address)
        {
            flag.store(false, Ordering::SeqCst);
        }
    }

    /// Inbound channel capacity. See apple_peripheral::INBOUND_CAPACITY for rationale.
    const INBOUND_CAPACITY: usize = 256;

    /// Inbound channel: each item is `(peer_address, data)` where `peer_address`
    /// is the source BluetoothDevice MAC string passed from RatspeakGattCallback.kt.
    /// See apple_peripheral::INBOUND_TX for the same shape on Apple platforms —
    /// the consumer in spawn_ble_peer_interface keys per-peer reassembly off this.
    type InboundFrame = (String, bool, Vec<u8>);
    type InboundSender = tokio::sync::mpsc::Sender<InboundFrame>;
    type InboundReceiver = tokio::sync::mpsc::Receiver<InboundFrame>;

    static INBOUND_TX: OnceLock<std::sync::Mutex<Option<InboundSender>>> = OnceLock::new();
    static INBOUND_RX: OnceLock<std::sync::Mutex<Option<InboundReceiver>>> = OnceLock::new();

    fn inbound_tx_slot() -> &'static std::sync::Mutex<Option<InboundSender>> {
        INBOUND_TX.get_or_init(|| std::sync::Mutex::new(None))
    }

    fn inbound_rx_slot() -> &'static std::sync::Mutex<Option<InboundReceiver>> {
        INBOUND_RX.get_or_init(|| std::sync::Mutex::new(None))
    }

    pub(super) fn reset_inbound_channel() {
        let (tx, rx) = tokio::sync::mpsc::channel::<InboundFrame>(INBOUND_CAPACITY);
        if let Ok(mut slot) = inbound_tx_slot().lock() {
            *slot = Some(tx);
        }
        if let Ok(mut slot) = inbound_rx_slot().lock() {
            *slot = Some(rx);
        }
    }

    pub(super) fn clear_inbound_channel() {
        if let Ok(mut slot) = inbound_tx_slot().lock() {
            *slot = None;
        }
        if let Ok(mut slot) = inbound_rx_slot().lock() {
            *slot = None;
        }
    }

    /// Take the inbound receiver (call once from spawn_ble_peer_interface).
    pub fn take_inbound_rx() -> Option<tokio::sync::mpsc::Receiver<(String, bool, Vec<u8>)>> {
        inbound_rx_slot().lock().ok().and_then(|mut opt| opt.take())
    }

    /// Called from JNI native method when the GATT server receives data from a peer.
    /// `peer_address` is the source BluetoothDevice MAC (or random rotating addr).
    pub fn on_gatt_data_received(peer_address: String, data: Vec<u8>) {
        on_role_data_received(peer_address, false, data);
    }

    fn on_role_data_received(peer_address: String, central: bool, data: Vec<u8>) {
        let tx = inbound_tx_slot()
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref().cloned());
        if let Some(tx) = tx {
            // JNI callback is synchronous on the binder thread; try_send + drop-on-full
            // is preferred over blocking the Android GATT stack when the reassembler stalls.
            if let Err(e) = tx.try_send((peer_address, central, data)) {
                tracing::warn!("Android BLE inbound channel full, dropping frame: {e}");
            }
        }
    }

    /// Store the JavaVM for later JNI calls (called from Tauri Android init).
    pub fn init_jvm(vm: JavaVM) {
        let _ = JAVA_VM.set(vm);
    }

    fn with_env<F, R>(f: F) -> Result<R, String>
    where
        F: FnOnce(&jni::JNIEnv) -> Result<R, String>,
    {
        let vm = JAVA_VM.get().ok_or("JavaVM not initialized")?;
        let env = vm
            .attach_current_thread()
            .map_err(|e| format!("JNI attach: {e}"))?;
        let result = f(&env);
        // Always clear any lingering Java exception before returning.
        // jni-rs panics on the next JNI call if the env still has one
        // pending — even one we already converted to a Rust error.
        jni_clear(&env);
        result
    }

    /// Clear any pending JNI exception so the next JNI call doesn't see a
    /// dirty env. Java exceptions remain pending after a failed JNI call;
    /// jni-rs treats subsequent calls as undefined behavior. Call this after
    /// any swallowed `.ok()` and on error paths before bubbling up.
    fn jni_clear(env: &jni::JNIEnv) {
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_describe();
            let _ = env.exception_clear();
        }
    }

    /// Resolve the system BluetoothAdapter via the modern BluetoothManager
    /// path. Mirrors `RatspeakBleServer.openGattServer` (Kotlin) and avoids
    /// the deprecated `BluetoothAdapter.getDefaultAdapter()` which
    /// SecurityExceptions on Android 12+ without BLUETOOTH_CONNECT and is
    /// removed entirely on some Android 14+ vendor builds.
    fn get_bluetooth_adapter<'a>(
        env: &'a jni::JNIEnv,
        context: JObject<'a>,
    ) -> Result<JObject<'a>, String> {
        let svc = env
            .new_string("bluetooth")
            .map_err(|e| format!("bluetooth service name: {e}"))?;
        let manager = env
            .call_method(
                context,
                "getSystemService",
                "(Ljava/lang/String;)Ljava/lang/Object;",
                &[JValue::Object(svc.into())],
            )
            .map_err(|e| {
                jni_clear(env);
                format!("getSystemService(bluetooth): {e}")
            })?
            .l()
            .map_err(|e| format!("BluetoothManager cast: {e}"))?;
        if manager.is_null() {
            return Err("BluetoothManager unavailable on this device".into());
        }
        let adapter = env
            .call_method(
                manager,
                "getAdapter",
                "()Landroid/bluetooth/BluetoothAdapter;",
                &[],
            )
            .map_err(|e| {
                jni_clear(env);
                format!("BluetoothManager.getAdapter: {e}")
            })?
            .l()
            .map_err(|e| format!("BluetoothAdapter cast: {e}"))?;
        if adapter.is_null() {
            return Err("BluetoothAdapter unavailable (radio off?)".into());
        }
        Ok(adapter)
    }

    /// Get the application Context via ActivityThread.currentApplication().
    fn get_app_context<'a>(env: &'a jni::JNIEnv) -> Result<JObject<'a>, String> {
        let at_cls = env
            .find_class("android/app/ActivityThread")
            .map_err(|e| format!("ActivityThread class: {e}"))?;
        let app = env
            .call_static_method(
                at_cls,
                "currentApplication",
                "()Landroid/app/Application;",
                &[],
            )
            .map_err(|e| format!("currentApplication: {e}"))?
            .l()
            .map_err(|e| format!("{e}"))?;
        if app.is_null() {
            return Err("currentApplication returned null".into());
        }
        Ok(app)
    }

    /// Cached application ClassLoader (a GlobalRef so it survives across
    /// thread attaches). Why: env.find_class() uses the *system* ClassLoader
    /// when called from a Rust-spawned thread, which doesn't know about
    /// app-bundled classes (org.ratspeak.android.*) — they ClassNotFoundException.
    /// We must instead route loadClass() through the Application context's
    /// loader to reach the app's DEX.
    static APP_CLASS_LOADER: OnceLock<jni::objects::GlobalRef> = OnceLock::new();

    fn ensure_class_loader(env: &jni::JNIEnv) -> Result<&'static jni::objects::GlobalRef, String> {
        if APP_CLASS_LOADER.get().is_none() {
            let context = get_app_context(env)?;
            let loader = env
                .call_method(context, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])
                .map_err(|e| {
                    jni_clear(env);
                    format!("getClassLoader: {e}")
                })?
                .l()
                .map_err(|e| format!("ClassLoader cast: {e}"))?;
            let global = env
                .new_global_ref(loader)
                .map_err(|e| format!("global ref: {e}"))?;
            let _ = APP_CLASS_LOADER.set(global);
        }
        APP_CLASS_LOADER
            .get()
            .ok_or_else(|| "ClassLoader not initialized".to_string())
    }

    /// Resolve a Ratspeak app class (e.g. "org.ratspeak.android.RatspeakBleServer")
    /// via the application ClassLoader. Use this — not env.find_class — for
    /// any org/ratspeak/android/* class. Accepts dotted form.
    fn find_app_class<'a>(
        env: &'a jni::JNIEnv,
        dotted: &str,
    ) -> Result<jni::objects::JClass<'a>, String> {
        let loader = ensure_class_loader(env)?;
        let name = env
            .new_string(dotted)
            .map_err(|e| format!("class name: {e}"))?;
        let cls = env
            .call_method(
                loader.as_obj(),
                "loadClass",
                "(Ljava/lang/String;)Ljava/lang/Class;",
                &[JValue::Object(name.into())],
            )
            .map_err(|e| {
                jni_clear(env);
                format!("loadClass({dotted}): {e}")
            })?
            .l()
            .map_err(|e| format!("Class cast: {e}"))?;
        Ok(jni::objects::JClass::from(cls))
    }

    pub fn ble_peer_availability_json() -> Result<String, String> {
        with_env(|env| {
            let context = get_app_context(env)?;
            let cls = find_app_class(env, "org.ratspeak.android.RatspeakBleAvailability")
                .map_err(|e| format!("RatspeakBleAvailability class: {e}"))?;
            let result = env
                .call_static_method(
                    cls,
                    "check",
                    "(Landroid/content/Context;)Ljava/lang/String;",
                    &[JValue::Object(context)],
                )
                .map_err(|e| format!("RatspeakBleAvailability.check: {e}"))?
                .l()
                .map_err(|e| format!("{e}"))?;
            if result.is_null() {
                return Err("RatspeakBleAvailability returned null".into());
            }
            let jstr: jni::objects::JString = result.into();
            env.get_string(jstr)
                .map(|s| s.to_string_lossy().into_owned())
                .map_err(|e| format!("availability string: {e}"))
        })
    }

    static ADAPTER_ON: AtomicBool = AtomicBool::new(false);
    static ADVERTISE_RETRY: AtomicBool = AtomicBool::new(false);

    fn adapter_changed() -> &'static tokio::sync::Notify {
        static CHANGED: OnceLock<tokio::sync::Notify> = OnceLock::new();
        CHANGED.get_or_init(tokio::sync::Notify::new)
    }

    /// Open, close and the advertiser slots change only under this lock, and
    /// an open re-checks its session under it.
    fn peripheral_lifecycle() -> &'static std::sync::Mutex<()> {
        static LIFECYCLE: OnceLock<std::sync::Mutex<()>> = OnceLock::new();
        LIFECYCLE.get_or_init(|| std::sync::Mutex::new(()))
    }

    const ADVERTISE_RETRY_MIN: Duration = Duration::from_secs(5);
    const ADVERTISE_RETRY_MAX: Duration = Duration::from_secs(300);
    const WATCH_TICK: Duration = Duration::from_secs(5);

    /// Learn the radio state, then hand the server to a watcher that keeps it
    /// in step with Bluetooth for the rest of the session.
    pub async fn start_advertising(generation: u64) -> Result<(), String> {
        let on = tokio::task::spawn_blocking(observe_adapter)
            .await
            .map_err(|e| format!("{e}"))??;
        ADAPTER_ON.store(on, Ordering::SeqCst);
        ADVERTISE_RETRY.store(false, Ordering::SeqCst);
        if !generation_is_current(generation) {
            return Ok(());
        }
        track_child_task(generation, tokio::spawn(peripheral_watcher(generation)));
        Ok(())
    }

    fn observe_adapter() -> Result<bool, String> {
        with_env(|env| {
            let context = get_app_context(env)?;
            let server_cls = find_app_class(env, "org.ratspeak.android.RatspeakBleServer")
                .map_err(|e| format!("RatspeakBleServer class: {e}"))?;
            env.call_static_method(
                server_cls,
                "observeAdapter",
                "(Landroid/content/Context;)Z",
                &[JValue::Object(context)],
            )
            .map_err(|e| format!("observeAdapter: {e}"))?
            .z()
            .map_err(|e| format!("{e}"))
        })
    }

    async fn peripheral_watcher(generation: u64) {
        let mut last_on: Option<bool> = None;
        let mut retry_at: Option<tokio::time::Instant> = None;
        let mut backoff = ADVERTISE_RETRY_MIN;
        loop {
            if !generation_is_current(generation) {
                break;
            }
            let now = tokio::time::Instant::now();
            if ADVERTISE_RETRY.swap(false, Ordering::SeqCst) && retry_at.is_none() {
                retry_at = Some(now + backoff);
                backoff = (backoff * 2).min(ADVERTISE_RETRY_MAX);
            }
            let on = ADAPTER_ON.load(Ordering::SeqCst);
            let mut open = false;
            if last_on != Some(on) {
                last_on = Some(on);
                retry_at = None;
                backoff = ADVERTISE_RETRY_MIN;
                let radio = if on { RoleRadio::Ready } else { RoleRadio::Off };
                report_role(Role::Central, Some(radio));
                report_role(Role::Peripheral, Some(radio));
                if on {
                    open = true;
                } else {
                    tracing::info!(
                        "Android BLE Peripheral: Bluetooth off; closing the GATT server"
                    );
                    let _ = tokio::task::spawn_blocking(|| {
                        close_server_and_forget_advertiser();
                        peer_client_disconnect_all();
                    })
                    .await;
                }
            } else if on && retry_at.is_some_and(|at| now >= at) {
                retry_at = None;
                open = true;
            }
            if open {
                let opened =
                    tokio::task::spawn_blocking(move || open_server_and_advertise(generation))
                        .await
                        .unwrap_or_else(|e| Err(format!("{e}")));
                match opened {
                    Ok(()) => report_role(Role::Peripheral, Some(RoleRadio::Ready)),
                    Err(reason) if generation_is_current(generation) => {
                        tracing::warn!(%reason, "Android BLE Peripheral: start failed; running central-only");
                        report_role(Role::Peripheral, Some(RoleRadio::Unavailable));
                        super::dispatch_event(BlePeerEvent::PeripheralUnavailable { reason });
                        retry_at = Some(tokio::time::Instant::now() + backoff);
                        backoff = (backoff * 2).min(ADVERTISE_RETRY_MAX);
                    }
                    Err(_) => break,
                }
            }
            let wait = retry_at
                .map(|at| at.saturating_duration_since(tokio::time::Instant::now()))
                .unwrap_or(WATCH_TICK)
                .min(WATCH_TICK);
            let _ = tokio::time::timeout(wait, adapter_changed().notified()).await;
        }
    }

    /// Replace any server and advertiser with fresh ones for `generation`.
    fn open_server_and_advertise(generation: u64) -> Result<(), String> {
        let _guard = peripheral_lifecycle().lock_unpoisoned();
        if !generation_is_current(generation) {
            return Err("session ended".into());
        }
        close_locked();
        let result = with_env(|env| {
            let context = get_app_context(env)?;
            // The identity hash is not served over GATT.
            let id_bytes = env
                .byte_array_from_slice(&[])
                .map_err(|e| format!("byte_array: {e}"))?;
            let server_cls = find_app_class(env, "org.ratspeak.android.RatspeakBleServer")
                .map_err(|e| format!("RatspeakBleServer class: {e}"))?;
            let opened = env
                .call_static_method(
                    server_cls,
                    "openGattServer",
                    "(Landroid/content/Context;[B)Z",
                    &[
                        JValue::Object(context),
                        JValue::Object(JObject::from(id_bytes)),
                    ],
                )
                .map_err(|e| format!("openGattServer: {e}"))?
                .z()
                .unwrap_or(false);
            if !opened {
                return Err("the GATT server did not open".into());
            }
            tracing::info!("Android BLE Peripheral: GATT server opened");

            // ── 2. Start BLE Advertising ──
            // Use BluetoothManager.getAdapter() (modern API), not the
            // deprecated BluetoothAdapter.getDefaultAdapter() which
            // throws SecurityException on Android 12+ without the
            // BLUETOOTH_CONNECT permission and is removed on some 14+
            // vendor builds.
            let adapter = get_bluetooth_adapter(env, context)?;

            let advertiser = env
                .call_method(
                    adapter,
                    "getBluetoothLeAdvertiser",
                    "()Landroid/bluetooth/le/BluetoothLeAdvertiser;",
                    &[],
                )
                .map_err(|e| {
                    jni_clear(env);
                    format!("getBluetoothLeAdvertiser: {e}")
                })?
                .l()
                .map_err(|e| format!("{e}"))?;
            if advertiser.is_null() {
                return Err("BluetoothLeAdvertiser unavailable (multi-adv not supported?)".into());
            }

            // Build AdvertiseSettings
            let settings_cls = env
                .find_class("android/bluetooth/le/AdvertiseSettings$Builder")
                .map_err(|e| format!("{e}"))?;
            let builder = env
                .new_object(settings_cls, "()V", &[])
                .map_err(|e| format!("{e}"))?;
            env.call_method(
                builder,
                "setAdvertiseMode",
                "(I)Landroid/bluetooth/le/AdvertiseSettings$Builder;",
                &[JValue::Int(1)],
            )
            .ok(); // BALANCED
            jni_clear(env);
            env.call_method(
                builder,
                "setTxPowerLevel",
                "(I)Landroid/bluetooth/le/AdvertiseSettings$Builder;",
                &[JValue::Int(3)],
            )
            .ok(); // HIGH
            jni_clear(env);
            env.call_method(
                builder,
                "setConnectable",
                "(Z)Landroid/bluetooth/le/AdvertiseSettings$Builder;",
                &[JValue::Bool(1)],
            )
            .ok();
            jni_clear(env);
            let settings = env
                .call_method(
                    builder,
                    "build",
                    "()Landroid/bluetooth/le/AdvertiseSettings;",
                    &[],
                )
                .map_err(|e| {
                    jni_clear(env);
                    format!("{e}")
                })?
                .l()
                .map_err(|e| format!("{e}"))?;

            // Advertise the Ratspeak service UUID.
            let data_cls = env
                .find_class("android/bluetooth/le/AdvertiseData$Builder")
                .map_err(|e| format!("{e}"))?;
            let data_b = env
                .new_object(data_cls, "()V", &[])
                .map_err(|e| format!("{e}"))?;

            let uuid_cls = env
                .find_class("java/util/UUID")
                .map_err(|e| format!("{e}"))?;
            let puuid_cls = env
                .find_class("android/os/ParcelUuid")
                .map_err(|e| format!("{e}"))?;

            let r_str = env
                .new_string(RATSPEAK_SERVICE_UUID.to_string())
                .map_err(|e| format!("{e}"))?;
            let r_uuid = env
                .call_static_method(
                    uuid_cls,
                    "fromString",
                    "(Ljava/lang/String;)Ljava/util/UUID;",
                    &[JValue::Object(r_str.into())],
                )
                .map_err(|e| {
                    jni_clear(env);
                    format!("{e}")
                })?
                .l()
                .map_err(|e| format!("{e}"))?;
            let r_puuid = env
                .new_object(puuid_cls, "(Ljava/util/UUID;)V", &[JValue::Object(r_uuid)])
                .map_err(|e| format!("{e}"))?;
            env.call_method(
                data_b,
                "addServiceUuid",
                "(Landroid/os/ParcelUuid;)Landroid/bluetooth/le/AdvertiseData$Builder;",
                &[JValue::Object(r_puuid)],
            )
            .ok();
            jni_clear(env);

            let ad_data = env
                .call_method(
                    data_b,
                    "build",
                    "()Landroid/bluetooth/le/AdvertiseData;",
                    &[],
                )
                .map_err(|e| {
                    jni_clear(env);
                    format!("{e}")
                })?
                .l()
                .map_err(|e| format!("{e}"))?;

            // Create AdvertiseCallback
            let callback_cls =
                find_app_class(env, "org.ratspeak.android.RatspeakAdvertiseCallback")
                    .map_err(|e| format!("RatspeakAdvertiseCallback class not found: {e}"))?;
            let callback = env
                .new_object(callback_cls, "(J)V", &[JValue::Long(generation as i64)])
                .map_err(|e| {
                    jni_clear(env);
                    format!("RatspeakAdvertiseCallback init: {e}")
                })?;
            let callback_ref = env.new_global_ref(callback).map_err(|e| format!("{e}"))?;

            env.call_method(advertiser, "startAdvertising",
                "(Landroid/bluetooth/le/AdvertiseSettings;Landroid/bluetooth/le/AdvertiseData;Landroid/bluetooth/le/AdvertiseCallback;)V",
                &[JValue::Object(settings), JValue::Object(ad_data), JValue::Object(callback_ref.as_obj())])
                .map_err(|e| { jni_clear(env); format!("startAdvertising: {e}") })?;

            *advertiser_slot().lock_unpoisoned() =
                Some(env.new_global_ref(advertiser).map_err(|e| format!("{e}"))?);
            *callback_slot().lock_unpoisoned() = Some(callback_ref);
            tracing::info!("Android BLE Peripheral: advertising started");
            Ok(())
        });
        if result.is_err() {
            close_locked();
        }
        result
    }

    fn close_server_and_forget_advertiser() {
        let _guard = peripheral_lifecycle().lock_unpoisoned();
        close_locked();
    }

    fn close_locked() {
        let adv_ref = advertiser_slot().lock_unpoisoned().take();
        let callback_ref = callback_slot().lock_unpoisoned().take();
        if let Some(adv) = adv_ref {
            let _ = with_env(|env| {
                let cb = callback_ref
                    .as_ref()
                    .map(|r| r.as_obj())
                    .unwrap_or(JObject::null());
                // Throws IllegalStateException once Bluetooth is already off
                // (Android 10–14); the slots are cleared either way.
                if let Err(e) = env.call_method(
                    adv.as_obj(),
                    "stopAdvertising",
                    "(Landroid/bluetooth/le/AdvertiseCallback;)V",
                    &[JValue::Object(cb)],
                ) {
                    jni_clear(env);
                    tracing::debug!(error = %e, "Android BLE Peripheral: stopAdvertising");
                }
                Ok::<(), String>(())
            });
        }
        let _ = with_env(|env| {
            let server_cls = find_app_class(env, "org.ratspeak.android.RatspeakBleServer")
                .map_err(|e| e.to_string())?;
            env.call_static_method(server_cls, "closeGattServer", "()V", &[])
                .map_err(|e| format!("closeGattServer: {e}"))?;
            Ok::<(), String>(())
        });
    }

    pub async fn stop_advertising() -> Result<(), String> {
        tokio::task::spawn_blocking(close_server_and_forget_advertiser)
            .await
            .map_err(|e| format!("{e}"))
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_org_ratspeak_android_RatspeakBleServer_nativeAdapterStateChanged(
        _env: jni::JNIEnv,
        _class: jni::sys::jclass,
        state: jni::sys::jint,
    ) {
        if let Some(on) = super::adapter_state_on(state) {
            ADAPTER_ON.store(on, Ordering::SeqCst);
            adapter_changed().notify_one();
        }
    }

    /// An advertiser this session started failed after `startAdvertising`
    /// returned. Retryable failures restart the server with backoff.
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_org_ratspeak_android_RatspeakAdvertiseCallback_nativeAdvertiseFailed(
        env: jni::JNIEnv,
        _this: jni::sys::jobject,
        generation: jni::sys::jlong,
        reason: jni::sys::jstring,
        retryable: jni::sys::jboolean,
    ) {
        if !generation_is_current(generation as u64) {
            return;
        }
        let reason = jstring_to_owned(&env, reason);
        report_role(Role::Peripheral, Some(RoleRadio::Unavailable));
        super::dispatch_event(BlePeerEvent::PeripheralUnavailable {
            reason: format!("advertising failed: {reason}"),
        });
        if retryable != 0 {
            ADVERTISE_RETRY.store(true, Ordering::SeqCst);
            adapter_changed().notify_one();
        }
    }

    // ── JNI native methods called by RatspeakGattCallback.kt ──
    //
    // Use raw jni::sys types in extern signatures to avoid lifetime issues
    // (JObject<'a> / JString<'a> can't be expressed in extern "system" fns).

    /// Called when a remote peer writes data to the RX characteristic.
    /// The `address` parameter is the source BluetoothDevice MAC; we tag the
    /// inbound packet with it so the consumer can keep per-peer reassembly state
    /// and skip relaying the packet back to the same peer (anti-loop).
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_org_ratspeak_android_RatspeakGattCallback_nativeBleGattDataReceived(
        env: jni::JNIEnv,
        _this: jni::sys::jobject,
        address: jni::sys::jstring,
        data: jni::sys::jbyteArray,
    ) {
        let addr = jstring_to_owned(&env, address);
        if let Ok(bytes) = env.convert_byte_array(data) {
            on_gatt_data_received(addr, bytes);
        }
    }

    /// Called when a remote peer connects to the GATT server.
    /// Wired into the BlePeerEvent dispatcher for real-time connect events.
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_org_ratspeak_android_RatspeakGattCallback_nativeBleGattPeerConnected(
        env: jni::JNIEnv,
        _this: jni::sys::jobject,
        address: jni::sys::jstring,
    ) {
        let addr = jstring_to_owned(&env, address);
        if !addr.is_empty() {
            tracing::info!(peer = %addr, "Android GATT: peer connected");
            super::dispatch_event(BlePeerEvent::Connected {
                address: addr,
                identity_hash: String::new(),
                protocol: PeerProtocol::Ratspeak,
            });
        }
    }

    /// Remote peer enabled CCCD on the TX characteristic. Triggers an
    /// immediate announce so identity is exchanged on first contact.
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_org_ratspeak_android_RatspeakGattCallback_nativeBleGattPeerSubscribed(
        env: jni::JNIEnv,
        _this: jni::sys::jobject,
        address: jni::sys::jstring,
    ) {
        let addr = jstring_to_owned(&env, address);
        if !addr.is_empty() {
            tracing::info!(peer = %addr, "Android GATT: peer subscribed to TX");
            super::dispatch_event(BlePeerEvent::SubscribeReady { address: addr });
        }
    }

    /// Called when a remote peer disconnects from the GATT server.
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_org_ratspeak_android_RatspeakGattCallback_nativeBleGattPeerDisconnected(
        env: jni::JNIEnv,
        _this: jni::sys::jobject,
        address: jni::sys::jstring,
    ) {
        let addr = jstring_to_owned(&env, address);
        if !addr.is_empty() {
            tracing::info!(peer = %addr, "Android GATT: peer disconnected");
            super::dispatch_event(BlePeerEvent::Disconnected {
                address: addr,
                reason: "GATT disconnect".into(),
            });
        }
    }

    /// Helper: convert a possibly-null jstring into an owned Rust String,
    /// falling back to empty on conversion failure.
    fn jstring_to_owned(env: &jni::JNIEnv, raw: jni::sys::jstring) -> String {
        if raw.is_null() {
            return String::new();
        }
        let jstr: jni::objects::JString = jni::objects::JObject::from(raw).into();
        env.get_string(jstr)
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    /// Push one notification frame to a subscribed central over the named TX
    /// characteristic.
    pub fn notify_tx(peer_address: &str, char_uuid: Uuid, data: &[u8]) -> super::NotifyOutcome {
        with_env(|env| {
            let server_cls = find_app_class(env, "org.ratspeak.android.RatspeakBleServer")
                .map_err(|e| format!("RatspeakBleServer class: {e}"))?;
            let addr_str = env
                .new_string(peer_address)
                .map_err(|e| format!("addr string: {e}"))?;
            let uuid_str = env
                .new_string(char_uuid.to_string())
                .map_err(|e| format!("uuid string: {e}"))?;
            let payload = env
                .byte_array_from_slice(data)
                .map_err(|e| format!("byte array: {e}"))?;
            env.call_static_method(
                server_cls,
                "notifyTx",
                "(Ljava/lang/String;Ljava/lang/String;[B)I",
                &[
                    JValue::Object(addr_str.into()),
                    JValue::Object(uuid_str.into()),
                    JValue::Object(JObject::from(payload)),
                ],
            )
            .map_err(|e| format!("notifyTx call: {e}"))?
            .i()
            .map_err(|e| format!("{e}"))
        })
        .map(super::NotifyOutcome::from_code)
        // A bridge failure drops the packet but keeps the writer.
        .unwrap_or(super::NotifyOutcome::Backpressure)
    }

    /// The notify payload size one central negotiated (20 until it does).
    pub fn server_payload(peer_address: &str) -> usize {
        let v = with_env(|env| {
            let cls = find_app_class(env, "org.ratspeak.android.RatspeakBleServer")
                .map_err(|e| format!("RatspeakBleServer class: {e}"))?;
            let addr_str = env
                .new_string(peer_address)
                .map_err(|e| format!("addr string: {e}"))?;
            env.call_static_method(
                cls,
                "getMtu",
                "(Ljava/lang/String;)I",
                &[JValue::Object(addr_str.into())],
            )
            .map_err(|e| format!("getMtu: {e}"))?
            .i()
            .map_err(|e| format!("{e}"))
        })
        .unwrap_or(20);
        (v.max(0) as usize).clamp(20, 514)
    }

    /// Snapshot of GATT-server-side central addresses currently subscribed to
    /// the named TX characteristic. The fan-out enumerates this list and
    /// filters per peer through the in-process anti-loop map before issuing
    /// individual `notify_tx` calls.
    pub fn subscribed_addresses_for(char_uuid: Uuid) -> Vec<String> {
        with_env(|env| {
            let server_cls = find_app_class(env, "org.ratspeak.android.RatspeakBleServer")
                .map_err(|e| format!("RatspeakBleServer class: {e}"))?;
            let uuid_str = env
                .new_string(char_uuid.to_string())
                .map_err(|e| format!("uuid string: {e}"))?;
            let result = env
                .call_static_method(
                    server_cls,
                    "subscribedAddressesFor",
                    "(Ljava/lang/String;)Ljava/lang/String;",
                    &[JValue::Object(uuid_str.into())],
                )
                .map_err(|e| format!("subscribedAddressesFor call: {e}"))?
                .l()
                .map_err(|e| format!("subscribedAddressesFor result: {e}"))?;
            let jstr: jni::objects::JString = result.into();
            let owned = env
                .get_string(jstr)
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            Ok(super::parse_newline_addresses(&owned))
        })
        .unwrap_or_default()
    }

    /// Snapshot of remote centrals currently connected to our local GATT
    /// server, whether or not they have completed CCCD subscription yet. The
    /// Android central scan loop uses this to avoid initiating a second,
    /// opposite-direction GATT connection to the same phone while its inbound
    /// peripheral-side connection is already live.
    pub fn connected_or_subscribed_addresses() -> Vec<String> {
        with_env(|env| {
            let server_cls = find_app_class(env, "org.ratspeak.android.RatspeakBleServer")
                .map_err(|e| format!("RatspeakBleServer class: {e}"))?;
            let result = env
                .call_static_method(
                    server_cls,
                    "connectedOrSubscribedAddresses",
                    "()Ljava/lang/String;",
                    &[],
                )
                .map_err(|e| format!("connectedOrSubscribedAddresses call: {e}"))?
                .l()
                .map_err(|e| format!("connectedOrSubscribedAddresses result: {e}"))?;
            let jstr: jni::objects::JString = result.into();
            let owned = env
                .get_string(jstr)
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            Ok(super::parse_newline_addresses(&owned))
        })
        .unwrap_or_default()
    }

    // ── Native Central role (Kotlin RatspeakBlePeerClient) ──
    //
    // btleplug's Android backend is broken on Android 14+ (deprecated
    // `BluetoothAdapter.getDefaultAdapter()` and `connectGatt(null, ...)`),
    // so we drive the Central role through a native Kotlin GATT client just
    // like RNode BLE does. The Rust side owns the peer-connection state
    // machine; the Kotlin side just hosts GATT plumbing and forwards bytes.

    /// Inbound from a peer client (we connected as Central). Funnels into the
    /// same per-peer reassembly channel the GATT server uses — the consumer
    /// in `spawn_ble_peer_interface` keys off `address` so packets from the
    /// two roles never collide.
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_org_ratspeak_android_RatspeakBlePeerClient_nativePeerClientDataReceived(
        env: jni::JNIEnv,
        _this: jni::sys::jobject,
        address: jni::sys::jstring,
        data: jni::sys::jbyteArray,
    ) {
        let addr = jstring_to_owned(&env, address);
        if let Ok(bytes) = env.convert_byte_array(data) {
            on_role_data_received(addr, true, bytes);
        }
    }

    /// A live peer client link ended (centrally-initiated side): Android's
    /// disconnect callback, or our own close, which gets no callback. We emit
    /// a Disconnected event so the mesh-state task can prune it without
    /// waiting for a keepalive miss.
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_org_ratspeak_android_RatspeakBlePeerClient_nativePeerClientDisconnected(
        env: jni::JNIEnv,
        _this: jni::sys::jobject,
        address: jni::sys::jstring,
    ) {
        let addr = jstring_to_owned(&env, address);
        if !addr.is_empty() {
            tracing::info!(peer = %addr, "Android peer client: disconnected");
            // Flip the central task's per-peer `online` flag so its write loop
            // exits and the connected_addrs entry gets pruned on the next cycle.
            signal_peer_offline(&addr);
            super::dispatch_event(BlePeerEvent::Disconnected {
                address: addr,
                reason: "peer client GATT disconnect".into(),
            });
        }
    }

    /// Connect → discover services → subscribe to notifications. Identity
    /// flows in via the first signed announce afterwards. Blocking — must
    /// run on `spawn_blocking` because the Kotlin side uses CountDownLatches
    /// that deadlock on the GATT callback thread.
    pub fn peer_client_connect(address: &str) -> Result<(), String> {
        with_env(|env| {
            let context = get_app_context(env)?;
            let cls = find_app_class(env, "org.ratspeak.android.RatspeakBlePeerClient")
                .map_err(|e| format!("RatspeakBlePeerClient class: {e}"))?;
            let addr_str = env
                .new_string(address)
                .map_err(|e| format!("addr string: {e}"))?;
            let ok = env
                .call_static_method(
                    cls,
                    "connectFromNative",
                    "(Landroid/content/Context;Ljava/lang/String;)Z",
                    &[JValue::Object(context), JValue::Object(addr_str.into())],
                )
                .map_err(|e| format!("connectFromNative: {e}"))?
                .z()
                .map_err(|e| format!("{e}"))?;
            if !ok {
                return Err("peer connect failed".into());
            }
            Ok(())
        })
    }

    /// Push outbound bytes to a connected peer (Central side). The caller is
    /// responsible for fragmentation. Returns false if the address has no
    /// live client or the JNI call fails.
    pub fn peer_client_write(address: &str, data: &[u8]) -> bool {
        with_env(|env| {
            let cls = find_app_class(env, "org.ratspeak.android.RatspeakBlePeerClient")
                .map_err(|e| format!("RatspeakBlePeerClient class: {e}"))?;
            let addr_str = env
                .new_string(address)
                .map_err(|e| format!("addr string: {e}"))?;
            let payload = env
                .byte_array_from_slice(data)
                .map_err(|e| format!("byte array: {e}"))?;
            let ok = env
                .call_static_method(
                    cls,
                    "write",
                    "(Ljava/lang/String;[B)Z",
                    &[
                        JValue::Object(addr_str.into()),
                        JValue::Object(JObject::from(payload)),
                    ],
                )
                .map_err(|e| format!("write: {e}"))?
                .z()
                .unwrap_or(false);
            Ok(ok)
        })
        .unwrap_or(false)
    }

    /// Negotiated payload size (MTU - 3) for the Central-side peer client at
    /// `address`. Returns the conservative 20-byte default if the bridge is
    /// unavailable, the address has no live client, or MTU negotiation hasn't
    /// completed. Used by the per-peer write loop to size fragments.
    pub fn peer_client_mtu(address: &str) -> usize {
        const FALLBACK: usize = 20;
        let v = with_env(|env| {
            let cls = find_app_class(env, "org.ratspeak.android.RatspeakBlePeerClient")
                .map_err(|e| format!("RatspeakBlePeerClient class: {e}"))?;
            let addr_str = env
                .new_string(address)
                .map_err(|e| format!("addr string: {e}"))?;
            let mtu = env
                .call_static_method(
                    cls,
                    "getMtu",
                    "(Ljava/lang/String;)I",
                    &[JValue::Object(addr_str.into())],
                )
                .map_err(|e| format!("getMtu: {e}"))?
                .i()
                .map_err(|e| format!("{e}"))?;
            Ok(mtu)
        })
        .unwrap_or(FALLBACK as i32);
        if v <= 0 { FALLBACK } else { v as usize }
    }

    /// Tear down the peer client connection for `address`. Idempotent.
    pub fn peer_client_disconnect(address: &str) {
        let _ = with_env(|env| {
            let cls = find_app_class(env, "org.ratspeak.android.RatspeakBlePeerClient")
                .map_err(|e| format!("RatspeakBlePeerClient class: {e}"))?;
            let addr_str = env
                .new_string(address)
                .map_err(|e| format!("addr string: {e}"))?;
            env.call_static_method(
                cls,
                "disconnect",
                "(Ljava/lang/String;)V",
                &[JValue::Object(addr_str.into())],
            )
            .map_err(|e| format!("disconnect: {e}"))?;
            Ok::<(), String>(())
        });
    }

    /// Tear down every Android central-side peer client known to the current
    /// BLE Peer runtime. Used during interface stop so disabling the mesh
    /// releases native GATT connections immediately instead of waiting for
    /// later callbacks or scan-loop cleanup.
    pub fn peer_client_disconnect_all() {
        for flag in peer_online_map().lock_unpoisoned().values() {
            flag.store(false, Ordering::SeqCst);
        }
        // Kotlin also holds attempts still connecting, which Rust has no
        // entry for yet.
        let _ = with_env(|env| {
            let cls = find_app_class(env, "org.ratspeak.android.RatspeakBlePeerClient")
                .map_err(|e| format!("RatspeakBlePeerClient class: {e}"))?;
            env.call_static_method(cls, "disconnectAll", "()V", &[])
                .map_err(|e| format!("disconnectAll: {e}"))?;
            Ok::<(), String>(())
        });
        peer_online_map().lock_unpoisoned().clear();
    }

    /// Scan for nearby BLE mesh peers using a service-UUID filter at the
    /// radio firmware level (battery-efficient). Returns
    /// `(address, rssi, protocol)` tuples. Blocking — runs on `spawn_blocking`.
    pub fn peer_scan_mesh(timeout_ms: i64) -> Vec<(String, i16, PeerProtocol)> {
        with_env(|env| {
            let context = get_app_context(env)?;
            let cls = find_app_class(env, "org.ratspeak.android.RatspeakBlePeerClient")
                .map_err(|e| format!("RatspeakBlePeerClient class: {e}"))?;
            let result = env
                .call_static_method(
                    cls,
                    "scanMesh",
                    "(Landroid/content/Context;J)[Ljava/lang/String;",
                    &[JValue::Object(context), JValue::Long(timeout_ms)],
                )
                .map_err(|e| format!("scanMesh: {e}"))?
                .l()
                .map_err(|e| format!("{e}"))?;
            if result.is_null() {
                return Ok(Vec::new());
            }
            let arr = result.into_inner();
            let len = env
                .get_array_length(arr)
                .map_err(|e| format!("array len: {e}"))?;
            let mut out = Vec::with_capacity(len as usize);
            for i in 0..len {
                let item = env
                    .get_object_array_element(arr, i)
                    .map_err(|e| format!("array idx: {e}"))?;
                let s: jni::objects::JString = item.into();
                let owned = env
                    .get_string(s)
                    .map(|js| js.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if owned.is_empty() {
                    continue;
                }
                let parts: Vec<&str> = owned.split('|').collect();
                if parts.len() != 3 {
                    continue;
                }
                if parts[2] != "ratspeak" {
                    continue;
                }
                let rssi = parts[1].parse::<i16>().unwrap_or(-100);
                out.push((parts[0].to_string(), rssi, PeerProtocol::Ratspeak));
            }
            Ok(out)
        })
        .unwrap_or_default()
    }
}

// ---------------------------------------------------------------------------
// Linux Peripheral (BlueZ GATT server via bluer)
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod linux_peripheral {
    //! Real BLE Peripheral on Linux via the `bluer` crate (BlueZ D-Bus).
    //!
    //! Symmetric counterpart to the Apple/Android peripheral modules: registers
    //! the Ratspeak GATT service, accepts connections from peer
    //! centrals, funnels inbound writes through a per-process channel that the
    //! spawn function's reassembler consumes (matching the apple/android shape),
    //! and exposes a `notify_tx` for the outbound fan-out.
    //!
    //! Requires BlueZ 5.46+; on older distros the user may need
    //! `Experimental = true` in /etc/bluetooth/main.conf for full GATT server
    //! support. Registration failures are surfaced as clear UI-facing errors.
    use super::*;
    use bluer::adv::Advertisement;
    use bluer::gatt::local::{
        Application, ApplicationHandle, Characteristic, CharacteristicNotifier,
        CharacteristicNotify, CharacteristicNotifyMethod, CharacteristicWrite,
        CharacteristicWriteMethod, Service,
    };
    use std::sync::OnceLock;
    use tokio::sync::Mutex as AsyncMutex;
    use tokio::sync::mpsc;
    use uuid::Uuid;

    /// Per-process inbound channel — write callbacks push (peer_address, data)
    /// pairs that the spawn function's per-peer reassembler consumes.
    type InboundFrame = (String, bool, Vec<u8>);
    type InboundSender = mpsc::Sender<InboundFrame>;
    type InboundReceiver = mpsc::Receiver<InboundFrame>;
    type InboundSenderSlot = std::sync::Mutex<Option<InboundSender>>;
    type InboundReceiverSlot = std::sync::Mutex<Option<InboundReceiver>>;

    static INBOUND_TX: OnceLock<InboundSenderSlot> = OnceLock::new();
    static INBOUND_RX: OnceLock<InboundReceiverSlot> = OnceLock::new();

    /// Per-characteristic notifier registry keyed by TX char UUID. Each value
    /// is the latest bluer `CharacteristicNotifier` handed to us by the most
    /// recent subscribe; we call `.notify(payload)` on it from notify_tx.
    /// `None` means no central is currently subscribed.
    type NotifierMap = Arc<AsyncMutex<HashMap<Uuid, Option<CharacteristicNotifier>>>>;
    static NOTIFIERS: OnceLock<NotifierMap> = OnceLock::new();

    /// App + advertisement handles — held to keep the registration alive for
    /// the lifetime of the interface. Dropping these unregisters everything.
    static HANDLES: OnceLock<
        std::sync::Mutex<Option<(ApplicationHandle, bluer::adv::AdvertisementHandle)>>,
    > = OnceLock::new();

    fn notifier_map() -> &'static NotifierMap {
        NOTIFIERS.get_or_init(|| Arc::new(AsyncMutex::new(HashMap::new())))
    }

    fn handles_slot()
    -> &'static std::sync::Mutex<Option<(ApplicationHandle, bluer::adv::AdvertisementHandle)>> {
        HANDLES.get_or_init(|| std::sync::Mutex::new(None))
    }

    fn inbound_tx_slot() -> &'static InboundSenderSlot {
        INBOUND_TX.get_or_init(|| std::sync::Mutex::new(None))
    }

    fn inbound_rx_slot() -> &'static InboundReceiverSlot {
        INBOUND_RX.get_or_init(|| std::sync::Mutex::new(None))
    }

    pub(super) fn reset_inbound_channel() {
        let (tx, rx) = mpsc::channel::<InboundFrame>(256);
        if let Ok(mut slot) = inbound_tx_slot().lock() {
            *slot = Some(tx);
        }
        if let Ok(mut slot) = inbound_rx_slot().lock() {
            *slot = Some(rx);
        }
    }

    pub(super) fn clear_inbound_channel() {
        if let Ok(mut slot) = inbound_tx_slot().lock() {
            *slot = None;
        }
        if let Ok(mut slot) = inbound_rx_slot().lock() {
            *slot = None;
        }
    }

    fn inbound_sender() -> Option<InboundSender> {
        inbound_tx_slot()
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref().cloned())
    }

    /// Drain the inbound channel receiver. The spawn function calls this once
    /// at startup and pumps the resulting receiver into the per-peer
    /// reassembler.
    pub fn take_inbound_rx() -> Option<InboundReceiver> {
        inbound_rx_slot().lock().ok().and_then(|mut g| g.take())
    }

    /// ATT MTU per central, learned from its RX writes: BlueZ's StartNotify
    /// names no device, and it truncates each notification to the device's MTU.
    type WriterMtus = std::sync::Mutex<HashMap<String, (usize, Instant)>>;
    static WRITER_MTUS: OnceLock<WriterMtus> = OnceLock::new();
    const WRITER_MTU_TTL: Duration = Duration::from_secs(600);

    fn writer_mtus() -> &'static WriterMtus {
        WRITER_MTUS.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
    }

    fn record_writer_mtu(address: String, mtu: u16) {
        if mtu < 23 {
            return;
        }
        if let Ok(mut map) = writer_mtus().lock() {
            map.retain(|_, (_, seen)| seen.elapsed() < WRITER_MTU_TTL);
            map.insert(
                address,
                (crate::ble_connect::write_payload(mtu), Instant::now()),
            );
        }
    }

    /// BlueZ names no subscriber, so centrals that wrote to us within three
    /// keepalive intervals stand in for the subscriber count.
    pub fn recent_writer_count() -> usize {
        let window = KEEPALIVE_INTERVAL * KEEPALIVE_MAX_MISSES;
        writer_mtus()
            .lock_unpoisoned()
            .values()
            .filter(|(_, seen)| seen.elapsed() < window)
            .count()
    }

    /// Notification frame size: the smallest recent central's payload, under
    /// the desktop ceiling (which also covers centrals that have not written).
    pub fn notify_payload_limit() -> usize {
        writer_mtus()
            .lock()
            .ok()
            .and_then(|map| {
                map.values()
                    .filter(|(_, seen)| seen.elapsed() < WRITER_MTU_TTL)
                    .map(|(payload, _)| *payload)
                    .min()
            })
            .unwrap_or(crate::ble_connect::WRITE_PAYLOAD_CEILING)
            .min(crate::ble_connect::WRITE_PAYLOAD_CEILING)
    }

    /// Notify every subscriber of the named TX characteristic. Sent inline
    /// under the registry lock: bluer's `notify` is a single D-Bus send, and
    /// taking the notifier out for a spawned send dropped the next frame.
    pub async fn notify_tx(char_uuid: Uuid, data: &[u8]) -> bool {
        let mut g = notifier_map().lock().await;
        let Some(slot) = g.get_mut(&char_uuid) else {
            return false;
        };
        let Some(notifier) = slot.as_mut() else {
            return false;
        };
        let sent = notifier.notify(data.to_vec()).await.is_ok();
        if !sent || notifier.is_stopped() {
            *slot = None;
            tracing::info!(
                target: "ble_trace",
                step = "linux_notify.notifier_retired",
                %char_uuid,
                sent,
                "Linux BLE: subscriber gone, notifier retired"
            );
        }
        sent
    }

    /// Snapshot of TX characteristics currently bound to a notifier sink. The
    /// fan-out uses this to decide whether to fragment + push a payload.
    /// `pub` for symmetry with the Apple/Windows peripherals' equivalent
    /// query — no in-tree caller yet, so the compiler reports it dead.
    #[allow(dead_code)]
    pub fn subscribed_tx_uuids() -> Vec<Uuid> {
        let map = notifier_map();
        match map.try_lock() {
            Ok(g) => g
                .iter()
                .filter(|(_, v)| v.is_some())
                .map(|(k, _)| *k)
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    const PROBE_INTERVAL: Duration = Duration::from_secs(30);
    const RADIO_POLL: Duration = Duration::from_secs(5);
    const BACKOFF_MIN: Duration = Duration::from_secs(5);
    const BACKOFF_MAX: Duration = Duration::from_secs(300);

    /// Start the GATT server supervisor for this session. It registers the
    /// service and advertisement, and registers them again after an adapter
    /// replug, a bluetoothd restart or the radio coming back on.
    pub async fn start_advertising(generation: u64) -> Result<(), String> {
        track_child_task(generation, tokio::spawn(supervise(generation)));
        Ok(())
    }

    enum Round {
        Registered(bluer::Session, bluer::Adapter),
        Waiting(RoleRadio),
        Failed(String),
    }

    async fn supervise(generation: u64) {
        let mut rule = PowerRule::new(true);
        let mut backoff = BACKOFF_MIN;
        let mut reported: Option<String> = None;
        while generation_is_current(generation) {
            match register_round(generation, &mut rule).await {
                Round::Registered(session, adapter) => {
                    report_role(Role::Peripheral, Some(RoleRadio::Ready));
                    backoff = BACKOFF_MIN;
                    reported = None;
                    watch_until_lost(&session, &adapter, generation).await;
                    retire_registration().await;
                    tracing::info!(
                        target: "ble_trace",
                        step = "linux_peripheral.lost",
                        "Linux BLE Peripheral: registration lost; registering again"
                    );
                }
                Round::Waiting(radio) => {
                    report_role(Role::Peripheral, Some(radio));
                    tokio::time::sleep(RADIO_POLL).await;
                }
                Round::Failed(reason) => {
                    if reported.as_deref() != Some(reason.as_str()) {
                        tracing::warn!("{reason}");
                        dispatch_event(BlePeerEvent::PeripheralUnavailable {
                            reason: reason.clone(),
                        });
                        reported = Some(reason);
                    }
                    report_role(Role::Peripheral, Some(RoleRadio::Unavailable));
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(BACKOFF_MAX);
                }
            }
        }
    }

    async fn register_round(generation: u64, rule: &mut PowerRule) -> Round {
        let session = match bluer::Session::new().await {
            Ok(session) => session,
            Err(e) => return Round::Failed(format!("Linux BLE peripheral: bluer session: {e}")),
        };
        let (probe, adapter) = match super::bluer_adapter(&session).await {
            Err(_) => (RadioProbe::Missing, None),
            Ok(adapter) => match adapter.is_powered().await {
                Ok(true) => (RadioProbe::On, Some(adapter)),
                Ok(false) => (RadioProbe::Off, Some(adapter)),
                Err(_) => (RadioProbe::Missing, None),
            },
        };
        match rule.on_probe(probe, true) {
            RadioAction::Wait(radio) => return Round::Waiting(radio),
            RadioAction::PowerOn => {
                if let Some(adapter) = adapter.as_ref()
                    && let Err(e) = adapter.set_powered(true).await
                {
                    return Round::Failed(format!("Linux BLE peripheral: adapter power on: {e}"));
                }
            }
            RadioAction::Run => {}
        }
        let Some(adapter) = adapter else {
            return Round::Waiting(RoleRadio::Unavailable);
        };

        let app = Application {
            services: vec![
                build_service(
                    super::RATSPEAK_SERVICE_UUID,
                    super::RATSPEAK_RX_UUID,
                    super::RATSPEAK_TX_UUID,
                )
                .await,
            ],
            ..Default::default()
        };
        let app_handle = match adapter.serve_gatt_application(app).await {
            Ok(h) => h,
            Err(e) => {
                return Round::Failed(format!(
                    "Linux BLE peripheral unavailable: serve_gatt_application: {e}. \
                     BlueZ likely needs `Experimental = true` in /etc/bluetooth/main.conf, \
                     then `sudo systemctl restart bluetooth`. Mesh continues central-only."
                ));
            }
        };

        // Advertise the Ratspeak service UUID only. A second 128-bit UUID
        // overflows the 31-byte legacy adv PDU, which BlueZ rejects with
        // MGMT_STATUS_INVALID_PARAMS ("Failed to add advertisement: Invalid
        // Parameters" in `journalctl -u bluetooth`).
        let mut service_uuids = std::collections::BTreeSet::new();
        service_uuids.insert(super::RATSPEAK_SERVICE_UUID);
        // No local_name: broadcasting the plaintext app name fingerprints the
        // device to any passive scanner. Discovery is by service UUID, and
        // dropping the name also frees space in the 31-byte adv PDU. Matches
        // the Apple/Android advertised sets (service UUID only).
        let adv = Advertisement {
            service_uuids,
            discoverable: Some(true),
            ..Default::default()
        };
        let adv_handle = match adapter.advertise(adv).await {
            Ok(h) => h,
            Err(e) => {
                return Round::Failed(format!(
                    "Linux BLE advertising rejected: {e}. \
                     Check `journalctl -u bluetooth` for the kernel mgmt status — \
                     `Invalid Parameters` typically means the adv data overflowed \
                     31 bytes; other statuses point to BlueZ/controller config. \
                     Mesh continues central-only."
                ));
            }
        };

        {
            let mut slot = handles_slot().lock_unpoisoned();
            if !generation_is_current(generation) {
                // Dropping the handles unregisters them.
                return Round::Waiting(RoleRadio::Ready);
            }
            *slot = Some((app_handle, adv_handle));
        }
        tracing::info!("Linux BLE Peripheral: GATT app + advertising registered via bluer");
        Round::Registered(session, adapter)
    }

    /// Return when the registration can no longer be trusted: the adapter
    /// went away or off, or the periodic probe disagrees (bluetoothd
    /// restarted, which drops our registration without telling us).
    async fn watch_until_lost(session: &bluer::Session, adapter: &bluer::Adapter, generation: u64) {
        use bluer::{AdapterEvent, AdapterProperty, SessionEvent};
        use futures::StreamExt;
        let name = adapter.name().to_string();
        let mut session_events = match session.events().await {
            Ok(stream) => stream.boxed(),
            Err(_) => futures::stream::pending().boxed(),
        };
        let mut adapter_events = match adapter.events().await {
            Ok(stream) => stream.boxed(),
            Err(_) => futures::stream::pending().boxed(),
        };
        let mut probe = tokio::time::interval(PROBE_INTERVAL);
        probe.tick().await;
        loop {
            tokio::select! {
                event = session_events.next() => match event {
                    Some(SessionEvent::AdapterRemoved(removed)) if removed == name => return,
                    None => return,
                    _ => {}
                },
                event = adapter_events.next() => match event {
                    Some(AdapterEvent::PropertyChanged(AdapterProperty::Powered(false))) | None => return,
                    _ => {}
                },
                _ = probe.tick() => {
                    if !generation_is_current(generation) {
                        return;
                    }
                    let healthy = matches!(adapter.is_powered().await, Ok(true))
                        && adapter
                            .active_advertising_instances()
                            .await
                            .is_ok_and(|count| count > 0);
                    if !healthy {
                        return;
                    }
                }
            }
        }
    }

    /// Drop this round's registration and the state tied to it. The inbound
    /// channel belongs to the session and is left alone.
    async fn retire_registration() {
        drop(handles_slot().lock_unpoisoned().take());
        notifier_map().lock().await.clear();
        writer_mtus().lock_unpoisoned().clear();
    }

    async fn build_service(service_uuid: Uuid, rx_uuid: Uuid, tx_uuid: Uuid) -> Service {
        // Inbound RX: peer writes here, we push (peer_addr, data) on the
        // shared channel for the spawn function's reassembler.
        let rx_uuid_for_trace = rx_uuid;
        let rx_char = Characteristic {
            uuid: rx_uuid,
            write: Some(CharacteristicWrite {
                write: true,
                write_without_response: true,
                method: CharacteristicWriteMethod::Fun(Box::new(move |new_value, req| {
                    let addr = req.device_address.to_string();
                    record_writer_mtu(addr.clone(), req.mtu);
                    let char_uuid = rx_uuid_for_trace;
                    let byte_len = new_value.len();
                    Box::pin(async move {
                        if let Some(tx) = inbound_sender()
                            && let Err(e) = tx.try_send((addr.clone(), false, new_value))
                        {
                            // Channel full — log so operators see the
                            // backpressure signal instead of finding
                            // silent fragment loss.
                            tracing::warn!(
                                target: "ble_trace",
                                step = "linux_rx.channel_full",
                                peer = %addr,
                                %char_uuid,
                                bytes = byte_len,
                                err = %e,
                                "Linux BLE RX: inbound channel full, dropping frame"
                            );
                        }
                        Ok(())
                    })
                })),
                ..Default::default()
            }),
            ..Default::default()
        };

        // Outbound TX: notify on subscribe. bluer hands the callback a
        // `CharacteristicNotifier` per subscribe; we stash it keyed by char
        // UUID so notify_tx can find it. Only the latest subscriber's
        // notifier is kept (one central per TX char in the common mesh case).
        let tx_uuid_for_notify = tx_uuid;
        let tx_char = Characteristic {
            uuid: tx_uuid,
            notify: Some(CharacteristicNotify {
                notify: true,
                method: CharacteristicNotifyMethod::Fun(Box::new(move |notifier| {
                    let uuid = tx_uuid_for_notify;
                    Box::pin(async move {
                        let map = notifier_map();
                        let mut g = map.lock().await;
                        let displaced = g.insert(uuid, Some(notifier)).is_some();
                        tracing::info!(
                            target: "ble_trace",
                            step = "linux_notify.subscribe",
                            char_uuid = %uuid,
                            displaced,
                            "Linux BLE: central subscribed to TX characteristic"
                        );
                    })
                })),
                ..Default::default()
            }),
            ..Default::default()
        };

        // No static ID characteristic: it exposed a MAC-rotation-stable
        // identity read to any connecting scanner (a tracking vector) and was
        // never read by this stack — identity is learned from signed announces.
        Service {
            uuid: service_uuid,
            primary: true,
            characteristics: vec![rx_char, tx_char],
            ..Default::default()
        }
    }

    pub async fn stop_advertising() -> Result<(), String> {
        let dropped_handles = {
            if let Ok(mut slot) = handles_slot().lock() {
                // Dropping the handles unregisters the GATT app + advertising.
                slot.take().is_some()
            } else {
                false
            }
        };
        // Clear notifier sinks — they reference a dropped service handle now.
        // Fall back to the async lock if try_lock is contended so we don't
        // leak a live notifier that would attempt to notify into a retired
        // service. The operation is fast (no await across service ops).
        let cleared_notifiers = {
            let mut g = notifier_map().lock().await;
            let count = g.len();
            g.clear();
            count
        };
        if let Ok(mut map) = writer_mtus().lock() {
            map.clear();
        }
        tracing::info!(
            target: "ble_trace",
            step = "linux_peripheral.stop",
            dropped_handles,
            cleared_notifiers,
            "Linux BLE Peripheral: GATT app + advertising deregistered"
        );
        Ok(())
    }
}

#[cfg(target_os = "windows")]
mod windows_peripheral {
    //! Windows BLE Peripheral via WinRT `GattServiceProvider`.
    //!
    //! Windows 11 serves programs with and without a package identity. Where
    //! Windows refuses, the role reports `PeripheralUnavailable` and the
    //! interface stays central-only.
    //!
    //! Writes from connected centrals route through a per-process
    //! (peer_address, data) channel that the spawn function's reassembler
    //! consumes, matching the Apple/Android/Linux shape. The outbound fan-out
    //! notifies each subscribed client on its own, sized to it, and skips the
    //! client a packet came from.
    use super::*;
    use std::sync::{Mutex, OnceLock};
    use tokio::sync::mpsc;
    use windows::Devices::Bluetooth::GenericAttributeProfile::{
        GattCharacteristicProperties, GattLocalCharacteristic, GattLocalCharacteristicParameters,
        GattProtectionLevel, GattServiceProvider,
        GattServiceProviderAdvertisementStatus as AdvertisementStatus,
        GattServiceProviderAdvertisingParameters,
    };
    use windows::Foundation::TypedEventHandler;
    use windows::Storage::Streams::{DataReader, DataWriter};
    use windows::core::GUID;

    /// Per-process inbound channel. `GattLocalCharacteristic` write events
    /// push `(session_id_string, data)` pairs on the sender; the spawn
    /// function's reassembler consumes them via `take_inbound_rx`.
    type InboundFrame = (String, bool, Vec<u8>);
    type InboundSender = mpsc::Sender<InboundFrame>;
    type InboundReceiver = mpsc::Receiver<InboundFrame>;
    static INBOUND_TX: OnceLock<Mutex<Option<InboundSender>>> = OnceLock::new();
    static INBOUND_RX: OnceLock<Mutex<Option<InboundReceiver>>> = OnceLock::new();

    /// One start/stop cycle: `provider` keeps the service registration alive
    /// and `tx_chars` the notifiable characteristics. One mutex, so
    /// `stop_advertising` takes and drops the whole bundle at once.
    struct Inner {
        provider: GattServiceProvider,
        tx_chars: std::collections::HashMap<uuid::Uuid, GattLocalCharacteristic>,
    }
    static INNER: OnceLock<Mutex<Option<Inner>>> = OnceLock::new();

    fn inner_slot() -> &'static Mutex<Option<Inner>> {
        INNER.get_or_init(|| Mutex::new(None))
    }

    fn inbound_tx_slot() -> &'static Mutex<Option<InboundSender>> {
        INBOUND_TX.get_or_init(|| Mutex::new(None))
    }

    fn inbound_rx_slot() -> &'static Mutex<Option<InboundReceiver>> {
        INBOUND_RX.get_or_init(|| Mutex::new(None))
    }

    pub(super) fn reset_inbound_channel() {
        let (tx, rx) = mpsc::channel::<InboundFrame>(256);
        if let Ok(mut slot) = inbound_tx_slot().lock() {
            *slot = Some(tx);
        }
        if let Ok(mut slot) = inbound_rx_slot().lock() {
            *slot = Some(rx);
        }
    }

    pub(super) fn clear_inbound_channel() {
        if let Ok(mut slot) = inbound_tx_slot().lock() {
            *slot = None;
        }
        if let Ok(mut slot) = inbound_rx_slot().lock() {
            *slot = None;
        }
    }

    fn inbound_sender() -> Option<InboundSender> {
        inbound_tx_slot()
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref().cloned())
    }

    pub fn take_inbound_rx() -> Option<mpsc::Receiver<(String, bool, Vec<u8>)>> {
        inbound_rx_slot().lock().ok().and_then(|mut opt| opt.take())
    }

    fn uuid_to_guid(u: uuid::Uuid) -> GUID {
        let (d1, d2, d3, d4) = u.as_fields();
        GUID::from_values(d1, d2, d3, *d4)
    }

    /// Build one service (RX write, TX notify, ID read) and hand back the
    /// started provider. Returns the TX characteristic so the caller can
    /// stash it in the registry for notify_tx lookups.
    ///
    /// Blocking: uses `IAsyncOperation::get()` to wait on WinRT async calls
    /// instead of `.await`. `windows` 0.58 has an awkward `IntoFuture`
    /// story that doesn't cleanly mesh with Rust `.await`; blocking is
    /// fine here because this is called once per start/stop cycle from
    /// `start_advertising`, which wraps the whole thing in
    /// `tokio::task::spawn_blocking` so the executor isn't stalled.
    fn build_and_start_service(
        service_uuid: uuid::Uuid,
        rx_uuid: uuid::Uuid,
        tx_uuid: uuid::Uuid,
        generation: u64,
    ) -> Result<(GattServiceProvider, GattLocalCharacteristic), StartError> {
        // Without the role Windows still creates the service and only its
        // advertisement fails. Not permanent: another adapter may be plugged in.
        let adapter = windows::Devices::Bluetooth::BluetoothAdapter::GetDefaultAsync()
            .and_then(|op| op.get())
            .map_err(|_| "no Bluetooth adapter".to_string())?;
        if !adapter.IsPeripheralRoleSupported().unwrap_or(true) {
            return Err("this Bluetooth adapter can't be found by other devices"
                .to_string()
                .into());
        }
        let svc_guid = uuid_to_guid(service_uuid);
        let create_result = GattServiceProvider::CreateAsync(svc_guid)
            .and_then(|op| op.get())
            .map_err(|e| StartError {
                permanent: super::winrt_failure_is_permanent(None, Some(e.code().0)),
                reason: if e.code().0 == super::E_ACCESSDENIED {
                    "Windows refused this app a Bluetooth service".to_string()
                } else {
                    format!("GattServiceProvider::CreateAsync: {e}")
                },
            })?;
        let error = create_result.Error().map(|e| e.0).unwrap_or(-1);
        if error != 0 {
            return Err(StartError {
                permanent: super::winrt_failure_is_permanent(Some(error), None),
                reason: super::winrt_bluetooth_error(error),
            });
        }
        let provider = create_result
            .ServiceProvider()
            .map_err(|e| format!("CreateResult.ServiceProvider(): {e}"))?;
        let service = provider
            .Service()
            .map_err(|e| format!("ServiceProvider.Service(): {e}"))?;

        // RX characteristic — client writes here.
        let rx_params =
            GattLocalCharacteristicParameters::new().map_err(|e| format!("rx params: {e}"))?;
        rx_params
            .SetCharacteristicProperties(
                GattCharacteristicProperties::Write
                    | GattCharacteristicProperties::WriteWithoutResponse,
            )
            .map_err(|e| format!("rx props: {e}"))?;
        rx_params
            .SetWriteProtectionLevel(GattProtectionLevel::Plain)
            .map_err(|e| format!("rx write protection: {e}"))?;
        let rx_create = service
            .CreateCharacteristicAsync(uuid_to_guid(rx_uuid), &rx_params)
            .map_err(|e| format!("rx create call: {e}"))?
            .get()
            .map_err(|e| format!("rx create get: {e}"))?;
        let rx_char = rx_create
            .Characteristic()
            .map_err(|e| format!("rx Characteristic(): {e}"))?;
        // Windows raises every write on its own thread: take its place in line
        // first, and leave the slow address lookup to `deliver_writes`.
        let (writes, arrived) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("ble-peer-writes".to_string())
            .spawn(move || deliver_writes(arrived, generation))
            .map_err(|e| format!("rx delivery thread: {e}"))?;
        let tickets = AtomicU64::new(0);
        let handler = TypedEventHandler::<
            GattLocalCharacteristic,
            windows::Devices::Bluetooth::GenericAttributeProfile::GattWriteRequestedEventArgs,
        >::new(move |_sender, args| {
            let ticket = tickets.fetch_add(1, Ordering::Relaxed);
            let args = match args {
                Some(a) => a,
                None => return Ok(()),
            };
            let deferral = args.GetDeferral().ok();
            let device = args.Session()?.DeviceId()?.Id()?;
            let request = args.GetRequestAsync()?.get()?;
            let reader = DataReader::FromBuffer(&request.Value()?)?;
            let mut bytes = vec![0u8; reader.UnconsumedBufferLength()? as usize];
            reader.ReadBytes(&mut bytes)?;
            let _ = writes.send((ticket, device, bytes));
            let _ = request.Respond();
            if let Some(d) = deferral {
                let _ = d.Complete();
            }
            Ok(())
        });
        rx_char
            .WriteRequested(&handler)
            .map_err(|e| format!("rx WriteRequested subscribe: {e}"))?;

        // TX characteristic — we push notifications here via notify_tx.
        let tx_params =
            GattLocalCharacteristicParameters::new().map_err(|e| format!("tx params: {e}"))?;
        tx_params
            .SetCharacteristicProperties(
                GattCharacteristicProperties::Notify | GattCharacteristicProperties::Read,
            )
            .map_err(|e| format!("tx props: {e}"))?;
        tx_params
            .SetReadProtectionLevel(GattProtectionLevel::Plain)
            .map_err(|e| format!("tx read protection: {e}"))?;
        let tx_create = service
            .CreateCharacteristicAsync(uuid_to_guid(tx_uuid), &tx_params)
            .map_err(|e| format!("tx create call: {e}"))?
            .get()
            .map_err(|e| format!("tx create get: {e}"))?;
        let tx_char = tx_create
            .Characteristic()
            .map_err(|e| format!("tx Characteristic(): {e}"))?;
        // Subscribe log so operators can correlate "notify failed" with
        // "no subscribers yet".
        let char_uuid_for_log = tx_uuid;
        let sub_handler =
            TypedEventHandler::<GattLocalCharacteristic, windows::core::IInspectable>::new(
                move |sender, _args| {
                    let count = match sender {
                        Some(c) => c.SubscribedClients().and_then(|v| v.Size()).unwrap_or(0),
                        None => 0,
                    };
                    tracing::info!(
                        target: "ble_trace",
                        step = "windows_notify.subscribers_changed",
                        char_uuid = %char_uuid_for_log,
                        count,
                        "Windows BLE: subscribers changed"
                    );
                    Ok(())
                },
            );
        tx_char
            .SubscribedClientsChanged(&sub_handler)
            .map_err(|e| format!("tx SubscribedClientsChanged subscribe: {e}"))?;

        // No static ID characteristic: it exposed a MAC-rotation-stable
        // identity read to any connecting scanner (a tracking vector) and was
        // never read by this stack — identity is learned from signed announces.

        // Advertise the service.
        let adv_params = GattServiceProviderAdvertisingParameters::new()
            .map_err(|e| format!("adv params: {e}"))?;
        adv_params
            .SetIsConnectable(true)
            .map_err(|e| format!("adv IsConnectable: {e}"))?;
        adv_params
            .SetIsDiscoverable(true)
            .map_err(|e| format!("adv IsDiscoverable: {e}"))?;
        provider
            .StartAdvertisingWithParameters(&adv_params)
            .map_err(|e| format!("StartAdvertising: {e}"))?;
        // StartAdvertising returns before the radio answers, and Windows reports
        // Aborted for a moment before Started: only one that lasts is a failure.
        // One still starting at the deadline is left to `watch_until_lost`.
        let deadline = Instant::now() + ADVERTISING_START;
        loop {
            let status = provider.AdvertisementStatus();
            if status.as_ref().is_ok_and(|status| is_advertising(*status)) {
                break;
            }
            if Instant::now() >= deadline {
                if status.is_ok_and(|status| status == AdvertisementStatus::Aborted) {
                    let _ = provider.StopAdvertising();
                    return Err("Windows aborted the Bluetooth advertisement"
                        .to_string()
                        .into());
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        Ok((provider, tx_char))
    }

    const ADVERTISING_START: Duration = Duration::from_secs(2);

    fn is_advertising(status: AdvertisementStatus) -> bool {
        matches!(
            status,
            AdvertisementStatus::Started | AdvertisementStatus::StartedWithoutAllAdvertisementData
        )
    }

    pub(super) struct StartError {
        permanent: bool,
        reason: String,
    }

    impl From<String> for StartError {
        fn from(reason: String) -> Self {
            Self {
                permanent: false,
                reason,
            }
        }
    }

    const PROBE_INTERVAL: Duration = Duration::from_secs(15);
    const BACKOFF_MIN: Duration = Duration::from_secs(5);
    const BACKOFF_MAX: Duration = Duration::from_secs(300);
    const ADDRESS_CACHE_CAP: usize = 64;

    /// WinRT device id → the address btleplug's central uses for the same
    /// device, so anti-echo matches across roles. Cleared at stop.
    fn address_cache() -> &'static Mutex<HashMap<String, String>> {
        static CACHE: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
        CACHE.get_or_init(|| Mutex::new(HashMap::new()))
    }

    /// The peer key for a device id: its Bluetooth address when it resolves,
    /// else the id itself. Blocks on WinRT the first time per device.
    fn peer_address(device_id: &windows::core::HSTRING) -> String {
        let id = device_id.to_string();
        if let Some(address) = address_cache().lock_unpoisoned().get(&id) {
            return address.clone();
        }
        let resolved = windows::Devices::Bluetooth::BluetoothLEDevice::FromIdAsync(device_id)
            .and_then(|op| op.get())
            .and_then(|device| {
                let address = device.BluetoothAddress();
                let _ = device.Close();
                address
            })
            .ok()
            .and_then(super::format_winrt_address);
        let address = resolved.unwrap_or_else(|| id.clone());
        let mut cache = address_cache().lock_unpoisoned();
        if cache.len() >= ADDRESS_CACHE_CAP {
            cache.clear();
        }
        cache.insert(id, address.clone());
        address
    }

    /// A write as Windows raised it: its place in line, the writer's device id,
    /// and the bytes.
    type RaisedWrite = (u64, windows::core::HSTRING, Vec<u8>);

    /// Hands the service's writes to the session's reassembler in order, until
    /// the service or the session ends.
    fn deliver_writes(raised: std::sync::mpsc::Receiver<RaisedWrite>, generation: u64) {
        use std::sync::mpsc::RecvTimeoutError;
        let mut order = super::WriteOrder::default();
        while generation_is_current(generation) {
            match raised.recv_timeout(super::WRITE_HOLD) {
                // A keepalive may fall between two frames of a packet.
                Ok((_, _, data)) if data.is_empty() || data == [0x00] => {}
                Ok((ticket, device, data)) => {
                    order.hold(ticket, peer_address(&device), data, Instant::now());
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            while let Some((peer, data)) = order.next(Instant::now()) {
                if let Some(tx) = inbound_sender()
                    && let Err(e) = tx.try_send((peer, false, data))
                {
                    tracing::warn!(
                        target: "ble_trace",
                        step = "windows_rx.channel_full",
                        err = %e,
                        "Windows BLE RX: inbound channel full, dropping frame"
                    );
                }
            }
        }
    }

    /// Start the GATT server supervisor for this session. It restarts the
    /// provider after the radio or advertisement goes away, and gives up for
    /// good on errors that can't change (Windows refusing the app).
    pub async fn start_advertising(generation: u64) -> Result<(), String> {
        track_child_task(generation, tokio::spawn(supervise(generation)));
        Ok(())
    }

    async fn supervise(generation: u64) {
        let mut backoff = BACKOFF_MIN;
        let mut reported: Option<String> = None;
        while generation_is_current(generation) {
            let started = tokio::task::spawn_blocking(move || {
                build_and_start_service(
                    super::RATSPEAK_SERVICE_UUID,
                    super::RATSPEAK_RX_UUID,
                    super::RATSPEAK_TX_UUID,
                    generation,
                )
            })
            .await
            .unwrap_or_else(|e| Err(StartError::from(format!("GATT start join: {e}"))));
            match started {
                Ok((provider, tx_char)) => {
                    let mut tx_chars = std::collections::HashMap::new();
                    tx_chars.insert(super::RATSPEAK_TX_UUID, tx_char);
                    {
                        let mut slot = inner_slot().lock_unpoisoned();
                        if !generation_is_current(generation) {
                            let _ = provider.StopAdvertising();
                            return;
                        }
                        *slot = Some(Inner { provider, tx_chars });
                    }
                    tracing::info!(
                        target: "ble_trace",
                        step = "windows_peripheral.start",
                        "Windows BLE Peripheral: GattServiceProvider registered + advertising"
                    );
                    report_role(Role::Peripheral, Some(RoleRadio::Ready));
                    backoff = BACKOFF_MIN;
                    reported = None;
                    watch_until_lost(generation).await;
                    stop_advertising().await.ok();
                    report_role(Role::Peripheral, Some(RoleRadio::Unavailable));
                }
                Err(StartError { permanent, reason }) => {
                    if reported.as_deref() != Some(reason.as_str()) {
                        tracing::warn!("Windows BLE peripheral unavailable: {reason}");
                        dispatch_event(BlePeerEvent::PeripheralUnavailable {
                            reason: format!("Windows BLE peripheral unavailable: {reason}"),
                        });
                        reported = Some(reason);
                    }
                    report_role(Role::Peripheral, Some(RoleRadio::Unavailable));
                    if permanent {
                        return;
                    }
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(BACKOFF_MAX);
                }
            }
        }
    }

    /// Return when the advertisement stops or aborts (radio off, adapter
    /// gone) or the session ends.
    async fn watch_until_lost(generation: u64) {
        loop {
            tokio::time::sleep(PROBE_INTERVAL).await;
            if !generation_is_current(generation) {
                return;
            }
            let status = inner_slot()
                .lock_unpoisoned()
                .as_ref()
                .and_then(|inner| inner.provider.AdvertisementStatus().ok());
            if !status.is_some_and(is_advertising) {
                return;
            }
        }
    }

    pub async fn stop_advertising() -> Result<(), String> {
        let inner = inner_slot().lock_unpoisoned().take();
        address_cache().lock_unpoisoned().clear();
        let Some(inner) = inner else {
            return Ok(());
        };
        // WinRT GattServiceProvider calls block until the publisher state
        // actually transitions; drop it from spawn_blocking so a fast
        // disable→enable can't race the OS releasing the old publisher.
        if let Err(e) = tokio::task::spawn_blocking(move || {
            if let Err(e) = inner.provider.StopAdvertising() {
                tracing::warn!(
                    target: "ble_trace",
                    step = "windows_peripheral.stop.ratspeak_err",
                    err = %e,
                    "Windows BLE Peripheral: StopAdvertising failed"
                );
            }
            drop(inner);
        })
        .await
        {
            tracing::warn!(
                target: "ble_trace",
                step = "windows_peripheral.stop.join_err",
                err = %e,
                "Windows BLE Peripheral: StopAdvertising join failed"
            );
        }
        tracing::info!(
            target: "ble_trace",
            step = "windows_peripheral.stop",
            "Windows BLE Peripheral: GattServiceProvider stopped + released"
        );
        Ok(())
    }

    /// One subscribed central: its peer key and notification size.
    pub struct Subscriber {
        client: windows::Devices::Bluetooth::GenericAttributeProfile::GattSubscribedClient,
        pub address: String,
        pub frame_limit: usize,
    }

    /// The subscribers of a TX characteristic. Blocks on WinRT the first time
    /// a device's address is resolved; call it from a blocking thread.
    pub fn subscribers(char_uuid: uuid::Uuid) -> Vec<Subscriber> {
        let clients = {
            let guard = inner_slot().lock_unpoisoned();
            let Some(tx_char) = guard
                .as_ref()
                .and_then(|inner| inner.tx_chars.get(&char_uuid))
            else {
                return Vec::new();
            };
            match tx_char.SubscribedClients() {
                Ok(clients) => clients,
                Err(_) => return Vec::new(),
            }
        };
        (0..clients.Size().unwrap_or(0))
            .filter_map(|i| clients.GetAt(i).ok())
            .filter_map(|client| {
                let id = client.Session().ok()?.DeviceId().ok()?.Id().ok()?;
                let frame_limit = client
                    .MaxNotificationSize()
                    .map(|size| usize::from(size).clamp(20, usize::from(TARGET_MTU) - 3))
                    .unwrap_or(20);
                Some(Subscriber {
                    address: peer_address(&id),
                    client,
                    frame_limit,
                })
            })
            .collect()
    }

    /// Notify one subscriber. Returns false if it couldn't be queued.
    pub fn notify_subscriber(char_uuid: uuid::Uuid, subscriber: &Subscriber, data: &[u8]) -> bool {
        let guard = inner_slot().lock_unpoisoned();
        let Some(tx_char) = guard
            .as_ref()
            .and_then(|inner| inner.tx_chars.get(&char_uuid))
        else {
            return false;
        };
        let buffer = DataWriter::new().and_then(|writer| {
            writer.WriteBytes(data)?;
            writer.DetachBuffer()
        });
        match buffer
            .and_then(|buf| tx_char.NotifyValueForSubscribedClientAsync(&buf, &subscriber.client))
        {
            Ok(_op) => true,
            Err(e) => {
                tracing::warn!(
                    target: "ble_trace",
                    step = "windows_notify.notify_err",
                    peer = %subscriber.address,
                    err = %e,
                    "Windows BLE notify failed"
                );
                false
            }
        }
    }

    /// Best-effort count of currently-subscribed clients across both TX
    /// characteristics. Used by the fan-out to decide whether to fragment.
    #[allow(dead_code)]
    pub fn subscribed_client_count(char_uuid: uuid::Uuid) -> u32 {
        let Some(slot) = INNER.get() else {
            return 0;
        };
        let guard = match slot.lock() {
            Ok(g) => g,
            Err(_) => return 0,
        };
        let Some(inner) = guard.as_ref() else {
            return 0;
        };
        let Some(tx_char) = inner.tx_chars.get(&char_uuid) else {
            return 0;
        };
        tx_char
            .SubscribedClients()
            .and_then(|v| v.Size())
            .unwrap_or(0)
    }
}

// ---------------------------------------------------------------------------
// Spawn — dual-mode mesh interface
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Central role — peer connection via btleplug
// ---------------------------------------------------------------------------

/// GATT connection to a mesh peer (Central role) — btleplug-typed, used on
/// Linux + Windows. Apple platforms have a parallel native pipeline rooted
/// in [`crate::ble_central_apple_connect`] (because btleplug allocates its
/// own `CBCentralManager` and two managers in one process don't share
/// peripheral caches on macOS); Android drives the same primitives via JNI
/// in `RatspeakBlePeerClient.kt`.
#[cfg(all(
    feature = "ble",
    not(any(target_os = "android", target_os = "ios", target_os = "macos"))
))]
struct MeshPeerConnection {
    generation: u64,
    connection_id: u64,
    peripheral: btleplug::platform::Peripheral,
    rx_char: btleplug::api::Characteristic,
    tx_char: btleplug::api::Characteristic,
    write_mtu: usize,
    protocol: PeerProtocol,
    notifications:
        std::pin::Pin<Box<dyn futures::Stream<Item = btleplug::api::ValueNotification> + Send>>,
    /// Source key used by the anti-loop map. Matches the BLE address
    /// the Central sees so per-payload "do not echo back" filtering aligns
    /// with what the periph_rx consumer records on inbound reassembly.
    ble_address: String,
}

#[cfg(any(test, target_os = "linux", target_os = "windows"))]
struct CentralPeripheral<P> {
    connection_id: u64,
    peripheral: P,
    closing: bool,
}

#[cfg(any(test, target_os = "linux", target_os = "windows"))]
fn reserve_central_peripheral<P>(
    registry: &mut HashMap<String, CentralPeripheral<P>>,
    address: String,
    connection_id: u64,
    peripheral: P,
) -> Result<(), String> {
    match registry.entry(address) {
        std::collections::hash_map::Entry::Vacant(entry) => {
            entry.insert(CentralPeripheral {
                connection_id,
                peripheral,
                closing: false,
            });
            Ok(())
        }
        std::collections::hash_map::Entry::Occupied(_) => {
            Err("Previous BLE connection has not finished closing".into())
        }
    }
}

#[cfg(any(test, target_os = "linux", target_os = "windows"))]
fn claim_central_disconnect<P: Clone>(
    registry: &mut HashMap<String, CentralPeripheral<P>>,
    address: &str,
    connection_id: u64,
) -> Option<P> {
    let entry = registry.get_mut(address)?;
    if entry.connection_id != connection_id || entry.closing {
        return None;
    }
    entry.closing = true;
    Some(entry.peripheral.clone())
}

#[cfg(any(test, target_os = "linux", target_os = "windows"))]
fn finish_central_disconnect<P>(
    registry: &mut HashMap<String, CentralPeripheral<P>>,
    address: &str,
    connection_id: u64,
) {
    if registry
        .get(address)
        .is_some_and(|entry| entry.connection_id == connection_id)
    {
        registry.remove(address);
    }
}

/// Connected btleplug peripherals keyed by BLE address. `peer_read_loop`
/// disconnects on graceful exit, but interface teardown aborts that task
/// before its cleanup runs, so hold clones here to disconnect explicitly —
/// mirrors the Apple/Android `disconnect_all` paths.
#[cfg(all(
    feature = "ble",
    not(any(target_os = "android", target_os = "ios", target_os = "macos"))
))]
fn central_peripherals()
-> &'static std::sync::Mutex<HashMap<String, CentralPeripheral<btleplug::platform::Peripheral>>> {
    static REG: std::sync::OnceLock<
        std::sync::Mutex<HashMap<String, CentralPeripheral<btleplug::platform::Peripheral>>>,
    > = std::sync::OnceLock::new();
    REG.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

#[cfg(all(
    feature = "ble",
    not(any(target_os = "android", target_os = "ios", target_os = "macos"))
))]
async fn disconnect_central_peripherals() {
    use btleplug::api::Peripheral as _;
    let peripherals: Vec<btleplug::platform::Peripheral> = match central_peripherals().lock() {
        Ok(mut m) => m.drain().map(|(_, entry)| entry.peripheral).collect(),
        Err(_) => return,
    };
    for p in peripherals {
        let _ = crate::ble_connect::operation("Disconnect peer", p.disconnect()).await;
    }
}

#[cfg(any(test, target_os = "windows"))]
const E_ACCESSDENIED: i32 = 0x8007_0005_u32 as i32;

/// A WinRT GATT server failure that retrying can't fix: Windows refusing the
/// app, or Bluetooth that policy, hardware or consent rules out. Radio off,
/// busy or other errors are worth a retry.
#[cfg(any(test, target_os = "windows"))]
fn winrt_failure_is_permanent(bluetooth_error: Option<i32>, hresult: Option<i32>) -> bool {
    // BluetoothError: DisabledByPolicy 5, NotSupported 6, ConsentRequired 8,
    // TransportNotSupported 9.
    hresult == Some(E_ACCESSDENIED) || matches!(bluetooth_error, Some(5 | 6 | 8 | 9))
}

/// A WinRT `BluetoothError` in words, for the log and the interface's status.
#[cfg(any(test, target_os = "windows"))]
fn winrt_bluetooth_error(error: i32) -> String {
    match error {
        1 => "the Bluetooth radio is not available".into(),
        2 => "Bluetooth is in use by another app".into(),
        5 => "Bluetooth is turned off by this computer's policy".into(),
        6 | 9 => "this Bluetooth adapter does not support it".into(),
        7 => "Bluetooth is turned off".into(),
        8 => "Bluetooth needs permission in Windows Settings".into(),
        other => format!("Bluetooth error {other}"),
    }
}

/// Format a 48-bit WinRT Bluetooth address the way btleplug names devices.
#[cfg(all(feature = "ble", any(test, target_os = "windows")))]
fn format_winrt_address(address: u64) -> Option<String> {
    btleplug::api::BDAddr::try_from(address)
        .ok()
        .map(|address| address.to_string())
}

/// Linux can switch the radio on (owner rule in [`PowerRule`]); WinRT can't.
#[cfg(all(feature = "ble", any(target_os = "linux", target_os = "windows")))]
const CENTRAL_CAN_POWER_RADIO: bool = cfg!(target_os = "linux");

/// Find the adapter if needed, then see whether it is present and powered.
/// Linux reads power through BlueZ: btleplug's state call reports errors as
/// "off", and its scan would power the adapter on by itself.
#[cfg(all(feature = "ble", any(target_os = "linux", target_os = "windows")))]
async fn central_radio_probe(adapter: &mut Option<btleplug::platform::Adapter>) -> RadioProbe {
    if adapter.is_none() {
        *adapter = crate::ble_rnode::get_named_adapter(adapter_name().as_deref())
            .await
            .ok();
    }
    let Some(current) = adapter.as_ref() else {
        return RadioProbe::Missing;
    };
    #[cfg(target_os = "linux")]
    {
        let _ = current;
        linux_radio::probe().await
    }
    #[cfg(target_os = "windows")]
    {
        use btleplug::api::{Central as _, CentralState};
        match current.adapter_state().await {
            Ok(CentralState::PoweredOff) => RadioProbe::Off,
            Ok(_) => RadioProbe::On,
            Err(_) => RadioProbe::Missing,
        }
    }
}

#[cfg(all(feature = "ble", any(target_os = "linux", target_os = "windows")))]
async fn central_power_on() {
    #[cfg(target_os = "linux")]
    if let Err(e) = linux_radio::power_on().await {
        tracing::warn!(error = %e, "BLE mesh: could not switch the Bluetooth radio on");
    }
}

/// The configured adapter, else the one `bluer` and the central both pick
/// (`hci0`, else the lowest name).
#[cfg(target_os = "linux")]
async fn bluer_adapter(session: &bluer::Session) -> bluer::Result<bluer::Adapter> {
    match adapter_name() {
        Some(name) => session.adapter(&name),
        None => session.default_adapter().await,
    }
}

/// BlueZ reads through `bluer`, on the adapter both roles use.
#[cfg(all(feature = "ble", target_os = "linux"))]
mod linux_radio {
    use super::RadioProbe;

    async fn session() -> Result<bluer::Session, String> {
        static SESSION: tokio::sync::Mutex<Option<bluer::Session>> =
            tokio::sync::Mutex::const_new(None);
        let mut slot = SESSION.lock().await;
        if let Some(session) = slot.as_ref() {
            return Ok(session.clone());
        }
        let session = bluer::Session::new()
            .await
            .map_err(|e| format!("bluer session: {e}"))?;
        *slot = Some(session.clone());
        Ok(session)
    }

    pub(super) async fn probe() -> RadioProbe {
        let Ok(session) = session().await else {
            return RadioProbe::Missing;
        };
        let Ok(adapter) = super::bluer_adapter(&session).await else {
            return RadioProbe::Missing;
        };
        match adapter.is_powered().await {
            Ok(true) => RadioProbe::On,
            Ok(false) => RadioProbe::Off,
            Err(_) => RadioProbe::Missing,
        }
    }

    pub(super) async fn power_on() -> Result<(), String> {
        let session = session().await?;
        let adapter = super::bluer_adapter(&session)
            .await
            .map_err(|e| e.to_string())?;
        adapter.set_powered(true).await.map_err(|e| e.to_string())
    }
}

/// Why a desktop connect didn't produce a link. Only `Failed` is the peer's
/// fault and counts toward reconnect backoff.
#[cfg(any(test, target_os = "linux", target_os = "windows"))]
#[derive(Debug)]
enum ConnectError {
    /// Our previous link to this address is still closing.
    Busy,
    /// The session ended while connecting.
    Cancelled,
    Failed(String),
}

#[cfg(any(test, target_os = "linux", target_os = "windows"))]
impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Busy => f.write_str("previous connection still closing"),
            Self::Cancelled => f.write_str("connection cancelled"),
            Self::Failed(reason) => f.write_str(reason),
        }
    }
}

#[cfg(any(test, target_os = "linux", target_os = "windows"))]
impl ConnectError {
    fn counts_toward_backoff(&self) -> bool {
        matches!(self, Self::Failed(_))
    }
}

/// Bound a GATT write, so a wedged stack can't hang a connection's loop.
#[cfg(any(test, target_os = "linux", target_os = "windows"))]
async fn bounded_write<E: std::fmt::Display>(
    write: impl std::future::Future<Output = Result<(), E>>,
) -> Result<(), String> {
    match tokio::time::timeout(PEER_WRITE_TIMEOUT, write).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("write timed out".into()),
    }
}

/// Addresses whose desktop link is still held (open or closing); the scan
/// loop skips them without counting a failure.
#[cfg(all(
    feature = "ble",
    not(any(target_os = "android", target_os = "ios", target_os = "macos"))
))]
fn held_central_addresses() -> Vec<String> {
    central_peripherals()
        .lock_unpoisoned()
        .keys()
        .cloned()
        .collect()
}

/// Connect to a discovered mesh peer and subscribe to TX notifications.
///
/// No BLE-level identity exchange. Identity is learned later from the first
/// signed Reticulum announce over the link; sending unframed identity bytes
/// here corrupts the fragment reassembler on first contact.
///
/// Linux + Windows only — see [`MeshPeerConnection`] header for why Apple
/// uses a parallel native path.
#[cfg(all(
    feature = "ble",
    not(any(target_os = "android", target_os = "ios", target_os = "macos"))
))]
async fn connect_mesh_peer(
    adapter: &btleplug::platform::Adapter,
    peer: &BlePeer,
    generation: u64,
) -> Result<MeshPeerConnection, ConnectError> {
    use crate::ble_connect::{operation, while_current};
    use btleplug::api::{Central, Peripheral as _};
    let failed = |reason: String| {
        if generation_is_current(generation) {
            ConnectError::Failed(reason)
        } else {
            ConnectError::Cancelled
        }
    };

    let peripheral = while_current(
        async {
            let peripherals = operation("Peripheral list", adapter.peripherals()).await?;
            let cached = peripherals.into_iter().find(|p| {
                p.address()
                    .to_string()
                    .eq_ignore_ascii_case(&peer.ble_address)
            });
            #[cfg(target_os = "windows")]
            {
                crate::ble_connect::resolve_address(
                    cached,
                    &peer.ble_address,
                    |address| async move { adapter.add_peripheral(&address.into()).await },
                )
                .await
            }
            #[cfg(not(target_os = "windows"))]
            cached.ok_or_else(|| format!("Peer {} no longer visible", peer.ble_address))
        },
        || generation_is_current(generation),
    )
    .await
    .map_err(failed)?;

    static NEXT_CONNECTION_ID: AtomicU64 = AtomicU64::new(1);
    let connection_id = NEXT_CONNECTION_ID.fetch_add(1, Ordering::Relaxed);

    // Register BEFORE connecting: an abort during setup must still be covered
    // by interface teardown. Checking the generation under the registry lock
    // prevents a stopped generation from inserting after teardown drained it.
    {
        let mut reg = central_peripherals().lock_unpoisoned();
        if !generation_is_current(generation) {
            return Err(ConnectError::Cancelled);
        }
        reserve_central_peripheral(
            &mut reg,
            peer.ble_address.clone(),
            connection_id,
            peripheral.clone(),
        )
        .map_err(|_| ConnectError::Busy)?;
    }

    let result = while_current(
        async {
            let mut connected = false;
            let mut last_error = String::new();
            for attempt in 1..=3 {
                match operation("Connect peer", peripheral.connect()).await {
                    Ok(()) => {
                        connected = true;
                        break;
                    }
                    Err(error) => {
                        last_error = error;
                        // Clear partially created services/session before retry.
                        operation("Reset peer connection", peripheral.disconnect()).await?;
                        if attempt < 3 {
                            tokio::time::sleep(Duration::from_secs(2)).await;
                        }
                    }
                }
            }
            if !connected {
                return Err(format!("Connect failed after 3 attempts: {last_error}"));
            }
            operation("Service discovery", peripheral.discover_services()).await?;
            let (protocol, rx_char, tx_char) =
                mesh_gatt_characteristics(&peripheral.characteristics())
                    .ok_or("Peer has no supported writable/notify mesh service")?;

            // Install the receiver first so a peer's immediate first-contact
            // notification cannot fall into a subscribe-to-read-loop gap.
            let notifications =
                operation("Notification stream", peripheral.notifications()).await?;
            operation("Subscribe TX", peripheral.subscribe(&tx_char)).await?;
            Ok(MeshPeerConnection {
                generation,
                connection_id,
                write_mtu: crate::ble_connect::write_payload(peripheral.mtu()),
                peripheral: peripheral.clone(),
                rx_char,
                tx_char,
                protocol,
                notifications,
                ble_address: peer.ble_address.clone(),
            })
        },
        || generation_is_current(generation),
    )
    .await;

    if result.is_err() {
        // Retain the entry during disconnect so an abort here is also cleaned
        // up by teardown. A later generation owns its own entry and cleanup.
        disconnect_central_peripheral(&peer.ble_address, connection_id).await;
    }
    result.map_err(failed)
}

#[cfg(all(
    feature = "ble",
    not(any(target_os = "android", target_os = "ios", target_os = "macos"))
))]
async fn disconnect_central_peripheral(address: &str, connection_id: u64) -> bool {
    use btleplug::api::Peripheral as _;
    // Keep the address reserved while GATT disconnect is pending. Read-loop,
    // explicit-disconnect and failed-setup cleanup must not race each other or
    // let the scan loop reconnect a peripheral still being closed.
    let peripheral = central_peripherals()
        .lock()
        .ok()
        .and_then(|mut registry| claim_central_disconnect(&mut registry, address, connection_id));
    let Some(peripheral) = peripheral else {
        return false;
    };
    let _ = crate::ble_connect::operation("Disconnect peer", peripheral.disconnect()).await;
    if let Ok(mut registry) = central_peripherals().lock() {
        finish_central_disconnect(&mut registry, address, connection_id);
    }
    true
}

/// A remembered address has no trustworthy advertisement protocol hint.
/// Validate a complete service tuple, preserving the discovered preference
/// when a device offers both protocols. Identity still comes from an announce.
#[cfg(any(test, target_os = "linux", target_os = "windows"))]
fn mesh_gatt_characteristics(
    chars: &std::collections::BTreeSet<btleplug::api::Characteristic>,
) -> Option<(
    PeerProtocol,
    btleplug::api::Characteristic,
    btleplug::api::Characteristic,
)> {
    use btleplug::api::CharPropFlags;
    let receive = chars.iter().find(|c| {
        c.service_uuid == RATSPEAK_SERVICE_UUID
            && c.uuid == RATSPEAK_RX_UUID
            && c.properties.contains(CharPropFlags::WRITE_WITHOUT_RESPONSE)
    })?;
    let transmit = chars.iter().find(|c| {
        c.service_uuid == RATSPEAK_SERVICE_UUID
            && c.uuid == RATSPEAK_TX_UUID
            && c.properties.contains(CharPropFlags::NOTIFY)
    })?;
    Some((PeerProtocol::Ratspeak, receive.clone(), transmit.clone()))
}

/// Admit at most one unseen remembered target per scan cycle, after visible
/// peers. This bounds the offline-address cost and preserves scan priority.
#[cfg(any(target_os = "windows", test))]
fn remembered_peer_candidate(
    peers: &[BlePeer],
    connected: &HashMap<String, Arc<AtomicBool>>,
    held: &[String],
    recent: &RecentlyDisconnected,
) -> Option<BlePeer> {
    if connected.len() >= max_peers() {
        return None;
    }
    let mut entries: Vec<_> = recent
        .lock()
        .ok()?
        .iter()
        .filter(|(_, (when, _))| when.elapsed() < RECONNECT_PRUNE_AFTER)
        .map(|(address, (when, _))| (address.clone(), *when))
        .collect();
    // Release the map lock before consulting the shared backoff/churn policy.
    entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    for (address, _) in entries {
        if crate::ble_connect::known_address(&address).is_none()
            || peers
                .iter()
                .any(|p| p.ble_address.eq_ignore_ascii_case(&address))
            || connected.keys().any(|a| a.eq_ignore_ascii_case(&address))
            || held.iter().any(|a| a.eq_ignore_ascii_case(&address))
            || reconnect_in_backoff(recent, &address)
        {
            continue;
        }
        return Some(BlePeer {
            identity_hash: String::new(),
            ble_address: address,
            rssi: 0,
            // A preference only, resolved from actual GATT before Connected.
            protocol: PeerProtocol::Ratspeak,
            connected: false,
        });
    }
    None
}

/// Per-peer read loop: receive notifications, reassemble fragments, forward
/// to transport. Linux + Windows only — Apple's notify delegate pushes
/// directly into `apple_peripheral::INBOUND_TX` so the global per-peer
/// reassembler handles inbound without a per-connection task.
#[derive(Clone)]
struct PeerWriterLease {
    id: u64,
    sender: mpsc::Sender<Bytes>,
}

impl PeerWriterLease {
    fn new(sender: mpsc::Sender<Bytes>) -> Self {
        static NEXT_LEASE_ID: AtomicU64 = AtomicU64::new(1);
        Self {
            id: NEXT_LEASE_ID.fetch_add(1, Ordering::Relaxed),
            sender,
        }
    }
}

type PeerWriterMap = HashMap<String, PeerWriterLease>;
type PeerWriterRegistry = Arc<tokio::sync::RwLock<PeerWriterMap>>;

fn remove_peer_writer_if_current(writers: &mut PeerWriterMap, key: &str, lease_id: u64) -> bool {
    if writers.get(key).is_some_and(|writer| writer.id == lease_id) {
        writers.remove(key);
        true
    } else {
        false
    }
}

fn central_writer_key(address: &str) -> String {
    format!("central:{address}")
}

#[cfg(any(test, target_os = "android"))]
const PERIPHERAL_WRITER_PREFIX: &str = "peripheral:";

#[cfg(any(test, target_os = "android"))]
fn peripheral_writer_key(address: &str) -> String {
    format!("{PERIPHERAL_WRITER_PREFIX}{address}")
}

/// Subscribers that need a notify writer, and writers whose subscriber left.
#[cfg(any(test, target_os = "android"))]
fn reconcile_notify_writers<'a>(
    writer_keys: impl Iterator<Item = &'a String>,
    subscribed: &[String],
) -> (Vec<String>, Vec<String>) {
    let existing: std::collections::HashSet<&str> = writer_keys
        .filter_map(|key| key.strip_prefix(PERIPHERAL_WRITER_PREFIX))
        .collect();
    let add = subscribed
        .iter()
        .filter(|addr| !existing.contains(addr.as_str()))
        .cloned()
        .collect();
    let remove = existing
        .iter()
        .filter(|addr| !subscribed.iter().any(|s| s == *addr))
        .map(|addr| (*addr).to_owned())
        .collect();
    (add, remove)
}

/// What one Android notification did (`RatspeakMobilePolicy.NOTIFY_*`).
#[cfg(any(test, target_os = "android"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NotifyOutcome {
    Sent,
    /// Drop the rest of this packet; the subscriber stays.
    Backpressure,
    /// The subscriber left; its writer ends.
    Gone,
}

#[cfg(any(test, target_os = "android"))]
impl NotifyOutcome {
    fn from_code(code: i32) -> Self {
        match code {
            0 => Self::Sent,
            2 => Self::Gone,
            _ => Self::Backpressure,
        }
    }
}

/// Android adapter states: on is `STATE_ON` (12); off is `STATE_OFF` (10) or
/// `STATE_TURNING_OFF` (13). `STATE_TURNING_ON` (11) waits for 12.
#[cfg(any(test, target_os = "android"))]
fn adapter_state_on(state: i32) -> Option<bool> {
    match state {
        12 => Some(true),
        10 | 13 => Some(false),
        _ => None,
    }
}

/// Remove `address` only while it maps to this very flag.
#[cfg(any(test, target_os = "android"))]
fn remove_flag_if_same(
    map: &mut HashMap<String, Arc<AtomicBool>>,
    address: &str,
    flag: &Arc<AtomicBool>,
) -> bool {
    if map.get(address).is_some_and(|held| Arc::ptr_eq(held, flag)) {
        map.remove(address);
        true
    } else {
        false
    }
}

/// One subscriber's notify writer: its own queue and pace, so a slow or
/// distant central can't hold up the others.
#[cfg(target_os = "android")]
fn spawn_android_notify_writer(
    address: String,
    generation: u64,
    anti_loop: AntiLoopMap,
    writers: PeerWriterRegistry,
) -> PeerWriterLease {
    let (tx, mut rx) = mpsc::channel::<Bytes>(16);
    let lease = PeerWriterLease::new(tx);
    let lease_id = lease.id;
    track_child_task(
        generation,
        tokio::spawn(async move {
            while let Some(data) = rx.recv().await {
                if !generation_is_current(generation) {
                    break;
                }
                if !mobile_peripheral_fanout_allowed(anti_loop_should_send(
                    &anti_loop, &address, &data,
                )) {
                    continue;
                }
                let addr = address.clone();
                // One blocking thread per packet: the gate can hold each
                // fragment up to 250 ms.
                let outcome = tokio::task::spawn_blocking(move || {
                    let frags = fragment_packet(&data, android_peripheral::server_payload(&addr));
                    let total = frags.len();
                    for (idx, frag) in frags.iter().enumerate() {
                        match android_peripheral::notify_tx(&addr, RATSPEAK_TX_UUID, frag) {
                            NotifyOutcome::Sent => sleep_after_ble_fragment_blocking(idx, total),
                            other => return other,
                        }
                    }
                    NotifyOutcome::Sent
                })
                .await
                .unwrap_or(NotifyOutcome::Backpressure);
                match outcome {
                    NotifyOutcome::Sent => {}
                    NotifyOutcome::Backpressure => tracing::warn!(
                        peer = %address,
                        "Android BLE peripheral: notification backpressure, packet dropped"
                    ),
                    NotifyOutcome::Gone => break,
                }
            }
            let mut writers = writers.write().await;
            remove_peer_writer_if_current(&mut writers, &peripheral_writer_key(&address), lease_id);
        }),
    );
    lease
}

#[cfg(all(
    feature = "ble",
    not(any(target_os = "android", target_os = "ios", target_os = "macos"))
))]
struct PeerReadLoopCtx {
    interface_id: InterfaceId,
    transport_tx: InterfaceTransportSender,
    peer_online: Arc<AtomicBool>,
    rxb: Arc<AtomicU64>,
    peer_writers: PeerWriterRegistry,
    peer_writer_key: String,
    peer_writer_lease_id: u64,
    recently_disconnected: RecentlyDisconnected,
    anti_loop: AntiLoopMap,
    /// Signalled when the write loop marks the peer offline, so this loop
    /// releases the link at once instead of at its next keepalive tick.
    closed: Arc<tokio::sync::Notify>,
}

#[cfg(all(
    feature = "ble",
    not(any(target_os = "android", target_os = "ios", target_os = "macos"))
))]
async fn peer_read_loop(conn: MeshPeerConnection, ctx: PeerReadLoopCtx) {
    let PeerReadLoopCtx {
        interface_id,
        transport_tx,
        peer_online,
        rxb,
        peer_writers,
        peer_writer_key,
        peer_writer_lease_id,
        recently_disconnected,
        anti_loop,
        closed,
    } = ctx;
    let peer_address: String = conn.ble_address.clone();
    use btleplug::api::Peripheral as _;
    use futures::StreamExt;

    let mut notification_stream = conn.notifications;

    // Fragment reassembly buffer: maps total_count to per-sequence payload slots.
    let mut reassembly: FragmentReassembly = None;
    let mut missed_keepalives: u32 = 0;

    loop {
        // Global shutdown takes precedence over
        // the per-peer `peer_online` flag. Flipping `peer_online` here as well
        // lets the write-side and scan-side cleanup see the peer as dead on
        // their next tick, matching the keepalive-timeout cleanup path below.
        if !peer_online.load(Ordering::SeqCst) || !generation_is_current(conn.generation) {
            peer_online.store(false, Ordering::SeqCst);
            break;
        }

        let notification = tokio::select! {
            n = notification_stream.next() => n,
            _ = closed.notified() => continue,
            _ = tokio::time::sleep(KEEPALIVE_INTERVAL) => {
                // Send keepalive ping (1-byte 0x00)
                if let Err(e) = bounded_write(conn.peripheral.write(
                    &conn.rx_char, &[0x00],
                    btleplug::api::WriteType::WithoutResponse
                )).await {
                    missed_keepalives += 1;
                    tracing::warn!(
                        target: "ble_trace",
                        step = "keepalive.tx_fail",
                        peer = %conn.ble_address,
                        missed = missed_keepalives,
                        err = %e,
                        "keepalive write failed"
                    );
                    if missed_keepalives >= KEEPALIVE_MAX_MISSES {
                        tracing::warn!(
                            target: "ble_trace",
                            step = "keepalive.timeout",
                            peer = %conn.ble_address,
                            missed = missed_keepalives,
                            "BLE mesh peer keepalive timeout, disconnecting"
                        );
                        peer_online.store(false, Ordering::SeqCst);
                        break;
                    }
                } else {
                    if missed_keepalives > 0 {
                        tracing::info!(
                            target: "ble_trace",
                            step = "keepalive.recovered",
                            peer = %conn.ble_address,
                            "keepalive recovered after misses"
                        );
                    }
                    missed_keepalives = 0;
                }
                continue;
            }
        };

        match notification {
            Some(n)
                if n.uuid == conn.tx_char.uuid && n.service_uuid == conn.tx_char.service_uuid =>
            {
                let data = n.value;
                if data.is_empty() {
                    continue;
                }
                missed_keepalives = 0;

                // Keepalive ping (1 byte) — just acknowledge, no transport forward
                if data.len() == 1 && data[0] == 0x00 {
                    continue;
                }

                let complete_packet = consume_ble_frame(data, &mut reassembly);

                // Forward complete packet to transport
                if let Some(raw) = complete_packet {
                    rxb.fetch_add(raw.len() as u64, Ordering::Relaxed);
                    // Emit every directly-originated delivery announce. The
                    // embedding owner deduplicates within its current
                    // connection generation; repeated emission is what lets a
                    // reconnect re-verify the same stable BLE address.
                    if let Some(id_hex) = verified_direct_lxmf_announce_destination_hex(&raw) {
                        dispatch_event(BlePeerEvent::IdentityResolved {
                            address: conn.ble_address.clone(),
                            identity_hash: id_hex,
                        });
                    }
                    // Register the source so the fan-out anti-loop filter
                    // doesn't echo this exact payload back to the peer it
                    // came from.
                    anti_loop_record(&anti_loop, conn.ble_address.clone(), &raw);
                    let msg = TransportMessage::Inbound(rns_transport::messages::InboundPacket {
                        raw: Bytes::from(raw),
                        interface_id,
                        rssi: None,
                        snr: None,
                        q: None,
                    });
                    if transport_tx.send(msg).await.is_err() {
                        peer_online.store(false, Ordering::SeqCst);
                        break;
                    }
                }

                expire_partial(&mut reassembly);
            }
            Some(_) => {} // Notification from other characteristic — ignore
            None => {
                tracing::info!("BLE mesh peer notification stream ended");
                peer_online.store(false, Ordering::SeqCst);
                break;
            }
        }
    }

    // Cleanup: disconnect and remove writer
    let owned = disconnect_central_peripheral(&peer_address, conn.connection_id).await;
    let mut writers = peer_writers.write().await;
    remove_peer_writer_if_current(&mut writers, &peer_writer_key, peer_writer_lease_id);
    tracing::info!(address = %peer_address, "BLE mesh peer disconnected and cleaned up");

    // Mark this peer as a wanted-reconnect target keyed by BLE address.
    // The scan loop checks this map and uses SCAN_ACTIVE_INTERVAL until
    // either we reconnect or the entry expires. Identity-keyed
    // tracking is gone because the BLE link no longer exchanges identity.
    if !owned || !generation_is_current(conn.generation) {
        return;
    }
    record_disconnect(&recently_disconnected, &peer_address);
    dispatch_event(BlePeerEvent::Disconnected {
        address: peer_address,
        reason: "central disconnect".into(),
    });
}

/// What the Apple scan loop shares with each installed link.
#[cfg(all(feature = "ble", any(target_os = "ios", target_os = "macos")))]
struct AppleCentral {
    writers: PeerWriterRegistry,
    anti_loop: AntiLoopMap,
    generation: u64,
}

/// Give a connected Apple link its writer, count it, and announce it. Used
/// for new connects and for links iOS restored.
#[cfg(all(feature = "ble", any(target_os = "ios", target_os = "macos")))]
async fn install_apple_central_peer(
    cp: Arc<crate::ble_central_apple_connect::ConnectedPeer>,
    central: &AppleCentral,
    connected_addrs: &mut HashMap<String, Arc<AtomicBool>>,
    recently_disc: &RecentlyDisconnected,
) {
    let generation = central.generation;
    let address = cp.address.clone();
    record_reconnect_success(recently_disc, &address);
    let online = cp.online.clone();

    let (peer_write_tx, mut peer_write_rx) = mpsc::channel::<Bytes>(64);
    let peer_writer_key = central_writer_key(&address);
    let peer_writer = PeerWriterLease::new(peer_write_tx);
    let peer_writer_lease_id = peer_writer.id;
    central
        .writers
        .write()
        .await
        .insert(peer_writer_key.clone(), peer_writer);
    connected_addrs.insert(address.clone(), online.clone());

    // Inbound is handled by the global INBOUND_TX reassembler: the connect
    // module's notify delegate already pushes there.
    let online_w = online.clone();
    let addr_w = address.clone();
    let anti_loop_w = central.anti_loop.clone();
    let writers_cleanup = central.writers.clone();
    let writer_key_cleanup = peer_writer_key.clone();
    let protocol = cp.protocol;
    let native_peer = cp;
    track_child_task(
        generation,
        tokio::spawn(async move {
            const SHUTDOWN_POLL: Duration = Duration::from_secs(1);
            let mut tx_count: u64 = 0;
            loop {
                let data = tokio::select! {
                    v = peer_write_rx.recv() => match v {
                        Some(d) => d,
                        None => break,
                    },
                    _ = tokio::time::sleep(SHUTDOWN_POLL) => {
                        if !online_w.load(Ordering::SeqCst) || !generation_is_current(generation) {
                            online_w.store(false, Ordering::SeqCst);
                            break;
                        }
                        continue;
                    }
                };
                if !online_w.load(Ordering::SeqCst) || !generation_is_current(generation) {
                    online_w.store(false, Ordering::SeqCst);
                    break;
                }
                if !anti_loop_should_send(&anti_loop_w, &addr_w, &data) {
                    continue;
                }
                match crate::ble_central_apple_connect::write_packet(&native_peer, &data) {
                    Ok(true) => {}
                    // Reject the complete packet; upper-layer recovery owns retry.
                    Ok(false) => continue,
                    Err(_) => {
                        online_w.store(false, Ordering::SeqCst);
                        break;
                    }
                }
                tx_count += 1;
                if tx_count.is_multiple_of(5) {
                    tracing::info!(
                        target: "ble_trace",
                        step = "peer.tx_progress",
                        peer = %addr_w,
                        tx_count = tx_count,
                        last_len = data.len(),
                        "Apple BLE mesh outbound frames (rolling count)"
                    );
                }
            }
            let mut writers = writers_cleanup.write().await;
            remove_peer_writer_if_current(&mut writers, &writer_key_cleanup, peer_writer_lease_id);
        }),
    );

    dispatch_event(BlePeerEvent::Connected {
        address: address.clone(),
        identity_hash: String::new(),
        protocol,
    });
    report_peers(connected_addrs.len());
    dispatch_event(BlePeerEvent::SubscribeReady { address });
}

/// Links iOS restored when it relaunched us: already connected, so they are
/// kept even past the connection cap, and get notifications re-enabled now
/// that the manager is powered on.
#[cfg(all(feature = "ble", any(target_os = "ios", target_os = "macos")))]
async fn install_restored_apple_peers(
    central: &AppleCentral,
    connected_addrs: &mut HashMap<String, Arc<AtomicBool>>,
    recently_disc: &RecentlyDisconnected,
) {
    for cp in crate::ble_central_apple_connect::take_restored_adopted() {
        if connected_addrs.contains_key(&cp.address) || !generation_is_current(central.generation) {
            continue;
        }
        crate::ble_central_apple_connect::ensure_notifying(&cp);
        install_apple_central_peer(cp, central, connected_addrs, recently_disc).await;
    }
}

/// Per-peer write loop: fragment and write outbound data to peer's RX
/// characteristic via btleplug. Linux + Windows only — Apple's outbound
/// path lives inline in the spawn body and calls
/// `ble_central_apple_connect::write_peer` per fragment.
#[cfg(all(
    feature = "ble",
    not(any(target_os = "android", target_os = "ios", target_os = "macos"))
))]
#[allow(clippy::too_many_arguments)]
async fn peer_write_loop(
    peripheral: btleplug::platform::Peripheral,
    rx_char: btleplug::api::Characteristic,
    write_mtu: usize,
    mut rx: mpsc::Receiver<Bytes>,
    peer_online: Arc<AtomicBool>,
    peer_address: String,
    anti_loop: AntiLoopMap,
    generation: u64,
    closed: Arc<tokio::sync::Notify>,
) {
    // Coarse announce-relay counter: every 5 successful writes we log enough
    // detail to diagnose drop patterns without enabling verbose logging.
    let mut tx_count: u64 = 0;
    // Bounded sleep inside the recv select so the loop wakes even when no
    // outbound data is flowing; without it, global shutdown would leave
    // this task alive until the next packet or the peer's read-loop
    // dropped the write_tx sender. 1s is short enough for teardown to feel
    // immediate and long enough to add no measurable battery cost.
    const SHUTDOWN_POLL: Duration = Duration::from_secs(1);
    loop {
        let data = tokio::select! {
            v = rx.recv() => match v {
                Some(d) => d,
                None => break,
            },
            _ = tokio::time::sleep(SHUTDOWN_POLL) => {
                if !peer_online.load(Ordering::SeqCst) || !generation_is_current(generation) {
                    peer_online.store(false, Ordering::SeqCst);
                    break;
                }
                continue;
            }
        };
        if !peer_online.load(Ordering::SeqCst) || !generation_is_current(generation) {
            peer_online.store(false, Ordering::SeqCst);
            break;
        }

        // Don't echo a packet back to the peer it just came from.
        if !anti_loop_should_send(&anti_loop, &peer_address, &data) {
            continue;
        }

        let fragments = fragment_packet(&data, write_mtu);
        for (idx, frag) in fragments.iter().enumerate() {
            // Bound the write: a wedged BlueZ/WinRT stack can otherwise leave
            // this task (and every packet queued behind it) hung indefinitely.
            let write = crate::ble_rnode::ble_write(&peripheral, &rx_char, frag, write_mtu);
            let result: Result<(), String> =
                match tokio::time::timeout(PEER_WRITE_TIMEOUT, write).await {
                    Ok(r) => r.map_err(|e| e.to_string()),
                    Err(_) => Err("write timed out".to_string()),
                };
            if let Err(e) = result {
                tracing::warn!(
                    target: "ble_trace",
                    step = "peer.write_fail",
                    peer = %peer_address,
                    tx_count = tx_count,
                    frag_len = frag.len(),
                    err = %e,
                    "BLE mesh peer write failed"
                );
                peer_online.store(false, Ordering::SeqCst);
                closed.notify_one();
                return;
            }
            pace_after_ble_fragment(idx, fragments.len()).await;
        }
        tx_count += 1;
        if tx_count.is_multiple_of(5) {
            tracing::info!(
                target: "ble_trace",
                step = "peer.tx_progress",
                peer = %peer_address,
                tx_count = tx_count,
                last_len = data.len(),
                "BLE mesh outbound frames (rolling count)"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Spawn
// ---------------------------------------------------------------------------

/// Spawn a BLE peer interface with central scanning and GATT client support.
/// Peripheral advertising and GATT server startup are also attempted; if that
/// role is unavailable, the central role continues. The interface speaks the
/// Ratspeak service and the fragment format described in this module. Verified direct LXMF delivery announces supply peer identity
/// observations; advertisements alone do not establish identity.
pub async fn spawn_ble_peer_interface(
    config: BlePeerConfig,
    id: InterfaceId,
    transport_tx: mpsc::Sender<TransportMessage>,
    is_foreground: Arc<AtomicBool>,
    foreground_wake: Arc<tokio::sync::Notify>,
    seed_addresses: Vec<String>,
    event_tx: Option<mpsc::Sender<BlePeerEvent>>,
) -> Result<InterfaceHandle, InterfaceError> {
    let transport_tx = InterfaceTransportSender::new(id, transport_tx);
    let owner = transport_tx.owner();
    let name = config.name.clone();

    // Waits for an in-flight stop. Nothing below awaits until the session is
    // fully claimed, so a dropped spawn can't leave it half-made.
    let _lifecycle = lifecycle_lock().lock().await;
    let (generation, online) = begin_ble_peer_session()?;
    *session_settings()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = SessionSettings {
        advertise: config.advertise,
        connect: config.connect,
        max_peers: config.max_peers.max(1),
        min_rssi: config.min_rssi,
        adapter: config.adapter.clone(),
    };
    // After the claim, so a refused spawn can't replace the live dispatcher;
    // before the first status, so start-up events reach it. `None` keeps
    // whatever dispatcher is installed.
    if let Some(tx) = event_tx {
        install_event_dispatcher(tx);
    }
    reset_health();
    reset_session_inbound_channel();

    // Peripheral start-up (GATT server + advertising) can block on the
    // platform, so it runs beside the session; stop joins it.
    if config.advertise {
        #[allow(deprecated)]
        let identity_hash = config.identity_hash.clone();
        let peripheral_name = name.clone();
        *peripheral_start_slot().lock_unpoisoned() = Some(tokio::spawn(async move {
            if let Err(e) = start_peripheral_session(&identity_hash, generation).await {
                tracing::warn!(name = %peripheral_name, error = %e, "BLE Peripheral start failed, running Central-only");
            }
        }));
        track_child_task(generation, tokio::spawn(subscriber_census(generation)));
    }

    // Anti-loop / source filter: records which peer just delivered each
    // payload so the fan-out skips echoing it back. Shared across the
    // peripheral inbound consumer, the Central read loops, and the fan-out
    // task on every platform.
    let anti_loop = new_anti_loop_map();

    // TX/RX byte counters. Declared up here so the peripheral inbound
    // reassembly task spawned next can clone shared_rxb into its closure.
    let shared_txb = Arc::new(AtomicU64::new(0));
    let shared_rxb = Arc::new(AtomicU64::new(0));

    // Spawn peripheral inbound consumer: receives data written by peers
    // connecting to our GATT server (Peripheral role), reassembles fragments,
    // and forwards complete packets to the transport actor.
    {
        let transport_periph = transport_tx.clone();
        let anti_loop_p = anti_loop.clone();
        // Apple (iOS+macOS) and Android peripheral modules expose a per-process
        // inbound channel populated by their delegate / GATT-server callback.
        // All platform peripheral modules surface a `(peer_id, data)`
        // receiver via `take_inbound_rx`. The per-peer reassembler below
        // drains it and feeds the transport.
        let periph_rx = {
            #[cfg(any(target_os = "ios", target_os = "macos"))]
            {
                apple_peripheral::take_inbound_rx()
            }
            #[cfg(target_os = "android")]
            {
                android_peripheral::take_inbound_rx()
            }
            #[cfg(target_os = "linux")]
            {
                linux_peripheral::take_inbound_rx()
            }
            #[cfg(target_os = "windows")]
            {
                windows_peripheral::take_inbound_rx()
            }
            #[cfg(not(any(
                target_os = "ios",
                target_os = "macos",
                target_os = "android",
                target_os = "linux",
                target_os = "windows"
            )))]
            {
                // No peripheral support on this platform (e.g. BSDs).
                // Central-only mode continues to work; just no inbound
                // channel for peripheral writes to consume.
                None::<tokio::sync::mpsc::Receiver<(String, bool, Vec<u8>)>>
            }
        };
        if let Some(mut rx) = periph_rx {
            let rxb = shared_rxb.clone();
            track_child_task(
                generation,
                tokio::spawn(async move {
                    // Per-peer reassembly: outer key is the source peer identifier
                    // (BluetoothDevice MAC on Android; CBCentral.identifier UUID
                    // string on Apple). Two peers writing fragments concurrently
                    // can no longer corrupt each other's reassembly buffers.
                    let mut reassembly = PeerReassembly::default();
                    while let Some((peer, central, data)) = rx.recv().await {
                        if !generation_is_current(generation) {
                            break;
                        }
                        tracing::debug!(
                            target: "ble_trace",
                            step = "reassembly.frame",
                            peer = %peer,
                            len = data.len(),
                            first_byte = data.first().copied().unwrap_or(0),
                            "BLE Peer reassembly: frame received"
                        );
                        if data.is_empty() || (data.len() == 1 && data[0] == 0x00) {
                            continue; // Empty or keepalive
                        }
                        let complete = reassembly.consume(&peer, central, data);

                        if let Some(raw) = complete {
                            rxb.fetch_add(raw.len() as u64, Ordering::Relaxed);
                            let parse_result = rns_wire::packet::Packet::from_raw(&raw);
                            match &parse_result {
                                Ok(parsed) => tracing::debug!(
                                    target: "ble_trace",
                                    step = "reassembly.complete",
                                    peer = %peer,
                                    len = raw.len(),
                                    packet_type = ?parsed.header.flags.packet_type,
                                    "BLE Peer reassembly: complete packet"
                                ),
                                Err(e) => tracing::debug!(
                                    target: "ble_trace",
                                    step = "reassembly.complete",
                                    peer = %peer,
                                    len = raw.len(),
                                    parse_err = %e,
                                    "BLE Peer reassembly: complete packet (parse failed)"
                                ),
                            }
                            // Direct signed delivery announces are emitted on
                            // every observation. Address-level suppression here
                            // used to survive disconnect/reconnect and made a
                            // stable mobile address impossible to re-verify.
                            // The embedding owner now deduplicates only within
                            // its current live connection generation.
                            if let Some(id_hex) =
                                verified_direct_lxmf_announce_destination_hex(&raw)
                            {
                                dispatch_event(BlePeerEvent::IdentityResolved {
                                    address: peer.clone(),
                                    identity_hash: id_hex,
                                });
                            }
                            // Record this packet's source so the outbound
                            // fan-out can skip echoing it back to the same peer.
                            anti_loop_record(&anti_loop_p, peer.clone(), &raw);
                            let msg =
                                TransportMessage::Inbound(rns_transport::messages::InboundPacket {
                                    raw: Bytes::from(raw),
                                    interface_id: id,
                                    rssi: None,
                                    snr: None,
                                    q: None,
                                });
                            if transport_periph.send(msg).await.is_err() {
                                break;
                            }
                        }

                        reassembly.prune();
                    }
                }),
            );
        }
    }

    // Outbound channel (transport → interface → BLE peers)
    let (tx, mut app_rx) = mpsc::channel::<Bytes>(64);

    // Shared peer write channels keyed by role/address. Each connected
    // central-side peer gets a write channel; disconnect paths remove the key
    // explicitly so reconnect churn does not grow stale fan-out targets.
    let peer_writers: PeerWriterRegistry = Arc::new(tokio::sync::RwLock::new(HashMap::new()));

    // Write task: forward outbound packets to (a) every peer we connected to as
    // Central via the per-peer write channels, AND (b) every peer that
    // connected to us as Central — i.e. a subscriber on our peripheral TX
    // characteristic — via the platform notify_tx broadcast. Without (b),
    // the mesh is one-way for any pair where only one side initiated as
    // Central, which is exactly half of the symmetric-mesh promise.
    //
    // Per-peer value capacity is queried before fragmentation on Android
    // and Apple; Apple native queues own ordering and readiness-based pacing.
    let txb_w = shared_txb.clone();
    let writers_w = peer_writers.clone();
    let anti_loop_fan = anti_loop.clone();
    track_child_task(
        generation,
        tokio::spawn(async move {
            while let Some(payload) = app_rx.recv().await {
                if !generation_is_current(generation) {
                    break;
                }
                txb_w.fetch_add(payload.len() as u64, Ordering::Relaxed);

                // Android subscribers get writers of their own before this
                // packet goes out, so a new one's first packet (usually the
                // SubscribeReady announce) reaches it.
                #[cfg(target_os = "android")]
                {
                    let subscribed = tokio::task::spawn_blocking(|| {
                        android_peripheral::subscribed_addresses_for(RATSPEAK_TX_UUID)
                    })
                    .await
                    .unwrap_or_default();
                    let (add, remove) =
                        reconcile_notify_writers(writers_w.read().await.keys(), &subscribed);
                    if !add.is_empty() || !remove.is_empty() {
                        let mut writers = writers_w.write().await;
                        for addr in remove {
                            writers.remove(&peripheral_writer_key(&addr));
                        }
                        for addr in add {
                            let lease = spawn_android_notify_writer(
                                addr.clone(),
                                generation,
                                anti_loop_fan.clone(),
                                writers_w.clone(),
                            );
                            writers.insert(peripheral_writer_key(&addr), lease);
                        }
                    }
                }

                // (a) Per-peer writers: centrals we initiated to (and, on
                //     Android, our own subscribers). Each runs its own anti-loop
                //     check before writing.
                let writer_snapshot = {
                    let readers = writers_w.read().await;
                    readers
                        .iter()
                        .map(|(key, writer)| (key.clone(), writer.clone()))
                        .collect::<Vec<_>>()
                };
                let mut closed_writers = Vec::new();
                for (key, writer) in writer_snapshot {
                    // try_send, not send().await: a full per-peer channel means
                    // that peer's radio is backed up, and awaiting it would
                    // head-of-line-block the broadcast to every other peer.
                    // Drop for the slow peer (transport retransmits) and keep
                    // fanning out; only a closed channel retires the writer.
                    match writer.sender.try_send(payload.clone()) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            closed_writers.push((key, writer.id));
                        }
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            tracing::warn!(peer = %key, "BLE fan-out: peer write queue full, dropping");
                        }
                    }
                }
                if !closed_writers.is_empty() {
                    let mut writers = writers_w.write().await;
                    for (key, lease_id) in closed_writers {
                        remove_peer_writer_if_current(&mut writers, &key, lease_id);
                    }
                }

                // (b) Subscribers on our peripheral TX. Fragment here so each
                //     NOTIFY frame fits the smallest subscriber's ATT MTU (per
                //     central on Apple). Enumerate subscribed centrals and skip
                //     any whose address is recorded as the source of this exact
                //     payload (anti-loop).
                #[cfg(any(target_os = "ios", target_os = "macos"))]
                {
                    let subs = apple_peripheral::subscribed_centrals_for_char(RATSPEAK_TX_UUID);
                    tracing::info!(
                        subs = subs.len(),
                        payload_bytes = payload.len(),
                        "Apple BLE peripheral fan-out: writing outbound"
                    );
                    for addr in &subs {
                        // A central-side enqueue is not evidence that the
                        // current packet reached a live native GATT link.
                        // During dual-role overlap, deliver through both
                        // roles and let Reticulum's packet hashlist dedup.
                        if !mobile_peripheral_fanout_allowed(anti_loop_should_send(
                            &anti_loop_fan,
                            addr,
                            &payload,
                        )) {
                            tracing::info!(peer = %addr, "Apple BLE fan-out: anti-loop skip");
                            continue;
                        }
                        apple_peripheral::notify_packet(
                            addr,
                            RATSPEAK_TX_UUID,
                            &payload,
                            generation,
                        );
                    }
                }
                #[cfg(target_os = "linux")]
                {
                    // bluer's Notifier is keyed by characteristic only — it does
                    // not surface which central subscribed, so there is NO
                    // per-subscriber anti-loop or dual-role dedupe on this leg
                    // (unlike apple/android). A packet is broadcast to every
                    // subscriber, which means a peer we are ALSO connected to as
                    // Central receives it twice (once here, once on the central
                    // write leg). Transport's packet hashlist dedups the copy so
                    // this is wasted airtime, not misdelivery. Per-subscriber
                    // notify routing (needed to suppress the echo) rides with the
                    // deferred per-peer child-interface work.
                    let frags = fragment_packet(&payload, linux_peripheral::notify_payload_limit());
                    for (idx, frag) in frags.iter().enumerate() {
                        linux_peripheral::notify_tx(RATSPEAK_TX_UUID, frag).await;
                        pace_after_ble_fragment(idx, frags.len()).await;
                    }
                    let _ = &anti_loop_fan; // per-subscriber filtering not available here
                }
                #[cfg(target_os = "windows")]
                {
                    // Each client on its own: sized to it, and never echoing a
                    // packet back to the device it came from.
                    let subscribers = tokio::task::spawn_blocking(|| {
                        windows_peripheral::subscribers(RATSPEAK_TX_UUID)
                    })
                    .await
                    .unwrap_or_default();
                    for subscriber in &subscribers {
                        if !anti_loop_should_send(&anti_loop_fan, &subscriber.address, &payload) {
                            continue;
                        }
                        let frags = fragment_packet(&payload, subscriber.frame_limit);
                        for (idx, frag) in frags.iter().enumerate() {
                            if !windows_peripheral::notify_subscriber(
                                RATSPEAK_TX_UUID,
                                subscriber,
                                frag,
                            ) {
                                break;
                            }
                            pace_after_ble_fragment(idx, frags.len()).await;
                        }
                    }
                }
            }
        }),
    );

    // Shared "recently disconnected" registry. Lets the scan loop
    // prioritize reconnecting to peers we know about, and applies an
    // exponential-backoff window after repeated failures.
    //
    // Seeded from persisted recently-disconnected addresses so a fresh process
    // launch immediately prefers peers from the previous session, instead of
    // waiting to observe a disconnect first.
    let recently_disconnected = new_recently_disconnected();
    seed_recently_disconnected(&recently_disconnected, seed_addresses);

    // Main mesh management task — scan, discover, connect, manage peers.
    //
    // Three implementations:
    //   * Linux + Windows: btleplug (BlueZ / WinRT) — the cross-platform
    //     crate works fine on those platforms.
    //   * Apple (iOS + macOS): bypass btleplug entirely. Scan goes through
    //     `ble_central_apple` (custom CBCentralManager for AllowDuplicates)
    //     and connect through `ble_central_apple_connect` (objc2 native
    //     CBPeripheral lifecycle). This mirrors Android's all-native pipeline
    //     and exists because btleplug allocates its own CBCentralManager —
    //     two managers in one process don't share peripheral caches on macOS,
    //     so every connect attempt resolved to "Peer X no longer visible".
    //   * Android: native Kotlin RatspeakBlePeerClient via JNI (btleplug's
    //     Android backend is broken on 14+, same issue as RNode).
    #[cfg(all(
        feature = "ble",
        not(target_os = "android"),
        not(any(target_os = "ios", target_os = "macos"))
    ))]
    let read_task = {
        let rxb = shared_rxb.clone();
        let transport = transport_tx.clone();
        let recently_disc = recently_disconnected.clone();
        let mesh_name = name.clone();
        let writers = peer_writers.clone();
        let anti_loop = anti_loop.clone();
        let wake = foreground_wake.clone();

        tokio::spawn(async move {
            if !role_enabled(Role::Central) {
                // `connect = no`: the handle stays up for the GATT server.
                return std::future::pending().await;
            }
            // Connected peers keyed by BLE address. Identity-keyed dedupe
            // lives at the transport layer once signed announces arrive.
            let mut connected_addrs: HashMap<String, Arc<AtomicBool>> = HashMap::new();
            let mut scan_interval = SCAN_ACTIVE_INTERVAL;

            // The adapter is looked up again after it goes missing or a scan
            // fails, so a replugged dongle or restarted bluetoothd recovers.
            let mut adapter: Option<btleplug::platform::Adapter> = None;
            let mut power = PowerRule::new(CENTRAL_CAN_POWER_RADIO);
            let mut warned_missing = false;
            let mut scan_failing = false;

            loop {
                if !generation_is_current(generation) {
                    tracing::info!("BLE mesh Central scan loop: shutdown signal, exiting");
                    break;
                }

                let probe = central_radio_probe(&mut adapter).await;
                match power.on_probe(probe, CENTRAL_CAN_POWER_RADIO) {
                    RadioAction::Run => {
                        warned_missing = false;
                        report_role(Role::Central, Some(RoleRadio::Ready));
                    }
                    RadioAction::PowerOn => {
                        central_power_on().await;
                        continue;
                    }
                    RadioAction::Wait(radio) => {
                        if radio == RoleRadio::Unavailable {
                            adapter = None;
                            if !warned_missing {
                                tracing::warn!("BLE mesh: no adapter yet, Central role retrying");
                                warned_missing = true;
                            }
                        }
                        report_role(Role::Central, Some(radio));
                        tokio::time::sleep(ADAPTER_RETRY_INTERVAL).await;
                        continue;
                    }
                }
                let Some(scan_adapter) = adapter.clone() else {
                    continue;
                };

                // Clean up disconnected peers
                let previous_peer_count = connected_addrs.len();
                connected_addrs.retain(|addr, online| {
                    let alive = online.load(Ordering::SeqCst);
                    if !alive {
                        tracing::info!(
                            target: "ble_trace",
                            step = "peer.lost",
                            address = %addr,
                            "BLE mesh peer connection ended \u{2014} dropping from connected set"
                        );
                    }
                    alive
                });
                if connected_addrs.len() != previous_peer_count {
                    report_peers(connected_addrs.len());
                }

                // Drop "recently disconnected" entries that have aged out.
                prune_recently_disconnected(&recently_disc);
                // Drop anti-loop dedupe entries past their 30s TTL.
                anti_loop_prune(&anti_loop);

                // Scan for mesh peers. Pass the central loop's adapter so the
                // peripheral registry stays consistent between scan and connect
                // -- using a freshly-created adapter inside scan_mesh_peers
                // would split caches and produce "Peer X no longer visible" on
                // the connect attempt. Same root cause class as the macOS
                // bypass at the central scan loop above.
                match scan_mesh_peers_shared(&scan_adapter, 3).await {
                    Ok(mut peers) => {
                        scan_failing = false;
                        // Connect strongest-RSSI first so a crowded room fills
                        // the MAX_PEERS slots with the nearest peers instead of
                        // whatever scan order returned.
                        peers.sort_by_key(|p| std::cmp::Reverse(p.rssi));
                        let discovered_count = peers.len();
                        let held = held_central_addresses();
                        #[cfg(target_os = "windows")]
                        if let Some(peer) = remembered_peer_candidate(
                            &peers,
                            &connected_addrs,
                            &held,
                            &recently_disc,
                        ) {
                            peers.push(peer);
                        }
                        // Active scan only when there is something to act on: an
                        // unconnected, non-backoff candidate with a free slot, or
                        // a wanted-reconnect. A stable mesh keeps seeing its
                        // already-connected peers every scan, so gating on "new
                        // peers seen" alone pinned the radio at the active duty
                        // cycle forever.
                        let have_candidate = has_connect_candidate(
                            peers.iter().map(|p| p.ble_address.as_str()),
                            &connected_addrs,
                            &held,
                            &recently_disc,
                        );
                        let next_interval =
                            if have_candidate || has_wanted_reconnects(&recently_disc) {
                                SCAN_ACTIVE_INTERVAL
                            } else {
                                SCAN_IDLE_INTERVAL
                            };
                        if next_interval != scan_interval {
                            tracing::info!(
                                target: "ble_trace",
                                step = "scan.interval_changed",
                                prev_ms = scan_interval.as_millis() as u64,
                                next_ms = next_interval.as_millis() as u64,
                                scanned_peer_count = peers.len(),
                                wanted_reconnects = has_wanted_reconnects(&recently_disc),
                                connected_count = connected_addrs.len(),
                                "scan interval transition"
                            );
                        }
                        scan_interval = next_interval;

                        for (index, peer) in peers.iter().enumerate() {
                            if !generation_is_current(generation) {
                                break;
                            }
                            if index < discovered_count {
                                dispatch_event(BlePeerEvent::Discovered {
                                    address: peer.ble_address.clone(),
                                    rssi: peer.rssi,
                                    protocol: peer.protocol,
                                });
                            }
                            // Skip if already connected
                            if connected_addrs.contains_key(&peer.ble_address) {
                                dispatch_event(BlePeerEvent::RssiUpdate {
                                    address: peer.ble_address.clone(),
                                    rssi: peer.rssi,
                                });
                                continue;
                            }

                            if connected_addrs.len() >= max_peers() {
                                tracing::debug!("BLE mesh: max_peers reached, skipping");
                                break;
                            }
                            if rssi_floor().is_some_and(|floor| peer.rssi < floor) {
                                continue;
                            }

                            // Skip peers in reconnect backoff.
                            if reconnect_in_backoff(&recently_disc, &peer.ble_address) {
                                tracing::debug!(
                                    address = %peer.ble_address,
                                    "BLE mesh: peer in reconnect backoff, skipping"
                                );
                                continue;
                            }
                            // Our last link to it is still closing: not a failure.
                            if held
                                .iter()
                                .any(|a| a.eq_ignore_ascii_case(&peer.ble_address))
                            {
                                continue;
                            }

                            tracing::info!(
                                target: "ble_trace",
                                step = "peer.connect_candidate",
                                discovered = index < discovered_count,
                                name = %mesh_name,
                                address = %peer.ble_address,
                                rssi = peer.rssi,
                                protocol = ?peer.protocol,
                                connected_count = connected_addrs.len(),
                                "BLE mesh candidate, connecting..."
                            );

                            // Connect, subscribe, set up data flow.
                            // No BLE-level identity exchange — identity is
                            // learned later from the first signed Reticulum
                            // announce that flows over the link.
                            match connect_mesh_peer(&scan_adapter, peer, generation).await {
                                Ok(conn) if !generation_is_current(generation) => {
                                    // The session ended while connecting.
                                    disconnect_central_peripheral(
                                        &peer.ble_address,
                                        conn.connection_id,
                                    )
                                    .await;
                                    break;
                                }
                                Ok(conn) => {
                                    // Drop the wanted-reconnect entry now
                                    // that we've reconnected.
                                    record_reconnect_success(&recently_disc, &peer.ble_address);

                                    let peer_online = Arc::new(AtomicBool::new(true));

                                    // Per-peer write channel
                                    let (peer_write_tx, peer_write_rx) = mpsc::channel::<Bytes>(64);
                                    let peer_writer_key = central_writer_key(&peer.ble_address);
                                    let peer_writer = PeerWriterLease::new(peer_write_tx);
                                    let peer_writer_lease_id = peer_writer.id;
                                    writers
                                        .write()
                                        .await
                                        .insert(peer_writer_key.clone(), peer_writer);

                                    // Track this peer
                                    connected_addrs
                                        .insert(peer.ble_address.clone(), peer_online.clone());

                                    // Spawn per-peer write loop
                                    let p_write = conn.peripheral.clone();
                                    let rx_c = conn.rx_char.clone();
                                    let mtu = conn.write_mtu;
                                    let online_w = peer_online.clone();
                                    let addr_w = peer.ble_address.clone();
                                    let anti_loop_w = anti_loop.clone();
                                    let closed = Arc::new(tokio::sync::Notify::new());
                                    let closed_w = closed.clone();
                                    track_child_task(
                                        generation,
                                        tokio::spawn(async move {
                                            peer_write_loop(
                                                p_write,
                                                rx_c,
                                                mtu,
                                                peer_write_rx,
                                                online_w,
                                                addr_w,
                                                anti_loop_w,
                                                generation,
                                                closed_w,
                                            )
                                            .await;
                                        }),
                                    );

                                    // Spawn per-peer read loop
                                    let transport_r = transport.clone();
                                    let online_r = peer_online.clone();
                                    let rxb_r = rxb.clone();
                                    let writers_r = writers.clone();
                                    let recently_r = recently_disc.clone();
                                    let anti_loop_r = anti_loop.clone();
                                    let proto_evt = conn.protocol;
                                    let addr_evt = peer.ble_address.clone();
                                    track_child_task(
                                        generation,
                                        tokio::spawn(async move {
                                            peer_read_loop(
                                                conn,
                                                PeerReadLoopCtx {
                                                    interface_id: id,
                                                    transport_tx: transport_r,
                                                    peer_online: online_r,
                                                    rxb: rxb_r,
                                                    peer_writers: writers_r,
                                                    peer_writer_key,
                                                    peer_writer_lease_id,
                                                    recently_disconnected: recently_r,
                                                    anti_loop: anti_loop_r,
                                                    closed,
                                                },
                                            )
                                            .await;
                                        }),
                                    );
                                    dispatch_event(BlePeerEvent::Connected {
                                        address: addr_evt.clone(),
                                        identity_hash: String::new(),
                                        protocol: proto_evt,
                                    });
                                    report_peers(connected_addrs.len());
                                    // Kick-announce: now that we're subscribed
                                    // to the peer's TX, ask the embedding UI to
                                    // fire an immediate Reticulum announce so
                                    // identity exchange happens on first contact.
                                    dispatch_event(BlePeerEvent::SubscribeReady {
                                        address: addr_evt,
                                    });
                                }
                                Err(e) => {
                                    tracing::warn!(
                                        address = %peer.ble_address,
                                        error = %e,
                                        "BLE mesh peer connection failed"
                                    );
                                    if e.counts_toward_backoff() {
                                        record_reconnect_failure(&recently_disc, &peer.ble_address);
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        if scan_failing {
                            tracing::debug!(error = %e, "BLE mesh scan cycle failed");
                        } else {
                            tracing::warn!(error = %e, "BLE mesh scan cycle failed");
                            scan_failing = true;
                        }
                        // Look the adapter up again before the next scan.
                        adapter = None;
                    }
                }

                // Override scan interval when backgrounded for battery savings
                // (mobile only — desktop scans at the foreground interval always).
                #[cfg(feature = "mobile-throttle")]
                let was_foreground = is_foreground.load(Ordering::Relaxed);
                #[cfg(feature = "mobile-throttle")]
                let effective_interval = if was_foreground {
                    scan_interval
                } else {
                    SCAN_BACKGROUND_INTERVAL
                };
                #[cfg(not(feature = "mobile-throttle"))]
                let was_foreground = true;
                #[cfg(not(feature = "mobile-throttle"))]
                let effective_interval = scan_interval;
                scan_sleep(effective_interval, &is_foreground, was_foreground, &wake).await;
            }
        })
    };

    // Apple (iOS + macOS) central task — objc2-native scan + connect + per-peer
    // write loops. Inbound bytes flow through the existing INBOUND_TX channel
    // (apple_peripheral::try_push_inbound) which the per-peer reassembly task
    // above already drains; per-peer read loops are not needed because the
    // ble_central_apple_connect module's notify delegate pushes directly into
    // that channel. Disconnect propagation: ble_central_apple's didDisconnect
    // delegate calls on_did_disconnect, which flips the per-peer online flag
    // and dispatches BlePeerEvent::Disconnected.
    #[cfg(all(feature = "ble", any(target_os = "ios", target_os = "macos")))]
    let read_task = {
        let mesh_name = name.clone();
        let writers = peer_writers.clone();
        let recently_disc = recently_disconnected.clone();
        let anti_loop = anti_loop.clone();
        let wake = foreground_wake.clone();

        tokio::spawn(async move {
            if !role_enabled(Role::Central) {
                // `connect = no`: the handle stays up for the GATT server.
                return std::future::pending().await;
            }
            let mut connected_addrs: HashMap<String, Arc<AtomicBool>> = HashMap::new();
            let mut scan_interval = SCAN_ACTIVE_INTERVAL;
            let central = AppleCentral {
                writers,
                anti_loop: anti_loop.clone(),
                generation,
            };
            loop {
                if !generation_is_current(generation) {
                    tracing::info!("Apple BLE mesh Central scan loop: shutdown signal, exiting");
                    crate::ble_central_apple_connect::disconnect_all();
                    break;
                }

                // Drop peers whose disconnect delegate flipped their flag.
                // Consult the disconnect reason stashed by `on_did_disconnect`
                // (one-shot via `take_last_disconnect_reason`) to choose
                // between rotation-aware reconnect (zero-out backoff so the
                // peer comes back fast on next scan) and genuine-failure
                // accumulation (existing 3-strike path).
                let previous_peer_count = connected_addrs.len();
                connected_addrs.retain(|addr, online| {
                    let alive = online.load(Ordering::SeqCst);
                    if !alive {
                        let reason =
                            crate::ble_central_apple_connect::take_last_disconnect_reason(addr);
                        match reason {
                            Some(crate::ble_central_apple_connect::DisconnectReason::Rotation) => {
                                tracing::info!(
                                    target: "ble_trace",
                                    step = "apple_connect.rotation_drop",
                                    address = %addr,
                                    "Apple BLE mesh peer dropped via RPA rotation \u{2014} fast reconnect path"
                                );
                                record_rotation_disconnect(&recently_disc, addr);
                            }
                            _ => {
                                tracing::info!(
                                    target: "ble_trace",
                                    step = "peer.lost",
                                    address = %addr,
                                    reason = ?reason,
                                    "Apple BLE mesh peer connection ended \u{2014} dropping from connected set"
                                );
                                record_disconnect(&recently_disc, addr);
                            }
                        }
                    }
                    alive
                });
                if connected_addrs.len() != previous_peer_count {
                    report_peers(connected_addrs.len());
                }

                prune_recently_disconnected(&recently_disc);
                anti_loop_prune(&anti_loop);
                crate::ble_central_apple_connect::prune_discovered();
                install_restored_apple_peers(&central, &mut connected_addrs, &recently_disc).await;

                let scanned = scan_mesh_peers(3).await;
                // The first scan creates the central manager, which is when
                // iOS restores links: install them before connecting anew.
                install_restored_apple_peers(&central, &mut connected_addrs, &recently_disc).await;
                match scanned {
                    Ok(mut peers) => {
                        // Connect strongest-RSSI first so a crowded room fills
                        // the MAX_PEERS slots with the nearest peers.
                        peers.sort_by_key(|p| std::cmp::Reverse(p.rssi));
                        let peripheral_peer_addresses =
                            apple_peripheral::subscribed_central_addresses();
                        // Idle down when there is no actionable peer — a stable
                        // mesh keeps seeing its connected peers every scan.
                        let have_candidate = has_connect_candidate(
                            peers.iter().map(|p| p.ble_address.as_str()),
                            &connected_addrs,
                            &peripheral_peer_addresses,
                            &recently_disc,
                        );
                        let next_interval =
                            if have_candidate || has_wanted_reconnects(&recently_disc) {
                                SCAN_ACTIVE_INTERVAL
                            } else {
                                SCAN_IDLE_INTERVAL
                            };
                        if next_interval != scan_interval {
                            tracing::info!(
                                target: "ble_trace",
                                step = "scan.interval_changed",
                                prev_ms = scan_interval.as_millis() as u64,
                                next_ms = next_interval.as_millis() as u64,
                                scanned_peer_count = peers.len(),
                                wanted_reconnects = has_wanted_reconnects(&recently_disc),
                                connected_count = connected_addrs.len(),
                                "Apple scan interval transition"
                            );
                        }
                        scan_interval = next_interval;

                        for peer in &peers {
                            dispatch_event(BlePeerEvent::Discovered {
                                address: peer.ble_address.clone(),
                                rssi: peer.rssi,
                                protocol: peer.protocol,
                            });
                            if connected_addrs.contains_key(&peer.ble_address) {
                                dispatch_event(BlePeerEvent::RssiUpdate {
                                    address: peer.ble_address.clone(),
                                    rssi: peer.rssi,
                                });
                                continue;
                            }
                            if peripheral_peer_addresses
                                .iter()
                                .any(|addr| addr == &peer.ble_address)
                            {
                                dispatch_event(BlePeerEvent::RssiUpdate {
                                    address: peer.ble_address.clone(),
                                    rssi: peer.rssi,
                                });
                                record_reconnect_success(&recently_disc, &peer.ble_address);
                                tracing::debug!(
                                    target: "ble_trace",
                                    step = "peer.connect_suppressed",
                                    address = %peer.ble_address,
                                    "Apple BLE mesh: peer already subscribed to local peripheral, skipping central connect"
                                );
                                continue;
                            }
                            if connected_addrs.len() >= max_peers() {
                                tracing::debug!("Apple BLE mesh: max_peers reached, skipping");
                                break;
                            }
                            if reconnect_in_backoff(&recently_disc, &peer.ble_address) {
                                tracing::debug!(
                                    address = %peer.ble_address,
                                    "Apple BLE mesh: peer in reconnect backoff, skipping"
                                );
                                continue;
                            }

                            tracing::info!(
                                target: "ble_trace",
                                step = "peer.discovered",
                                name = %mesh_name,
                                address = %peer.ble_address,
                                rssi = peer.rssi,
                                protocol = ?peer.protocol,
                                connected_count = connected_addrs.len(),
                                "Apple BLE mesh peer discovered, connecting..."
                            );

                            match crate::ble_central_apple_connect::connect_peer(
                                peer.ble_address.clone(),
                                peer.protocol,
                            )
                            .await
                            {
                                Ok(cp) if !generation_is_current(generation) => {
                                    // The session ended while connecting.
                                    crate::ble_central_apple_connect::disconnect_peer(&cp.address);
                                    break;
                                }
                                Ok(cp) => {
                                    install_apple_central_peer(
                                        cp,
                                        &central,
                                        &mut connected_addrs,
                                        &recently_disc,
                                    )
                                    .await;
                                }
                                Err(e) => {
                                    tracing::warn!(
                                        address = %peer.ble_address,
                                        error = %e,
                                        "Apple BLE mesh peer connection failed"
                                    );
                                    // Distinguish ghost-identifier timeouts from
                                    // genuine peer failures. CoreBluetooth's
                                    // `connectPeripheral:` doesn't self-time-out
                                    // when the underlying advertised address has
                                    // moved (RPA rotation), so our 5s connect
                                    // timeout is the only way to detect a ghost.
                                    // Mark ghost identifiers with one-strike
                                    // backoff so they don't recur in the next 5
                                    // minutes; everything else accumulates the
                                    // 3-strike retry budget like before.
                                    let err_str = e.to_string();
                                    if err_str.contains("connect: timed out") {
                                        record_connect_timeout_ghost(
                                            &recently_disc,
                                            &peer.ble_address,
                                        );
                                        tracing::info!(
                                            target: "ble_trace",
                                            step = "apple_connect.ghost_backoff",
                                            address = %peer.ble_address,
                                            "Apple BLE mesh: ghost identifier flagged for full backoff"
                                        );
                                    } else {
                                        record_reconnect_failure(&recently_disc, &peer.ble_address);
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, "Apple BLE mesh scan cycle failed");
                    }
                }

                #[cfg(feature = "mobile-throttle")]
                let was_foreground = is_foreground.load(Ordering::Relaxed);
                #[cfg(feature = "mobile-throttle")]
                let effective_interval = if was_foreground {
                    scan_interval
                } else {
                    SCAN_BACKGROUND_INTERVAL
                };
                #[cfg(not(feature = "mobile-throttle"))]
                let was_foreground = true;
                #[cfg(not(feature = "mobile-throttle"))]
                let effective_interval = scan_interval;
                scan_sleep(effective_interval, &is_foreground, was_foreground, &wake).await;
            }
        })
    };

    // Android central task — JNI-driven scan + connect + per-peer write loops.
    // Inbound bytes are wired through the same INBOUND_TX channel the GATT
    // server uses (RatspeakBlePeerClient.nativePeerClientDataReceived calls
    // android_peripheral::on_gatt_data_received), so the existing per-peer
    // reassembly consumer above handles both Central- and Peripheral-side
    // traffic without any additional plumbing.
    #[cfg(target_os = "android")]
    let read_task = {
        let mesh_name = name.clone();
        let writers = peer_writers.clone();
        let foreground = is_foreground.clone();
        let recently_disc = recently_disconnected.clone();
        let anti_loop = anti_loop.clone();
        let wake = foreground_wake.clone();

        tokio::spawn(async move {
            if !role_enabled(Role::Central) {
                // `connect = no`: the handle stays up for the GATT server.
                return std::future::pending().await;
            }
            // Scan timeout per cycle — short enough to feel responsive when a
            // new peer powers on, long enough to catch low-duty-cycle adverts.
            const SCAN_TIMEOUT_MS: i64 = 3000;
            let mut connected_addrs: HashMap<String, Arc<AtomicBool>> = HashMap::new();

            loop {
                if !generation_is_current(generation) {
                    tracing::info!(
                        "BLE mesh (Android) Central scan loop: shutdown signal, exiting"
                    );
                    break;
                }

                prune_recently_disconnected(&recently_disc);
                // Drop anti-loop dedupe entries past their 30s TTL.
                anti_loop_prune(&anti_loop);

                // Drop peers whose JNI disconnect callback flipped their flag.
                // unregister cleans the static registry that backs that callback.
                let previous_peer_count = connected_addrs.len();
                let mut dropped_addrs: Vec<String> = Vec::new();
                connected_addrs.retain(|addr, online| {
                    let alive = online.load(Ordering::SeqCst);
                    if !alive {
                        tracing::info!(address = %addr, "BLE mesh (Android) peer connection ended");
                        // Mark this address as a wanted-reconnect target.
                        // Identity-keyed tracking is gone because the BLE link
                        // no longer exchanges identity.
                        record_disconnect(&recently_disc, addr);
                        android_peripheral::unregister_peer_online(addr, online);
                        dropped_addrs.push(addr.clone());
                    }
                    alive
                });
                if !dropped_addrs.is_empty() {
                    // peer_client_disconnect crosses into the JVM and can block;
                    // run it off the async runtime rather than stalling the loop.
                    let _ = tokio::task::spawn_blocking(move || {
                        for addr in dropped_addrs {
                            android_peripheral::peer_client_disconnect(&addr);
                        }
                    })
                    .await;
                }
                if connected_addrs.len() != previous_peer_count {
                    report_peers(connected_addrs.len());
                }

                // Native scan via BluetoothLeScanner with a service-UUID
                // filter (battery-efficient — radio firmware filters
                // adverts before waking the host).
                let mut scan_results = tokio::task::spawn_blocking(move || {
                    android_peripheral::peer_scan_mesh(SCAN_TIMEOUT_MS)
                })
                .await
                .unwrap_or_default();
                // Connect strongest-RSSI first so a crowded room fills the
                // MAX_PEERS slots with the nearest peers.
                scan_results.sort_by_key(|r| std::cmp::Reverse(r.1));

                let peripheral_peer_addresses = if scan_results.is_empty() {
                    Vec::new()
                } else {
                    tokio::task::spawn_blocking(
                        android_peripheral::connected_or_subscribed_addresses,
                    )
                    .await
                    .unwrap_or_default()
                };
                // Idle down when there is no actionable peer — a stable mesh
                // keeps seeing its connected peers every scan.
                let have_candidate = has_connect_candidate(
                    scan_results
                        .iter()
                        .filter(|(_, rssi, _)| rssi_floor().is_none_or(|floor| *rssi >= floor))
                        .map(|(addr, _, _)| addr.as_str()),
                    &connected_addrs,
                    &peripheral_peer_addresses,
                    &recently_disc,
                );
                let scan_interval = if have_candidate || has_wanted_reconnects(&recently_disc) {
                    SCAN_ACTIVE_INTERVAL
                } else {
                    SCAN_IDLE_INTERVAL
                };

                for (addr, rssi, protocol) in &scan_results {
                    dispatch_event(BlePeerEvent::Discovered {
                        address: addr.clone(),
                        rssi: *rssi,
                        protocol: *protocol,
                    });
                    if connected_addrs.contains_key(addr) {
                        dispatch_event(BlePeerEvent::RssiUpdate {
                            address: addr.clone(),
                            rssi: *rssi,
                        });
                        continue;
                    }
                    if peripheral_peer_addresses.iter().any(|peer| peer == addr) {
                        dispatch_event(BlePeerEvent::RssiUpdate {
                            address: addr.clone(),
                            rssi: *rssi,
                        });
                        record_reconnect_success(&recently_disc, addr);
                        tracing::debug!(
                            target: "ble_trace",
                            step = "peer.connect_suppressed",
                            address = %addr,
                            "BLE mesh (Android): peer already connected to local GATT server, skipping central connect"
                        );
                        continue;
                    }
                    if connected_addrs.len() >= max_peers() {
                        tracing::debug!("BLE mesh (Android): max_peers reached, skipping");
                        break;
                    }
                    if rssi_floor().is_some_and(|floor| *rssi < floor) {
                        continue;
                    }
                    if reconnect_in_backoff(&recently_disc, addr) {
                        tracing::debug!(
                            address = %addr,
                            "BLE mesh (Android): peer in reconnect backoff, skipping"
                        );
                        continue;
                    }

                    tracing::info!(
                        name = %mesh_name,
                        address = %addr,
                        rssi = *rssi,
                        protocol = ?protocol,
                        "BLE mesh (Android) peer discovered, connecting..."
                    );

                    // Registered first, so a link that drops the moment the
                    // connect returns still finds its flag.
                    let peer_online = Arc::new(AtomicBool::new(true));
                    android_peripheral::register_peer_online(addr.clone(), peer_online.clone());

                    // Blocking connect call — Kotlin uses CountDownLatches that
                    // would deadlock on the GATT callback thread.
                    let addr_clone = addr.clone();
                    let connect_result = tokio::task::spawn_blocking(move || {
                        android_peripheral::peer_client_connect(&addr_clone)
                    })
                    .await
                    .unwrap_or_else(|e| Err(format!("spawn_blocking: {e}")));
                    let connect_result = match connect_result {
                        // The stop path's disconnectAll owns this link: a newer
                        // session may already hold the address.
                        Ok(()) if !generation_is_current(generation) => break,
                        Ok(()) if !peer_online.load(Ordering::SeqCst) => {
                            Err("link ended as it connected".to_string())
                        }
                        other => other,
                    };

                    match connect_result {
                        Ok(()) => {
                            let (peer_write_tx, mut peer_write_rx) = mpsc::channel::<Bytes>(64);
                            let peer_writer_key = central_writer_key(addr);
                            let peer_writer = PeerWriterLease::new(peer_write_tx);
                            let peer_writer_lease_id = peer_writer.id;
                            writers
                                .write()
                                .await
                                .insert(peer_writer_key.clone(), peer_writer);
                            connected_addrs.insert(addr.clone(), peer_online.clone());

                            // Per-peer write loop: bytes from the fan-out task
                            // come through `peer_write_rx`, get fragmented,
                            // and each fragment is pushed to Kotlin via JNI.
                            let online_w = peer_online.clone();
                            let addr_w = addr.clone();
                            let anti_loop_w = anti_loop.clone();
                            let writers_cleanup = writers.clone();
                            let writer_key_cleanup = peer_writer_key.clone();
                            track_child_task(
                                generation,
                                tokio::spawn(async move {
                                    // Bounded recv wake so global shutdown
                                    // tears this task down within ~1s even when
                                    // there's no outbound traffic. Without it the
                                    // task would live until the scan loop's
                                    // cleanup-on-next-tick dropped the write_tx.
                                    const SHUTDOWN_POLL: Duration = Duration::from_secs(1);
                                    loop {
                                        let data = tokio::select! {
                                            v = peer_write_rx.recv() => match v {
                                                Some(d) => d,
                                                None => break,
                                            },
                                            _ = tokio::time::sleep(SHUTDOWN_POLL) => {
                                                if !online_w.load(Ordering::SeqCst)
                                                    || !generation_is_current(generation)
                                                {
                                                    online_w.store(false, Ordering::SeqCst);
                                                    break;
                                                }
                                                continue;
                                            }
                                        };
                                        if !online_w.load(Ordering::SeqCst)
                                            || !generation_is_current(generation)
                                        {
                                            online_w.store(false, Ordering::SeqCst);
                                            break;
                                        }
                                        // Don't echo a packet back to its source.
                                        if !anti_loop_should_send(&anti_loop_w, &addr_w, &data) {
                                            continue;
                                        }
                                        // Query the per-peer negotiated MTU each
                                        // iteration so we pick up post-connect MTU
                                        // exchange results.
                                        let addr_mtu = addr_w.clone();
                                        let mtu = tokio::task::spawn_blocking(move || {
                                            android_peripheral::peer_client_mtu(&addr_mtu)
                                        })
                                        .await
                                        .unwrap_or(20);
                                        let frags = fragment_packet(&data, mtu);
                                        let addr_w2 = addr_w.clone();
                                        let send_ok = tokio::task::spawn_blocking(move || {
                                            let total = frags.len();
                                            for (idx, frag) in frags.iter().enumerate() {
                                                if !android_peripheral::peer_client_write(
                                                    &addr_w2, frag,
                                                ) {
                                                    return false;
                                                }
                                                sleep_after_ble_fragment_blocking(idx, total);
                                            }
                                            true
                                        })
                                        .await
                                        .unwrap_or(false);
                                        if !send_ok {
                                            tracing::warn!(
                                                peer = %addr_w,
                                                "Android peer client write failed, marking offline"
                                            );
                                            online_w.store(false, Ordering::SeqCst);
                                            break;
                                        }
                                    }
                                    let mut writers = writers_cleanup.write().await;
                                    remove_peer_writer_if_current(
                                        &mut writers,
                                        &writer_key_cleanup,
                                        peer_writer_lease_id,
                                    );
                                }),
                            );

                            // Drop any wanted-reconnect entry for this peer.
                            record_reconnect_success(&recently_disc, addr);
                            tracing::info!(
                                address = %addr,
                                protocol = ?protocol,
                                "BLE mesh (Android) peer connected"
                            );
                            dispatch_event(BlePeerEvent::Connected {
                                address: addr.clone(),
                                identity_hash: String::new(),
                                protocol: *protocol,
                            });
                            report_peers(connected_addrs.len());
                            // Kick-announce — see iOS Central path.
                            dispatch_event(BlePeerEvent::SubscribeReady {
                                address: addr.clone(),
                            });
                        }
                        Err(e) => {
                            android_peripheral::unregister_peer_online(addr, &peer_online);
                            tracing::warn!(
                                address = %addr,
                                error = %e,
                                "BLE mesh (Android) peer connection failed"
                            );
                            record_reconnect_failure(&recently_disc, addr);
                        }
                    }
                }

                #[cfg(feature = "mobile-throttle")]
                let was_foreground = foreground.load(Ordering::Relaxed);
                #[cfg(feature = "mobile-throttle")]
                let effective_interval = if was_foreground {
                    scan_interval
                } else {
                    SCAN_BACKGROUND_INTERVAL
                };
                #[cfg(not(feature = "mobile-throttle"))]
                let was_foreground = true;
                #[cfg(not(feature = "mobile-throttle"))]
                let effective_interval = scan_interval;
                scan_sleep(effective_interval, &foreground, was_foreground, &wake).await;
            }
        })
    };

    #[cfg(all(not(feature = "ble"), not(target_os = "android")))]
    let read_task = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });

    let inspection = Some(ble_peer_inspection(&name));
    Ok(InterfaceHandle {
        id,
        owner,
        // Room for an IFAC tag on a full 500-byte packet, as serial and KISS.
        packet_capacity: InterfacePacketCapacity::new(500, 564, false),
        parent_id: None,
        name,
        mode: config.mode,
        direction: InterfaceDirection {
            inbound: true,
            outbound: true,
            forward: true,
            repeat: false,
        },
        bitrate: 250_000, // BLE 1M PHY effective throughput
        mtu: 500,
        online,
        txb: Some(shared_txb),
        rxb: Some(shared_rxb),
        inspection,
        tx,
        read_task,
    })
}

/// `peers` and the `BLEPeerInterface[name]` identity for interface stats.
fn ble_peer_inspection(name: &str) -> rns_transport::messages::InterfaceInspectionSource {
    rns_transport::messages::InterfaceInspectionSource::new(|| {
        rns_transport::messages::InterfaceInspectionSnapshot {
            peers: Some(PEER_TOTAL.load(Ordering::Relaxed)),
            ..Default::default()
        }
    })
    .with_identity(rns_transport::messages::InterfaceIdentity::bracketed(
        "BLEPeerInterface",
        name,
    ))
}

const SUBSCRIBER_CENSUS_INTERVAL: Duration = Duration::from_secs(5);

/// Counts the centrals subscribed to our GATT server for the peer total.
async fn subscriber_census(generation: u64) {
    while generation_is_current(generation) {
        report_subscribers(peripheral_subscriber_count().await);
        tokio::time::sleep(SUBSCRIBER_CENSUS_INTERVAL).await;
    }
}

async fn peripheral_subscriber_count() -> usize {
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    {
        apple_peripheral::subscribed_central_addresses().len()
    }
    #[cfg(target_os = "android")]
    {
        tokio::task::spawn_blocking(|| {
            android_peripheral::subscribed_addresses_for(RATSPEAK_TX_UUID).len()
        })
        .await
        .unwrap_or(0)
    }
    #[cfg(target_os = "linux")]
    {
        linux_peripheral::recent_writer_count()
    }
    #[cfg(target_os = "windows")]
    {
        tokio::task::spawn_blocking(|| windows_peripheral::subscribers(RATSPEAK_TX_UUID).len())
            .await
            .unwrap_or(0)
    }
    #[cfg(not(any(
        target_os = "ios",
        target_os = "macos",
        target_os = "android",
        target_os = "linux",
        target_os = "windows"
    )))]
    {
        0
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    /// `Instant::now() - age`, or return from the test when the monotonic clock is
    /// younger than `age`: Windows counts from boot, so fresh CI runners can't.
    macro_rules! ago_or_skip {
        ($age:expr) => {
            match std::time::Instant::now().checked_sub($age) {
                Some(instant) => instant,
                None => return,
            }
        };
    }

    #[test]
    fn a_new_subscriber_gets_a_writer_and_a_departed_one_loses_it() {
        let keys = [
            "central:AA".to_string(),
            super::peripheral_writer_key("BB"),
            super::peripheral_writer_key("CC"),
        ];
        let (add, remove) =
            super::reconcile_notify_writers(keys.iter(), &["CC".to_string(), "DD".to_string()]);
        assert_eq!(add, vec!["DD".to_string()]);
        assert_eq!(remove, vec!["BB".to_string()]);
        // A central-role writer for the same address is not a notify writer.
        let (add, remove) = super::reconcile_notify_writers(keys[..1].iter(), &["AA".to_string()]);
        assert_eq!(add, vec!["AA".to_string()]);
        assert!(remove.is_empty());
    }

    #[test]
    fn notify_outcome_codes_match_the_kotlin_policy() {
        assert_eq!(
            super::NotifyOutcome::from_code(0),
            super::NotifyOutcome::Sent
        );
        assert_eq!(
            super::NotifyOutcome::from_code(1),
            super::NotifyOutcome::Backpressure
        );
        assert_eq!(
            super::NotifyOutcome::from_code(2),
            super::NotifyOutcome::Gone
        );
        assert_eq!(
            super::NotifyOutcome::from_code(-1),
            super::NotifyOutcome::Backpressure
        );
    }

    #[test]
    fn an_attempt_removes_only_its_own_online_flag() {
        let mut map = HashMap::new();
        let first = Arc::new(AtomicBool::new(true));
        let second = Arc::new(AtomicBool::new(true));
        map.insert("AA".to_string(), second.clone());
        assert!(!super::remove_flag_if_same(&mut map, "AA", &first));
        assert!(map.contains_key("AA"));
        assert!(super::remove_flag_if_same(&mut map, "AA", &second));
        assert!(map.is_empty());
    }

    #[test]
    fn only_state_on_counts_as_bluetooth_on() {
        assert_eq!(super::adapter_state_on(12), Some(true));
        assert_eq!(super::adapter_state_on(10), Some(false));
        assert_eq!(super::adapter_state_on(13), Some(false));
        assert_eq!(super::adapter_state_on(11), None);
        assert_eq!(super::adapter_state_on(-1), None);
    }

    #[tokio::test]
    async fn a_full_notify_writer_does_not_block_the_others() {
        let (slow_tx, _slow_rx) = mpsc::channel::<Bytes>(1);
        let (fast_tx, mut fast_rx) = mpsc::channel::<Bytes>(4);
        slow_tx.try_send(Bytes::from_static(b"held")).unwrap();
        let writers = [
            super::PeerWriterLease::new(slow_tx),
            super::PeerWriterLease::new(fast_tx),
        ];
        for writer in &writers {
            let _ = writer.sender.try_send(Bytes::from_static(b"next"));
        }
        assert_eq!(fast_rx.recv().await.unwrap(), Bytes::from_static(b"next"));
    }

    #[test]
    fn remembered_candidates_obey_discovery_expiry_capacity_and_backoff() {
        let recent = new_recently_disconnected();
        let address = "AA:BB:CC:DD:11:01";
        seed_recently_disconnected(&recent, vec![address.to_owned(), "invalid-name".to_owned()]);
        let mut connected = HashMap::new();
        let candidate = remembered_peer_candidate(&[], &connected, &[], &recent).unwrap();
        assert_eq!(candidate.ble_address, address);
        assert!(candidate.identity_hash.is_empty());
        let mut visible = candidate.clone();
        visible.ble_address = address.to_lowercase();
        assert!(remembered_peer_candidate(&[visible], &connected, &[], &recent).is_none());
        // A link to it that is still closing holds the address.
        assert!(
            remembered_peer_candidate(&[], &connected, &[address.to_lowercase()], &recent)
                .is_none()
        );
        connected.insert(address.to_lowercase(), Arc::new(AtomicBool::new(true)));
        assert!(remembered_peer_candidate(&[], &connected, &[], &recent).is_none());
        connected.clear();
        for i in 0..MAX_PEERS {
            connected.insert(format!("busy-{i}"), Arc::new(AtomicBool::new(true)));
        }
        assert!(remembered_peer_candidate(&[], &connected, &[], &recent).is_none());
        connected.clear();
        for _ in 0..RECONNECT_BACKOFF_FAILURES {
            record_reconnect_failure(&recent, address);
        }
        assert!(remembered_peer_candidate(&[], &connected, &[], &recent).is_none());
        recent.lock().unwrap().insert(
            address.into(),
            (
                ago_or_skip!(RECONNECT_BACKOFF_DURATION),
                RECONNECT_BACKOFF_FAILURES,
            ),
        );
        assert!(remembered_peer_candidate(&[], &connected, &[], &recent).is_some());
        recent
            .lock()
            .unwrap()
            .insert(address.into(), (ago_or_skip!(RECONNECT_PRUNE_AFTER), 0));
        assert!(remembered_peer_candidate(&[], &connected, &[], &recent).is_none());
    }

    #[test]
    fn remembered_candidates_respect_churn_and_admit_only_one() {
        let recent = new_recently_disconnected();
        let churn = "AA:BB:CC:DD:12:01";
        let other = "AA:BB:CC:DD:12:02";
        seed_recently_disconnected(&recent, vec![churn.into(), other.into()]);
        for _ in 0..RECONNECT_BACKOFF_FAILURES {
            note_peer_connected(churn);
            record_disconnect(&recent, churn);
        }
        assert_eq!(
            remembered_peer_candidate(&[], &HashMap::new(), &[], &recent)
                .unwrap()
                .ble_address,
            other
        );
    }

    #[test]
    fn mesh_service_validation_requires_ratspeak_rx_and_tx() {
        use btleplug::api::{CharPropFlags, Characteristic};
        let make = |service, uuid, properties| Characteristic {
            uuid,
            service_uuid: service,
            properties,
            descriptors: Default::default(),
        };
        let rx = make(
            RATSPEAK_SERVICE_UUID,
            RATSPEAK_RX_UUID,
            CharPropFlags::WRITE_WITHOUT_RESPONSE,
        );
        let tx = make(
            RATSPEAK_SERVICE_UUID,
            RATSPEAK_TX_UUID,
            CharPropFlags::NOTIFY,
        );
        let chars = [rx.clone(), tx.clone()].into_iter().collect();
        assert_eq!(
            mesh_gatt_characteristics(&chars).unwrap().0,
            PeerProtocol::Ratspeak
        );
        assert!(mesh_gatt_characteristics(&[rx.clone()].into_iter().collect()).is_none());
        // Columba's service shape is not a mesh peer.
        let columba = uuid::Uuid::from_u128(0x37145b00_442d_4a94_917f_8f42c5da28e3);
        let foreign_rx = make(
            columba,
            RATSPEAK_RX_UUID,
            CharPropFlags::WRITE_WITHOUT_RESPONSE,
        );
        assert!(
            mesh_gatt_characteristics(&[foreign_rx, tx.clone()].into_iter().collect()).is_none()
        );
        let read_only = make(RATSPEAK_SERVICE_UUID, RATSPEAK_RX_UUID, CharPropFlags::READ);
        assert!(mesh_gatt_characteristics(&[read_only, tx].into_iter().collect()).is_none());
    }

    #[test]
    fn simultaneous_roles_keep_fragment_streams_separate() {
        let left = vec![0x55; 483];
        let right = vec![0x66; 483];
        let mut streams = PeerReassembly::default();
        let mut completed = Vec::new();
        for (a, b) in fragment_packet(&left, 182)
            .into_iter()
            .zip(fragment_packet(&right, 182))
        {
            for (role, frame) in [(false, a), (true, b)] {
                if let Some(packet) = streams.consume("same-address", role, frame) {
                    completed.push(packet);
                }
            }
        }
        assert_eq!(completed, [left, right]);
    }

    #[cfg(any(target_os = "ios", target_os = "macos"))]
    #[test]
    fn native_queue_backpressure_preserves_actual_fragment_reassembly() {
        let payload = vec![0x55; 483];
        let mut queue = crate::ble_tx_queue::PacketQueue::default();
        assert!(queue.enqueue(fragment_packet(&payload, 182)));
        let mut delivered = Vec::new();
        assert!(queue.drain_one(|f| {
            delivered.push(f.to_vec());
            true
        }));
        assert!(!queue.drain_one(|_| false));
        assert!(queue.enqueue(fragment_packet(&payload, 182)));
        while queue.drain_one(|f| {
            delivered.push(f.to_vec());
            true
        }) {}
        let mut reassembly: FragmentReassembly = None;
        let packets: Vec<_> = delivered
            .into_iter()
            .filter_map(|f| consume_ble_frame(f, &mut reassembly))
            .collect();
        assert_eq!(packets, [payload.clone(), payload]);
    }

    use super::*;

    fn signed_announce_raw(
        identity: &rns_identity::identity::Identity,
        app_name: &str,
        hops: u8,
    ) -> ([u8; 16], Vec<u8>) {
        let destination_hash = rns_identity::destination::Destination::hash_from_name_and_identity(
            app_name,
            Some(&identity.hash),
        );
        let announce =
            rns_identity::announce::AnnounceData::create(identity, app_name, None, None).unwrap();
        let mut raw = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Single,
                packet_type: rns_wire::flags::PacketType::Announce,
            },
            hops,
            transport_id: None,
            destination_hash,
            context: rns_wire::context::PacketContext::None,
        }
        .pack();
        raw.extend_from_slice(&announce.pack());
        (destination_hash, raw)
    }

    #[test]
    fn peer_identity_accepts_only_direct_lxmf_delivery_announces() {
        let identity = rns_identity::identity::Identity::new();
        let (delivery_destination, direct) = signed_announce_raw(&identity, "lxmf.delivery", 0);
        let expected_destination = hex::encode(delivery_destination);
        assert_eq!(
            verified_direct_lxmf_announce_destination_hex(&direct).as_deref(),
            Some(expected_destination.as_str())
        );

        let (_, relayed) = signed_announce_raw(&identity, "lxmf.delivery", 1);
        assert!(verified_direct_lxmf_announce_destination_hex(&relayed).is_none());

        let (_, wrong_aspect) = signed_announce_raw(&identity, "lxmf.propagation", 0);
        assert!(verified_direct_lxmf_announce_destination_hex(&wrong_aspect).is_none());

        let mut tampered = direct;
        *tampered.last_mut().unwrap() ^= 0x01;
        assert!(verified_direct_lxmf_announce_destination_hex(&tampered).is_none());
    }

    // ── Fragmentation ──

    #[test]
    fn test_fragmentation_lone() {
        let data = vec![0x04, 2, 3, 4, 5];
        let frags = fragment_packet(&data, 100);
        assert_eq!(frags.len(), 1);
        assert_eq!(frags[0], data);
    }

    #[test]
    fn test_fragmentation_envelopes_ambiguous_small_packets() {
        for first in [
            FragmentType::Start as u8,
            FragmentType::Continue as u8,
            FragmentType::End as u8,
        ] {
            let mut data = vec![first];
            data.extend(1u8..80u8);

            let frags = fragment_packet(&data, 100);
            assert_eq!(frags.len(), 2);
            assert_eq!(frags[0][0], FragmentType::Start as u8);
            assert_eq!(frags[1][0], FragmentType::End as u8);
            assert_eq!(reassemble_fragments(&frags).unwrap(), data);
        }
    }

    #[test]
    fn test_direct_link_request_header_is_not_sent_raw() {
        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Single,
                packet_type: rns_wire::flags::PacketType::LinkRequest,
            },
            hops: 0,
            transport_id: None,
            destination_hash: [0xAA; 16],
            context: rns_wire::context::PacketContext::None,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&[0x55; 64]);
        assert_eq!(raw[0], FragmentType::Continue as u8);

        let frags = fragment_packet(&raw, 500);
        assert_eq!(frags.len(), 2);
        assert_eq!(frags[0][0], FragmentType::Start as u8);
        assert_eq!(frags[1][0], FragmentType::End as u8);
        assert_eq!(reassemble_fragments(&frags).unwrap(), raw);
    }

    #[test]
    fn test_fragmentation_multi() {
        let data = vec![0u8; 200];
        let frags = fragment_packet(&data, 50);
        assert!(frags.len() > 1);
        for frag in &frags {
            assert!(frag.len() <= 50);
            assert!(frag.len() >= 5);
        }
        let reassembled = reassemble_fragments(&frags).unwrap();
        assert_eq!(reassembled, data);
    }

    #[test]
    fn test_fragment_types() {
        let data = vec![0u8; 200];
        let frags = fragment_packet(&data, 50);
        assert_eq!(frags[0][0], FragmentType::Start as u8);
        for frag in &frags[1..frags.len() - 1] {
            assert_eq!(frag[0], FragmentType::Continue as u8);
        }
        assert_eq!(frags.last().unwrap()[0], FragmentType::End as u8);
    }

    #[test]
    fn test_fragmentation_exact_mtu() {
        // A packet that exactly fills one frame goes unframed.
        let data = vec![0xAA; 50];
        let frags = fragment_packet(&data, 50);
        assert_eq!(frags.len(), 1);
        assert_eq!(frags[0], data);
    }

    #[test]
    fn test_fragmentation_one_byte_over() {
        let limit: usize = 50;
        let data = vec![0xBB; limit + 1];
        let frags = fragment_packet(&data, limit);
        assert!(frags.len() > 1);
        let reassembled = reassemble_fragments(&frags).unwrap();
        assert_eq!(reassembled, data);
    }

    #[test]
    fn no_frame_exceeds_its_limit() {
        for limit in 20..=514 {
            for len in (0..=600).step_by(7).chain([limit - 1, limit, limit + 1]) {
                let data = vec![0x04; len];
                for frame in fragment_packet(&data, limit) {
                    assert!(frame.len() <= limit, "limit {limit}, len {len}");
                }
            }
        }
    }

    fn frames_of(len: usize, limit: usize, fill: u8) -> (Vec<u8>, Vec<Vec<u8>>) {
        let data = vec![fill; len];
        let frames = fragment_packet(&data, limit);
        (data, frames)
    }

    #[test]
    fn a_new_start_survives_an_abandoned_packet() {
        let (_, first) = frames_of(300, 100, 0x01);
        let (second, frames) = frames_of(300, 100, 0x05);
        let mut stream: FragmentReassembly = None;
        // First packet loses its tail.
        assert_eq!(consume_ble_frame(first[0].clone(), &mut stream), None);
        assert_eq!(consume_ble_frame(first[1].clone(), &mut stream), None);
        let mut out = None;
        for frame in frames {
            out = consume_ble_frame(frame, &mut stream).or(out);
        }
        assert_eq!(out, Some(second));
        assert!(stream.is_none());
    }

    #[test]
    fn fragments_from_another_packet_never_splice() {
        // An open 4-fragment packet, then the tail of a 2-fragment one whose
        // START was lost: same seq, different total.
        let (_, four) = frames_of(380, 100, 0x01);
        let (_, two) = frames_of(150, 100, 0x05);
        assert_eq!(four.len(), 4);
        assert_eq!(two.len(), 2);
        let mut stream: FragmentReassembly = None;
        assert_eq!(consume_ble_frame(four[0].clone(), &mut stream), None);
        // Mismatched: dropped set, frame passes up whole (legacy raw path).
        assert_eq!(
            consume_ble_frame(two[1].clone(), &mut stream),
            Some(two[1].clone())
        );
        assert!(stream.is_none());
        // Out of order within the right total also abandons the packet.
        assert_eq!(consume_ble_frame(four[0].clone(), &mut stream), None);
        assert_eq!(
            consume_ble_frame(four[2].clone(), &mut stream),
            Some(four[2].clone())
        );
        assert!(stream.is_none());
    }

    /// Runs writes, given in arrival order as `(ticket, frame)`, through
    /// [`WriteOrder`] and reassembly.
    fn packets_from_writes(writes: &[(u64, Vec<u8>)], wait: Duration) -> Vec<Vec<u8>> {
        let mut order = WriteOrder::default();
        let mut streams = PeerReassembly::default();
        let (start, mut out) = (Instant::now(), Vec::new());
        let mut take = |order: &mut WriteOrder, now| {
            while let Some((peer, data)) = order.next(now) {
                out.extend(streams.consume(&peer, false, data));
            }
        };
        for (ticket, data) in writes {
            order.hold(*ticket, "a".to_string(), data.clone(), start);
            take(&mut order, start);
        }
        take(&mut order, start + wait);
        assert!(order.held.is_empty() || wait < WRITE_HOLD);
        out
    }

    #[test]
    fn overtaking_writes_are_put_back_in_order() {
        let (first, mut frames) = frames_of(380, 100, 0x01);
        let raw = vec![0x08, 7, 7, 7, 7, 7];
        let (last, tail) = frames_of(150, 100, 0x05);
        frames.push(raw.clone());
        frames.extend(tail);
        let sent: Vec<(u64, Vec<u8>)> = (0..).zip(frames).collect();
        let whole = vec![first, raw, last];
        assert_eq!(packets_from_writes(&sent, Duration::ZERO), whole);
        // Any two neighbours swapped, whether Windows raised them so or the
        // first took longer to read.
        for i in 1..sent.len() {
            let mut arrived = sent.clone();
            arrived.swap(i - 1, i);
            assert_eq!(packets_from_writes(&arrived, Duration::ZERO).len(), 3);
            let raised: Vec<_> = (0..).zip(arrived.iter().map(|w| w.1.clone())).collect();
            assert_eq!(packets_from_writes(&raised, Duration::ZERO).len(), 3);
        }
        // One packet entirely backwards.
        let backwards: Vec<_> = sent[..4].iter().rev().cloned().collect();
        assert_eq!(packets_from_writes(&backwards, Duration::ZERO), whole[..1]);
    }

    #[test]
    fn a_write_that_never_comes_holds_the_rest_only_briefly() {
        let (_, broken) = frames_of(380, 100, 0x01);
        let (next, after) = frames_of(150, 100, 0x05);
        let writes: Vec<_> = (0..)
            .zip(broken[..1].iter().chain(&after).cloned())
            .collect();
        assert!(packets_from_writes(&writes, Duration::ZERO).is_empty());
        assert_eq!(packets_from_writes(&writes, WRITE_HOLD), [next]);
    }

    #[test]
    fn an_unframed_packet_ends_a_packet_in_progress() {
        let (_, frames) = frames_of(300, 100, 0x01);
        let mut stream: FragmentReassembly = None;
        assert_eq!(consume_ble_frame(frames[0].clone(), &mut stream), None);
        let raw = vec![0x00, 7, 7, 7, 7, 7];
        assert_eq!(consume_ble_frame(raw.clone(), &mut stream), Some(raw));
        assert!(stream.is_none());
    }

    #[test]
    fn reassembly_is_capped_in_bytes() {
        let (fits, frames) = frames_of(REASSEMBLY_BYTE_CAP, 182, 0x07);
        let mut stream: FragmentReassembly = None;
        let out = frames
            .into_iter()
            .filter_map(|frame| consume_ble_frame(frame, &mut stream))
            .last();
        assert_eq!(out, Some(fits));

        let (_, frames) = frames_of(REASSEMBLY_BYTE_CAP + 1, 182, 0x07);
        let mut stream: FragmentReassembly = None;
        assert!(
            frames
                .into_iter()
                .all(|frame| consume_ble_frame(frame, &mut stream).is_none())
        );
        assert!(stream.is_none());
    }

    #[test]
    fn server_side_writers_cannot_evict_client_streams() {
        let (_, frames) = frames_of(300, 100, 0x01);
        let mut streams = PeerReassembly::default();
        assert_eq!(streams.consume("client", true, frames[0].clone()), None);
        for writer in 0..(SERVER_STREAM_CAP * 3) {
            streams.consume(&format!("writer-{writer}"), false, frames[0].clone());
        }
        let server = streams
            .streams
            .keys()
            .filter(|(_, central)| !central)
            .count();
        assert_eq!(server, SERVER_STREAM_CAP);
        assert!(streams.streams.contains_key(&("client".to_string(), true)));
    }

    #[test]
    fn test_fragmentation_large_packet() {
        let data = vec![0xCC; 2048];
        let frags = fragment_packet(&data, 100);
        assert!(frags.len() > 20);
        let reassembled = reassemble_fragments(&frags).unwrap();
        assert_eq!(reassembled, data);
    }

    #[test]
    fn test_fragmentation_tiny_mtu() {
        // MTU of 8: 5-byte header + 3 bytes payload per fragment
        let data = vec![1, 2, 3, 4, 5, 6, 7, 8, 9];
        let frags = fragment_packet(&data, 8);
        assert!(frags.len() >= 3);
        let reassembled = reassemble_fragments(&frags).unwrap();
        assert_eq!(reassembled, data);
    }

    #[test]
    fn test_fragmentation_mtu_too_small() {
        // MTU <= 5 means payload_mtu = 0, so we cannot add an envelope.
        let data = vec![1, 2, 3];
        let frags = fragment_packet(&data, 5);
        assert_eq!(frags.len(), 1);
        assert_eq!(frags[0], data);
    }

    #[test]
    fn test_fragmentation_empty_data() {
        let frags = fragment_packet(&[], 100);
        assert_eq!(frags.len(), 1);
        assert!(frags[0].is_empty());
    }

    #[test]
    fn test_fragmentation_single_byte() {
        let frags = fragment_packet(&[0xFF], 100);
        assert_eq!(frags.len(), 1);
        assert_eq!(frags[0], vec![0xFF]);
    }

    #[test]
    fn test_fragment_header_structure() {
        let data = vec![0u8; 100];
        let frags = fragment_packet(&data, 30);
        // Check header: [type:1][seq:2-BE][total:2-BE]
        let first = &frags[0];
        assert_eq!(first[0], FragmentType::Start as u8);
        let seq = u16::from_be_bytes([first[1], first[2]]);
        assert_eq!(seq, 0);
        let total = u16::from_be_bytes([first[3], first[4]]);
        assert_eq!(total as usize, frags.len());
    }

    #[test]
    fn test_fragment_sequence_numbers() {
        let data = vec![0u8; 200];
        let frags = fragment_packet(&data, 30);
        for (i, frag) in frags.iter().enumerate() {
            let seq = u16::from_be_bytes([frag[1], frag[2]]);
            assert_eq!(seq as usize, i);
        }
    }

    // ── Reassembly ──

    #[test]
    fn test_reassemble_empty() {
        assert!(reassemble_fragments(&[]).is_none());
    }

    #[test]
    fn test_reassembly_rejects_oversized_total() {
        // A START claiming more fragments than MAX_FRAGMENTS must be rejected at
        // header parse, so an unauthenticated writer can't size a reassembly
        // buffer off the attacker-controlled 16-bit `total` field.
        let start = make_fragment(FragmentType::Start, 0, MAX_FRAGMENTS + 1, &[0xAA; 4]);
        assert!(parse_fragment_header(&start).is_none());

        // consume_ble_frame therefore forwards it as a raw passthrough frame
        // (no allocation) rather than opening a reassembly entry.
        let mut reassembly: FragmentReassembly = None;
        let out = consume_ble_frame(start.clone(), &mut reassembly);
        assert_eq!(out, Some(start));
        assert!(reassembly.is_none());
    }

    #[test]
    fn test_reassemble_malformed_short() {
        // Fragments shorter than 5 bytes should be rejected
        let bad = vec![vec![0x01, 0x00]];
        assert!(reassemble_fragments(&bad).is_none());
    }

    #[test]
    fn test_reassemble_header_only() {
        // A two-frame empty payload is valid; START(total=1) is not.
        let start = vec![FragmentType::Start as u8, 0, 0, 0, 2];
        let end = vec![FragmentType::End as u8, 0, 1, 0, 2];
        let result = reassemble_fragments(&[start, end]);
        assert_eq!(result, Some(vec![]));
    }

    #[test]
    fn test_reassemble_rejects_invalid_start_total() {
        let frag = vec![FragmentType::Start as u8, 0, 0, 0, 1];
        assert!(reassemble_fragments(&[frag]).is_none());
    }

    #[test]
    fn test_consume_ble_frame_preserves_legacy_raw_data_zero() {
        let raw = vec![0x00, 0x00, 0x00, 0x00, 0x01, 0xAA, 0xBB];
        let mut reassembly: FragmentReassembly = None;
        assert_eq!(consume_ble_frame(raw.clone(), &mut reassembly), Some(raw));
        assert!(reassembly.is_none());
    }

    #[test]
    fn test_consume_ble_frame_preserves_legacy_raw_link_request_without_start() {
        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Single,
                packet_type: rns_wire::flags::PacketType::LinkRequest,
            },
            hops: 0,
            transport_id: None,
            destination_hash: [0xAA; 16],
            context: rns_wire::context::PacketContext::None,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&[0x55; 64]);
        assert_eq!(raw[0], FragmentType::Continue as u8);

        let mut reassembly: FragmentReassembly = None;
        assert_eq!(consume_ble_frame(raw.clone(), &mut reassembly), Some(raw));
        assert!(reassembly.is_none());
    }

    #[test]
    fn test_consume_ble_frame_decodes_enveloped_link_request() {
        let raw = {
            let header = rns_wire::header::PacketHeader {
                flags: rns_wire::flags::PacketFlags {
                    header_type: rns_wire::flags::HeaderType::Header1,
                    context_flag: false,
                    transport_type: rns_wire::flags::TransportType::Broadcast,
                    destination_type: rns_wire::flags::DestinationType::Single,
                    packet_type: rns_wire::flags::PacketType::LinkRequest,
                },
                hops: 0,
                transport_id: None,
                destination_hash: [0x11; 16],
                context: rns_wire::context::PacketContext::None,
            };
            let mut raw = header.pack();
            raw.extend_from_slice(&[0x22; 64]);
            raw
        };

        let frags = fragment_packet(&raw, 500);
        let mut reassembly: FragmentReassembly = None;
        assert_eq!(consume_ble_frame(frags[0].clone(), &mut reassembly), None);
        assert_eq!(
            consume_ble_frame(frags[1].clone(), &mut reassembly),
            Some(raw)
        );
        assert!(reassembly.is_none());
    }

    // ── Service UUIDs ──

    #[test]
    fn test_ratspeak_uuids_distinct_from_each_other() {
        let uuids = [
            RATSPEAK_SERVICE_UUID,
            RATSPEAK_RX_UUID,
            RATSPEAK_TX_UUID,
            RATSPEAK_ID_UUID,
        ];
        for i in 0..uuids.len() {
            for j in (i + 1)..uuids.len() {
                assert_ne!(uuids[i], uuids[j]);
            }
        }
    }

    // ── Config ──

    #[test]
    fn test_ble_peer_config_defaults() {
        let cfg = BlePeerConfig::new("mesh0", vec![0u8; 16]);
        assert_eq!(cfg.name, "mesh0");
        assert_eq!(cfg.mode, InterfaceMode::Gateway);
        assert!(cfg.advertise && cfg.connect);
        assert_eq!(cfg.max_peers, MAX_PEERS);
        assert_eq!(cfg.min_rssi, None);
        assert_eq!(cfg.adapter, None);
    }

    #[test]
    fn a_role_the_session_runs_without_reports_nothing() {
        let health = RadioHealth {
            central: None,
            peripheral: Some(RoleRadio::Ready),
            peers: 0,
            subscribers: 2,
        };
        assert_eq!(health.total(), 2);
        assert_eq!(peer_state(&health), PeerState::On);
    }

    // ── BlePeer struct serialization ──

    #[test]
    fn test_ble_peer_serialization() {
        let peer = BlePeer {
            identity_hash: "abcdef0123456789".into(),
            ble_address: "AA:BB:CC:DD:EE:FF".into(),
            rssi: -65,
            protocol: PeerProtocol::Ratspeak,
            connected: true,
        };
        let json = serde_json::to_string(&peer).unwrap();
        assert!(json.contains("\"protocol\":\"Ratspeak\""));
        assert!(json.contains("\"connected\":true"));
        assert!(json.contains("\"rssi\":-65"));
    }

    #[test]
    fn test_ble_peer_roundtrip() {
        let peer = BlePeer {
            identity_hash: "0011223344556677".into(),
            ble_address: "11:22:33:44:55:66".into(),
            rssi: -80,
            protocol: PeerProtocol::Ratspeak,
            connected: false,
        };
        let json = serde_json::to_string(&peer).unwrap();
        let deserialized: BlePeer = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.identity_hash, peer.identity_hash);
        assert_eq!(deserialized.ble_address, peer.ble_address);
        assert_eq!(deserialized.rssi, peer.rssi);
        assert_eq!(deserialized.protocol, PeerProtocol::Ratspeak);
        assert!(!deserialized.connected);
    }

    #[test]
    fn test_peer_protocol_serialization() {
        let r = serde_json::to_string(&PeerProtocol::Ratspeak).unwrap();
        assert_eq!(r, "\"Ratspeak\"");
        // A peer reported by a build that still knew Columba is rejected.
        assert!(serde_json::from_str::<PeerProtocol>("\"Columba\"").is_err());
    }

    #[test]
    fn newline_address_parser_filters_blank_entries() {
        let parsed = parse_newline_addresses("\nAA:BB:CC:DD:EE:FF\n\n  11:22:33:44:55:66  \n");
        assert_eq!(
            parsed,
            vec![
                "AA:BB:CC:DD:EE:FF".to_string(),
                "11:22:33:44:55:66".to_string()
            ]
        );
    }

    #[test]
    fn fragment_pacing_skips_final_fragment() {
        assert!(!should_pace_after_fragment(0, 0));
        assert!(!should_pace_after_fragment(0, 1));
        assert!(should_pace_after_fragment(0, 2));
        assert!(!should_pace_after_fragment(1, 2));
        assert!(!should_pace_after_fragment(2, 2));
    }

    #[test]
    fn reconnect_writer_cleanup_is_exact_lease_owned() {
        let (old_tx, _old_rx) = mpsc::channel(1);
        let (new_tx, _new_rx) = mpsc::channel(1);
        let old = PeerWriterLease::new(old_tx);
        let replacement = PeerWriterLease::new(new_tx);
        let old_id = old.id;
        let replacement_id = replacement.id;
        let key = central_writer_key("AA:BB:CC:DD:EE:FF");
        let mut writers = PeerWriterMap::new();
        writers.insert(key.clone(), old);
        writers.insert(key.clone(), replacement);

        assert!(!remove_peer_writer_if_current(&mut writers, &key, old_id));
        assert_eq!(
            writers.get(&key).map(|writer| writer.id),
            Some(replacement_id)
        );
        assert!(remove_peer_writer_if_current(
            &mut writers,
            &key,
            replacement_id
        ));
        assert!(!writers.contains_key(&key));
    }

    #[tokio::test]
    async fn reconnect_waits_for_the_only_disconnect_owner() {
        let address = "AA:BB:CC:DD:EE:01";
        let registry = Arc::new(std::sync::Mutex::new(HashMap::new()));
        reserve_central_peripheral(&mut registry.lock().unwrap(), address.into(), 1, "old")
            .unwrap();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (finish_tx, finish_rx) = tokio::sync::oneshot::channel();
        let closing_registry = registry.clone();
        let teardown = tokio::spawn(async move {
            assert_eq!(
                claim_central_disconnect(&mut closing_registry.lock().unwrap(), address, 1),
                Some("old")
            );
            started_tx.send(()).unwrap();
            finish_rx.await.unwrap();
            finish_central_disconnect(&mut closing_registry.lock().unwrap(), address, 1);
        });
        started_rx.await.unwrap();
        {
            let mut entries = registry.lock().unwrap();
            // A simultaneous explicit disconnect cannot become a second
            // closer, and a scan cannot replace the pending GATT session.
            assert_eq!(claim_central_disconnect(&mut entries, address, 1), None);
            assert!(reserve_central_peripheral(&mut entries, address.into(), 2, "new").is_err());
            assert_eq!(entries[address].peripheral, "old");
        }
        finish_tx.send(()).unwrap();
        teardown.await.unwrap();
        let mut entries = registry.lock().unwrap();
        reserve_central_peripheral(&mut entries, address.into(), 2, "new").unwrap();
        assert_eq!(claim_central_disconnect(&mut entries, address, 1), None);
        finish_central_disconnect(&mut entries, address, 1);
        assert_eq!(entries[address].peripheral, "new");
        assert!(!entries[address].closing);
    }

    #[test]
    fn mobile_dual_role_fanout_is_gated_only_by_packet_source_anti_loop() {
        assert!(mobile_peripheral_fanout_allowed(true));
        assert!(!mobile_peripheral_fanout_allowed(false));
    }

    #[test]
    fn recently_disconnected_reconnects_are_address_keyed() {
        let map = new_recently_disconnected();
        seed_recently_disconnected(&map, vec![String::new(), "peer-address".into()]);

        {
            let guard = map.lock().unwrap();
            assert!(!guard.contains_key(""));
            assert!(guard.contains_key("peer-address"));
        }

        assert!(!reconnect_in_backoff(&map, "peer-address"));
        record_reconnect_failure(&map, "peer-address");
        record_reconnect_failure(&map, "peer-address");
        record_reconnect_failure(&map, "peer-address");
        assert!(reconnect_in_backoff(&map, "peer-address"));

        record_reconnect_success(&map, "peer-address");
        assert!(!reconnect_in_backoff(&map, "peer-address"));
    }

    #[test]
    fn connect_candidates_match_what_the_connect_loop_would_try() {
        let recent = new_recently_disconnected();
        let online = || Arc::new(AtomicBool::new(true));
        let mut connected = HashMap::from([("central".to_owned(), online())]);
        let linked_to_us = vec!["subscribed".to_owned()];
        for _ in 0..RECONNECT_BACKOFF_FAILURES {
            record_reconnect_failure(&recent, "backoff");
        }
        let candidate = |scanned: &[&'static str], connected: &HashMap<_, _>| {
            has_connect_candidate(scanned.iter().copied(), connected, &linked_to_us, &recent)
        };

        assert!(!candidate(
            &["central", "subscribed", "backoff"],
            &connected
        ));
        assert!(candidate(&["central", "new"], &connected));
        for index in connected.len()..MAX_PEERS {
            connected.insert(format!("peer-{index}"), online());
        }
        assert!(!candidate(&["new"], &connected));
    }

    #[tokio::test(start_paused = true)]
    async fn scan_sleep_wakes_on_a_resume_before_or_during_it() {
        let foreground = Arc::new(AtomicBool::new(true));
        let wake = Arc::new(tokio::sync::Notify::new());
        let started = tokio::time::Instant::now();
        scan_sleep(SCAN_BACKGROUND_INTERVAL, &foreground, false, &wake).await;
        assert_eq!(
            started.elapsed(),
            Duration::ZERO,
            "a resume before the sleep"
        );

        foreground.store(false, Ordering::Relaxed);
        let sleep = tokio::spawn({
            let (foreground, wake) = (foreground.clone(), wake.clone());
            async move { scan_sleep(SCAN_BACKGROUND_INTERVAL, &foreground, false, &wake).await }
        });
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        wake.notify_waiters();
        sleep.await.unwrap();
        assert_eq!(started.elapsed(), Duration::ZERO, "a wake during the sleep");

        foreground.store(false, Ordering::Relaxed);
        scan_sleep(SCAN_BACKGROUND_INTERVAL, &foreground, false, &wake).await;
        assert_eq!(started.elapsed(), SCAN_BACKGROUND_INTERVAL);
    }

    #[test]
    fn peer_status_state_reflects_peer_count() {
        let mut health = RadioHealth::starting();
        assert_eq!(peer_state(&health), PeerState::Starting);
        health.peers = 1;
        assert_eq!(peer_state(&health), PeerState::On);
        health.peers = 7;
        assert_eq!(peer_state(&health), PeerState::On);
    }

    #[test]
    fn the_radio_is_powered_only_at_start_or_when_an_adapter_appears() {
        let mut rule = PowerRule::new(true);
        assert_eq!(rule.on_probe(RadioProbe::Off, true), RadioAction::PowerOn);
        assert_eq!(rule.on_probe(RadioProbe::On, true), RadioAction::Run);
        // Switched off while running: respected.
        assert_eq!(
            rule.on_probe(RadioProbe::Off, true),
            RadioAction::Wait(RoleRadio::Off)
        );
        // A replugged adapter may be powered again.
        assert_eq!(
            rule.on_probe(RadioProbe::Missing, true),
            RadioAction::Wait(RoleRadio::Unavailable)
        );
        assert_eq!(rule.on_probe(RadioProbe::Off, true), RadioAction::PowerOn);
        // A failed power-on isn't retried.
        assert_eq!(
            rule.on_probe(RadioProbe::Off, true),
            RadioAction::Wait(RoleRadio::Off)
        );
        // A platform that can't power the radio only reports it.
        let mut rule = PowerRule::new(false);
        assert_eq!(
            rule.on_probe(RadioProbe::Off, false),
            RadioAction::Wait(RoleRadio::Off)
        );
        assert_eq!(
            rule.on_probe(RadioProbe::Missing, false),
            RadioAction::Wait(RoleRadio::Unavailable)
        );
        assert_eq!(
            rule.on_probe(RadioProbe::Off, false),
            RadioAction::Wait(RoleRadio::Off)
        );
    }

    #[test]
    fn a_server_windows_refuses_is_not_retried() {
        assert!(winrt_failure_is_permanent(None, Some(E_ACCESSDENIED)));
        assert!(winrt_failure_is_permanent(Some(6), None));
        assert!(winrt_failure_is_permanent(Some(5), None));
        // Radio off (DisabledByUser), radio missing, busy: retried.
        assert!(!winrt_failure_is_permanent(Some(7), None));
        assert!(!winrt_failure_is_permanent(Some(1), None));
        assert!(!winrt_failure_is_permanent(Some(2), None));
        assert!(!winrt_failure_is_permanent(
            None,
            Some(0x8000_4005_u32 as i32)
        ));
        assert_eq!(winrt_bluetooth_error(7), "Bluetooth is turned off");
        assert_eq!(winrt_bluetooth_error(4), "Bluetooth error 4");
    }

    #[test]
    fn winrt_addresses_match_btleplug_names() {
        assert_eq!(
            format_winrt_address(0x0000_AABB_CCDD_EEFF).as_deref(),
            Some("AA:BB:CC:DD:EE:FF")
        );
        assert_eq!(format_winrt_address(u64::MAX), None);
    }

    #[test]
    fn only_a_real_connect_failure_counts_toward_backoff() {
        assert!(ConnectError::Failed("refused".into()).counts_toward_backoff());
        assert!(!ConnectError::Busy.counts_toward_backoff());
        assert!(!ConnectError::Cancelled.counts_toward_backoff());
    }

    #[tokio::test(start_paused = true)]
    async fn a_hung_write_times_out() {
        let started = tokio::time::Instant::now();
        let result = bounded_write(std::future::pending::<Result<(), String>>()).await;
        assert_eq!(result, Err("write timed out".into()));
        assert_eq!(started.elapsed(), PEER_WRITE_TIMEOUT);
        assert_eq!(bounded_write(async { Ok::<(), String>(()) }).await, Ok(()));
    }

    #[test]
    fn one_session_per_process_and_only_its_handle_stops_it() {
        let slot = std::sync::Mutex::new(None);
        let first = claim_session(&slot).unwrap();
        let refused = claim_session(&slot).unwrap_err();
        assert!(
            matches!(refused, InterfaceError::Io(ref e) if e.kind() == std::io::ErrorKind::AlreadyExists)
        );
        assert!(session_owned_by(&slot, &first));
        // A stale handle's flag never owns the live session.
        assert!(!session_owned_by(&slot, &Arc::new(AtomicBool::new(true))));
        *slot.lock().unwrap() = None;
        assert!(!session_owned_by(&slot, &first));
        let second = claim_session(&slot).unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        assert!(session_owned_by(&slot, &second) && !session_owned_by(&slot, &first));
    }

    #[test]
    fn a_radio_state_outranks_the_peer_count() {
        let mut health = RadioHealth::starting();
        health.peers = 3;
        health.peripheral = Some(RoleRadio::Off);
        assert_eq!(peer_state(&health), PeerState::BluetoothOff);
        health.peripheral = Some(RoleRadio::PermissionNeeded);
        assert_eq!(peer_state(&health), PeerState::PermissionNeeded);
        // One role unavailable with the other working is not "unavailable".
        health.peripheral = Some(RoleRadio::Unavailable);
        assert_eq!(peer_state(&health), PeerState::On);
        health.central = Some(RoleRadio::Unavailable);
        assert_eq!(peer_state(&health), PeerState::Unavailable);
        // A role that isn't running doesn't vote.
        health.central = None;
        assert_eq!(peer_state(&health), PeerState::Unavailable);
        health.peripheral = None;
        assert_eq!(peer_state(&health), PeerState::On);
    }

    #[test]
    fn churn_backoff_engages_on_rapid_connect_drop() {
        // Unique address: churn_track is a process-global shared across tests.
        let addr = "churn-flap-aa:01";
        assert!(!in_churn_backoff(addr));
        // Connect + immediate drop is well under CHURN_MIN_STABLE, so each
        // cycle counts as a flap; the backoff must engage at the threshold.
        for _ in 0..RECONNECT_BACKOFF_FAILURES {
            note_peer_connected(addr);
            note_peer_disconnected(addr);
        }
        assert!(
            in_churn_backoff(addr),
            "rapid connect/drop flapping must engage churn backoff"
        );
    }

    #[test]
    fn churn_missing_connect_stamp_never_backs_off() {
        // A disconnect with no recorded connect stamp defaults to "stable" so a
        // missed note_peer_connected can never manufacture wrongful backoff.
        let addr = "churn-nostamp-bb:02";
        for _ in 0..(RECONNECT_BACKOFF_FAILURES + 2) {
            note_peer_disconnected(addr);
        }
        assert!(!in_churn_backoff(addr));
    }

    // ── Constants ──

    #[test]
    fn test_protocol_constants() {
        assert_eq!(MAX_PEERS, 7);
        assert_eq!(KEEPALIVE_INTERVAL.as_secs(), 15);
        assert_eq!(KEEPALIVE_MAX_MISSES, 3);
        assert_eq!(FRAGMENT_TIMEOUT.as_secs(), 30);
        assert_eq!(MIN_RSSI, -85);
        assert_eq!(SCAN_ACTIVE_INTERVAL.as_secs(), 5);
        assert_eq!(SCAN_IDLE_INTERVAL.as_secs(), 30);
        assert_eq!(SCAN_BACKGROUND_INTERVAL.as_secs(), 60);
        assert_eq!(TARGET_MTU, 517);
    }

    #[test]
    fn test_fragment_type_values() {
        assert_eq!(FragmentType::Lone as u8, 0x00);
        assert_eq!(FragmentType::Start as u8, 0x01);
        assert_eq!(FragmentType::Continue as u8, 0x02);
        assert_eq!(FragmentType::End as u8, 0x03);
    }
}
