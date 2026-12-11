//! Apple central-role connection lifecycle, using the manager and discovered
//! peripherals owned by [`ble_central_apple`](crate::ble_central_apple).
//! Scanning and connection setup share that manager rather than creating a
//! separate btleplug adapter.

#![cfg(any(target_os = "ios", target_os = "macos"))]

use crate::LockUnpoisoned;
use crate::apple_objc::{cbuuid, nsarray, nsdata};
use crate::ble_tx_queue::PacketQueue;
use objc2::rc::{Retained, autoreleasepool};
use objc2::runtime::{AnyClass, AnyObject, ClassBuilder, Sel};
use objc2::{msg_send, sel};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::ble_peer::{PeerProtocol, RATSPEAK_RX_UUID, RATSPEAK_SERVICE_UUID, RATSPEAK_TX_UUID};

/// Deadline for the connect callback. On timeout, partial connection state
/// is cancelled and released.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Per-step deadline for service discovery, characteristic discovery, and
/// notification subscription callbacks.
pub const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(10);

const DISCOVERED_TTL: Duration = Duration::from_secs(60);

struct SendPtr(*mut AnyObject);
unsafe impl Send for SendPtr {}
unsafe impl Sync for SendPtr {}

/// Keyed by `CBPeripheral.identifier.UUIDString`.
static CONNECTED_PEERS: OnceLock<Mutex<HashMap<String, Arc<ConnectedPeer>>>> = OnceLock::new();

/// `std::sync::Mutex` so the CB-main-queue delegate can resolve without
/// crossing `.await`.
type PendingKey = (String, CallbackKind);
type PendingSender = oneshot::Sender<Result<(), String>>;
type PendingMap = HashMap<PendingKey, PendingSender>;

static PENDING: OnceLock<Mutex<PendingMap>> = OnceLock::new();

/// Each entry holds a +1 retain — released on prune or replace.
static DISCOVERED: OnceLock<Mutex<HashMap<String, DiscoveredEntry>>> = OnceLock::new();

static DELEGATE_CLASS: OnceLock<&'static AnyClass> = OnceLock::new();

/// Per-peer online flag the disconnect callback can flip without going
/// through the `ConnectedPeer` map.
static ONLINE_FLAGS: OnceLock<Mutex<HashMap<String, Arc<AtomicBool>>>> = OnceLock::new();

/// One-shot disconnect classification, consumed by
/// [`take_last_disconnect_reason`] so the scan loop can distinguish
/// transient RPA-rotation drops from genuine peer failures.
static LAST_DISCONNECT_REASON: OnceLock<Mutex<HashMap<String, DisconnectReason>>> = OnceLock::new();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DisconnectReason {
    /// Classification used for `CBErrorPeripheralConnectionTimeout`. The label
    /// does not establish address rotation as the cause or guarantee rediscovery.
    Rotation,
    OtherError,
}

#[derive(Hash, Eq, PartialEq, Clone, Copy, Debug)]
enum CallbackKind {
    Connect,
    Services,
    Chars,
    Notify,
}

struct DiscoveredEntry {
    peripheral: SendPtr,
    seen_at: Instant,
}

impl Drop for DiscoveredEntry {
    fn drop(&mut self) {
        if !self.peripheral.0.is_null() {
            unsafe {
                let _: () = msg_send![self.peripheral.0, release];
            }
        }
    }
}

fn connected_peers() -> &'static Mutex<HashMap<String, Arc<ConnectedPeer>>> {
    CONNECTED_PEERS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn pending() -> &'static Mutex<PendingMap> {
    PENDING.get_or_init(|| Mutex::new(HashMap::new()))
}

fn discovered() -> &'static Mutex<HashMap<String, DiscoveredEntry>> {
    DISCOVERED.get_or_init(|| Mutex::new(HashMap::new()))
}

fn online_flags() -> &'static Mutex<HashMap<String, Arc<AtomicBool>>> {
    ONLINE_FLAGS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn last_disconnect_reason() -> &'static Mutex<HashMap<String, DisconnectReason>> {
    LAST_DISCONNECT_REASON.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn take_last_disconnect_reason(address: &str) -> Option<DisconnectReason> {
    last_disconnect_reason().lock_unpoisoned().remove(address)
}

/// Owns retained Objective-C connection objects until the final `Arc` is
/// dropped. [`disconnect_peer`] removes the registered peer and requests
/// `cancelPeripheralConnection:`; other owners can outlive that request.
pub struct ConnectedPeer {
    pub address: String,
    pub protocol: PeerProtocol,
    pub write_mtu: usize,
    pub online: Arc<AtomicBool>,
    peripheral: SendPtr,
    delegate: SendPtr,
    rx_char: SendPtr,
    tx_char: SendPtr,
    pending_write: Mutex<PacketQueue>,
}

impl Drop for ConnectedPeer {
    fn drop(&mut self) {
        autoreleasepool(|_| unsafe {
            // Clear the (weakly-retained) delegate first so a late callback
            // can't fire into freed memory after the release below.
            if !self.peripheral.0.is_null() {
                // A retired write task can outlive reconnect. Do not detach
                // a replacement delegate on the same peripheral object.
                let current: *mut AnyObject = msg_send![self.peripheral.0, delegate];
                if current == self.delegate.0 {
                    let _: () =
                        msg_send![self.peripheral.0, setDelegate: std::ptr::null::<AnyObject>()];
                }
            }
            for p in [
                &self.delegate,
                &self.rx_char,
                &self.tx_char,
                &self.peripheral,
            ] {
                if !p.0.is_null() {
                    let _: () = msg_send![p.0, release];
                }
            }
        });
    }
}

/// connect → discoverServices → discoverCharacteristics → setNotifyValue,
/// gated on each step's delegate callback. Tears down partial state on Err.
fn teardown_partial(
    address: &str,
    manager: *mut AnyObject,
    peripheral: *mut AnyObject,
    delegate: *mut AnyObject,
    reason: &str,
) {
    tracing::warn!(
        target: "ble_trace",
        step = "apple_connect.partial_teardown",
        address = %address,
        reason = %reason,
        "Apple BLE central connect: tearing down partial connection"
    );
    autoreleasepool(|_| unsafe {
        let _: () = msg_send![&*manager, cancelPeripheralConnection: peripheral];
        let _: () = msg_send![peripheral, setDelegate: std::ptr::null::<AnyObject>()];
        let _: () = msg_send![delegate, release];
        let _: () = msg_send![peripheral, release];
    });
    {
        let mut g = pending().lock_unpoisoned();
        for kind in [
            CallbackKind::Connect,
            CallbackKind::Services,
            CallbackKind::Chars,
            CallbackKind::Notify,
        ] {
            g.remove(&(address.to_owned(), kind));
        }
    }
}

struct AbandonedConnect {
    address: String,
    manager: *mut AnyObject,
    peripheral: *mut AnyObject,
    delegate: *mut AnyObject,
    armed: bool,
}

// The pointers are only used to cancel and release, which CoreBluetooth
// allows from any thread.
unsafe impl Send for AbandonedConnect {}

impl Drop for AbandonedConnect {
    fn drop(&mut self) {
        if self.armed {
            teardown_partial(
                &self.address,
                self.manager,
                self.peripheral,
                self.delegate,
                "connect abandoned",
            );
        }
    }
}

pub async fn connect_peer(
    address: String,
    protocol: PeerProtocol,
) -> Result<Arc<ConnectedPeer>, String> {
    if is_connected(&address) {
        return Err(format!("already connected: {address}"));
    }

    prune_discovered();

    // SendPtr keeps the future `Send` across awaits.
    let peripheral = SendPtr(
        take_discovered(&address)
            .ok_or_else(|| format!("peripheral {address} not in discovered cache"))?,
    );

    let manager = match crate::ble_central_apple::central_manager_ptr() {
        Some(p) => SendPtr(p),
        None => {
            unsafe {
                let _: () = msg_send![peripheral.0, release];
            }
            return Err("central manager not initialized".into());
        }
    };

    let delegate_cls = peripheral_delegate_class();
    let delegate = SendPtr(unsafe {
        let alloced: *mut AnyObject = msg_send![delegate_cls, alloc];
        let inited: *mut AnyObject = msg_send![alloced, init];
        inited
    });

    // Cancels the connect if this future is dropped part-way (its session
    // stopped): otherwise it can finish later as a link nobody owns, which
    // blocks every later connect to that device.
    let mut guard = AbandonedConnect {
        address: address.clone(),
        manager: manager.0,
        peripheral: peripheral.0,
        delegate: delegate.0,
        armed: true,
    };

    // Step 1: connectPeripheral
    tracing::info!(
        target: "ble_trace",
        step = "apple_connect.connect_issued",
        address = %address,
        protocol = ?protocol,
        "Apple BLE central: connectPeripheral"
    );
    let rx = install_pending(&address, CallbackKind::Connect);
    autoreleasepool(|_| unsafe {
        let _: () = msg_send![&*manager.0,
            connectPeripheral: peripheral.0,
            options: std::ptr::null::<AnyObject>()];
    });
    if let Err(e) = await_step(rx, "connect", CONNECT_TIMEOUT).await {
        guard.armed = false;
        teardown_partial(&address, manager.0, peripheral.0, delegate.0, &e);
        return Err(e);
    }
    tracing::info!(
        target: "ble_trace",
        step = "apple_connect.did_connect",
        address = %address,
        "Apple BLE central: peripheral connected"
    );

    // Step 2: setDelegate, then discoverServices for the target only.
    let target_service_uuid = match protocol {
        PeerProtocol::Ratspeak => RATSPEAK_SERVICE_UUID,
    };
    // install_pending must run BEFORE the CB call so a fast-path callback
    // (cached service data) can't race ahead of its own entry.
    let rx = install_pending(&address, CallbackKind::Services);
    autoreleasepool(|_| unsafe {
        let _: () = msg_send![peripheral.0, setDelegate: delegate.0];
        let svc_filter = build_cbuuid_array(&[target_service_uuid]);
        let _: () = msg_send![peripheral.0, discoverServices: &*svc_filter];
    });
    if let Err(e) = await_step(rx, "discoverServices", DISCOVERY_TIMEOUT).await {
        guard.armed = false;
        teardown_partial(&address, manager.0, peripheral.0, delegate.0, &e);
        return Err(e);
    }

    let service = match autoreleasepool(|_| unsafe {
        find_service(peripheral.0, target_service_uuid)
    }) {
        Some(p) => SendPtr(p),
        None => {
            let msg = format!("target service {target_service_uuid} not present after discovery");
            guard.armed = false;
            teardown_partial(&address, manager.0, peripheral.0, delegate.0, &msg);
            return Err(msg);
        }
    };
    tracing::info!(
        target: "ble_trace",
        step = "apple_connect.services_discovered",
        address = %address,
        service = %target_service_uuid,
        "Apple BLE central: services discovered"
    );

    // Step 3: discoverCharacteristics for rx + tx UUIDs.
    let (rx_uuid, tx_uuid) = match protocol {
        PeerProtocol::Ratspeak => (RATSPEAK_RX_UUID, RATSPEAK_TX_UUID),
    };
    let rx = install_pending(&address, CallbackKind::Chars);
    autoreleasepool(|_| unsafe {
        let chars_filter = build_cbuuid_array(&[rx_uuid, tx_uuid]);
        let _: () = msg_send![peripheral.0,
            discoverCharacteristics: &*chars_filter,
            forService: service.0];
    });
    if let Err(e) = await_step(rx, "discoverCharacteristics", DISCOVERY_TIMEOUT).await {
        guard.armed = false;
        teardown_partial(&address, manager.0, peripheral.0, delegate.0, &e);
        return Err(e);
    }

    // The peripheral owns these; retain so they outlive any single
    // delegate callback frame.
    let found = autoreleasepool(|_| unsafe {
        let rx_char = find_char(service.0, rx_uuid);
        let tx_char = find_char(service.0, tx_uuid);
        if let (Some(rx), Some(tx)) = (rx_char, tx_char) {
            let _: *mut AnyObject = msg_send![rx, retain];
            let _: *mut AnyObject = msg_send![tx, retain];
        }
        (rx_char, tx_char)
    });
    let (rx_char, tx_char) = match found {
        (Some(rx), Some(tx)) => (SendPtr(rx), SendPtr(tx)),
        (None, _) => {
            let msg = format!("rx characteristic {rx_uuid} missing after discovery");
            guard.armed = false;
            teardown_partial(&address, manager.0, peripheral.0, delegate.0, &msg);
            return Err(msg);
        }
        (_, None) => {
            let msg = format!("tx characteristic {tx_uuid} missing after discovery");
            guard.armed = false;
            teardown_partial(&address, manager.0, peripheral.0, delegate.0, &msg);
            return Err(msg);
        }
    };
    tracing::info!(
        target: "ble_trace",
        step = "apple_connect.chars_discovered",
        address = %address,
        rx = %rx_uuid,
        tx = %tx_uuid,
        "Apple BLE central: characteristics discovered"
    );

    // Step 4: setNotifyValue:YES on tx_char (CB handles CCCD internally).
    let rx = install_pending(&address, CallbackKind::Notify);
    autoreleasepool(|_| unsafe {
        let _: () = msg_send![peripheral.0,
            setNotifyValue: true,
            forCharacteristic: tx_char.0];
    });
    if let Err(e) = await_step(rx, "setNotifyValue", DISCOVERY_TIMEOUT).await {
        // Balance the rx/tx retains on failure.
        unsafe {
            let _: () = msg_send![rx_char.0, release];
            let _: () = msg_send![tx_char.0, release];
        }
        guard.armed = false;
        teardown_partial(&address, manager.0, peripheral.0, delegate.0, &e);
        return Err(e);
    }
    tracing::info!(
        target: "ble_trace",
        step = "apple_connect.notify_enabled",
        address = %address,
        tx_char = %tx_uuid,
        "Apple BLE central: notifications enabled"
    );

    let online = Arc::new(AtomicBool::new(true));
    {
        let mut g = online_flags().lock_unpoisoned();
        g.insert(address.clone(), online.clone());
    }
    // CB auto-negotiates the ATT MTU during connection setup and exposes the
    // usable per-write payload via maximumWriteValueLengthForType:. Reading it
    // (rather than assuming 244) both prevents silent truncation on a link that
    // negotiated a smaller MTU and unlocks larger writes (iOS commonly 512).
    // Clamp: floor at the ATT-23 minimum, ceil at our fragment TARGET_MTU.
    const WRITE_WITHOUT_RESPONSE: usize = 1; // CBCharacteristicWriteWithoutResponse
    let negotiated: usize =
        unsafe { msg_send![peripheral.0, maximumWriteValueLengthForType: WRITE_WITHOUT_RESPONSE] };
    let write_mtu = negotiated.clamp(20, crate::ble_peer::TARGET_MTU as usize);
    tracing::info!(
        target: "ble_trace",
        step = "apple_connect.mtu",
        address = %address,
        negotiated,
        write_mtu,
        "Apple BLE central: negotiated write MTU"
    );
    let peer = Arc::new(ConnectedPeer {
        address: address.clone(),
        protocol,
        write_mtu,
        online: online.clone(),
        peripheral,
        delegate,
        rx_char,
        tx_char,
        pending_write: Mutex::new(PacketQueue::default()),
    });
    {
        let mut g = connected_peers().lock_unpoisoned();
        g.insert(address.clone(), peer.clone());
    }
    guard.armed = false;
    Ok(peer)
}

/// Whether a connect to `address` is awaited or owned. A connection that
/// completes with neither was abandoned and is cancelled.
pub(crate) fn connect_awaited(address: &str) -> bool {
    pending()
        .lock_unpoisoned()
        .contains_key(&(address.to_owned(), CallbackKind::Connect))
        || is_connected(address)
}

/// Queue a single already-fragmented value. Full queues refuse the new value;
/// accepted values are never evicted. Packet producers should use the internal
/// complete-packet admission path so overload cannot admit a partial packet.
pub fn write_peer(address: &str, data: &[u8]) -> Result<(), String> {
    let peer = connected_peers()
        .lock_unpoisoned()
        .get(address)
        .cloned()
        .ok_or_else(|| "peer not connected".to_string())?;
    if enqueue_packet(&peer, vec![data.to_vec()])? {
        Ok(())
    } else {
        Err("native write queue full".into())
    }
}

pub(crate) fn write_packet(peer: &Arc<ConnectedPeer>, data: &[u8]) -> Result<bool, String> {
    enqueue_packet(peer, crate::ble_peer::fragment_packet(data, peer.write_mtu))
}

fn enqueue_packet(peer: &ConnectedPeer, frames: Vec<Vec<u8>>) -> Result<bool, String> {
    let mut q = peer.pending_write.lock_unpoisoned();
    if !peer.online.load(Ordering::SeqCst) {
        return Err("peer offline".into());
    }
    if frames.iter().any(|frame| frame.len() > peer.write_mtu) {
        return Err("frame exceeds native value limit".into());
    }
    let admitted = q.enqueue(frames);
    drain_peer_queue(peer, &mut q);
    q.report("apple_central", peer.write_mtu);
    Ok(admitted)
}

fn drain_peer_queue(peer: &ConnectedPeer, q: &mut PacketQueue) {
    autoreleasepool(|_| {
        while q.drain_one(|data| {
            if !peer.online.load(Ordering::SeqCst) {
                return false;
            }
            let ready: bool = unsafe { msg_send![peer.peripheral.0, canSendWriteWithoutResponse] };
            if !ready {
                return false;
            }
            unsafe { issue_write(peer, data) };
            true
        }) {}
    });
}

/// Caller must have either confirmed `canSendWriteWithoutResponse` or be
/// OK with silent drop on a full radio queue.
///
/// # Safety
/// `peer.peripheral.0` and `peer.rx_char.0` must be retained, valid CB
/// pointers.
unsafe fn issue_write(peer: &ConnectedPeer, data: &[u8]) {
    let value = nsdata(data);
    const WRITE_WITHOUT_RESPONSE: i64 = 1;
    unsafe {
        let _: () = msg_send![peer.peripheral.0,
            writeValue: &*value,
            forCharacteristic: peer.rx_char.0,
            type: WRITE_WITHOUT_RESPONSE];
    }
}

/// Idempotent.
pub fn disconnect_peer(address: &str) {
    let peer = {
        let mut g = connected_peers().lock_unpoisoned();
        g.remove(address)
    };
    let Some(peer) = peer else {
        return;
    };
    peer.online.store(false, Ordering::SeqCst);
    {
        let mut q = peer.pending_write.lock_unpoisoned();
        *q = PacketQueue::default();
    }
    if let Some(manager_ptr) = crate::ble_central_apple::central_manager_ptr() {
        autoreleasepool(|_| unsafe {
            let _: () = msg_send![&*manager_ptr,
                cancelPeripheralConnection: peer.peripheral.0];
        });
    }
    // online_flags entry stays — the disconnect callback flips it.
    tracing::info!(
        target: "ble_trace",
        step = "apple_connect.disconnect_issued",
        address = %address,
        "Apple BLE central: cancelPeripheralConnection"
    );
}

pub fn is_connected(address: &str) -> bool {
    connected_peers().lock_unpoisoned().contains_key(address)
}

pub fn disconnect_all() {
    let addrs: Vec<String> = {
        let g = connected_peers().lock_unpoisoned();
        g.keys().cloned().collect()
    };
    for addr in addrs {
        disconnect_peer(&addr);
    }
    online_flags().lock_unpoisoned().clear();
    last_disconnect_reason().lock_unpoisoned().clear();
    restored_adopted().lock_unpoisoned().clear();
}

/// Restored links waiting for the scan loop to give them a writer.
fn restored_adopted() -> &'static Mutex<Vec<String>> {
    static ADOPTED: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
    ADOPTED.get_or_init(|| Mutex::new(Vec::new()))
}

/// Restored peers the scan loop hasn't installed yet, still connected.
pub fn take_restored_adopted() -> Vec<Arc<ConnectedPeer>> {
    let addresses: Vec<String> = restored_adopted().lock_unpoisoned().drain(..).collect();
    let peers = connected_peers().lock_unpoisoned();
    addresses
        .iter()
        .filter_map(|address| peers.get(address).cloned())
        .filter(|peer| peer.online.load(Ordering::SeqCst))
        .collect()
}

/// Turn TX notifications back on for a restored link. Called after the
/// manager is PoweredOn: GATT commands sent from the restore callback are
/// API misuse.
pub fn ensure_notifying(peer: &ConnectedPeer) {
    autoreleasepool(|_| unsafe {
        let notifying: bool = msg_send![peer.tx_char.0, isNotifying];
        if !notifying {
            let _: () = msg_send![peer.peripheral.0,
                setNotifyValue: true, forCharacteristic: peer.tx_char.0];
        }
    });
}

/// Adopt a restored peripheral using its cached service and characteristic
/// objects. This function rebinds the delegate; it does not rediscover services
/// or resubscribe to notifications.
///
/// For a nonempty address and non-null pointer, the supplied +1 retain is
/// consumed: success transfers it to the connection owner or releases it if
/// already registered, and service/characteristic failures release it. Invalid
/// arguments return early without releasing the pointer.
///
/// # Safety
/// `peripheral` must be a valid, retained `CBPeripheral *` in Connected state.
/// The caller must ensure its cached services and notification subscriptions
/// are usable; this function does not establish those conditions.
pub unsafe fn adopt_restored_peer(
    address: String,
    peripheral: *mut AnyObject,
) -> Result<(), String> {
    if address.is_empty() || peripheral.is_null() {
        return Err("adopt_restored_peer: empty address or null peripheral".into());
    }
    if is_connected(&address) {
        unsafe {
            let _: () = msg_send![peripheral, release];
        }
        return Ok(());
    }

    let (service, protocol, rx_uuid, tx_uuid) = unsafe {
        if let Some(s) = find_service(peripheral, RATSPEAK_SERVICE_UUID) {
            (
                s,
                PeerProtocol::Ratspeak,
                RATSPEAK_RX_UUID,
                RATSPEAK_TX_UUID,
            )
        } else {
            let _: () = msg_send![peripheral, release];
            return Err(format!(
                "adopt_restored_peer: peripheral {address} has no Ratspeak service"
            ));
        }
    };

    let rx_char = match unsafe { find_char(service, rx_uuid) } {
        Some(p) => SendPtr(p),
        None => {
            unsafe {
                let _: () = msg_send![peripheral, release];
            }
            return Err(format!(
                "adopt_restored_peer: peripheral {address} missing RX char {rx_uuid}"
            ));
        }
    };
    let tx_char = match unsafe { find_char(service, tx_uuid) } {
        Some(p) => SendPtr(p),
        None => {
            unsafe {
                let _: () = msg_send![peripheral, release];
            }
            return Err(format!(
                "adopt_restored_peer: peripheral {address} missing TX char {tx_uuid}"
            ));
        }
    };
    unsafe {
        // Outlive the autorelease-pool drain; ConnectedPeer::drop balances.
        let _: *mut AnyObject = msg_send![rx_char.0, retain];
        let _: *mut AnyObject = msg_send![tx_char.0, retain];
    }

    let delegate_cls = peripheral_delegate_class();
    let delegate = SendPtr(unsafe {
        let alloced: *mut AnyObject = msg_send![delegate_cls, alloc];
        let inited: *mut AnyObject = msg_send![alloced, init];
        inited
    });
    unsafe {
        let _: () = msg_send![peripheral, setDelegate: delegate.0];
    }

    let online = Arc::new(AtomicBool::new(true));
    {
        let mut g = online_flags().lock_unpoisoned();
        g.insert(address.clone(), online.clone());
    }
    let peer = Arc::new(ConnectedPeer {
        address: address.clone(),
        protocol,
        write_mtu: unsafe {
            let value: usize = msg_send![peripheral, maximumWriteValueLengthForType: 1usize];
            value.clamp(20, crate::ble_peer::TARGET_MTU as usize)
        },
        online,
        peripheral: SendPtr(peripheral),
        delegate,
        rx_char,
        tx_char,
        pending_write: Mutex::new(PacketQueue::default()),
    });
    {
        let mut g = connected_peers().lock_unpoisoned();
        g.insert(address.clone(), peer);
    }
    restored_adopted().lock_unpoisoned().push(address.clone());
    tracing::info!(
        target: "ble_trace",
        step = "apple_connect.adopted_restored",
        address = %address,
        protocol = ?protocol,
        "Apple BLE central: adopted restored peripheral"
    );
    Ok(())
}

/// Log connected-peer and pending-write counts when the app resigns active.
/// This hook does not change connection state or guarantee background delivery.
pub fn on_app_will_resign_active() {
    let connected = connected_peers().lock_unpoisoned().len();
    let pending = connected_peers()
        .lock_unpoisoned()
        .values()
        .map(|p| p.pending_write.lock_unpoisoned().len())
        .sum::<usize>();
    tracing::info!(
        target: "ble_trace",
        step = "apple_connect.foregrounding_inventory",
        connected_peers = connected,
        pending_writes = pending,
        "Apple BLE central: app will resign active \u{2014} connections kept alive by bluetooth-central background mode"
    );
}

/// Prune discovered pointers older than the discovery TTL and log the
/// remaining discovery and connection counts.
pub fn on_app_did_become_active() {
    prune_discovered();
    let discovered_remaining = discovered().lock_unpoisoned().len();
    let connected = connected_peers().lock_unpoisoned().len();
    tracing::info!(
        target: "ble_trace",
        step = "apple_connect.foregrounded",
        connected_peers = connected,
        discovered_remaining,
        "Apple BLE central: app did become active \u{2014} discovery cache pruned"
    );
}

/// Replacing an entry releases the old one.
///
/// # Safety
/// `peripheral` must be valid and non-null; this function retains it.
pub unsafe fn record_discovered(address: String, peripheral: *mut AnyObject) {
    if address.is_empty() || peripheral.is_null() {
        return;
    }
    unsafe {
        // Survive the scan delegate's autorelease-pool drain.
        let _: *mut AnyObject = msg_send![peripheral, retain];
    }
    let mut g = discovered().lock_unpoisoned();
    let entry = DiscoveredEntry {
        peripheral: SendPtr(peripheral),
        seen_at: Instant::now(),
    };
    g.insert(address, entry);
}

pub fn prune_discovered() {
    let mut g = discovered().lock_unpoisoned();
    g.retain(|_, e| e.seen_at.elapsed() < DISCOVERED_TTL);
}

fn take_discovered(address: &str) -> Option<*mut AnyObject> {
    let mut g = discovered().lock_unpoisoned();
    let entry = g.remove(address)?;
    // Forget so DiscoveredEntry::drop doesn't release — caller now owns the
    // +1 retain from record_discovered.
    let p = entry.peripheral.0;
    std::mem::forget(entry);
    Some(p)
}

pub fn on_did_connect(address: &str) {
    resolve_pending(address, CallbackKind::Connect, Ok(()));
}

pub fn on_did_fail_connect(address: &str, err: String) {
    resolve_pending(address, CallbackKind::Connect, Err(err));
}

pub fn on_did_disconnect(address: &str, err: Option<String>) {
    let removed = { connected_peers().lock_unpoisoned().remove(address) };
    if let Some(peer) = removed {
        peer.online.store(false, Ordering::SeqCst);
    }
    let tracked = online_flags()
        .lock_unpoisoned()
        .remove(address)
        .map(|flag| flag.store(false, Ordering::SeqCst))
        .is_some();
    remember_disconnect_reason(tracked, address, classify_disconnect_reason(err.as_deref()));

    let reason = err.clone().unwrap_or_else(|| "peer disconnected".into());
    // Short-circuit any in-flight step so the awaiting task returns without
    // burning the 10s timeout.
    for kind in [
        CallbackKind::Connect,
        CallbackKind::Services,
        CallbackKind::Chars,
        CallbackKind::Notify,
    ] {
        resolve_pending(address, kind, Err(format!("peer disconnected: {reason}")));
    }
    tracing::info!(
        target: "ble_trace",
        step = "apple_connect.did_disconnect",
        address = %address,
        error = ?err,
        "Apple BLE central: didDisconnectPeripheral"
    );
    crate::ble_peer::dispatch_event(crate::ble_peer::BlePeerEvent::Disconnected {
        address: address.into(),
        reason,
    });
}

/// Only a link the scan loop tracks is ever asked for its reason, so a failed
/// connect or a rotated identifier never leaves an entry behind.
fn remember_disconnect_reason(tracked: bool, address: &str, reason: DisconnectReason) {
    if tracked {
        last_disconnect_reason()
            .lock_unpoisoned()
            .insert(address.to_string(), reason);
    }
}

fn install_pending(address: &str, kind: CallbackKind) -> oneshot::Receiver<Result<(), String>> {
    let (tx, rx) = oneshot::channel();
    let mut g = pending().lock_unpoisoned();
    g.insert((address.to_owned(), kind), tx);
    rx
}

fn resolve_pending(address: &str, kind: CallbackKind, result: Result<(), String>) {
    let tx = {
        pending()
            .lock_unpoisoned()
            .remove(&(address.to_owned(), kind))
    };
    if let Some(tx) = tx {
        let _ = tx.send(result);
    }
}

/// English-locale, case-insensitive substring match against RPA-rotation
/// signatures: `CBErrorPeripheralConnectionTimeout` (constant or localized
/// "timed out unexpectedly"), which is how a rotated-address peer presents.
///
/// "The specified device has disconnected" (CBErrorPeripheralDisconnected) is
/// deliberately NOT treated as rotation: it is the generic remote-initiated
/// disconnect, and mapping it to Rotation cleared the reconnect backoff on
/// every ordinary drop, letting a flapping peer churn without ever backing off.
fn classify_disconnect_reason(err: Option<&str>) -> DisconnectReason {
    let Some(s) = err else {
        return DisconnectReason::OtherError;
    };
    let lower = s.to_ascii_lowercase();
    if lower.contains("timed out unexpectedly")
        || lower.contains("cberrorperipheralconnectiontimeout")
    {
        DisconnectReason::Rotation
    } else {
        DisconnectReason::OtherError
    }
}

async fn await_step(
    rx: oneshot::Receiver<Result<(), String>>,
    label: &'static str,
    timeout: Duration,
) -> Result<(), String> {
    match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(Ok(()))) => Ok(()),
        Ok(Ok(Err(e))) => Err(format!("{label}: {e}")),
        Ok(Err(_)) => Err(format!("{label}: oneshot dropped before reply")),
        Err(_) => Err(format!("{label}: timed out after {timeout:?}")),
    }
}

fn peripheral_delegate_class() -> &'static AnyClass {
    DELEGATE_CLASS.get_or_init(|| {
        let superclass = AnyClass::get(c"NSObject").expect("NSObject must exist");
        let mut builder = ClassBuilder::new(c"RatspeakBlePeripheralDelegate", superclass)
            .expect("ClassBuilder for peripheral delegate must succeed");

        extern "C" fn did_discover_services(
            _this: *mut AnyObject,
            _sel: Sel,
            peripheral: *mut AnyObject,
            error: *mut AnyObject,
        ) {
            let address = unsafe { peripheral_identifier(peripheral) };
            if address.is_empty() {
                return;
            }
            let result = if error.is_null() {
                Ok(())
            } else {
                Err(unsafe { nserror_message(error) })
            };
            resolve_pending(&address, CallbackKind::Services, result);
        }

        extern "C" fn did_discover_characteristics(
            _this: *mut AnyObject,
            _sel: Sel,
            peripheral: *mut AnyObject,
            _service: *mut AnyObject,
            error: *mut AnyObject,
        ) {
            let address = unsafe { peripheral_identifier(peripheral) };
            if address.is_empty() {
                return;
            }
            let result = if error.is_null() {
                Ok(())
            } else {
                Err(unsafe { nserror_message(error) })
            };
            resolve_pending(&address, CallbackKind::Chars, result);
        }

        extern "C" fn did_update_notification_state(
            _this: *mut AnyObject,
            _sel: Sel,
            peripheral: *mut AnyObject,
            _characteristic: *mut AnyObject,
            error: *mut AnyObject,
        ) {
            let address = unsafe { peripheral_identifier(peripheral) };
            if address.is_empty() {
                return;
            }
            let result = if error.is_null() {
                Ok(())
            } else {
                Err(unsafe { nserror_message(error) })
            };
            resolve_pending(&address, CallbackKind::Notify, result);
        }

        extern "C" fn did_update_value_for_characteristic(
            _this: *mut AnyObject,
            _sel: Sel,
            peripheral: *mut AnyObject,
            characteristic: *mut AnyObject,
            error: *mut AnyObject,
        ) {
            if peripheral.is_null() || characteristic.is_null() || !error.is_null() {
                return;
            }
            let address = unsafe { peripheral_identifier(peripheral) };
            if address.is_empty() {
                return;
            }
            let bytes = unsafe { characteristic_value_bytes(characteristic) };
            if bytes.is_empty() {
                return;
            }
            tracing::debug!(
                target: "ble_trace",
                step = "apple_connect.notify_recv",
                address = %address,
                len = bytes.len(),
                "Apple BLE central: notify received"
            );
            // Same INBOUND_TX as apple_peripheral's GATT-server delegate —
            // one reassembler downstream.
            if !crate::ble_peer::try_push_apple_inbound(address.clone(), bytes) {
                tracing::warn!(
                    target: "ble_trace",
                    step = "apple_connect.inbound_drop",
                    address = %address,
                    "Apple BLE central: inbound channel full or uninitialised"
                );
            }
        }

        // Kept registered so a future With-Response write doesn't crash on
        // missing selector. We use WriteWithoutResponse, so this is informational.
        extern "C" fn did_write_value_for_characteristic(
            _this: *mut AnyObject,
            _sel: Sel,
            _peripheral: *mut AnyObject,
            _characteristic: *mut AnyObject,
            _error: *mut AnyObject,
        ) {
        }

        extern "C" fn is_ready_to_send_write_without_response(
            _this: *mut AnyObject,
            _sel: Sel,
            peripheral: *mut AnyObject,
        ) {
            let address = unsafe { peripheral_identifier(peripheral) };
            if address.is_empty() {
                return;
            }
            let peer = connected_peers().lock_unpoisoned().get(&address).cloned();
            if let Some(peer) = peer {
                // Old delegates cannot drain a replacement connection's queue.
                if peer.peripheral.0 != peripheral || peer.delegate.0 != _this {
                    return;
                }
                let mut q = peer.pending_write.lock_unpoisoned();
                drain_peer_queue(&peer, &mut q);
            }
        }

        // The server replaced or removed its services (an Android server
        // closing and reopening keeps the radio link up). Without our
        // service the link carries nothing, so end it and let the scan loop
        // connect afresh.
        extern "C" fn did_modify_services(
            _this: *mut AnyObject,
            _sel: Sel,
            peripheral: *mut AnyObject,
            _invalidated: *mut AnyObject,
        ) {
            let address = unsafe { peripheral_identifier(peripheral) };
            if address.is_empty() {
                return;
            }
            let ours = connected_peers()
                .lock_unpoisoned()
                .get(&address)
                .is_some_and(|peer| peer.peripheral.0 == peripheral && peer.delegate.0 == _this);
            if !ours || unsafe { find_service(peripheral, RATSPEAK_SERVICE_UUID) }.is_some() {
                return;
            }
            tracing::info!(
                target: "ble_trace",
                step = "apple_connect.service_invalidated",
                address = %address,
                "Apple BLE central: the peer's service went away; reconnecting"
            );
            disconnect_peer(&address);
        }

        unsafe {
            builder.add_method(
                sel!(peripheral:didModifyServices:),
                did_modify_services
                    as extern "C" fn(*mut AnyObject, Sel, *mut AnyObject, *mut AnyObject),
            );
            builder.add_method(
                sel!(peripheral:didDiscoverServices:),
                did_discover_services
                    as extern "C" fn(*mut AnyObject, Sel, *mut AnyObject, *mut AnyObject),
            );
            builder.add_method(
                sel!(peripheral:didDiscoverCharacteristicsForService:error:),
                did_discover_characteristics
                    as extern "C" fn(
                        *mut AnyObject,
                        Sel,
                        *mut AnyObject,
                        *mut AnyObject,
                        *mut AnyObject,
                    ),
            );
            builder.add_method(
                sel!(peripheral:didUpdateNotificationStateForCharacteristic:error:),
                did_update_notification_state
                    as extern "C" fn(
                        *mut AnyObject,
                        Sel,
                        *mut AnyObject,
                        *mut AnyObject,
                        *mut AnyObject,
                    ),
            );
            builder.add_method(
                sel!(peripheral:didUpdateValueForCharacteristic:error:),
                did_update_value_for_characteristic
                    as extern "C" fn(
                        *mut AnyObject,
                        Sel,
                        *mut AnyObject,
                        *mut AnyObject,
                        *mut AnyObject,
                    ),
            );
            builder.add_method(
                sel!(peripheral:didWriteValueForCharacteristic:error:),
                did_write_value_for_characteristic
                    as extern "C" fn(
                        *mut AnyObject,
                        Sel,
                        *mut AnyObject,
                        *mut AnyObject,
                        *mut AnyObject,
                    ),
            );
            builder.add_method(
                sel!(peripheralIsReadyToSendWriteWithoutResponse:),
                is_ready_to_send_write_without_response
                    as extern "C" fn(*mut AnyObject, Sel, *mut AnyObject),
            );
        }
        builder.register()
    })
}

/// Call inside `autoreleasepool`: the CBUUIDs autorelease.
fn build_cbuuid_array(uuids: &[Uuid]) -> Retained<AnyObject> {
    let owned: Vec<_> = uuids.iter().map(cbuuid).collect();
    let refs: Vec<&AnyObject> = owned.iter().map(|u| &**u).collect();
    nsarray(&refs)
}

unsafe fn find_service(peripheral: *mut AnyObject, uuid: Uuid) -> Option<*mut AnyObject> {
    if peripheral.is_null() {
        return None;
    }
    unsafe {
        let services: *mut AnyObject = msg_send![&*peripheral, services];
        if services.is_null() {
            return None;
        }
        let count: usize = msg_send![&*services, count];
        for i in 0..count {
            let svc: *mut AnyObject = msg_send![&*services, objectAtIndex: i];
            if svc.is_null() {
                continue;
            }
            let cb_uuid: *mut AnyObject = msg_send![&*svc, UUID];
            if cb_uuid.is_null() {
                continue;
            }
            if cbuuid_matches(cb_uuid, uuid) {
                return Some(svc);
            }
        }
    }
    None
}

unsafe fn find_char(service: *mut AnyObject, uuid: Uuid) -> Option<*mut AnyObject> {
    if service.is_null() {
        return None;
    }
    unsafe {
        let chars: *mut AnyObject = msg_send![&*service, characteristics];
        if chars.is_null() {
            return None;
        }
        let count: usize = msg_send![&*chars, count];
        for i in 0..count {
            let ch: *mut AnyObject = msg_send![&*chars, objectAtIndex: i];
            if ch.is_null() {
                continue;
            }
            let cb_uuid: *mut AnyObject = msg_send![&*ch, UUID];
            if cb_uuid.is_null() {
                continue;
            }
            if cbuuid_matches(cb_uuid, uuid) {
                return Some(ch);
            }
        }
    }
    None
}

/// CBUUID's `UUIDString` returns whichever form (16-bit short or 128-bit)
/// CB canonicalised to.
unsafe fn cbuuid_matches(cb_uuid: *mut AnyObject, target: Uuid) -> bool {
    unsafe {
        let s_obj: *mut AnyObject = msg_send![&*cb_uuid, UUIDString];
        if s_obj.is_null() {
            return false;
        }
        let s = nsstring_to_string(s_obj);
        if let Ok(parsed) = Uuid::parse_str(&s) {
            return parsed == target;
        }
        if let Ok(expanded) = expand_short_uuid(&s) {
            return expanded == target;
        }
    }
    false
}

fn expand_short_uuid(s: &str) -> Result<Uuid, ()> {
    let hex = s.trim();
    match hex.len() {
        4 => {
            let v = u16::from_str_radix(hex, 16).map_err(|_| ())?;
            Uuid::parse_str(&format!("0000{v:04x}-0000-1000-8000-00805f9b34fb")).map_err(|_| ())
        }
        8 => {
            let v = u32::from_str_radix(hex, 16).map_err(|_| ())?;
            Uuid::parse_str(&format!("{v:08x}-0000-1000-8000-00805f9b34fb")).map_err(|_| ())
        }
        _ => Err(()),
    }
}

unsafe fn peripheral_identifier(peripheral: *mut AnyObject) -> String {
    if peripheral.is_null() {
        return String::new();
    }
    unsafe {
        let id_obj: *mut AnyObject = msg_send![&*peripheral, identifier];
        if id_obj.is_null() {
            return String::new();
        }
        let uuid_str: *mut AnyObject = msg_send![&*id_obj, UUIDString];
        nsstring_to_string(uuid_str)
    }
}

unsafe fn characteristic_value_bytes(characteristic: *mut AnyObject) -> Vec<u8> {
    if characteristic.is_null() {
        return Vec::new();
    }
    unsafe {
        let value: *mut AnyObject = msg_send![&*characteristic, value];
        if value.is_null() {
            return Vec::new();
        }
        let len: usize = msg_send![&*value, length];
        if len == 0 {
            return Vec::new();
        }
        let ptr: *const std::ffi::c_void = msg_send![&*value, bytes];
        if ptr.is_null() {
            return Vec::new();
        }
        std::slice::from_raw_parts(ptr as *const u8, len).to_vec()
    }
}

unsafe fn nserror_message(err: *mut AnyObject) -> String {
    if err.is_null() {
        return String::new();
    }
    unsafe {
        let desc: *mut AnyObject = msg_send![&*err, localizedDescription];
        nsstring_to_string(desc)
    }
}

unsafe fn nsstring_to_string(s: *mut AnyObject) -> String {
    if s.is_null() {
        return String::new();
    }
    unsafe {
        let utf8: *const std::ffi::c_char = msg_send![&*s, UTF8String];
        let len: usize = msg_send![&*s, lengthOfBytesUsingEncoding: 4usize];
        if utf8.is_null() || len == 0 {
            return String::new();
        }
        let bytes = std::slice::from_raw_parts(utf8 as *const u8, len);
        String::from_utf8_lossy(bytes).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cbuuid_filter_holds_no_extra_retains() {
        assert!(crate::apple_objc::tests::freed_on_drop(|| {
            autoreleasepool(|_| vec![build_cbuuid_array(&[RATSPEAK_RX_UUID, RATSPEAK_TX_UUID])])
        }));
    }

    #[test]
    fn expand_short_uuid_round_trip_16bit() {
        let u = expand_short_uuid("180D").expect("must parse");
        assert_eq!(
            u,
            Uuid::parse_str("0000180d-0000-1000-8000-00805f9b34fb").unwrap()
        );
    }

    #[test]
    fn expand_short_uuid_round_trip_32bit() {
        let u = expand_short_uuid("0000180D").expect("must parse");
        assert_eq!(
            u,
            Uuid::parse_str("0000180d-0000-1000-8000-00805f9b34fb").unwrap()
        );
    }

    #[test]
    fn expand_short_uuid_rejects_unsupported_lengths() {
        assert!(expand_short_uuid("180").is_err());
        assert!(expand_short_uuid("zzzz").is_err());
        assert!(expand_short_uuid("").is_err());
    }

    #[test]
    fn pending_install_and_resolve_round_trip() {
        let _ = pending().lock_unpoisoned().drain();
        let mut rx = install_pending("test-addr", CallbackKind::Connect);
        resolve_pending("test-addr", CallbackKind::Connect, Ok(()));
        let got = rx.try_recv().unwrap();
        assert!(got.is_ok());
    }

    #[test]
    fn pending_resolve_unknown_is_silent_noop() {
        resolve_pending("nope", CallbackKind::Notify, Err("ignored".into()));
    }

    #[test]
    fn classify_rotation_via_localized_description() {
        let r = classify_disconnect_reason(Some("The connection has timed out unexpectedly."));
        assert_eq!(r, DisconnectReason::Rotation);
    }

    #[test]
    fn classify_rotation_via_cb_error_constant() {
        let r =
            classify_disconnect_reason(Some("CBErrorPeripheralConnectionTimeout: connection lost"));
        assert_eq!(r, DisconnectReason::Rotation);
    }

    #[test]
    fn classify_rotation_is_case_insensitive() {
        let r = classify_disconnect_reason(Some("TIMED OUT UNEXPECTEDLY"));
        assert_eq!(r, DisconnectReason::Rotation);
    }

    #[test]
    fn classify_specified_device_disconnected_is_not_rotation() {
        // Generic remote-initiated disconnect must NOT clear reconnect backoff.
        let r = classify_disconnect_reason(Some("The specified device has disconnected from us."));
        assert_eq!(r, DisconnectReason::OtherError);
    }

    #[test]
    fn classify_other_error_fallthrough() {
        assert_eq!(
            classify_disconnect_reason(Some("Bluetooth radio off")),
            DisconnectReason::OtherError
        );
        assert_eq!(
            classify_disconnect_reason(None),
            DisconnectReason::OtherError
        );
    }

    #[test]
    fn restored_queue_drops_links_that_are_gone() {
        restored_adopted()
            .lock_unpoisoned()
            .push("restored-gone".into());
        assert!(take_restored_adopted().is_empty());
        assert!(
            !restored_adopted()
                .lock_unpoisoned()
                .iter()
                .any(|a| a == "restored-gone")
        );
    }

    #[test]
    fn only_tracked_links_leave_a_disconnect_reason() {
        remember_disconnect_reason(false, "addr-untracked", DisconnectReason::Rotation);
        assert_eq!(take_last_disconnect_reason("addr-untracked"), None);
        remember_disconnect_reason(true, "addr-tracked", DisconnectReason::Rotation);
        assert_eq!(
            take_last_disconnect_reason("addr-tracked"),
            Some(DisconnectReason::Rotation)
        );
    }

    #[test]
    fn last_disconnect_reason_round_trip() {
        let _ = last_disconnect_reason().lock_unpoisoned().remove("addr-x");
        last_disconnect_reason()
            .lock_unpoisoned()
            .insert("addr-x".into(), DisconnectReason::Rotation);
        let got = take_last_disconnect_reason("addr-x");
        assert_eq!(got, Some(DisconnectReason::Rotation));
        assert_eq!(take_last_disconnect_reason("addr-x"), None);
    }
}
