//! RNode, Serial and KISS over Android USB host access through JNI to
//! `UsbManager`. Supported adapters: a single CDC-ACM function, CP2102
//! (`10c4:ea60`), and the FTDI and CH34x drivers of usbserial4a.
//! Setup requires successful 8N1 configuration and matched DTR/RTS assertion,
//! defaulting to 115200 baud; enumeration alone does not establish compatibility.

use rns_transport::messages::{InterfacePacketCapacity, InterfaceTransportSender};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{mpsc, watch};

use crate::android_usb_lifecycle::{
    OwnedUsbIo, PortIoAction, UsbApplicationQueue, UsbConnectionCleanup, UsbConnectionLifecycle,
    UsbDeviceCandidate, UsbDeviceResolutionError, UsbDeviceSelector, UsbInboundOutcome,
    UsbInboundState, UsbIoEvent, UsbLeaseTable, UsbRNodeCapabilityStartupError,
    UsbReadDrainOutcome, UsbReadResult, UsbReaderBackend, UsbShutdownReport, UsbTransferError,
    UsbTxGate, UsbTxPumpExit, UsbWritePhase, UsbWriterBackend, drain_usb_reader_tail,
    forward_usb_read_chunk, port_io_action, resolve_usb_device, run_usb_rnode_capability_startup,
    run_usb_rnode_startup, run_usb_tx_pump, spawn_owned_usb_io, usb_bulk_read_size,
};
use crate::android_usb_setup::{
    UsbEndpointDescriptor, UsbInterfaceDescriptor, UsbSerialKind, UsbSerialLine,
    configure_serial_port, select_serial_port, strip_ftdi_status, usb_read_timeout_ms,
    usb_write_chunk, usb_write_chunk_size,
};
#[cfg(test)]
use crate::kiss;
use crate::rnode::{
    self, RNodeDriverShutdown, RNodeRuntimeReason, RNodeSpawnError, RNodeStartupOptions,
    RNodeTransportClass, SpawnedRNodeInterface,
};
use crate::rnode_capabilities::RNodeRadioAdmission;
use crate::rnode_protocol::{RNodeProtocolState, RNodeProtocolTarget};
use crate::traits::{
    InterfaceDirection, InterfaceError, InterfaceHandle, InterfaceId, InterfaceMode,
};
use rns_transport::messages::TransportMessage;

pub const BAUD_RATE: u32 = 115_200;
const USB_WRITE_QUEUE: usize = 64;
const USB_READ_QUEUE: usize = 64;
const USB_WRITE_TIMEOUT_MS: i32 = 1_000;
const USB_DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_millis(USB_WRITE_TIMEOUT_MS as u64);
const USB_STARTUP_ACK_DEADLINE: Duration = Duration::from_secs(2);
const USB_CAPABILITY_RESPONSE_DEADLINE: Duration = Duration::from_secs(5);
const USB_DETACH_ACK_DEADLINE: Duration = Duration::from_millis(500);
const USB_WORKER_JOIN_DEADLINE: Duration = Duration::from_millis(1_250);
const USB_RECONNECT_DELAY: Duration = Duration::from_secs(rnode::RECONNECT_WAIT);

/// Vendor-ID allowlist used to filter and label enumerated USB devices.
/// This is an enumeration inventory, not a driver compatibility promise.
/// Connection requires CDC-ACM or supported CP210x setup and RNode protocol.
pub const KNOWN_VIDS: &[(u16, &str)] = crate::android_usb_setup::KNOWN_USB_VIDS;

#[derive(Clone, Debug)]
enum AndroidUsbShutdownStatus {
    Running,
    Complete(Arc<UsbShutdownReport>),
}

#[derive(Clone)]
struct AndroidUsbStopHandle {
    stop_tx: mpsc::Sender<()>,
    status: watch::Receiver<AndroidUsbShutdownStatus>,
}

type AndroidUsbRNodeStopRegistry = Mutex<HashMap<InterfaceId, AndroidUsbStopHandle>>;

fn android_usb_rnode_stop_registry() -> &'static AndroidUsbRNodeStopRegistry {
    static REGISTRY: OnceLock<AndroidUsbRNodeStopRegistry> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

struct AndroidUsbRNodeStopRegistryGuard {
    id: InterfaceId,
    stop_tx: mpsc::Sender<()>,
    status: watch::Receiver<AndroidUsbShutdownStatus>,
}

impl Drop for AndroidUsbRNodeStopRegistryGuard {
    fn drop(&mut self) {
        if matches!(
            self.status.borrow().clone(),
            AndroidUsbShutdownStatus::Complete(report) if report.is_quarantined()
        ) {
            // Preserve the exact-ID failed outcome. The device-name
            // quarantine separately blocks a competing reopen.
            return;
        }
        let mut registry = android_usb_rnode_stop_registry()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let owns_entry = registry
            .get(&self.id)
            .is_some_and(|registered| registered.stop_tx.same_channel(&self.stop_tx));
        if owns_entry {
            registry.remove(&self.id);
        }
    }
}

fn register_android_usb_rnode_stop(
    id: InterfaceId,
    stop_tx: mpsc::Sender<()>,
    status: watch::Receiver<AndroidUsbShutdownStatus>,
) -> AndroidUsbRNodeStopRegistryGuard {
    let guard_status = status.clone();
    android_usb_rnode_stop_registry()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(
            id,
            AndroidUsbStopHandle {
                stop_tx: stop_tx.clone(),
                status,
            },
        );
    AndroidUsbRNodeStopRegistryGuard {
        id,
        stop_tx,
        status: guard_status,
    }
}

fn request_android_usb_rnode_stop(id: InterfaceId) -> Option<AndroidUsbStopHandle> {
    let stop_handle = android_usb_rnode_stop_registry()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&id)
        .cloned();
    let Some(stop_handle) = stop_handle else {
        tracing::debug!(id, "Android USB RNode stop requested for unknown interface");
        return None;
    };
    match stop_handle.stop_tx.try_send(()) {
        Ok(()) => tracing::info!(id, "Android USB RNode stop signal sent"),
        Err(mpsc::error::TrySendError::Full(_)) => {
            tracing::debug!(id, "Android USB RNode stop signal already pending")
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            tracing::debug!(id, "Android USB RNode stop signal receiver already closed")
        }
    }
    Some(stop_handle)
}

/// Compatibility stop request for the currently registered Android USB RNode.
///
/// New owners should retain [`crate::rnode::RNodeDriverHandle`] and call
/// [`crate::rnode::RNodeDriverHandle::request_shutdown`] so later ID reuse
/// cannot redirect the request. The acknowledged compatibility form below
/// remains available to existing runtime callers.
pub fn stop_android_usb_rnode_interface(id: InterfaceId) {
    let _ = request_android_usb_rnode_stop(id);
}

/// Request stop and wait for the owner's shutdown report. A successful result
/// means workers joined and ownership closed; unresolved ownership is
/// quarantined and reported as an error. Unknown IDs return `Ok(())`.
pub async fn stop_android_usb_rnode_interface_and_wait(id: InterfaceId) -> Result<(), String> {
    let Some(mut stop_handle) = request_android_usb_rnode_stop(id) else {
        return Ok(());
    };
    loop {
        match stop_handle.status.borrow().clone() {
            AndroidUsbShutdownStatus::Running => {}
            AndroidUsbShutdownStatus::Complete(report) => {
                return report.as_result();
            }
        }
        if stop_handle.status.changed().await.is_err() {
            return Err("Android USB owner ended without a shutdown outcome".into());
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct UsbSerialDevice {
    pub device_name: String,
    pub vid: u16,
    pub pid: u16,
    /// Available only after Android grants permission; absent is not a match.
    #[serde(default)]
    pub serial_number: Option<String>,
    #[serde(default)]
    pub has_permission: bool,
    pub chipset: String,
    pub manufacturer: String,
    pub product: String,
}

#[derive(Debug, Clone)]
pub struct AndroidUsbDeviceSelector {
    pub device_name: String,
    pub vendor_id: Option<u16>,
    pub product_id: Option<u16>,
    pub serial_number: Option<String>,
}

impl AndroidUsbDeviceSelector {
    pub fn legacy(device_name: impl Into<String>) -> Self {
        Self {
            device_name: device_name.into(),
            vendor_id: None,
            product_id: None,
            serial_number: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, thiserror::Error)]
pub enum AndroidUsbDeviceResolveError {
    #[error("configured Android USB device is not attached")]
    NotFound,
    #[error("configured Android USB selector is ambiguous")]
    Ambiguous,
    #[error("Android USB permission is required")]
    PermissionRequired,
}

#[derive(Debug, Clone)]
pub struct AndroidUsbConfig {
    pub name: String,
    pub device_name: String,
    /// Stable selector learned/persisted by the application. VID and PID must
    /// either both be set or both be absent; serial further disambiguates.
    pub device_vendor_id: Option<u16>,
    pub device_product_id: Option<u16>,
    pub device_serial_number: Option<String>,
    pub baud_rate: u32,
    pub frequency: u32,
    pub bandwidth: u32,
    pub spreading_factor: u8,
    pub coding_rate: u8,
    pub tx_power: u8,
    pub mode: InterfaceMode,
    /// Gate each TX on the radio's CMD_READY. Python default: off.
    pub flow_control: bool,
    /// Short-term airtime cap, percent (0.0..=100.0). `None` sends no command
    /// and leaves the device's corresponding setting unchanged.
    pub st_alock: Option<f64>,
    /// Long-term airtime cap, percent (0.0..=100.0). `None` sends no command
    /// and leaves the device's corresponding setting unchanged.
    pub lt_alock: Option<f64>,
    /// Station-ID beacon: seconds between IDs, sent only after data TX.
    pub id_interval: Option<u64>,
    pub id_callsign: Option<Vec<u8>>,
}

impl AndroidUsbConfig {
    pub fn new(name: &str, device_name: &str) -> Self {
        Self {
            name: name.to_string(),
            device_name: device_name.to_string(),
            device_vendor_id: None,
            device_product_id: None,
            device_serial_number: None,
            baud_rate: BAUD_RATE,
            frequency: 915_000_000,
            bandwidth: 125_000,
            spreading_factor: 8,
            coding_rate: 6,
            tx_power: 17,
            mode: InterfaceMode::Full,
            flow_control: false,
            st_alock: None,
            lt_alock: None,
            id_interval: None,
            id_callsign: None,
        }
    }

    pub fn set_device_selector(&mut self, selector: AndroidUsbDeviceSelector) {
        self.device_name = selector.device_name;
        self.device_vendor_id = selector.vendor_id;
        self.device_product_id = selector.product_id;
        self.device_serial_number = selector.serial_number;
    }

    /// Validate RF and airtime settings before opening the physical device.
    pub fn validate(&self) -> Result<(), rnode::RNodeConfigValidationError> {
        rnode_config_from_android_usb_config(self).validate()
    }

    fn validate_device_selector(&self) -> Result<(), InterfaceError> {
        if self.device_vendor_id.is_some() != self.device_product_id.is_some() {
            return Err(InterfaceError::SendFailed(
                "Android USB vendor and product IDs must be configured together".into(),
            ));
        }
        Ok(())
    }

    fn selector(&self) -> UsbDeviceSelector {
        UsbDeviceSelector {
            legacy_device_name: self.device_name.clone(),
            vendor_id: self.device_vendor_id,
            product_id: self.device_product_id,
            serial_number: self.device_serial_number.clone(),
        }
    }

    fn apply_selector(&mut self, selector: UsbDeviceSelector) {
        self.device_name = selector.legacy_device_name;
        self.device_vendor_id = selector.vendor_id;
        self.device_product_id = selector.product_id;
        self.device_serial_number = selector.serial_number;
    }
}

fn rnode_config_from_android_usb_config(config: &AndroidUsbConfig) -> rnode::RNodeConfig {
    let mut rnode = rnode::RNodeConfig::new(&config.name, &config.device_name);
    rnode.baud_rate = config.baud_rate;
    rnode.frequency = config.frequency;
    rnode.bandwidth = config.bandwidth;
    rnode.spreading_factor = config.spreading_factor;
    rnode.coding_rate = config.coding_rate;
    rnode.tx_power = config.tx_power;
    rnode.mode = config.mode;
    rnode.flow_control = config.flow_control;
    rnode.st_alock = config.st_alock;
    rnode.lt_alock = config.lt_alock;
    rnode.id_interval = config.id_interval;
    rnode.id_callsign = config.id_callsign.clone();
    rnode
}

use jni::JavaVM;
use jni::objects::{GlobalRef, JObject, JValue};

static JAVA_VM: OnceLock<JavaVM> = OnceLock::new();
static APP_CONTEXT: OnceLock<GlobalRef> = OnceLock::new();

/// Stash JavaVM (wired from `JNI_OnLoad`); Application context fetched lazily
/// via `ActivityThread.currentApplication()` so callers don't thread it through.
pub fn init_vm(vm: JavaVM) {
    let _ = JAVA_VM.set(vm);
}

/// Shared JavaVM accessor (e.g. `auto.rs::get_link_local_addrs_android`).
/// `None` until `init_vm` has run.
pub fn java_vm() -> Option<&'static JavaVM> {
    JAVA_VM.get()
}

fn with_env<F, R>(f: F) -> Result<R, String>
where
    F: FnOnce(&jni::JNIEnv) -> Result<R, String>,
{
    let vm = JAVA_VM.get().ok_or("JavaVM not initialized for USB")?;
    let env = vm
        .attach_current_thread()
        .map_err(|e| format!("JNI: {e}"))?;
    f(&env)
}

/// Lazily resolve the Application context; cached after first resolution.
fn ensure_app_context(env: &jni::JNIEnv) -> Result<&'static GlobalRef, String> {
    if let Some(ctx) = APP_CONTEXT.get() {
        return Ok(ctx);
    }
    let activity_thread = env
        .find_class("android/app/ActivityThread")
        .map_err(|e| format!("ActivityThread class: {e}"))?;
    let app = env
        .call_static_method(
            activity_thread,
            "currentApplication",
            "()Landroid/app/Application;",
            &[],
        )
        .map_err(|e| format!("currentApplication: {e}"))?
        .l()
        .map_err(|e| format!("currentApplication object: {e}"))?;
    if app.is_null() {
        return Err("ActivityThread.currentApplication() returned null".into());
    }
    let global = env
        .new_global_ref(app)
        .map_err(|e| format!("new_global_ref(application): {e}"))?;
    let _ = APP_CONTEXT.set(global);
    APP_CONTEXT
        .get()
        .ok_or_else(|| "APP_CONTEXT race".to_string())
}

fn optional_usb_string(env: &jni::JNIEnv, device: &JObject<'_>, method: &str) -> Option<String> {
    let value = match env.call_method(*device, method, "()Ljava/lang/String;", &[]) {
        Ok(value) => value.l().ok(),
        Err(_) => {
            clear_pending_jni_exception(env);
            None
        }
    }?;
    if value.is_null() {
        return None;
    }
    env.get_string(value.into()).ok().map(Into::into)
}

pub async fn enumerate_usb_devices() -> Result<Vec<UsbSerialDevice>, String> {
    tokio::task::spawn_blocking(|| {
        with_env(|env| {
            let ctx = ensure_app_context(env)?;
            let usb_str = env.new_string("usb").map_err(|e| format!("{e}"))?;
            let usb_mgr = env
                .call_method(
                    ctx.as_obj(),
                    "getSystemService",
                    "(Ljava/lang/String;)Ljava/lang/Object;",
                    &[JValue::Object(usb_str.into())],
                )
                .map_err(|e| format!("{e}"))?
                .l()
                .map_err(|e| format!("{e}"))?;

            let device_map = env
                .call_method(usb_mgr, "getDeviceList", "()Ljava/util/HashMap;", &[])
                .map_err(|e| format!("{e}"))?
                .l()
                .map_err(|e| format!("{e}"))?;
            let values = env
                .call_method(device_map, "values", "()Ljava/util/Collection;", &[])
                .map_err(|e| format!("{e}"))?
                .l()
                .map_err(|e| format!("{e}"))?;
            let iter = env
                .call_method(values, "iterator", "()Ljava/util/Iterator;", &[])
                .map_err(|e| format!("{e}"))?
                .l()
                .map_err(|e| format!("{e}"))?;

            let mut devices = Vec::new();
            loop {
                let has_next = env
                    .call_method(iter, "hasNext", "()Z", &[])
                    .map_err(|e| format!("{e}"))?
                    .z()
                    .map_err(|e| format!("{e}"))?;
                if !has_next {
                    break;
                }

                let device = env
                    .call_method(iter, "next", "()Ljava/lang/Object;", &[])
                    .map_err(|e| format!("{e}"))?
                    .l()
                    .map_err(|e| format!("{e}"))?;
                let vid = env
                    .call_method(device, "getVendorId", "()I", &[])
                    .map_err(|e| format!("{e}"))?
                    .i()
                    .map_err(|e| format!("{e}"))? as u16;
                let pid = env
                    .call_method(device, "getProductId", "()I", &[])
                    .map_err(|e| format!("{e}"))?
                    .i()
                    .map_err(|e| format!("{e}"))? as u16;
                let name_js = env
                    .call_method(device, "getDeviceName", "()Ljava/lang/String;", &[])
                    .map_err(|e| format!("{e}"))?
                    .l()
                    .map_err(|e| format!("{e}"))?;
                let name: String = env
                    .get_string(name_js.into())
                    .map(|s| s.into())
                    .unwrap_or_default();
                let has_permission = env
                    .call_method(
                        usb_mgr,
                        "hasPermission",
                        "(Landroid/hardware/usb/UsbDevice;)Z",
                        &[JValue::Object(device)],
                    )
                    .ok()
                    .and_then(|value| value.z().ok())
                    .unwrap_or(false);
                clear_pending_jni_exception(env);
                let serial_number = has_permission
                    .then(|| optional_usb_string(env, &device, "getSerialNumber"))
                    .flatten();
                let manufacturer =
                    optional_usb_string(env, &device, "getManufacturerName").unwrap_or_default();
                let product =
                    optional_usb_string(env, &device, "getProductName").unwrap_or_default();

                let chipset = KNOWN_VIDS
                    .iter()
                    .find(|(v, _)| *v == vid)
                    .map(|(_, n)| n.to_string())
                    .unwrap_or_default();

                if !chipset.is_empty() {
                    devices.push(UsbSerialDevice {
                        device_name: name,
                        vid,
                        pid,
                        serial_number,
                        has_permission,
                        chipset,
                        manufacturer,
                        product,
                    });
                }
            }
            Ok(devices)
        })
    })
    .await
    .map_err(|e| format!("{e}"))?
}

async fn resolve_android_usb_selector(
    selector: &UsbDeviceSelector,
) -> Result<(String, UsbDeviceSelector), UsbDeviceResolutionError> {
    let devices = enumerate_usb_devices()
        .await
        .map_err(|_| UsbDeviceResolutionError::NotFound)?;
    let candidates: Vec<_> = devices
        .into_iter()
        .map(|device| UsbDeviceCandidate {
            device_name: device.device_name,
            vendor_id: device.vid,
            product_id: device.pid,
            serial_number: device.serial_number,
            has_permission: device.has_permission,
        })
        .collect();
    resolve_usb_device(selector, &candidates)
        .map(|(candidate, learned)| (candidate.device_name, learned))
}

/// Resolve a legacy or stable selector against the current Android device
/// inventory and return its stable identity plus the current opaque path hint.
///
/// Applications must persist `vendor_id`, `product_id`, and the optional
/// `serial_number`. They may retain `device_name` only as the last-attached
/// fallback hint needed to migrate legacy configurations; it is not durable
/// identity and must never be displayed. Errors deliberately contain no raw
/// path. Resolution fails closed on ambiguity and before permission is granted.
pub async fn resolve_android_usb_device_selector(
    selector: &AndroidUsbDeviceSelector,
) -> Result<AndroidUsbDeviceSelector, AndroidUsbDeviceResolveError> {
    let internal = UsbDeviceSelector {
        legacy_device_name: selector.device_name.clone(),
        vendor_id: selector.vendor_id,
        product_id: selector.product_id,
        serial_number: selector.serial_number.clone(),
    };
    let (_, learned) =
        resolve_android_usb_selector(&internal)
            .await
            .map_err(|error| match error {
                UsbDeviceResolutionError::NotFound => AndroidUsbDeviceResolveError::NotFound,
                UsbDeviceResolutionError::Ambiguous { .. } => {
                    AndroidUsbDeviceResolveError::Ambiguous
                }
                UsbDeviceResolutionError::PermissionRequired { .. } => {
                    AndroidUsbDeviceResolveError::PermissionRequired
                }
            })?;
    Ok(AndroidUsbDeviceSelector {
        device_name: learned.legacy_device_name,
        vendor_id: learned.vendor_id,
        product_id: learned.product_id,
        serial_number: learned.serial_number,
    })
}

/// Return whether Android has already granted this app access to `device_name`.
/// This is a permission probe and never opens a prompt. The embedding Activity
/// bridge is responsible for requesting access.
pub async fn has_usb_permission(device_name: &str) -> Result<bool, String> {
    let dev_name = device_name.to_string();
    tokio::task::spawn_blocking(move || {
        with_env(|env| {
            let ctx = ensure_app_context(env)?;
            let usb_str = env.new_string("usb").map_err(|e| format!("{e}"))?;
            let usb_mgr = env
                .call_method(
                    ctx.as_obj(),
                    "getSystemService",
                    "(Ljava/lang/String;)Ljava/lang/Object;",
                    &[JValue::Object(usb_str.into())],
                )
                .map_err(|e| format!("{e}"))?
                .l()
                .map_err(|e| format!("{e}"))?;

            let device_map = env
                .call_method(usb_mgr, "getDeviceList", "()Ljava/util/HashMap;", &[])
                .map_err(|e| format!("{e}"))?
                .l()
                .map_err(|e| format!("{e}"))?;
            let key = env.new_string(&dev_name).map_err(|e| format!("{e}"))?;
            let device = env
                .call_method(
                    device_map,
                    "get",
                    "(Ljava/lang/Object;)Ljava/lang/Object;",
                    &[JValue::Object(key.into())],
                )
                .map_err(|e| format!("{e}"))?
                .l()
                .map_err(|e| format!("{e}"))?;

            if device.is_null() {
                return Err("configured Android USB device is not attached".into());
            }

            env.call_method(
                usb_mgr,
                "hasPermission",
                "(Landroid/hardware/usb/UsbDevice;)Z",
                &[JValue::Object(device)],
            )
            .map_err(|e| format!("{e}"))?
            .z()
            .map_err(|e| format!("{e}"))
        })
    })
    .await
    .map_err(|e| format!("{e}"))?
}

/// Backwards-compatible name retained for downstream callers. This function
/// has never requested permission; use [`has_usb_permission`] in new code.
#[deprecated(note = "this is a permission probe; use has_usb_permission")]
pub async fn request_usb_permission(device_name: &str) -> Result<bool, String> {
    has_usb_permission(device_name).await
}

fn clear_pending_jni_exception(env: &jni::JNIEnv) {
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
}

fn jni_failure(env: &jni::JNIEnv, context: &str, error: impl std::fmt::Display) -> String {
    clear_pending_jni_exception(env);
    format!("{context}: {error}")
}

fn usb_int_property(env: &jni::JNIEnv, object: JObject<'_>, method: &str) -> Result<i32, String> {
    env.call_method(object, method, "()I", &[])
        .map_err(|error| jni_failure(env, method, error))?
        .i()
        .map_err(|error| jni_failure(env, method, error))
}

struct JniUsbConnectionOwner {
    connection: Option<GlobalRef>,
    claimed_interfaces: Vec<GlobalRef>,
    device_name: String,
    lease_phase: JniUsbLeasePhase,
    attached: Arc<AtomicBool>,
}

struct JniUsbWriter {
    connection: Option<GlobalRef>,
    endpoint: Option<GlobalRef>,
    /// Per-transfer cap for devices that need it; callers loop on short writes.
    write_chunk: Option<usize>,
}

struct JniUsbReader {
    connection: Option<GlobalRef>,
    endpoint: Option<GlobalRef>,
    device_name: String,
    attached: Arc<AtomicBool>,
    idle_polls: u8,
    read_size: i32,
    read_timeout_ms: i32,
    /// FTDI prefixes each bulk IN packet of this size with two status bytes.
    ftdi_packet_size: Option<usize>,
}

struct PendingAndroidUsbOpen {
    resources: Option<(JniUsbConnectionOwner, JniUsbWriter, JniUsbReader)>,
}

impl PendingAndroidUsbOpen {
    fn new(resources: (JniUsbConnectionOwner, JniUsbWriter, JniUsbReader)) -> Self {
        Self {
            resources: Some(resources),
        }
    }

    fn into_resources(
        mut self,
    ) -> Result<(JniUsbConnectionOwner, JniUsbWriter, JniUsbReader), String> {
        self.resources
            .take()
            .ok_or_else(|| "Android USB open handoff was already consumed".into())
    }
}

impl Drop for PendingAndroidUsbOpen {
    fn drop(&mut self) {
        let Some((owner, writer, reader)) = self.resources.take() else {
            return;
        };
        drop(reader);
        drop(writer);
        let error = cleanup_failed_android_usb_open(
            owner,
            "Android USB open result receiver was cancelled".into(),
        );
        tracing::warn!(error = %error, "cleaned up abandoned Android USB open");
    }
}

#[derive(Clone, Copy)]
enum JniUsbLeasePhase {
    Opening,
    Active,
}

struct JniUsbQuarantinedSession {
    _owner: Option<JniUsbConnectionOwner>,
    _reason: String,
}

type AndroidUsbLeaseRegistry = Mutex<UsbLeaseTable<JniUsbQuarantinedSession>>;

fn android_usb_lease_registry() -> &'static AndroidUsbLeaseRegistry {
    static REGISTRY: OnceLock<AndroidUsbLeaseRegistry> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(UsbLeaseTable::default()))
}

type AndroidUsbPresenceRegistry = Mutex<HashMap<String, Arc<AtomicBool>>>;

fn android_usb_presence_registry() -> &'static AndroidUsbPresenceRegistry {
    static REGISTRY: OnceLock<AndroidUsbPresenceRegistry> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn android_usb_change_sender() -> &'static watch::Sender<u64> {
    static SENDER: OnceLock<watch::Sender<u64>> = OnceLock::new();
    SENDER.get_or_init(|| watch::channel(0).0)
}

/// Wake configured USB reconnect loops after an Android attach or permission
/// result. Resolution is repeated and remains unique-match/fail-closed.
pub fn notify_android_usb_devices_changed() {
    let sender = android_usb_change_sender();
    let next = (*sender.borrow()).wrapping_add(1);
    sender.send_replace(next);
}

fn register_android_usb_presence(device_name: &str, attached: Arc<AtomicBool>) {
    android_usb_presence_registry()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(device_name.to_string(), attached);
}

fn unregister_android_usb_presence(device_name: &str, attached: &Arc<AtomicBool>) {
    let mut registry = android_usb_presence_registry()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if registry
        .get(device_name)
        .is_some_and(|current| Arc::ptr_eq(current, attached))
    {
        registry.remove(device_name);
    }
}

/// Mark the currently registered connection for `device_name` as detached
/// and wake reconnect loops. Unknown paths are ignored. Selection uses the
/// path alone; callers must supply the current detach notification.
pub fn notify_android_usb_device_detached(device_name: &str) {
    if let Some(attached) = android_usb_presence_registry()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(device_name)
        .cloned()
    {
        attached.store(false, Ordering::Release);
    }
    notify_android_usb_devices_changed();
}

fn reserve_android_usb_opening(device_name: &str) -> Result<(), String> {
    android_usb_lease_registry()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .reserve_opening(device_name)
}

fn activate_android_usb_lease(owner: &mut JniUsbConnectionOwner) -> Result<(), String> {
    android_usb_lease_registry()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .activate(&owner.device_name)?;
    owner.lease_phase = JniUsbLeasePhase::Active;
    Ok(())
}

fn release_android_usb_lease(device_name: &str, phase: JniUsbLeasePhase) -> Result<(), String> {
    let mut leases = android_usb_lease_registry()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match phase {
        JniUsbLeasePhase::Opening => leases.release_opening(device_name),
        JniUsbLeasePhase::Active => leases.release_active(device_name),
    }
}

fn retain_android_usb_owner(owner: JniUsbConnectionOwner, reason: String) {
    let device_name = owner.device_name.clone();
    android_usb_lease_registry()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .quarantine(
            &device_name,
            JniUsbQuarantinedSession {
                _owner: Some(owner),
                _reason: reason.clone(),
            },
        );
    tracing::error!(
        reason = %reason,
        "Android USB ownership quarantined; reopen is blocked for this process"
    );
}

fn retain_android_usb_unproven_session(device_name: &str, reason: String) {
    android_usb_lease_registry()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .quarantine(
            device_name,
            JniUsbQuarantinedSession {
                _owner: None,
                _reason: reason.clone(),
            },
        );
    tracing::error!(
        reason = %reason,
        "Android USB open state is unproven; device permanently quarantined"
    );
}

fn drop_worker_global_refs_attached(
    connection: &mut Option<GlobalRef>,
    endpoint: &mut Option<GlobalRef>,
) {
    let connection = connection.take();
    let endpoint = endpoint.take();
    if let Some(vm) = JAVA_VM.get()
        && let Ok(env) = vm.attach_current_thread()
    {
        drop(endpoint);
        drop(connection);
        drop(env);
        return;
    }
    drop(endpoint);
    drop(connection);
}

impl Drop for JniUsbWriter {
    fn drop(&mut self) {
        drop_worker_global_refs_attached(&mut self.connection, &mut self.endpoint);
    }
}

impl Drop for JniUsbReader {
    fn drop(&mut self) {
        drop_worker_global_refs_attached(&mut self.connection, &mut self.endpoint);
    }
}

impl UsbWriterBackend for JniUsbWriter {
    fn transfer(&mut self, bytes: &[u8], timeout: Duration) -> Result<i32, UsbTransferError> {
        let vm = JAVA_VM.get().ok_or_else(|| {
            UsbTransferError::Backend("JavaVM not initialized for USB write".into())
        })?;
        let env = vm
            .attach_current_thread()
            .map_err(|error| UsbTransferError::Backend(format!("JNI attach: {error}")))?;
        let connection = self.connection.as_ref().ok_or_else(|| {
            UsbTransferError::Backend("USB writer connection already released".into())
        })?;
        let endpoint = self.endpoint.as_ref().ok_or_else(|| {
            UsbTransferError::Backend("USB writer endpoint already released".into())
        })?;
        let bytes = usb_write_chunk(bytes, self.write_chunk);
        let length = i32::try_from(bytes.len()).map_err(|_| {
            UsbTransferError::Backend(format!(
                "USB write length {} exceeds Android's signed limit",
                bytes.len()
            ))
        })?;
        let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as i32;
        if timeout_ms <= 0 {
            return Err(UsbTransferError::Backend(
                "USB write timeout budget is below one millisecond".into(),
            ));
        }
        let buffer = env.byte_array_from_slice(bytes).map_err(|error| {
            UsbTransferError::Backend(jni_failure(&env, "USB write buffer allocation", error))
        })?;
        let value = env
            .call_method(
                connection.as_obj(),
                "bulkTransfer",
                "(Landroid/hardware/usb/UsbEndpoint;[BII)I",
                &[
                    JValue::Object(endpoint.as_obj()),
                    JValue::Object(buffer.into()),
                    JValue::Int(length),
                    JValue::Int(timeout_ms),
                ],
            )
            .map_err(|error| {
                UsbTransferError::Backend(jni_failure(&env, "USB bulk write", error))
            })?;
        value.i().map_err(|_| {
            clear_pending_jni_exception(&env);
            UsbTransferError::WrongReturnType
        })
    }
}

impl UsbReaderBackend for JniUsbReader {
    fn read(&mut self) -> Result<UsbReadResult, String> {
        if !self.attached.load(Ordering::Acquire) {
            return Err("Android USB device detached".into());
        }
        let read_size = self.read_size;
        with_env(|env| {
            let connection = self
                .connection
                .as_ref()
                .ok_or("USB reader connection already released")?;
            let endpoint = self
                .endpoint
                .as_ref()
                .ok_or("USB reader endpoint already released")?;
            let buffer = env
                .new_byte_array(read_size)
                .map_err(|error| jni_failure(env, "USB read buffer allocation", error))?;
            let value = env
                .call_method(
                    connection.as_obj(),
                    "bulkTransfer",
                    "(Landroid/hardware/usb/UsbEndpoint;[BII)I",
                    &[
                        JValue::Object(endpoint.as_obj()),
                        JValue::Object(buffer.into()),
                        JValue::Int(read_size),
                        JValue::Int(self.read_timeout_ms),
                    ],
                )
                .map_err(|error| jni_failure(env, "USB bulk read", error))?;
            let read = value
                .i()
                .map_err(|error| jni_failure(env, "USB bulk read result", error))?;
            if read > read_size {
                return Err(format!(
                    "USB bulk read returned invalid length {read} (capacity {read_size})"
                ));
            }
            let data = if read > 0 {
                let bytes = env
                    .convert_byte_array(buffer)
                    .map_err(|error| jni_failure(env, "USB read buffer conversion", error))?;
                let bytes = &bytes[..read as usize];
                match self.ftdi_packet_size {
                    Some(packet) => strip_ftdi_status(bytes, packet),
                    None => bytes.to_vec(),
                }
            } else {
                Vec::new()
            };
            if data.is_empty() {
                self.idle_polls = self.idle_polls.saturating_add(1);
                if self.idle_polls >= 10 {
                    self.idle_polls = 0;
                    let ctx = ensure_app_context(env)?;
                    let usb_str = env
                        .new_string("usb")
                        .map_err(|error| jni_failure(env, "USB service string", error))?;
                    let usb_mgr = env
                        .call_method(
                            ctx.as_obj(),
                            "getSystemService",
                            "(Ljava/lang/String;)Ljava/lang/Object;",
                            &[JValue::Object(usb_str.into())],
                        )
                        .map_err(|error| jni_failure(env, "getSystemService(usb)", error))?
                        .l()
                        .map_err(|error| jni_failure(env, "USB manager object", error))?;
                    let device_map = env
                        .call_method(usb_mgr, "getDeviceList", "()Ljava/util/HashMap;", &[])
                        .map_err(|error| jni_failure(env, "getDeviceList", error))?
                        .l()
                        .map_err(|error| jni_failure(env, "USB device map", error))?;
                    let key = env
                        .new_string(&self.device_name)
                        .map_err(|error| jni_failure(env, "USB device-name string", error))?;
                    let current = env
                        .call_method(
                            device_map,
                            "get",
                            "(Ljava/lang/Object;)Ljava/lang/Object;",
                            &[JValue::Object(key.into())],
                        )
                        .map_err(|error| jni_failure(env, "USB device lookup", error))?
                        .l()
                        .map_err(|error| jni_failure(env, "USB device object", error))?;
                    if current.is_null() {
                        self.attached.store(false, Ordering::Release);
                        return Err("Android USB device detached".into());
                    }
                }
                return Ok(UsbReadResult::Idle);
            }
            self.idle_polls = 0;
            Ok(UsbReadResult::Data(data))
        })
    }
}

impl UsbConnectionLifecycle for JniUsbConnectionOwner {
    fn release_and_close(mut self) -> UsbConnectionCleanup<Self> {
        let Some(vm) = JAVA_VM.get() else {
            let error = "JavaVM not initialized for USB cleanup".to_string();
            return UsbConnectionCleanup::Unclosed {
                owner: self,
                release_interface: Err(error.clone()),
                close_connection: error,
            };
        };
        let env = match vm.attach_current_thread() {
            Ok(env) => env,
            Err(error) => {
                let error = format!("JNI cleanup attach: {error}");
                return UsbConnectionCleanup::Unclosed {
                    owner: self,
                    release_interface: Err(error.clone()),
                    close_connection: error,
                };
            }
        };
        let Some(connection) = self.connection.as_ref() else {
            let error = "USB owner connection already released".to_string();
            return UsbConnectionCleanup::Unclosed {
                owner: self,
                release_interface: Err(error.clone()),
                close_connection: error,
            };
        };
        let mut release_errors = Vec::new();
        for interface in self.claimed_interfaces.iter().rev() {
            let release = env
                .call_method(
                    connection.as_obj(),
                    "releaseInterface",
                    "(Landroid/hardware/usb/UsbInterface;)Z",
                    &[JValue::Object(interface.as_obj())],
                )
                .map_err(|error| jni_failure(&env, "releaseInterface", error))
                .and_then(|value| {
                    value
                        .z()
                        .map_err(|error| jni_failure(&env, "releaseInterface result", error))
                })
                .and_then(|released| {
                    released
                        .then_some(())
                        .ok_or_else(|| "Java releaseInterface returned false".to_string())
                });
            if let Err(error) = release {
                release_errors.push(error);
            }
        }
        let release_interface = if release_errors.is_empty() {
            Ok(())
        } else {
            Err(release_errors.join("; "))
        };
        // close is unconditional, including releaseInterface(false/error).
        let close_connection = env
            .call_method(connection.as_obj(), "close", "()V", &[])
            .map(|_| ())
            .map_err(|error| jni_failure(&env, "UsbDeviceConnection.close", error));

        if let Err(close_connection) = close_connection {
            drop(env);
            return UsbConnectionCleanup::Unclosed {
                owner: self,
                release_interface,
                close_connection,
            };
        }

        unregister_android_usb_presence(&self.device_name, &self.attached);
        let lease_release = release_android_usb_lease(&self.device_name, self.lease_phase);
        let release_interface = match (release_interface, lease_release) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(release), Ok(())) => Err(release),
            (Ok(()), Err(lease)) => {
                retain_android_usb_unproven_session(
                    &self.device_name,
                    format!("closed connection but failed to release lease: {lease}"),
                );
                Err(format!("lease release: {lease}"))
            }
            (Err(release), Err(lease)) => {
                retain_android_usb_unproven_session(
                    &self.device_name,
                    format!("closed connection but failed to release lease: {lease}"),
                );
                Err(format!("{release}; lease release: {lease}"))
            }
        };

        // The joined workers have already dropped their temporary refs. Only
        // a proven close releases the canonical refs, and does so while this
        // cleanup thread is still JNI-attached.
        let interfaces = std::mem::take(&mut self.claimed_interfaces);
        let connection = self.connection.take();
        drop(interfaces);
        drop(connection);
        drop(env);
        UsbConnectionCleanup::Closed { release_interface }
    }

    fn retain_quarantined(self) {
        retain_android_usb_owner(self, "USB closure was not proven".into());
    }
}

fn cleanup_failed_android_usb_open(owner: JniUsbConnectionOwner, setup_error: String) -> String {
    match owner.release_and_close() {
        UsbConnectionCleanup::Closed { release_interface } => match release_interface {
            Ok(()) => setup_error,
            Err(cleanup) => format!("{setup_error}; cleanup: {cleanup}"),
        },
        UsbConnectionCleanup::Unclosed {
            owner,
            release_interface,
            close_connection,
        } => {
            let cleanup = match release_interface {
                Ok(()) => close_connection,
                Err(release) => format!("{release}; close: {close_connection}"),
            };
            retain_android_usb_owner(owner, format!("USB setup cleanup failed: {cleanup}"));
            format!("{setup_error}; cleanup unproven: {cleanup}")
        }
    }
}

fn open_usb_serial_attached(
    dev_name: &str,
    line: &UsbSerialLine,
) -> Result<(JniUsbConnectionOwner, JniUsbWriter, JniUsbReader), String> {
    let result = with_env(|env| {
        let ctx = ensure_app_context(env)?;
        let usb_str = env
            .new_string("usb")
            .map_err(|error| jni_failure(env, "USB service string", error))?;
        let usb_mgr = env
            .call_method(
                ctx.as_obj(),
                "getSystemService",
                "(Ljava/lang/String;)Ljava/lang/Object;",
                &[JValue::Object(usb_str.into())],
            )
            .map_err(|error| jni_failure(env, "getSystemService(usb)", error))?
            .l()
            .map_err(|error| jni_failure(env, "USB manager object", error))?;
        let device_map = env
            .call_method(usb_mgr, "getDeviceList", "()Ljava/util/HashMap;", &[])
            .map_err(|error| jni_failure(env, "getDeviceList", error))?
            .l()
            .map_err(|error| jni_failure(env, "USB device map", error))?;
        let key = env
            .new_string(dev_name)
            .map_err(|error| jni_failure(env, "USB device-name string", error))?;
        let device = env
            .call_method(
                device_map,
                "get",
                "(Ljava/lang/Object;)Ljava/lang/Object;",
                &[JValue::Object(key.into())],
            )
            .map_err(|error| jni_failure(env, "USB device lookup", error))?
            .l()
            .map_err(|error| jni_failure(env, "USB device object", error))?;
        if device.is_null() {
            return Err("configured Android USB device is not attached".into());
        }

        let connection = env
            .call_method(
                usb_mgr,
                "openDevice",
                "(Landroid/hardware/usb/UsbDevice;)Landroid/hardware/usb/UsbDeviceConnection;",
                &[JValue::Object(device)],
            )
            .map_err(|error| jni_failure(env, "openDevice", error))?
            .l()
            .map_err(|error| jni_failure(env, "USB connection object", error))?;
        if connection.is_null() {
            return Err("Failed to open USB device (permission denied?)".into());
        }

        let connection_ref = match env.new_global_ref(connection) {
            Ok(connection_ref) => connection_ref,
            Err(error) => {
                let allocation = jni_failure(env, "USB connection global reference", error);
                let close = env
                    .call_method(connection, "close", "()V", &[])
                    .map(|_| ())
                    .map_err(|error| {
                        jni_failure(env, "UsbDeviceConnection.close after open", error)
                    });
                match close {
                    Ok(()) => {
                        let _ = release_android_usb_lease(dev_name, JniUsbLeasePhase::Opening);
                        return Err(allocation);
                    }
                    Err(close) => {
                        retain_android_usb_unproven_session(
                            dev_name,
                            format!("{allocation}; {close}"),
                        );
                        return Err(format!("{allocation}; cleanup unproven: {close}"));
                    }
                }
            }
        };
        let attached = Arc::new(AtomicBool::new(true));
        let mut owner = JniUsbConnectionOwner {
            connection: Some(connection_ref),
            claimed_interfaces: Vec::new(),
            device_name: dev_name.to_string(),
            lease_phase: JniUsbLeasePhase::Opening,
            attached: attached.clone(),
        };

        type UsbSetup = (GlobalRef, GlobalRef, i32, i32, Option<usize>, Option<usize>);
        let setup = (|| -> Result<UsbSetup, String> {
            let vendor_id = usb_int_property(env, device, "getVendorId")?;
            let product_id = usb_int_property(env, device, "getProductId")?;
            let iface_count = usb_int_property(env, device, "getInterfaceCount")?;
            let mut interfaces = Vec::new();
            let mut descriptors = Vec::new();
            for interface_index in 0..iface_count {
                let interface = env
                    .call_method(
                        device,
                        "getInterface",
                        "(I)Landroid/hardware/usb/UsbInterface;",
                        &[JValue::Int(interface_index)],
                    )
                    .map_err(|error| jni_failure(env, "getInterface", error))?
                    .l()
                    .map_err(|error| jni_failure(env, "USB interface object", error))?;
                let number = u16::try_from(usb_int_property(env, interface, "getId")?)
                    .map_err(|_| "Invalid USB interface number".to_string())?;
                let alternate_setting = usb_int_property(env, interface, "getAlternateSetting")?;
                let class = usb_int_property(env, interface, "getInterfaceClass")?;
                let subclass = usb_int_property(env, interface, "getInterfaceSubclass")?;
                let endpoint_count = usb_int_property(env, interface, "getEndpointCount")?;
                let mut endpoints = Vec::new();
                for endpoint_index in 0..endpoint_count {
                    let endpoint = env
                        .call_method(
                            interface,
                            "getEndpoint",
                            "(I)Landroid/hardware/usb/UsbEndpoint;",
                            &[JValue::Int(endpoint_index)],
                        )
                        .map_err(|error| jni_failure(env, "getEndpoint", error))?
                        .l()
                        .map_err(|error| jni_failure(env, "USB endpoint object", error))?;
                    endpoints.push(UsbEndpointDescriptor {
                        direction: usb_int_property(env, endpoint, "getDirection")?,
                        transfer_type: usb_int_property(env, endpoint, "getType")?,
                    });
                    env.delete_local_ref(endpoint).map_err(|error| {
                        jni_failure(env, "USB descriptor endpoint release", error)
                    })?;
                }
                interfaces.push(interface);
                descriptors.push(UsbInterfaceDescriptor {
                    number,
                    alternate_setting,
                    class,
                    subclass,
                    endpoints,
                });
            }
            let port = select_serial_port(vendor_id, product_id, &descriptors)?;
            // CDC control and data claims belong to the same cleanup owner.
            // A partial claim or setup failure closes this whole connection.
            for index in [
                Some(port.control_interface),
                (port.data_interface != port.control_interface).then_some(port.data_interface),
            ]
            .into_iter()
            .flatten()
            {
                let interface = interfaces[index];
                let reference = env
                    .new_global_ref(interface)
                    .map_err(|error| jni_failure(env, "USB interface global reference", error))?;
                let claimed = env
                    .call_method(
                        connection,
                        "claimInterface",
                        "(Landroid/hardware/usb/UsbInterface;Z)Z",
                        &[JValue::Object(interface), JValue::Bool(1)],
                    )
                    .map_err(|error| jni_failure(env, "claimInterface", error))?
                    .z()
                    .map_err(|error| jni_failure(env, "claimInterface result", error))?;
                if !claimed {
                    return Err("Java claimInterface returned false".into());
                }
                owner.claimed_interfaces.push(reference);
            }

            configure_serial_port(&port, line, |request| {
                let payload = env
                    .byte_array_from_slice(request.payload)
                    .map_err(|error| jni_failure(env, "USB setup payload", error))?;
                env.call_method(
                    connection,
                    "controlTransfer",
                    "(IIII[BII)I",
                    &[
                        JValue::Int(i32::from(request.request_type)),
                        JValue::Int(i32::from(request.request)),
                        JValue::Int(i32::from(request.value)),
                        JValue::Int(i32::from(request.index)),
                        JValue::Object(payload.into()),
                        JValue::Int(request.payload.len() as i32),
                        JValue::Int(USB_WRITE_TIMEOUT_MS),
                    ],
                )
                .map_err(|error| jni_failure(env, "USB serial controlTransfer", error))?
                .i()
                .map_err(|error| jni_failure(env, "USB serial controlTransfer result", error))
            })?;

            let endpoint_at = |index: usize| {
                env.call_method(
                    interfaces[port.data_interface],
                    "getEndpoint",
                    "(I)Landroid/hardware/usb/UsbEndpoint;",
                    &[JValue::Int(index as i32)],
                )
                .map_err(|error| jni_failure(env, "getEndpoint", error))?
                .l()
                .map_err(|error| jni_failure(env, "USB selected endpoint", error))
            };
            let ep_in = endpoint_at(port.input_endpoint)?;
            let ep_out = endpoint_at(port.output_endpoint)?;

            let max_packet_size = env
                .call_method(ep_in, "getMaxPacketSize", "()I", &[])
                .map_err(|error| jni_failure(env, "getMaxPacketSize", error))?
                .i()
                .map_err(|error| jni_failure(env, "USB endpoint packet size", error))?;
            let input_endpoint = env
                .new_global_ref(ep_in)
                .map_err(|error| jni_failure(env, "USB input endpoint global reference", error))?;
            let output_endpoint = env
                .new_global_ref(ep_out)
                .map_err(|error| jni_failure(env, "USB output endpoint global reference", error))?;
            Ok((
                input_endpoint,
                output_endpoint,
                usb_bulk_read_size(max_packet_size),
                usb_read_timeout_ms(vendor_id, product_id),
                (port.kind == UsbSerialKind::Ftdi).then_some(max_packet_size.max(3) as usize),
                usb_write_chunk_size(vendor_id),
            ))
        })();

        let (
            input_endpoint,
            output_endpoint,
            read_size,
            read_timeout_ms,
            ftdi_packet_size,
            write_chunk,
        ) = match setup {
            Ok(endpoints) => endpoints,
            Err(error) => return Err(cleanup_failed_android_usb_open(owner, error)),
        };
        let connection = match owner.connection.as_ref() {
            Some(connection) => connection.clone(),
            None => {
                return Err(cleanup_failed_android_usb_open(
                    owner,
                    "USB owner connection disappeared during setup".into(),
                ));
            }
        };
        if let Err(error) = activate_android_usb_lease(&mut owner) {
            return Err(cleanup_failed_android_usb_open(owner, error));
        }
        register_android_usb_presence(dev_name, owner.attached.clone());
        Ok((
            owner,
            JniUsbWriter {
                connection: Some(connection.clone()),
                endpoint: Some(output_endpoint),
                write_chunk,
            },
            JniUsbReader {
                connection: Some(connection),
                endpoint: Some(input_endpoint),
                device_name: dev_name.to_string(),
                attached,
                idle_polls: 0,
                read_size,
                read_timeout_ms,
                ftdi_packet_size,
            },
        ))
    });

    if result.is_err() {
        // Pre-open failures leave the reservation in Opening. Managed
        // post-open cleanup has already released or quarantined it.
        let _ = release_android_usb_lease(dev_name, JniUsbLeasePhase::Opening);
    }
    result
}

/// Open the device, claim its serial interfaces, and configure its USB UART.
/// The returned owner alone releases those interfaces and closes the connection;
/// its read/write workers hold temporary global references only until joined.
async fn open_usb_serial(
    device_name: &str,
    baud_rate: u32,
) -> Result<(OwnedUsbIo<JniUsbConnectionOwner>, Arc<AtomicBool>), InterfaceError> {
    reserve_android_usb_opening(device_name).map_err(InterfaceError::SendFailed)?;
    let dev_name = device_name.to_string();
    let panic_device_name = dev_name.clone();
    let (result_tx, result_rx) = tokio::sync::oneshot::channel();
    let _open_task = tokio::task::spawn_blocking(move || {
        let result = open_usb_serial_attached(&dev_name, &UsbSerialLine::eight_n_one(baud_rate))
            .map(PendingAndroidUsbOpen::new);
        let _ = result_tx.send(result);
    });
    let pending = result_rx
        .await
        .map_err(|error| {
            let reason = format!("Android USB open worker ended without an outcome: {error}");
            retain_android_usb_unproven_session(&panic_device_name, reason.clone());
            InterfaceError::SendFailed(reason)
        })?
        .map_err(InterfaceError::SendFailed)?;
    let (owner, writer, reader) = pending
        .into_resources()
        .map_err(InterfaceError::SendFailed)?;

    let online = Arc::new(AtomicBool::new(true));
    let io = spawn_owned_usb_io(
        writer,
        reader,
        owner,
        online.clone(),
        USB_WRITE_QUEUE,
        USB_READ_QUEUE,
        USB_DEFAULT_WRITE_TIMEOUT,
    );
    Ok((io, online))
}

#[cfg(feature = "serial")]
/// The open USB session behind [`AndroidUsbSerialPort`] clones. The last clone
/// releases the interfaces and closes the connection.
struct AndroidUsbSerialSession {
    reader: Mutex<Option<JniUsbReader>>,
    writer: Mutex<Option<JniUsbWriter>>,
    owner: Mutex<Option<JniUsbConnectionOwner>>,
    pending: Mutex<Vec<u8>>,
    name: String,
}

#[cfg(feature = "serial")]
impl Drop for AndroidUsbSerialSession {
    fn drop(&mut self) {
        drop(
            self.reader
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take(),
        );
        drop(
            self.writer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take(),
        );
        let owner = self
            .owner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(owner) = owner
            && let UsbConnectionCleanup::Unclosed { owner, .. } = owner.release_and_close()
        {
            owner.retain_quarantined();
        }
    }
}

#[cfg(feature = "serial")]
/// A USB serial adapter opened through Android's `UsbManager`, exposed as a
/// `serialport::SerialPort` so the Serial, KISS and AX.25 KISS drivers run
/// over it unchanged (Python's Android interfaces use usbserial4a here).
#[derive(Clone)]
struct AndroidUsbSerialPort(Arc<AndroidUsbSerialSession>);

#[cfg(feature = "serial")]
impl std::io::Read for AndroidUsbSerialPort {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut pending = self
            .0
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if pending.is_empty() {
            let mut reader = self
                .0
                .reader
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let reader = reader
                .as_mut()
                .ok_or_else(|| std::io::Error::other("USB serial reader released"))?;
            match reader.read().map_err(std::io::Error::other)? {
                UsbReadResult::Data(bytes) => *pending = bytes,
                UsbReadResult::Idle => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "USB serial read timed out",
                    ));
                }
            }
        }
        let n = buf.len().min(pending.len());
        buf[..n].copy_from_slice(&pending[..n]);
        pending.drain(..n);
        Ok(n)
    }
}

#[cfg(feature = "serial")]
impl std::io::Write for AndroidUsbSerialPort {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut writer = self
            .0
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let writer = writer
            .as_mut()
            .ok_or_else(|| std::io::Error::other("USB serial writer released"))?;
        match writer.transfer(buf, USB_DEFAULT_WRITE_TIMEOUT) {
            Ok(n) if n > 0 => Ok(n as usize),
            Ok(n) => Err(std::io::Error::other(format!(
                "USB bulk write returned {n}"
            ))),
            Err(error) => Err(std::io::Error::other(format!("{error:?}"))),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(feature = "serial")]
impl serialport::SerialPort for AndroidUsbSerialPort {
    fn name(&self) -> Option<String> {
        Some(self.0.name.clone())
    }
    fn baud_rate(&self) -> serialport::Result<u32> {
        Ok(0)
    }
    fn data_bits(&self) -> serialport::Result<serialport::DataBits> {
        Ok(serialport::DataBits::Eight)
    }
    fn flow_control(&self) -> serialport::Result<serialport::FlowControl> {
        Ok(serialport::FlowControl::None)
    }
    fn parity(&self) -> serialport::Result<serialport::Parity> {
        Ok(serialport::Parity::None)
    }
    fn stop_bits(&self) -> serialport::Result<serialport::StopBits> {
        Ok(serialport::StopBits::One)
    }
    fn timeout(&self) -> Duration {
        Duration::ZERO
    }
    fn set_baud_rate(&mut self, _: u32) -> serialport::Result<()> {
        Ok(())
    }
    fn set_data_bits(&mut self, _: serialport::DataBits) -> serialport::Result<()> {
        Ok(())
    }
    fn set_flow_control(&mut self, _: serialport::FlowControl) -> serialport::Result<()> {
        Ok(())
    }
    fn set_parity(&mut self, _: serialport::Parity) -> serialport::Result<()> {
        Ok(())
    }
    fn set_stop_bits(&mut self, _: serialport::StopBits) -> serialport::Result<()> {
        Ok(())
    }
    fn set_timeout(&mut self, _: Duration) -> serialport::Result<()> {
        Ok(())
    }
    fn write_request_to_send(&mut self, _: bool) -> serialport::Result<()> {
        Ok(())
    }
    fn write_data_terminal_ready(&mut self, _: bool) -> serialport::Result<()> {
        Ok(())
    }
    fn read_clear_to_send(&mut self) -> serialport::Result<bool> {
        Ok(true)
    }
    fn read_data_set_ready(&mut self) -> serialport::Result<bool> {
        Ok(true)
    }
    fn read_ring_indicator(&mut self) -> serialport::Result<bool> {
        Ok(false)
    }
    fn read_carrier_detect(&mut self) -> serialport::Result<bool> {
        Ok(true)
    }
    fn bytes_to_read(&self) -> serialport::Result<u32> {
        Ok(0)
    }
    fn bytes_to_write(&self) -> serialport::Result<u32> {
        Ok(0)
    }
    fn clear(&self, _: serialport::ClearBuffer) -> serialport::Result<()> {
        Ok(())
    }
    fn try_clone(&self) -> serialport::Result<Box<dyn serialport::SerialPort>> {
        Ok(Box::new(self.clone()))
    }
    fn set_break(&self) -> serialport::Result<()> {
        Ok(())
    }
    fn clear_break(&self) -> serialport::Result<()> {
        Ok(())
    }
}

/// Opener for Serial and KISS interfaces whose `port` names an Android USB
/// device, as in Python's `Android/SerialInterface.py` and
/// `Android/KISSInterface.py` (`usb.get_usb_device(self.port)`).
#[cfg(feature = "serial")]
pub(crate) fn usb_serial_opener(
    port: &str,
    baud_rate: u32,
    data_bits: serialport::DataBits,
    parity: serialport::Parity,
    stop_bits: serialport::StopBits,
) -> crate::serial_io::PortOpener {
    use crate::android_usb_setup::UsbParity;
    let device_name = port
        .strip_prefix("androidusb://")
        .unwrap_or(port)
        .to_string();
    let line = UsbSerialLine {
        baud_rate,
        data_bits: match data_bits {
            serialport::DataBits::Five => 5,
            serialport::DataBits::Six => 6,
            serialport::DataBits::Seven => 7,
            serialport::DataBits::Eight => 8,
        },
        parity: match parity {
            serialport::Parity::Even => UsbParity::Even,
            serialport::Parity::Odd => UsbParity::Odd,
            serialport::Parity::None => UsbParity::None,
        },
        stop_bits: match stop_bits {
            serialport::StopBits::Two => 2,
            serialport::StopBits::One => 1,
        },
    };
    Arc::new(move || {
        reserve_android_usb_opening(&device_name).map_err(std::io::Error::other)?;
        let (owner, writer, reader) =
            open_usb_serial_attached(&device_name, &line).map_err(std::io::Error::other)?;
        Ok(
            Box::new(AndroidUsbSerialPort(Arc::new(AndroidUsbSerialSession {
                reader: Mutex::new(Some(reader)),
                writer: Mutex::new(Some(writer)),
                owner: Mutex::new(Some(owner)),
                pending: Mutex::new(Vec::new()),
                name: device_name.clone(),
            }))) as crate::serial_io::Port,
        )
    })
}

/// Explicitly quiesce and release an Android USB session that failed before
/// publication. Strict capability rejection must never fall through
/// `OwnedUsbIo::drop`, whose only safe fallback is permanent quarantine.
async fn shutdown_failed_android_usb_startup(
    usb: OwnedUsbIo<JniUsbConnectionOwner>,
    init_may_have_started: bool,
) -> Option<String> {
    let detach = init_may_have_started.then(rnode::build_detach_sequence);
    usb.shutdown(detach, USB_DETACH_ACK_DEADLINE, USB_WORKER_JOIN_DEADLINE)
        .await
        .report
        .as_result()
        .err()
}

struct AndroidUsbGeneration {
    usb: OwnedUsbIo<JniUsbConnectionOwner>,
    protocol_state: RNodeProtocolState,
    admission: Option<RNodeRadioAdmission>,
    selector: UsbDeviceSelector,
}

/// Open and initialise exactly one physical USB generation. Every failure
/// path resolves Java ownership before returning, so the logical interface can
/// retry without leaking a claim or racing another opener.
async fn start_android_usb_generation(
    config: &AndroidUsbConfig,
    options: RNodeStartupOptions,
) -> Result<AndroidUsbGeneration, RNodeSpawnError> {
    let (device_name, selector) = resolve_android_usb_selector(&config.selector())
        .await
        .map_err(|error| {
            RNodeSpawnError::Interface(InterfaceError::SendFailed(error.to_string()))
        })?;
    let (mut usb, _worker_online) = open_usb_serial(&device_name, config.baud_rate).await?;
    let rnode_cfg = rnode_config_from_android_usb_config(config);
    let init_bytes = rnode::build_init_sequence(&rnode_cfg);
    let (protocol_state, admission) = if options.requires_capability_admission() {
        match run_usb_rnode_capability_startup(
            &mut usb,
            rnode::RNodeRadioSettings::from(&rnode_cfg),
            rnode::build_detect_sequence(),
            init_bytes,
            USB_STARTUP_ACK_DEADLINE,
            USB_CAPABILITY_RESPONSE_DEADLINE,
        )
        .await
        {
            Ok(admission) => (admission.protocol_state, Some(admission.admission)),
            Err(error) => {
                let init_may_have_started =
                    matches!(&error, UsbRNodeCapabilityStartupError::Initialise(_));
                let cleanup = shutdown_failed_android_usb_startup(usb, init_may_have_started).await;
                return Err(match error {
                    UsbRNodeCapabilityStartupError::Capability(error) => {
                        if let Some(cleanup) = cleanup {
                            tracing::warn!(
                                name = %config.name,
                                class = error.log_class(),
                                cleanup = %cleanup,
                                "Android USB capability rejection cleanup completed with errors"
                            );
                        }
                        RNodeSpawnError::CapabilityAdmission(error)
                    }
                    UsbRNodeCapabilityStartupError::Write(error) => {
                        let cleanup = cleanup
                            .map(|cleanup| format!("; cleanup: {cleanup}"))
                            .unwrap_or_default();
                        RNodeSpawnError::Interface(InterfaceError::SendFailed(format!(
                            "Android USB RNode capability startup failed: {error}{cleanup}"
                        )))
                    }
                    UsbRNodeCapabilityStartupError::Initialise(error) => {
                        let cleanup = cleanup
                            .map(|cleanup| format!("; cleanup: {cleanup}"))
                            .unwrap_or_default();
                        RNodeSpawnError::Interface(InterfaceError::SendFailed(format!(
                            "Android USB RNode capability init failed: {error}{cleanup}"
                        )))
                    }
                    UsbRNodeCapabilityStartupError::Transport(error) => {
                        let cleanup = cleanup
                            .map(|cleanup| format!("; cleanup: {cleanup}"))
                            .unwrap_or_default();
                        RNodeSpawnError::Interface(InterfaceError::SendFailed(format!(
                            "Android USB RNode capability startup failed: {error}{cleanup}"
                        )))
                    }
                });
            }
        }
    } else {
        match run_usb_rnode_startup(
            &mut usb,
            RNodeProtocolTarget::new(
                config.frequency,
                config.bandwidth,
                config.spreading_factor,
                config.coding_rate,
                config.tx_power,
            ),
            rnode::build_detect_sequence(),
            init_bytes,
            USB_STARTUP_ACK_DEADLINE,
        )
        .await
        {
            Ok(protocol) => (protocol, None),
            Err(error) => {
                // The legacy startup helper can enqueue part of the initialisation
                // sequence before reporting failure. Always attempt the terminal
                // detach here so a retry does not inherit an active radio session.
                let cleanup = shutdown_failed_android_usb_startup(usb, true).await;
                let cleanup = cleanup
                    .map(|cleanup| format!("; cleanup: {cleanup}"))
                    .unwrap_or_default();
                return Err(RNodeSpawnError::Interface(InterfaceError::SendFailed(
                    format!("Android USB RNode startup failed: {error}{cleanup}"),
                )));
            }
        }
    };

    Ok(AndroidUsbGeneration {
        usb,
        protocol_state,
        admission,
        selector,
    })
}

/// Same shape as the serial/BLE RNode interfaces, but over Android USB.
pub async fn spawn_android_usb_rnode_interface(
    config: AndroidUsbConfig,
    id: InterfaceId,
    transport_tx: mpsc::Sender<TransportMessage>,
) -> Result<InterfaceHandle, InterfaceError> {
    Ok(
        spawn_android_usb_rnode_interface_with_driver(config, id, transport_tx)
            .await?
            .interface,
    )
}

/// Spawn Android USB with the same privacy-safe RNode observation surface as
/// the serial, TCP, and BLE drivers.
pub async fn spawn_android_usb_rnode_interface_with_driver(
    config: AndroidUsbConfig,
    id: InterfaceId,
    transport_tx: mpsc::Sender<TransportMessage>,
) -> Result<SpawnedRNodeInterface, InterfaceError> {
    spawn_android_usb_rnode_interface_with_driver_and_options(
        config,
        id,
        transport_tx,
        RNodeStartupOptions::default(),
    )
    .await
    .map_err(RNodeSpawnError::into_legacy_interface_error)
}

/// Spawn Android USB with an explicit startup policy and local observation.
///
/// [`RNodeStartupOptions::default`] preserves the historical two-write startup
/// sequence exactly. Strict admission inserts one bounded ROM_READ(0) on the
/// same owned session between Detect and Init and preserves deterministic
/// capability failures as [`RNodeSpawnError::CapabilityAdmission`].
pub async fn spawn_android_usb_rnode_interface_with_driver_and_options(
    config: AndroidUsbConfig,
    id: InterfaceId,
    transport_tx: mpsc::Sender<TransportMessage>,
    options: RNodeStartupOptions,
) -> Result<SpawnedRNodeInterface, RNodeSpawnError> {
    let transport_tx = InterfaceTransportSender::new(id, transport_tx);
    let owner = transport_tx.owner();
    config.validate_device_selector()?;
    config.validate().map_err(|error| {
        InterfaceError::SendFailed(format!("rnode config {}: {error}", error.field()))
    })?;
    let initial_generation = start_android_usb_generation(&config, options).await?;

    let name = config.name.clone();
    let shared_txb = Arc::new(AtomicU64::new(0));
    let shared_rxb = Arc::new(AtomicU64::new(0));
    let beacon = config
        .id_interval
        .zip(config.id_callsign.clone())
        .filter(|(_, callsign)| {
            let valid = callsign.len() <= rnode::CALLSIGN_MAX_LEN;
            if !valid {
                tracing::error!(
                    name = %config.name,
                    len = callsign.len(),
                    "id_callsign exceeds {} bytes, beaconing disabled",
                    rnode::CALLSIGN_MAX_LEN
                );
            }
            valid
        })
        .map(|(seconds, callsign)| (Duration::from_secs(seconds), Bytes::from(callsign)));

    // Match the serial and BLE RNode application queue. The queue is logical
    // interface state and survives physical Android USB reconnects.
    let (tx, app_rx) = mpsc::channel::<Bytes>(256);
    let background = crate::background_announce::register(&tx)?;
    let app_rx = Arc::new(tokio::sync::Mutex::new(
        UsbApplicationQueue::new(app_rx).with_background(background),
    ));
    let (stop_tx, mut stop_rx) = mpsc::channel::<()>(1);
    let (snapshot_publisher, driver) = rnode::new_rnode_driver_observation_with_shutdown(
        RNodeTransportClass::Usb,
        RNodeDriverShutdown::from_stop_sender(stop_tx.clone()),
    );
    let (shutdown_status_tx, shutdown_status_rx) =
        watch::channel(AndroidUsbShutdownStatus::Running);
    let stop_guard = register_android_usb_rnode_stop(id, stop_tx, shutdown_status_rx);

    let read_name = name.clone();
    let txb = shared_txb.clone();
    let rxb = shared_rxb.clone();
    let online = Arc::new(AtomicBool::new(false));
    let online_task = online.clone();
    let mut reconnect_config = config.clone();
    reconnect_config.apply_selector(initial_generation.selector.clone());
    let read_task = tokio::spawn(async move {
        let _stop_guard = stop_guard;
        let mut snapshot_publisher = Some(snapshot_publisher);
        let mut next_generation = Some(initial_generation);
        let mut last_report: Option<Arc<UsbShutdownReport>> = None;
        let mut usb_changes = android_usb_change_sender().subscribe();

        loop {
            let generation = match next_generation.take() {
                Some(generation) => generation,
                None => {
                    let publisher = snapshot_publisher
                        .as_mut()
                        .expect("Android USB reconnect publisher missing");
                    publisher.reconnect_started();
                    match start_android_usb_generation(&reconnect_config, options).await {
                        Ok(generation) => generation,
                        Err(RNodeSpawnError::CapabilityAdmission(error)) => {
                            tracing::warn!(
                                name = %read_name,
                                class = error.log_class(),
                                "Android USB reconnect capability admission rejected"
                            );
                            publisher.stopped_for_admission_rejection(error.failure_class());
                            if let Some(report) = last_report.take() {
                                shutdown_status_tx
                                    .send_replace(AndroidUsbShutdownStatus::Complete(report));
                            }
                            return;
                        }
                        Err(error) => {
                            online_task.store(false, Ordering::SeqCst);
                            publisher.connection_attempt_failed();
                            tracing::warn!(
                                name = %read_name,
                                error = %error,
                                "Android USB RNode reconnect failed"
                            );
                            tokio::select! {
                                _ = stop_rx.recv() => {
                                    publisher.shutting_down(RNodeRuntimeReason::StopRequested);
                                    publisher.stopped(RNodeRuntimeReason::StopRequested);
                                    if let Some(report) = last_report.take() {
                                        shutdown_status_tx.send_replace(
                                            AndroidUsbShutdownStatus::Complete(report),
                                        );
                                    }
                                    return;
                                }
                                _ = tokio::time::sleep(USB_RECONNECT_DELAY) => {}
                                changed = usb_changes.changed() => {
                                    if changed.is_err() {
                                        tokio::time::sleep(USB_RECONNECT_DELAY).await;
                                    }
                                }
                            }
                            continue;
                        }
                    }
                }
            };

            let AndroidUsbGeneration {
                mut usb,
                protocol_state,
                admission,
                selector,
            } = generation;
            reconnect_config.apply_selector(selector);
            let mut publisher = snapshot_publisher
                .take()
                .expect("Android USB generation publisher missing");
            if let Some(admission) = admission {
                publisher.capability_connection_established(&protocol_state, admission);
            } else {
                publisher.connection_established();
            }
            let mut inbound =
                UsbInboundState::projected_with_protocol_state(protocol_state, publisher);
            let gate = UsbTxGate::new(reconnect_config.flow_control, online_task.clone());
            inbound.attach_tx_gate(gate.clone());

            let (tx_pump_stop_tx, tx_pump_stop_rx) = tokio::sync::oneshot::channel();
            let (tx_pump_exit_tx, mut tx_pump_exit_rx) = tokio::sync::oneshot::channel();
            let pump_writer = usb.writer.clone();
            let pump_txb = txb.clone();
            let pump_rx = app_rx.clone();
            let pump_beacon = beacon.clone();
            let pump_gate = gate.clone();
            let mut tx_pump = tokio::spawn(async move {
                let exit = run_usb_tx_pump(
                    pump_rx,
                    pump_writer,
                    pump_txb,
                    pump_beacon,
                    pump_gate,
                    tx_pump_stop_rx,
                )
                .await;
                let _ = tx_pump_exit_tx.send(exit);
            });
            let mut stop_requested = false;
            let mut drain_reader_tail = false;
            let mut terminal_reason = RNodeRuntimeReason::ConnectionLost;
            let mut configuration_rejected = None;
            let mut port_unresponsive = false;
            let mut last_read = std::time::Instant::now();
            let mut port_io_check = tokio::time::interval(Duration::from_millis(250));

            loop {
                tokio::select! {
                    biased;
                    stop = stop_rx.recv() => {
                        stop_requested = stop.is_some();
                        terminal_reason = if stop_requested {
                            RNodeRuntimeReason::StopRequested
                        } else {
                            // Losing every stop sender means the logical
                            // interface has been abandoned. Do not reopen a
                            // physical device after its owner is gone.
                            RNodeRuntimeReason::DriverTerminated
                        };
                        break;
                    }
                    pump = &mut tx_pump_exit_rx => {
                        match pump {
                            Ok(UsbTxPumpExit::WriterRejected(error)) => {
                                tracing::warn!(
                                    name = %read_name,
                                    error = %error,
                                    "Android USB packet write did not complete"
                                );
                                drain_reader_tail = true;
                            }
                            Ok(UsbTxPumpExit::ReadinessTimedOut) => {
                                tracing::warn!(name = %read_name,
                                    "Android USB fresh protocol readiness timed out");
                            }
                            Ok(UsbTxPumpExit::ApplicationClosed) => {
                                terminal_reason = RNodeRuntimeReason::TransportConsumerClosed;
                            }
                            Ok(UsbTxPumpExit::StopRequested) => {
                                stop_requested = true;
                                terminal_reason = RNodeRuntimeReason::StopRequested;
                            }
                            Err(error) => {
                                tracing::warn!(
                                    name = %read_name,
                                    error = %error,
                                    "Android USB TX pump ended without an outcome"
                                );
                                drain_reader_tail = true;
                            }
                        }
                        break;
                    }
                    event = usb.events.recv() => {
                        match event {
                            Some(UsbIoEvent::Writer(exit)) => {
                                tracing::debug!(
                                    name = %read_name,
                                    worker = ?exit,
                                    "Android USB writer ended"
                                );
                                drain_reader_tail = true;
                                break;
                            }
                            Some(UsbIoEvent::Reader(exit)) => {
                                tracing::debug!(
                                    name = %read_name,
                                    worker = ?exit,
                                    "Android USB reader ended"
                                );
                                break;
                            }
                            Some(UsbIoEvent::Read(bytes)) => {
                                last_read = std::time::Instant::now();
                                let forwarding = forward_usb_read_chunk(
                                    &mut inbound,
                                    &bytes,
                                    id,
                                    rxb.as_ref(),
                                    &transport_tx,
                                    &mut stop_rx,
                                );
                                // Transport backpressure must not conceal a
                                // failed/timed-out writer or prevent its owner
                                // from reaching bounded physical cleanup.
                                // The pump owns the current generation's
                                // readiness-episode deadline, including a new
                                // Ready -> notReady transition after idle.
                                let outcome = tokio::select! {
                                    biased;
                                    pump = &mut tx_pump_exit_rx => {
                                        match pump {
                                            Ok(UsbTxPumpExit::ApplicationClosed) => {
                                                terminal_reason = RNodeRuntimeReason::TransportConsumerClosed;
                                            }
                                            Ok(UsbTxPumpExit::StopRequested) => {
                                                stop_requested = true;
                                                terminal_reason = RNodeRuntimeReason::StopRequested;
                                            }
                                            Ok(UsbTxPumpExit::ReadinessTimedOut) => {}
                                            Ok(UsbTxPumpExit::WriterRejected(_)) | Err(_) => {
                                                drain_reader_tail = true;
                                            }
                                        }
                                        break;
                                    }
                                    outcome = forwarding => outcome,
                                };
                                match outcome {
                                    UsbInboundOutcome::Complete => {
                                        // Retrying settings the radio cannot use
                                        // only fails again; shutdown detaches it.
                                        if let Some(rejected) = inbound.definitive_rejection() {
                                            tracing::warn!(
                                                name = %read_name,
                                                rejected = ?rejected,
                                                "Android USB RNode rejected the configured settings"
                                            );
                                            configuration_rejected = Some(rejected);
                                            terminal_reason =
                                                RNodeRuntimeReason::ConfigurationRejected;
                                            break;
                                        }
                                    }
                                    UsbInboundOutcome::StopRequested => {
                                        stop_requested = true;
                                        terminal_reason = RNodeRuntimeReason::StopRequested;
                                        break;
                                    }
                                    UsbInboundOutcome::TransportClosed => {
                                        terminal_reason =
                                            RNodeRuntimeReason::TransportConsumerClosed;
                                        tracing::warn!(
                                            name = %read_name,
                                            "transport channel closed"
                                        );
                                        break;
                                    }
                                    UsbInboundOutcome::DeadlineElapsed => break,
                                }
                            }
                            None => break,
                        }
                    }
                    _ = port_io_check.tick() => {
                        let last_io = last_read.max(usb.writer.last_write());
                        match port_io_action(last_io.elapsed()) {
                            PortIoAction::None => {}
                            PortIoAction::Detect => {
                                let writer = usb.writer.clone();
                                tokio::spawn(async move {
                                    let _ = writer
                                        .request_before(
                                            UsbWritePhase::Detect,
                                            rnode::build_detect_sequence(),
                                            USB_DEFAULT_WRITE_TIMEOUT,
                                        )
                                        .await;
                                });
                            }
                            PortIoAction::Unresponsive => {
                                tracing::error!(
                                    name = %read_name,
                                    "Connected port became unresponsive, the interface is offline"
                                );
                                port_unresponsive = true;
                                drain_reader_tail = true;
                                break;
                            }
                        }
                    }
                }
            }

            // Close the operational gate before any drain/detach work. Late
            // frames from this generation may update diagnostics, not reopen TX.
            gate.close();
            let _ = tx_pump_stop_tx.send(());
            if tokio::time::timeout(USB_WORKER_JOIN_DEADLINE, &mut tx_pump)
                .await
                .is_err()
            {
                tx_pump.abort();
                let _ = tx_pump.await;
                tracing::warn!(name = %read_name, "Android USB TX pump join timed out");
            }

            if drain_reader_tail {
                usb.request_worker_stop();
                match drain_usb_reader_tail(
                    &mut usb.events,
                    &mut inbound,
                    id,
                    rxb.as_ref(),
                    &transport_tx,
                    &mut stop_rx,
                    tokio::time::Instant::now() + USB_WORKER_JOIN_DEADLINE,
                )
                .await
                {
                    UsbReadDrainOutcome::Drained => {}
                    UsbReadDrainOutcome::StopRequested => {
                        stop_requested = true;
                        terminal_reason = RNodeRuntimeReason::StopRequested;
                    }
                    UsbReadDrainOutcome::TransportClosed => {
                        terminal_reason = RNodeRuntimeReason::TransportConsumerClosed;
                        tracing::warn!(
                            name = %read_name,
                            "transport channel closed while draining Android USB reader tail"
                        );
                    }
                    UsbReadDrainOutcome::DeadlineElapsed => tracing::warn!(
                        name = %read_name,
                        "Android USB reader tail did not finish before shutdown deadline"
                    ),
                }
            }

            let terminal = stop_requested
                || matches!(
                    terminal_reason,
                    RNodeRuntimeReason::TransportConsumerClosed
                        | RNodeRuntimeReason::DriverTerminated
                        | RNodeRuntimeReason::ConfigurationRejected
                );
            if terminal {
                inbound.shutting_down(terminal_reason);
            }
            let shutdown = usb
                .shutdown(
                    Some(rnode::build_detach_sequence()),
                    USB_DETACH_ACK_DEADLINE,
                    USB_WORKER_JOIN_DEADLINE,
                )
                .await;
            let report = Arc::new(shutdown.report);
            if let Err(error) = report.as_result() {
                tracing::warn!(
                    name = %read_name,
                    error = %error,
                    stop_requested,
                    "Android USB owner shutdown completed with errors"
                );
            } else {
                tracing::info!(
                    name = %read_name,
                    stop_requested,
                    "Android USB owner shutdown complete"
                );
            }
            online_task.store(false, Ordering::SeqCst);

            if terminal {
                match configuration_rejected {
                    Some(rejected) => inbound.stopped_for_configuration_rejection(rejected),
                    None => inbound.stopped(terminal_reason),
                }
                shutdown_status_tx.send_replace(AndroidUsbShutdownStatus::Complete(report));
                return;
            }

            let mut publisher = inbound
                .into_publisher()
                .expect("Android USB reconnect publisher missing after generation");
            if report.is_quarantined() {
                publisher.stopped(RNodeRuntimeReason::DriverTerminated);
                shutdown_status_tx.send_replace(AndroidUsbShutdownStatus::Complete(report));
                return;
            }
            if port_unresponsive {
                publisher.connection_failed();
            } else {
                publisher.connection_lost();
            }
            snapshot_publisher = Some(publisher);
            last_report = Some(report);
            tracing::info!(name = %read_name, "Android USB RNode reconnecting");
            tokio::select! {
                _ = stop_rx.recv() => {
                    let publisher = snapshot_publisher
                        .as_mut()
                        .expect("Android USB stop publisher missing");
                    publisher.shutting_down(RNodeRuntimeReason::StopRequested);
                    publisher.stopped(RNodeRuntimeReason::StopRequested);
                    if let Some(report) = last_report.take() {
                        shutdown_status_tx
                            .send_replace(AndroidUsbShutdownStatus::Complete(report));
                    }
                    return;
                }
                _ = tokio::time::sleep(USB_RECONNECT_DELAY) => {}
                changed = usb_changes.changed() => {
                    if changed.is_err() {
                        tokio::time::sleep(USB_RECONNECT_DELAY).await;
                    }
                }
            }
        }
    });

    let bitrate = rnode::calculate_bitrate(
        config.spreading_factor,
        config.coding_rate,
        config.bandwidth,
    );
    let interface = InterfaceHandle {
        id,
        owner,
        packet_capacity: InterfacePacketCapacity::new(500, 508, false),
        parent_id: None,
        name,
        mode: config.mode,
        direction: InterfaceDirection {
            inbound: true,
            outbound: true,
            forward: false,
            repeat: false,
        },
        bitrate,
        mtu: 508,
        online,
        txb: Some(shared_txb),
        rxb: Some(shared_rxb),
        inspection: None,
        tx,
        read_task,
    };
    Ok(SpawnedRNodeInterface { interface, driver })
}

/// Enqueue an already-KISS-framed control message on the supplied raw USB
/// writer channel, bypassing the transport CMD_DATA wrapper. Success confirms
/// queue admission, not device receipt or execution.
pub async fn send_raw_frame(
    writer: &mpsc::Sender<Vec<u8>>,
    frame: Vec<u8>,
) -> Result<(), InterfaceError> {
    writer
        .send(frame)
        .await
        .map_err(|_| InterfaceError::SendFailed("USB raw writer closed".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;

    fn assert_facade_shape<F, Fut>(_spawn: F)
    where
        F: Fn(AndroidUsbConfig, InterfaceId, mpsc::Sender<TransportMessage>) -> Fut,
        Fut: Future<Output = Result<InterfaceHandle, InterfaceError>>,
    {
    }

    fn assert_driver_shape<F, Fut>(_spawn: F)
    where
        F: Fn(AndroidUsbConfig, InterfaceId, mpsc::Sender<TransportMessage>) -> Fut,
        Fut: Future<Output = Result<SpawnedRNodeInterface, InterfaceError>>,
    {
    }

    fn assert_options_driver_shape<F, Fut>(_spawn: F)
    where
        F: Fn(
            AndroidUsbConfig,
            InterfaceId,
            mpsc::Sender<TransportMessage>,
            RNodeStartupOptions,
        ) -> Fut,
        Fut: Future<Output = Result<SpawnedRNodeInterface, RNodeSpawnError>>,
    {
    }

    #[test]
    fn android_usb_spawn_api_keeps_the_facade_and_adds_the_driver_shape() {
        assert_facade_shape(spawn_android_usb_rnode_interface);
        assert_driver_shape(spawn_android_usb_rnode_interface_with_driver);
        assert_options_driver_shape(spawn_android_usb_rnode_interface_with_driver_and_options);
        let _usb_transport: RNodeTransportClass = RNodeTransportClass::Usb;
    }

    #[test]
    fn android_usb_config_uses_canonical_rf_and_airtime_validation() {
        let mut config = AndroidUsbConfig::new("validated", "device");
        assert!(config.validate().is_ok());

        config.bandwidth = 0;
        assert!(matches!(
            config.validate(),
            Err(rnode::RNodeConfigValidationError::OutOfRange {
                field: rnode::RNodeConfigField::Bandwidth,
                ..
            })
        ));

        config = AndroidUsbConfig::new("validated", "device");
        config.lt_alock = Some(f64::INFINITY);
        assert!(matches!(
            config.validate(),
            Err(rnode::RNodeConfigValidationError::NonFinite {
                field: rnode::RNodeConfigField::LongTermAirtime,
                ..
            })
        ));
    }

    #[test]
    fn android_usb_exact_shutdown_and_cleanup_resist_same_id_aba() {
        let id: InterfaceId = 0xA11D_0001;
        let (old_tx, mut old_rx) = mpsc::channel::<()>(2);
        let (_old_status_tx, old_status_rx) = watch::channel(AndroidUsbShutdownStatus::Running);
        let (_old_publisher, old_driver) = rnode::new_rnode_driver_observation_with_shutdown(
            RNodeTransportClass::Usb,
            RNodeDriverShutdown::from_stop_sender(old_tx.clone()),
        );
        let old_guard = register_android_usb_rnode_stop(id, old_tx, old_status_rx);

        let (new_tx, mut new_rx) = mpsc::channel::<()>(2);
        let (_new_status_tx, new_status_rx) = watch::channel(AndroidUsbShutdownStatus::Running);
        let (_new_publisher, _new_driver) = rnode::new_rnode_driver_observation_with_shutdown(
            RNodeTransportClass::Usb,
            RNodeDriverShutdown::from_stop_sender(new_tx.clone()),
        );
        let new_guard = register_android_usb_rnode_stop(id, new_tx, new_status_rx);

        drop(old_guard);
        old_driver.request_shutdown();
        assert!(old_rx.try_recv().is_ok());
        assert!(
            matches!(new_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "the retired handle must not stop the newer same-ID USB driver"
        );

        stop_android_usb_rnode_interface(id);
        assert!(
            new_rx.try_recv().is_ok(),
            "retired guard cleanup must preserve the newer compatibility entry"
        );
        drop(new_guard);
        assert!(
            !android_usb_rnode_stop_registry()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains_key(&id)
        );
    }

    fn fragmented_decode(wire: &[u8]) -> Vec<(u8, Vec<u8>)> {
        let mut deframer = kiss::RawKissDeframer::new();
        let fragment_widths = [1, 2, 1, 3, 2, 4];
        let mut decoded = Vec::new();
        let mut offset = 0;
        let mut fragment = 0;

        while offset < wire.len() {
            let end = (offset + fragment_widths[fragment % fragment_widths.len()]).min(wire.len());
            decoded.extend(deframer.feed(&wire[offset..end]));
            offset = end;
            fragment += 1;
        }

        decoded
    }

    #[test]
    fn android_usb_deframer_preserves_extended_commands_when_fragmented_and_escaped() {
        let expected = vec![
            (
                rnode::CMD_FW_VERSION,
                vec![0x01, kiss::FEND, 0x02, kiss::FESC],
            ),
            (rnode::CMD_ERROR, vec![kiss::FESC, kiss::FEND]),
            (
                rnode::CMD_ROM_READ,
                vec![0x00, kiss::FEND, kiss::FESC, 0xFF],
            ),
            (
                kiss::CMD_DATA,
                vec![0x10, kiss::FESC, 0x20, kiss::FEND, 0x30],
            ),
        ];
        let mut wire = Vec::new();
        for (command, payload) in &expected {
            kiss::frame_with_command_into(*command, payload, &mut wire);
        }

        assert_eq!(fragmented_decode(&wire), expected);
    }

    #[test]
    fn android_usb_only_forwards_and_accounts_real_data_frames() {
        let data_payload = vec![0xAA, kiss::FEND, kiss::FESC, 0x55];
        let expected_controls = [rnode::CMD_FW_VERSION, rnode::CMD_ERROR, rnode::CMD_ROM_READ];
        let mut wire = Vec::new();
        kiss::frame_with_command_into(rnode::CMD_FW_VERSION, &[1, 2], &mut wire);
        kiss::frame_with_command_into(rnode::CMD_ERROR, &[0x01], &mut wire);
        kiss::frame_with_command_into(rnode::CMD_ROM_READ, &[0x10, 0x20], &mut wire);
        kiss::frame_with_command_into(kiss::CMD_DATA, &data_payload, &mut wire);

        let mut signal = rnode::RNodeSignalStats::default();
        let mut control_commands = Vec::new();
        let mut packet_count = 0;
        let mut packet_bytes = 0;

        for (command, frame) in fragmented_decode(&wire) {
            match rnode::process_rnode_response(command, &frame, 7, &mut signal, None) {
                rnode::RNodeResponse::Packet(_) => {
                    assert_eq!(command, kiss::CMD_DATA);
                    packet_count += 1;
                    packet_bytes += frame.len();
                }
                rnode::RNodeResponse::Ready | rnode::RNodeResponse::None => {
                    if command != kiss::CMD_DATA {
                        control_commands.push(command);
                    }
                }
            }
        }

        assert_eq!(control_commands, expected_controls);
        assert_eq!(packet_count, 1);
        assert_eq!(packet_bytes, data_payload.len());
    }
}
