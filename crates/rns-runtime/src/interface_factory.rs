//! Parse built-in interface configurations and shared post-construction
//! settings. Driver availability depends on enabled Cargo features and the
//! target platform. `PipeInterface` is supported and runs a configured
//! subprocess when started; this factory itself only constructs configuration.

use std::time::Duration;

use crate::config::ConfigSection;
use rns_interface::tcp::{TcpClientConfig, TcpServerConfig};
use rns_interface::traits::InterfaceMode;
use rns_interface::udp::UdpInterfaceConfig;
use thiserror::Error;
use tracing::{debug, warn};

#[derive(Debug, Error)]
pub enum InterfaceFactoryError {
    #[error("unknown interface type: {0}")]
    UnknownType(String),
    #[error("missing required field '{field}' for interface '{name}'")]
    MissingField { name: String, field: String },
    #[error("invalid value for '{field}': {message}")]
    InvalidValue { field: String, message: String },
    #[error("interface disabled: {0}")]
    Disabled(String),
    /// Enabled, but configured with nothing to run (upstream runs it idle).
    #[error("interface has nothing to run: {0}")]
    Idle(String),
}

#[derive(Debug, Clone)]
pub enum InterfaceConfig {
    TcpClient(TcpClientConfig),
    TcpServer(TcpServerConfig),
    Udp(UdpInterfaceConfig),
    #[cfg(feature = "serial")]
    Serial(SerialInterfaceConfig),
    #[cfg(feature = "serial")]
    KissSerial(KissSerialConfig),
    Auto(AutoInterfaceConfig),
    #[cfg(any(feature = "serial", feature = "rnode-tcp", target_os = "android"))]
    RNode(RNodeInterfaceConfig),
    Local(LocalInterfaceConfig),
    I2P(I2PInterfaceConfig),
    Pipe(PipeInterfaceConfig),
    #[cfg(feature = "serial")]
    RNodeMulti(RNodeMultiInterfaceConfig),
    #[cfg(feature = "serial")]
    AX25KISS(AX25KISSInterfaceConfig),
    Backbone(BackboneInterfaceConfig),
    #[cfg(feature = "ble")]
    BleRNode(BleRNodeInterfaceConfig),
    #[cfg(feature = "ble")]
    BlePeer(BlePeerInterfaceConfig),
}

/// Bluetooth Peer mesh (`BLEPeerInterface`). One per process.
#[cfg(feature = "ble")]
#[derive(Debug, Clone)]
pub struct BlePeerInterfaceConfig {
    pub name: String,
    /// Gateway unless the section sets a mode.
    pub mode: InterfaceMode,
    /// Run the GATT server and advertise. Parser default: yes.
    pub advertise: bool,
    /// Scan for peers and connect out. Parser default: yes.
    pub connect: bool,
    /// Most outgoing links, at least 1. Parser default: 7.
    pub max_peers: usize,
    /// Ignore peers heard weaker than this (dBm, -127..=0). Unset keeps the
    /// platform default.
    pub min_rssi: Option<i16>,
    /// Linux adapter name such as `hci1`.
    pub adapter: Option<String>,
}

#[cfg(feature = "serial")]
#[derive(Debug, Clone)]
pub struct SerialInterfaceConfig {
    pub name: String,
    pub port: String,
    pub baud_rate: u32,
    pub data_bits: u8,
    pub parity: String,
    pub stop_bits: u8,
    pub mode: InterfaceMode,
}

#[cfg(feature = "serial")]
#[derive(Debug, Clone)]
pub struct KissSerialConfig {
    pub name: String,
    pub port: String,
    pub baud_rate: u32,
    pub data_bits: u8,
    pub parity: String,
    pub stop_bits: u8,
    pub mode: InterfaceMode,
    /// TNC preamble in milliseconds. Parser defaults for preamble, TX tail,
    /// persistence and slot time are 350 ms, 20 ms, 64 and 20 ms respectively;
    /// persistence is a raw 0..=255 CSMA value, not a duration.
    pub preamble_ms: u32,
    pub txtail_ms: u32,
    pub persistence: u8,
    pub slottime_ms: u32,
    pub flow_control: bool,
    /// Station-ID interval in seconds after data TX; beacons repeat every
    /// interval while idle when the callsign is shorter than 15 bytes.
    /// Omit either this option or `id_callsign` to disable beacons.
    pub id_interval: Option<u64>,
    pub id_callsign: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AutoInterfaceConfig {
    pub name: String,
    pub group_id: String,
    pub discovery_scope: rns_interface::auto::DiscoveryScope,
    pub discovery_port: u16,
    pub data_port: u16,
    pub multicast_address_type: rns_interface::auto::McastAddrType,
    pub devices: Option<Vec<String>>,
    pub ignored_devices: Vec<String>,
    pub configured_bitrate: Option<u64>,
    pub mode: InterfaceMode,
}

#[cfg(any(feature = "serial", feature = "rnode-tcp", target_os = "android"))]
#[derive(Debug, Clone)]
pub struct RNodeInterfaceConfig {
    pub name: String,
    pub port: String,
    /// Optional Android USB matching metadata. Vendor/product IDs must be
    /// supplied together; the serial may be absent. Other backends do not
    /// use these values for device selection.
    pub usb_vendor_id: Option<u16>,
    pub usb_product_id: Option<u16>,
    pub usb_serial_number: Option<String>,
    pub baud_rate: u32,
    pub frequency: u32,
    pub bandwidth: u32,
    pub spreading_factor: u8,
    pub coding_rate: u8,
    pub tx_power: i8,
    pub mode: InterfaceMode,
    /// Gate TX on radio CMD_READY flow control. Parser default: false.
    pub flow_control: bool,
    /// Short-term airtime cap, percent (0.0..=100.0). `None` sends no
    /// command for this setting; it does not explicitly clear a prior limit.
    pub st_alock: Option<f64>,
    /// Long-term airtime cap, percent (0.0..=100.0). `None` sends no
    /// command for this setting; it does not explicitly clear a prior limit.
    pub lt_alock: Option<f64>,
    /// Station-ID beacon: seconds between IDs, sent only after data TX.
    pub id_interval: Option<u64>,
    pub id_callsign: Option<String>,
}

#[cfg(any(feature = "serial", feature = "rnode-tcp", target_os = "android"))]
impl RNodeInterfaceConfig {
    /// Convert runtime configuration into the lower driver type while
    /// preserving signed-value and RF-range validation.
    pub(crate) fn to_rnode_config(
        &self,
    ) -> Result<rns_interface::rnode::RNodeConfig, InterfaceFactoryError> {
        let tx_power =
            u8::try_from(self.tx_power).map_err(|_| InterfaceFactoryError::InvalidValue {
                field: format!("{}.txpower", self.name),
                message: format!("{} is outside 0..=37 dBm", self.tx_power),
            })?;
        let mut config = rns_interface::rnode::RNodeConfig::new(&self.name, &self.port);
        config.baud_rate = self.baud_rate;
        config.frequency = self.frequency;
        config.bandwidth = self.bandwidth;
        config.spreading_factor = self.spreading_factor;
        config.coding_rate = self.coding_rate;
        config.tx_power = tx_power;
        config.mode = self.mode;
        config.flow_control = self.flow_control;
        config.st_alock = self.st_alock;
        config.lt_alock = self.lt_alock;
        config.id_interval = self.id_interval;
        config.id_callsign = self
            .id_callsign
            .as_ref()
            .map(|callsign| callsign.as_bytes().to_vec());
        config
            .validate()
            .map_err(|error| InterfaceFactoryError::InvalidValue {
                field: format!("{}.{}", self.name, error.field().as_str()),
                message: error.to_string(),
            })?;
        Ok(config)
    }
}

/// LoRa RNode reached over Bluetooth LE.
#[cfg(feature = "ble")]
#[derive(Debug, Clone)]
pub struct BleRNodeInterfaceConfig {
    pub name: String,
    /// `ble://` followed by a platform peripheral identifier or advertised
    /// name. An empty suffix selects a discovered NUS advertiser, or an
    /// RNode-named peripheral whose service list is empty. Identifier forms
    /// depend on the platform; this is discovery, not identity authentication.
    pub port: String,
    pub frequency: u32,
    pub bandwidth: u32,
    pub spreading_factor: u8,
    pub coding_rate: u8,
    pub tx_power: i8,
    pub mode: InterfaceMode,
    /// Gate TX on radio CMD_READY flow control. Parser default: false.
    pub flow_control: bool,
    /// Short-term airtime cap, percent (0.0..=100.0). `None` sends no
    /// command for this setting; it does not explicitly clear a prior limit.
    pub st_alock: Option<f64>,
    /// Long-term airtime cap, percent (0.0..=100.0). `None` sends no
    /// command for this setting; it does not explicitly clear a prior limit.
    pub lt_alock: Option<f64>,
    /// Station-ID beacon: seconds between IDs, sent only after data TX.
    pub id_interval: Option<u64>,
    pub id_callsign: Option<String>,
    /// Rust-only `ble_auto_pair`: pair an unbonded RNode on Linux. Python
    /// only connects to bonded devices, so the default is off.
    pub pair_unbonded: bool,
}

#[derive(Debug, Clone)]
pub struct LocalInterfaceConfig {
    pub name: String,
    pub port: u16,
    pub mode: InterfaceMode,
}

/// Requires an I2P router reachable through its SAM API. The parser defaults
/// to `127.0.0.1:7656`; the host and port can be configured.
#[derive(Debug, Clone)]
pub struct I2PInterfaceConfig {
    pub name: String,
    pub connectable: bool,
    pub peers: Vec<String>,
    pub i2p_sam_host: String,
    pub i2p_sam_port: u16,
    pub mode: InterfaceMode,
}

/// Subprocess interface carrying HDLC-framed packets over stdin/stdout.
/// The driver splits `command` like Python `shlex.split` and runs it without
/// a shell, so quoting works but expansion and redirection do not.
#[derive(Debug, Clone)]
pub struct PipeInterfaceConfig {
    pub name: String,
    pub command: String,
    /// Seconds between respawn attempts after the subprocess exits. Parsed
    /// like Python `as_float`; default 5.
    pub respawn_delay: f64,
    pub mode: InterfaceMode,
}

/// Multi-transceiver RNode (e.g. OpenCom XL) with per-vport params.
#[cfg(feature = "serial")]
#[derive(Debug, Clone)]
pub struct RNodeMultiInterfaceConfig {
    pub name: String,
    pub port: String,
    pub baud_rate: u32,
    pub subinterfaces: Vec<RNodeSubInterfaceConfig>,
    pub mode: InterfaceMode,
    /// Parent-level station-ID interval in seconds. Due beacons target all
    /// configured subinterfaces, including those with `outgoing = false`.
    pub id_interval: Option<u64>,
    pub id_callsign: Option<String>,
}

#[cfg(feature = "serial")]
#[derive(Debug, Clone)]
pub struct RNodeSubInterfaceConfig {
    pub name: String,
    pub frequency: u32,
    pub bandwidth: u32,
    pub spreading_factor: u8,
    pub coding_rate: u8,
    /// dBm, -9..=37 (Python `RNodeSubInterface`).
    pub tx_power: i8,
    pub vport: u8,
    pub enabled: bool,
    /// The subsection's own key only; Python has no parent fallback.
    pub flow_control: bool,
    pub outgoing: bool,
    pub st_alock: Option<f64>,
    pub lt_alock: Option<f64>,
}

/// AX.25-framed packets carried over a KISS serial TNC, with a configured
/// callsign and SSID.
#[cfg(feature = "serial")]
#[derive(Debug, Clone)]
pub struct AX25KISSInterfaceConfig {
    pub name: String,
    pub port: String,
    pub baud_rate: u32,
    pub data_bits: u8,
    pub parity: String,
    pub stop_bits: u8,
    pub callsign: String,
    pub ssid: u8,
    pub preamble: u32,
    pub txtail: u32,
    pub persistence: u32,
    pub slottime: u32,
    pub flow_control: bool,
    pub mode: InterfaceMode,
}

/// TCP Backbone configuration. `target_host` selects client mode; otherwise
/// the interface listens. Socket timeout support is platform-dependent.
#[derive(Debug, Clone)]
pub struct BackboneInterfaceConfig {
    pub name: String,
    /// Listener bind host: `listen_ip`, or its alias `listen_on`.
    pub listen_on: Option<String>,
    pub target_host: Option<String>,
    pub port: u16,
    pub device: Option<String>,
    pub prefer_ipv6: bool,
    pub mode: InterfaceMode,
    /// Initial connect timeout in seconds. Parser default: 5.
    pub connect_timeout: u64,
    /// Client reconnection budget. `None` means retry without a count limit
    /// while the interface remains active; this is the parser default.
    pub max_reconnect_tries: Option<usize>,
    /// Parsed for Python config compatibility; advisory only.
    pub i2p_tunneled: bool,
    /// Listener-only fast-flap blocking switch. Parser default: enabled.
    pub block_fast_flapping: bool,
    /// Listener-only short-connection threshold. Parser default: 20 seconds.
    pub fast_flapping_threshold: Duration,
    /// Listener-only tolerated short-connection count. Parser default: 5.
    pub fast_flapping_grace: u64,
    /// Listener-only block duration. The configuration file uses minutes;
    /// the runtime field is a `Duration`. Parser default: 720 minutes.
    pub fast_flapping_block_time: Duration,
    /// Listener-only `client_limit`: absent or 0 means 500, and a negative
    /// value refuses every client, as Python's `len(spawned) >= limit` does.
    pub client_limit: u64,
    /// Bitrate the hardware MTU is optimised for. Parser default: the Backbone guess.
    pub bitrate: u64,
    /// IFAC size in bytes a frame may add to the hardware MTU.
    pub ifac_size: usize,
}

fn parse_interface_mode(s: &str) -> Option<InterfaceMode> {
    match s.to_lowercase().as_str() {
        "full" => Some(InterfaceMode::Full),
        "pointtopoint" | "ptp" | "point_to_point" => Some(InterfaceMode::PointToPoint),
        "access_point" | "accesspoint" | "ap" => Some(InterfaceMode::AccessPoint),
        "roaming" => Some(InterfaceMode::Roaming),
        "boundary" => Some(InterfaceMode::Boundary),
        "gateway" | "gw" => Some(InterfaceMode::Gateway),
        // Python 1.3.8 MODE_INTERNAL (Reticulum.py).
        "internal" => Some(InterfaceMode::Internal),
        _ => None,
    }
}

/// Config ports arrive as u64; values over 65535 are config errors, not
/// silent `as u16` wraps (70000 would otherwise become 4464).
fn parse_port(name: &str, field: &str, value: u64) -> Result<u16, InterfaceFactoryError> {
    u16::try_from(value).map_err(|_| InterfaceFactoryError::InvalidValue {
        field: format!("{name}.{field}"),
        message: format!("{value} is not a valid port (0-65535)"),
    })
}

/// Optional port field: validate only when present.
fn parse_port_opt(
    name: &str,
    field: &str,
    section: &ConfigSection,
) -> Result<Option<u16>, InterfaceFactoryError> {
    section
        .get_uint(field)
        .map(|v| parse_port(name, field, v))
        .transpose()
}

fn parse_bool_strict(
    name: &str,
    field: &str,
    section: &ConfigSection,
    default: bool,
) -> Result<bool, InterfaceFactoryError> {
    if !section.has(field) {
        return Ok(default);
    }
    section
        .get_bool(field)
        .ok_or_else(|| InterfaceFactoryError::InvalidValue {
            field: format!("{name}.{field}"),
            message: "expected a boolean value".to_string(),
        })
}

fn parse_uint_strict(
    name: &str,
    field: &str,
    section: &ConfigSection,
    default: u64,
) -> Result<u64, InterfaceFactoryError> {
    if !section.has(field) {
        return Ok(default);
    }
    let raw = section
        .get(field)
        .ok_or_else(|| InterfaceFactoryError::InvalidValue {
            field: format!("{name}.{field}"),
            message: "expected a non-negative integer".to_string(),
        })?;
    raw.parse::<u64>()
        .map_err(|_| InterfaceFactoryError::InvalidValue {
            field: format!("{name}.{field}"),
            message: format!("'{raw}' is not a non-negative integer"),
        })
}

/// Python `int(c[field])`: a non-integer is a config error (Python raises).
fn parse_int_strict(
    name: &str,
    field: &str,
    section: &ConfigSection,
    default: i64,
) -> Result<i64, InterfaceFactoryError> {
    if !section.has(field) {
        return Ok(default);
    }
    let raw = section
        .get(field)
        .ok_or_else(|| InterfaceFactoryError::InvalidValue {
            field: format!("{name}.{field}"),
            message: "expected an integer".to_string(),
        })?;
    raw.trim()
        .parse::<i64>()
        .map_err(|_| InterfaceFactoryError::InvalidValue {
            field: format!("{name}.{field}"),
            message: format!("'{raw}' is not an integer"),
        })
}

/// KISS TNC timing/persistence keys parsed like Python `KISSInterface` and
/// `AX25KISSInterface`. Python sends `clamp(int(ms / 10), 0, 255)` for the
/// timings and `clamp(p, 0, 255)` for persistence, so negative values become
/// zero and the ms values are clamped to a range that keeps every wire byte.
#[cfg(feature = "serial")]
struct KissTncParams {
    preamble_ms: u16,
    txtail_ms: u16,
    persistence: u8,
    slottime_ms: u16,
}

#[cfg(feature = "serial")]
fn parse_kiss_tnc_params(
    name: &str,
    section: &ConfigSection,
) -> Result<KissTncParams, InterfaceFactoryError> {
    let ms = |field: &str, default: i64| -> Result<u16, InterfaceFactoryError> {
        Ok(parse_int_strict(name, field, section, default)?.clamp(0, i64::from(u16::MAX)) as u16)
    };
    Ok(KissTncParams {
        preamble_ms: ms("preamble", 350)?,
        txtail_ms: ms("txtail", 20)?,
        persistence: parse_int_strict(name, "persistence", section, 64)?.clamp(0, 255) as u8,
        slottime_ms: ms("slottime", 20)?,
    })
}

fn parse_duration_strict(
    name: &str,
    field: &str,
    section: &ConfigSection,
    unit_seconds: f64,
    default: Duration,
) -> Result<Duration, InterfaceFactoryError> {
    if !section.has(field) {
        return Ok(default);
    }
    let raw = section
        .get(field)
        .ok_or_else(|| InterfaceFactoryError::InvalidValue {
            field: format!("{name}.{field}"),
            message: "expected a finite non-negative number".to_string(),
        })?;
    let value = raw
        .parse::<f64>()
        .map_err(|_| InterfaceFactoryError::InvalidValue {
            field: format!("{name}.{field}"),
            message: format!("'{raw}' is not a number"),
        })?;
    if !value.is_finite() {
        return Err(InterfaceFactoryError::InvalidValue {
            field: format!("{name}.{field}"),
            message: format!("'{raw}' is not finite"),
        });
    }
    if value < 0.0 {
        return Err(InterfaceFactoryError::InvalidValue {
            field: format!("{name}.{field}"),
            message: format!("'{raw}' must not be negative"),
        });
    }
    let seconds = value * unit_seconds;
    if !seconds.is_finite() {
        return Err(InterfaceFactoryError::InvalidValue {
            field: format!("{name}.{field}"),
            message: format!("'{raw}' is too large"),
        });
    }
    Duration::try_from_secs_f64(seconds).map_err(|_| InterfaceFactoryError::InvalidValue {
        field: format!("{name}.{field}"),
        message: format!("'{raw}' is outside the supported duration range"),
    })
}

/// Python `int()` on a config scalar: surrounding whitespace, a sign and
/// single underscores between digits are accepted.
fn python_int(raw: &str) -> Option<i64> {
    let s = raw.trim();
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty()
        || digits.starts_with('_')
        || digits.ends_with('_')
        || digits.contains("__")
        || !digits.bytes().all(|b| b.is_ascii_digit() || b == b'_')
    {
        return None;
    }
    let value: i64 = digits.replace('_', "").parse().ok()?;
    Some(if s.starts_with('-') { -value } else { value })
}

fn invalid_scalar(field: &str, expected: &str) -> InterfaceFactoryError {
    InterfaceFactoryError::InvalidValue {
        field: field.into(),
        message: format!("expected {expected}"),
    }
}

/// ConfigObj `as_int`: a present key that is not an integer is an error.
fn config_int(section: &ConfigSection, field: &str) -> Result<Option<i64>, InterfaceFactoryError> {
    if !section.has(field) {
        return Ok(None);
    }
    section
        .get(field)
        .and_then(python_int)
        .map(Some)
        .ok_or_else(|| invalid_scalar(field, "an integer"))
}

/// ConfigObj `as_float`: a present key that is not a number is an error.
fn config_float(
    section: &ConfigSection,
    field: &str,
) -> Result<Option<f64>, InterfaceFactoryError> {
    if !section.has(field) {
        return Ok(None);
    }
    section
        .get_float(field)
        .map(Some)
        .ok_or_else(|| invalid_scalar(field, "a numeric scalar"))
}

/// ConfigObj `as_bool`: a present key that is not a boolean is an error.
fn config_bool(
    section: &ConfigSection,
    field: &str,
) -> Result<Option<bool>, InterfaceFactoryError> {
    if !section.has(field) {
        return Ok(None);
    }
    section
        .get_bool(field)
        .map(Some)
        .ok_or_else(|| invalid_scalar(field, "a boolean value"))
}

/// A per-interface ingress duration in seconds. Upstream only adds it to the
/// current time, so a negative value acts exactly as zero.
fn config_ingress_duration(
    section: &ConfigSection,
    field: &str,
) -> Result<Option<f64>, InterfaceFactoryError> {
    Ok(config_float(section, field)?.map(|v| v.max(0.0)))
}

/// IFAC size in bytes. A plain `ifac_size` is bits as in Python: values of at
/// least 8 are floor-divided by 8, smaller values select the class default.
/// `ifac_size_unit` and `ifac_size_bytes` keep their stricter parser.
fn parse_ifac_size(section: &ConfigSection) -> Result<Option<usize>, InterfaceFactoryError> {
    if section.has("ifac_size") && !section.has("ifac_size_unit") && !section.has("ifac_size_bytes")
    {
        let bits = config_int(section, "ifac_size")?.expect("present key");
        return Ok((bits >= 8).then(|| usize::try_from(bits / 8).unwrap_or(usize::MAX)));
    }
    crate::config::ifac::parse_ifac_size(section).map_err(|error| {
        InterfaceFactoryError::InvalidValue {
            field: "ifac_size".into(),
            message: error.to_string(),
        }
    })
}

/// Parse an enabled interface section into a built-in driver configuration.
/// No device, socket or subprocess is opened here. Performs IFAC-size and
/// ingress-override validation; callers starting a driver must also apply
/// `InterfacePostInit` and the driver's own validation.
pub fn synthesize_interface(
    name: &str,
    section: &ConfigSection,
) -> Result<InterfaceConfig, InterfaceFactoryError> {
    if let Some(key) = section.invalid_enable_key() {
        return Err(InterfaceFactoryError::InvalidValue {
            field: format!("{name}.{key}"),
            message: "expected yes or no".to_string(),
        });
    }
    if !section.interface_enabled() {
        if section.has_enable_key() {
            debug!(interface = %name, "interface disabled in config, skipping");
        } else {
            warn!(
                interface = %name,
                "interface has no `enabled` key and is skipped, as in Python Reticulum; add `enabled = yes` to start it"
            );
        }
        return Err(InterfaceFactoryError::Disabled(name.to_string()));
    }

    // Validate every explicit size even when credentials are currently absent.
    // A fully disabled section retains its existing skipped behavior above.
    parse_ifac_size(section).map_err(|error| match error {
        InterfaceFactoryError::InvalidValue { message, .. } => {
            InterfaceFactoryError::InvalidValue {
                field: format!("{name}.ifac_size"),
                message,
            }
        }
        other => other,
    })?;
    InterfacePostInit::try_from_section(section)?;
    if !section.has("ifac_size_unit")
        && section
            .get("ifac_size")
            .and_then(python_int)
            .is_some_and(|bits| (1..=64).contains(&bits))
    {
        warn!(interface = %name, "ifac_size is read as bits, as in Python");
    }
    if section.has("ifac_size_bytes") {
        warn!(interface = %name, "legacy ifac_size_bytes; migrate to explicit bits");
    }

    let iface_type = section.get("type").ok_or_else(|| {
        warn!(interface = %name, "interface missing 'type' field");
        InterfaceFactoryError::MissingField {
            name: name.to_string(),
            field: "type".to_string(),
        }
    })?;

    debug!(interface = %name, kind = iface_type, "synthesizing interface");

    let mode = section
        .get("interface_mode")
        .or_else(|| section.get("mode"))
        .and_then(parse_interface_mode)
        .unwrap_or(InterfaceMode::Full);

    match iface_type {
        "TCPClientInterface" => synthesize_tcp_client(name, section, mode),
        "TCPServerInterface" => synthesize_tcp_server(name, section, mode),
        "UDPInterface" => synthesize_udp(name, section, mode),
        #[cfg(all(feature = "serial", not(target_os = "android")))]
        "SerialInterface" | "KISSInterface" | "AX25KISSInterface"
            if section
                .get("port")
                .is_some_and(|port| port.starts_with("androidusb://")) =>
        {
            Err(InterfaceFactoryError::Disabled(format!(
                "{iface_type} '{name}' uses an Android USB-OTG port on a non-Android build"
            )))
        }
        #[cfg(feature = "serial")]
        "SerialInterface" => synthesize_serial(name, section, mode),
        #[cfg(feature = "serial")]
        "KISSInterface" => synthesize_kiss_serial(name, section, mode),
        "AutoInterface" => synthesize_auto(name, section, mode),
        #[cfg(target_os = "android")]
        "RNodeInterface" if !section.has("port") => match android_rnode_port(name, section)? {
            Some(port) => {
                let mut section = section.clone();
                section.set("port", &port);
                synthesize_interface(name, &section)
            }
            None => Err(InterfaceFactoryError::MissingField {
                name: name.to_string(),
                field: "port".to_string(),
            }),
        },
        "RNodeInterface" => {
            let port = section
                .get("port")
                .ok_or_else(|| InterfaceFactoryError::MissingField {
                    name: name.to_string(),
                    field: "port".to_string(),
                })?;
            if port
                .get(.."ble://".len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("ble://"))
            {
                #[cfg(feature = "ble")]
                {
                    return synthesize_ble_rnode(name, section, mode);
                }
                #[cfg(not(feature = "ble"))]
                {
                    return Err(InterfaceFactoryError::Disabled(format!(
                        "RNodeInterface '{name}' has a ble:// port and needs the 'ble' feature, which this build lacks"
                    )));
                }
            }
            if port.starts_with("androidusb://") {
                #[cfg(target_os = "android")]
                {
                    // Keep Android USB entries in the same persisted
                    // RNodeInterface schema as serial, TCP and BLE. The
                    // runtime selects the JNI transport from the URI.
                    return synthesize_rnode(name, section, mode);
                }
                #[cfg(not(target_os = "android"))]
                {
                    return Err(InterfaceFactoryError::Disabled(format!(
                        "RNodeInterface '{name}' uses an Android USB-OTG port on a non-Android build"
                    )));
                }
            }
            #[cfg(any(feature = "serial", feature = "rnode-tcp"))]
            {
                let is_tcp = port
                    .get(.."tcp://".len())
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("tcp://"));
                if is_tcp || cfg!(feature = "serial") {
                    synthesize_rnode(name, section, mode)
                } else {
                    Err(InterfaceFactoryError::Disabled(format!(
                        "RNodeInterface '{name}' requires 'serial' feature for non-TCP ports"
                    )))
                }
            }
            #[cfg(not(any(feature = "serial", feature = "rnode-tcp")))]
            {
                Err(InterfaceFactoryError::Disabled(format!(
                    "RNodeInterface '{name}' requires 'serial' or 'rnode-tcp' feature"
                )))
            }
        }
        "LocalInterface" => synthesize_local(name, section, mode),
        "I2PInterface" => synthesize_i2p(name, section, mode),
        "PipeInterface" => synthesize_pipe(name, section, mode),
        #[cfg(feature = "serial")]
        "RNodeMultiInterface" => synthesize_rnode_multi(name, section, mode),
        #[cfg(feature = "serial")]
        "AX25KISSInterface" => synthesize_ax25kiss(name, section, mode),
        "BackboneInterface" | "BackboneClientInterface" => {
            synthesize_backbone(name, section, mode, iface_type == "BackboneClientInterface")
        }
        #[cfg(feature = "ble")]
        "BLEPeerInterface" => synthesize_ble_peer(name, section),
        #[cfg(not(feature = "ble"))]
        "BLEPeerInterface" => Err(InterfaceFactoryError::Disabled(format!(
            "BLEPeerInterface '{name}' needs the 'ble' feature, which this build lacks"
        ))),
        other => Err(InterfaceFactoryError::UnknownType(other.to_string())),
    }
}

fn synthesize_tcp_client(
    name: &str,
    section: &ConfigSection,
    mode: InterfaceMode,
) -> Result<InterfaceConfig, InterfaceFactoryError> {
    let host = section
        .get("target_host")
        .ok_or_else(|| InterfaceFactoryError::MissingField {
            name: name.to_string(),
            field: "target_host".to_string(),
        })?;

    let port = parse_port(
        name,
        "target_port",
        section
            .get_uint("target_port")
            .ok_or_else(|| InterfaceFactoryError::MissingField {
                name: name.to_string(),
                field: "target_port".to_string(),
            })?,
    )?;

    let mut config = TcpClientConfig::new(name, host, port);
    config.mode = mode;
    config.i2p_tunneled = parse_bool_strict(name, "i2p_tunneled", section, false)?;

    if let Some(kiss) = section.get_bool("kiss_framing") {
        config.kiss_framing = kiss;
    }
    if let Some(timeout) = section.get_uint("connect_timeout") {
        config.connect_timeout_secs = timeout;
    }
    if let Some(raw) = section.get("fixed_mtu") {
        let mtu = raw
            .trim()
            .parse::<u32>()
            .map_err(|_| InterfaceFactoryError::InvalidValue {
                field: format!("{name}.fixed_mtu"),
                message: "must be a representable nonnegative integer".into(),
            })?;
        // Python's `if fixed_mtu:` leaves zero unset (TCPInterface.py).
        config.fixed_mtu = (mtu != 0).then_some(mtu);
    }
    if let Some(retries) = section.get_uint("max_reconnect_tries") {
        config.max_reconnect_tries = Some(retries as usize);
    }

    let mut config = InterfaceConfig::TcpClient(config);
    let post_init = InterfacePostInit::try_from_section(section)?
        .with_default_ifac_size(default_ifac_size_for(&config));
    validate_config_capacity(&config, &post_init)?;
    if let InterfaceConfig::TcpClient(tcp) = &mut config {
        (tcp.bitrate, tcp.ifac_size) = receive_sizing(section, &post_init, tcp.bitrate);
    }
    Ok(config)
}

/// The bitrate `optimise_mtu` uses and the IFAC size a frame may add to the
/// hardware MTU (Reticulum.py).
fn receive_sizing(
    section: &ConfigSection,
    post_init: &InterfacePostInit,
    guess: u64,
) -> (u64, usize) {
    let bitrate = section
        .get_uint("bitrate")
        .filter(|bitrate| *bitrate >= crate::constants::MINIMUM_BITRATE)
        .unwrap_or(guess);
    (
        bitrate,
        post_init.ifac_size.unwrap_or(post_init.default_ifac_size),
    )
}

/// Reads an IFAC credential the way the reference config loader does: both
/// spellings are evaluated in order, so the second wins, and `""` or `"None"`
/// leaves the credential unset.
fn ifac_credential(
    section: &ConfigSection,
    plain: &str,
    underscore: &str,
    what: &str,
) -> Option<String> {
    let mut credential = None;
    for key in [plain, underscore] {
        match section.get(key) {
            Some("None") => warn!(
                "Ambiguous IFAC {what} \"None\", this value is ignored and an IFAC {what} has NOT been set"
            ),
            Some(value) if !value.is_empty() => credential = Some(value.to_string()),
            _ => {}
        }
    }
    credential
}

/// Validate explicit IFAC byte sizes and TCP client `fixed_mtu` before driver
/// startup. A fixed MTU must be at least 500 (TCPInterface.py). This
/// does not validate every interface field; automatic capacity selection
/// happens during runtime registration.
pub fn validate_config_capacity(
    config: &InterfaceConfig,
    post_init: &InterfacePostInit,
) -> Result<(), InterfaceFactoryError> {
    if post_init
        .ifac_size
        .is_some_and(|size| !(1..=64).contains(&size))
    {
        return Err(InterfaceFactoryError::InvalidValue {
            field: "ifac_size".into(),
            message: "effective byte size must be between 1 and 64".into(),
        });
    }
    let InterfaceConfig::TcpClient(tcp) = config else {
        return Ok(());
    };
    if tcp.fixed_mtu.is_some_and(|fixed| fixed < 500) {
        return Err(InterfaceFactoryError::InvalidValue {
            field: format!("{}.fixed_mtu", tcp.name),
            message: "must be at least 500".into(),
        });
    }
    Ok(())
}

fn synthesize_tcp_server(
    name: &str,
    section: &ConfigSection,
    mode: InterfaceMode,
) -> Result<InterfaceConfig, InterfaceFactoryError> {
    // `port` wins over `listen_port`; `listen_ip` or `device` is required
    // (TCPInterface.py).
    let port = match parse_port_opt(name, "port", section)? {
        Some(port) => port,
        None => parse_port_opt(name, "listen_port", section)?.ok_or_else(|| {
            InterfaceFactoryError::MissingField {
                name: name.to_string(),
                field: "listen_port".to_string(),
            }
        })?,
    };
    if !section.has("listen_ip") && !section.has("device") {
        return Err(InterfaceFactoryError::MissingField {
            name: name.to_string(),
            field: "listen_ip".to_string(),
        });
    }

    let mut config = TcpServerConfig::new(name, "", port);
    config.listen_ip = section.get("listen_ip").map(str::to_string);
    config.mode = mode;
    config.i2p_tunneled = parse_bool_strict(name, "i2p_tunneled", section, false)?;
    // BackboneInterface's `client_limit`; Python's TCPServerInterface ignores it.
    config.client_limit = match parse_int_strict(name, "client_limit", section, 0)? {
        0 => None,
        limit => Some(u64::try_from(limit).unwrap_or(0)),
    };

    if let Some(kiss) = section.get_bool("kiss_framing") {
        config.kiss_framing = kiss;
    }
    if let Some(ipv6) = section.get_bool("prefer_ipv6") {
        config.prefer_ipv6 = ipv6;
    }
    if let Some(device) = section.get("device") {
        config.device = Some(device.to_string());
    }
    let post_init = InterfacePostInit::try_from_section(section)?.with_default_ifac_size(16);
    (config.bitrate, config.ifac_size) = receive_sizing(section, &post_init, config.bitrate);

    Ok(InterfaceConfig::TcpServer(config))
}

fn synthesize_udp(
    name: &str,
    section: &ConfigSection,
    mode: InterfaceMode,
) -> Result<InterfaceConfig, InterfaceFactoryError> {
    let mut config = UdpInterfaceConfig::new(name);
    config.mode = mode;

    if let Some(ip) = section.get("listen_ip") {
        config.listen_ip = Some(ip.to_string());
    }
    config.listen_port = parse_port_opt(name, "listen_port", section)?;
    if let Some(ip) = section.get("forward_ip") {
        config.forward_ip = Some(ip.to_string());
    }
    config.forward_port = parse_port_opt(name, "forward_port", section)?;
    // `port` defaults both ports (UDPInterface.py).
    let port = parse_port_opt(name, "port", section)?;
    config.listen_port = config.listen_port.or(port);
    config.forward_port = config.forward_port.or(port);
    if let Some(device) = section.get("device") {
        config.device = Some(device.to_string());
    }

    Ok(InterfaceConfig::Udp(config))
}

/// Python `int(c[key]) if key in c else default` for the serial line keys of
/// Serial, KISS and AX.25 KISS; the first present key of `keys` is used.
#[cfg(feature = "serial")]
fn parse_serial_line_value<T: TryFrom<i64>>(
    name: &str,
    section: &ConfigSection,
    keys: &[&str],
    default: T,
) -> Result<T, InterfaceFactoryError> {
    let Some((key, raw)) = keys
        .iter()
        .find_map(|key| section.get(key).map(|value| (*key, value)))
    else {
        return Ok(default);
    };
    let invalid = |message: String| InterfaceFactoryError::InvalidValue {
        field: format!("{name}.{key}"),
        message,
    };
    let value = python_int(raw).ok_or_else(|| invalid(format!("'{raw}' is not an integer")))?;
    T::try_from(value).map_err(|_| invalid(format!("{value} is out of range")))
}

#[cfg(feature = "serial")]
fn synthesize_serial(
    name: &str,
    section: &ConfigSection,
    mode: InterfaceMode,
) -> Result<InterfaceConfig, InterfaceFactoryError> {
    let port = section
        .get("port")
        .ok_or_else(|| InterfaceFactoryError::MissingField {
            name: name.to_string(),
            field: "port".to_string(),
        })?
        .to_string();

    let baud_rate = parse_serial_line_value(name, section, &["speed", "baud_rate"], 9600u32)?;
    let data_bits = parse_serial_line_value(name, section, &["databits", "data_bits"], 8u8)?;
    let parity = section.get("parity").unwrap_or("N").to_string();
    let stop_bits = parse_serial_line_value(name, section, &["stopbits", "stop_bits"], 1u8)?;

    Ok(InterfaceConfig::Serial(SerialInterfaceConfig {
        name: name.to_string(),
        port,
        baud_rate,
        data_bits,
        parity,
        stop_bits,
        mode,
    }))
}

/// Python's Android `RNodeInterface` has no `port` URI schemes: it selects
/// BLE from `force_ble`, `ble_name` or `ble_addr` and TCP from `force_tcp` or
/// `tcp_host`, and Bluetooth Classic from `allow_bluetooth`. Map those to the
/// `ble://` and `tcp://` ports the shared RNode path understands.
#[cfg(any(target_os = "android", test))]
fn android_rnode_port(
    name: &str,
    section: &ConfigSection,
) -> Result<Option<String>, InterfaceFactoryError> {
    // Upstream reads force_ble/force_tcp without as_bool, so any value is set.
    let force_ble = section.has("force_ble");
    let force_tcp = section.has("force_tcp");
    let ble_target = section.get("ble_addr").or_else(|| section.get("ble_name"));
    if force_ble || ble_target.is_some() {
        return Ok(Some(format!("ble://{}", ble_target.unwrap_or(""))));
    }
    if force_tcp || section.has("tcp_host") {
        return Ok(Some(format!(
            "tcp://{}",
            section.get("tcp_host").unwrap_or("")
        )));
    }
    if section.get_bool("allow_bluetooth") == Some(true) {
        return Err(InterfaceFactoryError::Disabled(format!(
            "RNodeInterface '{name}' uses Bluetooth Classic (allow_bluetooth), which is not supported"
        )));
    }
    Ok(None)
}

/// Python's Android `KISSInterface` names the station-ID keys
/// `beacon_interval`/`beacon_data`; the desktop class uses `id_*`.
#[cfg(all(feature = "serial", target_os = "android"))]
const KISS_BEACON_KEYS: (&str, &str) = ("beacon_interval", "beacon_data");
#[cfg(all(feature = "serial", not(target_os = "android")))]
const KISS_BEACON_KEYS: (&str, &str) = ("id_interval", "id_callsign");

#[cfg(feature = "serial")]
fn synthesize_kiss_serial(
    name: &str,
    section: &ConfigSection,
    mode: InterfaceMode,
) -> Result<InterfaceConfig, InterfaceFactoryError> {
    let port = section
        .get("port")
        .ok_or_else(|| InterfaceFactoryError::MissingField {
            name: name.to_string(),
            field: "port".to_string(),
        })?
        .to_string();

    let baud_rate = parse_serial_line_value(name, section, &["speed", "baud_rate"], 9600u32)?;

    // Python KISSInterface.py — TNC timing defaults 350/20/64/20,
    // serial 8N1, flow_control off, optional station-ID beacon.
    let tnc = parse_kiss_tnc_params(name, section)?;
    Ok(InterfaceConfig::KissSerial(KissSerialConfig {
        name: name.to_string(),
        port,
        baud_rate,
        data_bits: parse_serial_line_value(name, section, &["databits"], 8u8)?,
        parity: section.get("parity").unwrap_or("N").to_string(),
        stop_bits: parse_serial_line_value(name, section, &["stopbits"], 1u8)?,
        mode,
        preamble_ms: u32::from(tnc.preamble_ms),
        txtail_ms: u32::from(tnc.txtail_ms),
        persistence: tnc.persistence,
        slottime_ms: u32::from(tnc.slottime_ms),
        flow_control: section.get_bool("flow_control").unwrap_or(false),
        id_interval: match section.get(KISS_BEACON_KEYS.0) {
            None => None,
            Some(raw) => Some(
                python_int(raw)
                    .ok_or_else(|| InterfaceFactoryError::InvalidValue {
                        field: format!("{name}.{}", KISS_BEACON_KEYS.0),
                        message: format!("'{raw}' is not an integer"),
                    })?
                    .max(0) as u64,
            ),
        },
        id_callsign: section.get(KISS_BEACON_KEYS.1).map(|s| s.to_string()),
    }))
}

fn synthesize_auto(
    name: &str,
    section: &ConfigSection,
    mode: InterfaceMode,
) -> Result<InterfaceConfig, InterfaceFactoryError> {
    use std::str::FromStr;

    let group_id = section.get("group_id").unwrap_or("reticulum").to_string();

    let discovery_scope = match section.get("discovery_scope") {
        Some(s) => rns_interface::auto::DiscoveryScope::from_str(s).map_err(|message| {
            InterfaceFactoryError::InvalidValue {
                field: "discovery_scope".to_string(),
                message,
            }
        })?,
        None => rns_interface::auto::DiscoveryScope::Link,
    };

    let discovery_port = parse_port_opt(name, "discovery_port", section)?.unwrap_or(29716);
    let data_port = parse_port_opt(name, "data_port", section)?.unwrap_or(42671);

    let multicast_address_type = section
        .get("multicast_address_type")
        .map(rns_interface::auto::McastAddrType::parse)
        .unwrap_or(rns_interface::auto::McastAddrType::Temporary);

    // Python `as_list`; an empty whitelist allows every interface
    // (AutoInterface.py).
    let devices = section
        .get_list("devices")
        .filter(|devices| !devices.is_empty());
    let ignored_devices = section.get_list("ignored_devices").unwrap_or_default();

    // Reticulum.py: only `bitrate` counts, and only from
    // MINIMUM_BITRATE up; a user `configured_bitrate` key is overwritten.
    let configured_bitrate = section
        .get_uint("bitrate")
        .filter(|bitrate| *bitrate >= crate::constants::MINIMUM_BITRATE);

    Ok(InterfaceConfig::Auto(AutoInterfaceConfig {
        name: name.to_string(),
        group_id,
        discovery_scope,
        discovery_port,
        data_port,
        multicast_address_type,
        devices,
        ignored_devices,
        configured_bitrate,
        mode,
    }))
}

#[cfg(any(feature = "serial", feature = "rnode-tcp", target_os = "android"))]
fn synthesize_rnode(
    name: &str,
    section: &ConfigSection,
    mode: InterfaceMode,
) -> Result<InterfaceConfig, InterfaceFactoryError> {
    let port = section
        .get("port")
        .ok_or_else(|| InterfaceFactoryError::MissingField {
            name: name.to_string(),
            field: "port".to_string(),
        })?
        .to_string();

    let baud_rate = section
        .get_uint("speed")
        .or_else(|| section.get_uint("baud_rate"))
        .unwrap_or(115200) as u32;

    let (frequency, bandwidth, spreading_factor, coding_rate, tx_power) =
        require_generic_rnode_radio_params(name, section)?;

    let (flow_control, st_alock, lt_alock) = parse_generic_rnode_airtime(name, section)?;
    let (id_interval, id_callsign) = parse_rnode_station_id(name, section)?;
    let usb_vendor_id = parse_optional_u16(name, section, "usb_vendor_id")?;
    let usb_product_id = parse_optional_u16(name, section, "usb_product_id")?;
    if usb_vendor_id.is_some() != usb_product_id.is_some() {
        return Err(InterfaceFactoryError::InvalidValue {
            field: format!("{name}.usb_vendor_id/usb_product_id"),
            message: "vendor and product IDs must be configured together".into(),
        });
    }

    let config = RNodeInterfaceConfig {
        name: name.to_string(),
        port,
        usb_vendor_id,
        usb_product_id,
        usb_serial_number: section.get("usb_serial_number").map(str::to_string),
        baud_rate,
        frequency,
        bandwidth,
        spreading_factor,
        coding_rate,
        tx_power,
        mode,
        flow_control,
        st_alock,
        lt_alock,
        id_interval,
        id_callsign,
    };
    // Report invalid user configuration here with its exact section field.
    // The lower driver repeats this check before any endpoint I/O so manually
    // constructed runtime configurations receive the same protection.
    config.to_rnode_config()?;
    Ok(InterfaceConfig::RNode(config))
}

#[cfg(any(feature = "serial", feature = "rnode-tcp", target_os = "android"))]
fn parse_optional_u16(
    name: &str,
    section: &ConfigSection,
    field: &str,
) -> Result<Option<u16>, InterfaceFactoryError> {
    section
        .get_uint(field)
        .map(|value| {
            u16::try_from(value).map_err(|_| InterfaceFactoryError::InvalidValue {
                field: format!("{name}.{field}"),
                message: format!("{value} is outside 0..={}", u16::MAX),
            })
        })
        .transpose()
}

#[cfg(any(feature = "serial", feature = "rnode-tcp", target_os = "android"))]
fn require_generic_rnode_radio_params(
    name: &str,
    section: &ConfigSection,
) -> Result<(u32, u32, u8, u8, i8), InterfaceFactoryError> {
    let (frequency_key, frequency) =
        parse_required_rnode_unsigned::<u32>(name, section, &["frequency"])?;
    let frequency = validate_parsed_rnode_integer(
        name,
        &frequency_key,
        frequency,
        i64::from(rns_interface::rnode::RNODE_FREQUENCY_MIN_HZ),
        i64::from(rns_interface::rnode::RNODE_FREQUENCY_MAX_HZ),
    )?;
    let (bandwidth_key, bandwidth) =
        parse_required_rnode_unsigned::<u32>(name, section, &["bandwidth"])?;
    let bandwidth = validate_parsed_rnode_integer(
        name,
        &bandwidth_key,
        bandwidth,
        i64::from(rns_interface::rnode::RNODE_BANDWIDTH_MIN_HZ),
        i64::from(rns_interface::rnode::RNODE_BANDWIDTH_MAX_HZ),
    )?;
    let (spreading_factor_key, spreading_factor) = parse_required_rnode_unsigned::<u8>(
        name,
        section,
        &["spreadingfactor", "spreading_factor"],
    )?;
    let spreading_factor = validate_parsed_rnode_integer(
        name,
        &spreading_factor_key,
        spreading_factor,
        i64::from(rns_interface::rnode::RNODE_SPREADING_FACTOR_MIN),
        i64::from(rns_interface::rnode::RNODE_SPREADING_FACTOR_MAX),
    )?;
    let (coding_rate_key, coding_rate) =
        parse_required_rnode_unsigned::<u8>(name, section, &["codingrate", "coding_rate"])?;
    let coding_rate = validate_parsed_rnode_integer(
        name,
        &coding_rate_key,
        coding_rate,
        i64::from(rns_interface::rnode::RNODE_CODING_RATE_MIN),
        i64::from(rns_interface::rnode::RNODE_CODING_RATE_MAX),
    )?;
    let (tx_power_key, tx_power) =
        parse_required_rnode_signed::<i8>(name, section, &["txpower", "tx_power"])?;
    let tx_power = validate_parsed_rnode_integer(
        name,
        &tx_power_key,
        tx_power,
        i64::from(rns_interface::rnode::RNODE_TX_POWER_MIN_DBM),
        i64::from(rns_interface::rnode::RNODE_TX_POWER_MAX_DBM),
    )?;
    Ok((
        frequency,
        bandwidth,
        spreading_factor,
        coding_rate,
        tx_power,
    ))
}

#[cfg(any(feature = "serial", feature = "rnode-tcp", target_os = "android"))]
fn required_rnode_scalar<'a>(
    name: &str,
    section: &'a ConfigSection,
    keys: &[&str],
) -> Result<(String, &'a str), InterfaceFactoryError> {
    for key in keys {
        if let Some(value) = section.get(key) {
            return Ok(((*key).to_string(), value));
        }
    }
    Err(InterfaceFactoryError::MissingField {
        name: name.to_string(),
        field: keys[0].to_string(),
    })
}

#[cfg(any(feature = "serial", feature = "rnode-tcp", target_os = "android"))]
fn parse_required_rnode_unsigned<T>(
    name: &str,
    section: &ConfigSection,
    keys: &[&str],
) -> Result<(String, T), InterfaceFactoryError>
where
    T: TryFrom<u64>,
{
    let (key, raw) = required_rnode_scalar(name, section, keys)?;
    let parsed = raw
        .parse::<u64>()
        .map_err(|_| InterfaceFactoryError::InvalidValue {
            field: format!("{name}.{key}"),
            message: format!("'{raw}' is not a valid unsigned integer"),
        })?;
    let value = T::try_from(parsed).map_err(|_| InterfaceFactoryError::InvalidValue {
        field: format!("{name}.{key}"),
        message: format!("{parsed} cannot be represented by this field"),
    })?;
    Ok((key, value))
}

#[cfg(any(feature = "serial", feature = "rnode-tcp", target_os = "android"))]
fn parse_required_rnode_signed<T>(
    name: &str,
    section: &ConfigSection,
    keys: &[&str],
) -> Result<(String, T), InterfaceFactoryError>
where
    T: TryFrom<i64>,
{
    let (key, raw) = required_rnode_scalar(name, section, keys)?;
    let parsed = raw
        .parse::<i64>()
        .map_err(|_| InterfaceFactoryError::InvalidValue {
            field: format!("{name}.{key}"),
            message: format!("'{raw}' is not a valid signed integer"),
        })?;
    let value = T::try_from(parsed).map_err(|_| InterfaceFactoryError::InvalidValue {
        field: format!("{name}.{key}"),
        message: format!("{parsed} cannot be represented by this field"),
    })?;
    Ok((key, value))
}

#[cfg(any(feature = "serial", feature = "rnode-tcp", target_os = "android"))]
fn validate_parsed_rnode_integer<T>(
    name: &str,
    key: &str,
    value: T,
    minimum: i64,
    maximum: i64,
) -> Result<T, InterfaceFactoryError>
where
    T: Copy + Into<i64>,
{
    let comparable = value.into();
    if comparable < minimum || comparable > maximum {
        return Err(InterfaceFactoryError::InvalidValue {
            field: format!("{name}.{key}"),
            message: format!("{comparable} is outside {minimum}..={maximum}"),
        });
    }
    Ok(value)
}

#[cfg(any(
    feature = "serial",
    feature = "rnode-tcp",
    feature = "ble",
    target_os = "android"
))]
fn parse_generic_rnode_airtime(
    name: &str,
    section: &ConfigSection,
) -> Result<(bool, Option<f64>, Option<f64>), InterfaceFactoryError> {
    let flow_control = section.get_bool("flow_control").unwrap_or(false);
    let st_alock =
        parse_generic_rnode_airtime_value(name, section, &["airtime_limit_short", "st_alock"])?;
    let lt_alock =
        parse_generic_rnode_airtime_value(name, section, &["airtime_limit_long", "lt_alock"])?;
    Ok((flow_control, st_alock, lt_alock))
}

/// Python `float(c[key])`, kept in double precision for the lock word.
#[cfg(any(
    feature = "serial",
    feature = "rnode-tcp",
    feature = "ble",
    target_os = "android"
))]
fn parse_generic_rnode_airtime_value(
    name: &str,
    section: &ConfigSection,
    keys: &[&str],
) -> Result<Option<f64>, InterfaceFactoryError> {
    let Some((key, raw)) = keys
        .iter()
        .find_map(|key| section.get(key).map(|value| (*key, value)))
    else {
        return Ok(None);
    };
    let value = section
        .get_float(key)
        .ok_or_else(|| InterfaceFactoryError::InvalidValue {
            field: format!("{name}.{key}"),
            message: format!("'{raw}' is not a valid percentage"),
        })?;
    if !value.is_finite() || !(0.0..=100.0).contains(&value) {
        return Err(InterfaceFactoryError::InvalidValue {
            field: format!("{name}.{key}"),
            message: format!("{value} must be finite and within 0..=100 percent"),
        });
    }
    Ok(Some(value))
}

/// Station ID as Python `RNodeInterface`/`RNodeMultiInterface` read it:
/// `int(id_interval)` raises on a malformed value, and a callsign longer than
/// `CALLSIGN_MAX_LEN` UTF-8 bytes makes the configuration invalid when both
/// keys are set. A negative interval behaves as zero upstream.
#[cfg(any(
    feature = "serial",
    feature = "rnode-tcp",
    feature = "ble",
    target_os = "android"
))]
fn parse_rnode_station_id(
    name: &str,
    section: &ConfigSection,
) -> Result<(Option<u64>, Option<String>), InterfaceFactoryError> {
    let id_interval = match section.get("id_interval") {
        None => None,
        Some(raw) => Some(
            python_int(raw).ok_or_else(|| InterfaceFactoryError::InvalidValue {
                field: format!("{name}.id_interval"),
                message: format!("'{raw}' is not an integer"),
            })?,
        ),
    };
    let id_callsign = section.get("id_callsign").map(str::to_string);
    if let (Some(_), Some(callsign)) = (id_interval, id_callsign.as_ref())
        && callsign.len() > rns_interface::rnode::CALLSIGN_MAX_LEN
    {
        return Err(InterfaceFactoryError::InvalidValue {
            field: format!("{name}.id_callsign"),
            message: format!(
                "the encoded ID callsign exceeds the max length of {} bytes",
                rns_interface::rnode::CALLSIGN_MAX_LEN
            ),
        });
    }
    Ok((id_interval.map(|v| v.max(0) as u64), id_callsign))
}

/// Radio parameters are deliberately required: Python errors when they are
/// absent (RNodeInterface validation fails on the 0 fallbacks), and silently
/// inventing RF parameters — especially TX power — risks misconfigured
/// transmissions.
#[cfg(any(feature = "serial", feature = "ble"))]
fn require_rnode_radio_params(
    name: &str,
    section: &ConfigSection,
) -> Result<(u32, u32, u8, u8, i8), InterfaceFactoryError> {
    let missing = |field: &str| InterfaceFactoryError::MissingField {
        name: name.to_string(),
        field: field.to_string(),
    };
    let frequency = section
        .get_uint("frequency")
        .ok_or_else(|| missing("frequency"))? as u32;
    let bandwidth = section
        .get_uint("bandwidth")
        .ok_or_else(|| missing("bandwidth"))? as u32;
    let spreading_factor = section
        .get_uint("spreadingfactor")
        .or_else(|| section.get_uint("spreading_factor"))
        .ok_or_else(|| missing("spreadingfactor"))? as u8;
    let coding_rate = section
        .get_uint("codingrate")
        .or_else(|| section.get_uint("coding_rate"))
        .ok_or_else(|| missing("codingrate"))? as u8;
    let tx_power = section
        .get_int("txpower")
        .or_else(|| section.get_int("tx_power"))
        .ok_or_else(|| missing("txpower"))?;
    let tx_power = i8::try_from(tx_power).map_err(|_| InterfaceFactoryError::InvalidValue {
        field: format!("{name}.txpower"),
        message: format!("{tx_power} dBm is out of range"),
    })?;
    Ok((
        frequency,
        bandwidth,
        spreading_factor,
        coding_rate,
        tx_power,
    ))
}

#[cfg(feature = "ble")]
fn synthesize_ble_rnode(
    name: &str,
    section: &ConfigSection,
    mode: InterfaceMode,
) -> Result<InterfaceConfig, InterfaceFactoryError> {
    let port = section
        .get("port")
        .ok_or_else(|| InterfaceFactoryError::MissingField {
            name: name.to_string(),
            field: "port".to_string(),
        })?
        .to_string();

    let (frequency, bandwidth, spreading_factor, coding_rate, tx_power) =
        require_rnode_radio_params(name, section)?;

    let (flow_control, st_alock, lt_alock) = parse_generic_rnode_airtime(name, section)?;
    let (id_interval, id_callsign) = parse_rnode_station_id(name, section)?;

    Ok(InterfaceConfig::BleRNode(BleRNodeInterfaceConfig {
        name: name.to_string(),
        port,
        frequency,
        bandwidth,
        spreading_factor,
        coding_rate,
        tx_power,
        mode,
        flow_control,
        st_alock,
        lt_alock,
        id_interval,
        id_callsign,
        pair_unbonded: parse_bool_strict(name, "ble_auto_pair", section, false)?,
    }))
}

#[cfg(feature = "ble")]
fn synthesize_ble_peer(
    name: &str,
    section: &ConfigSection,
) -> Result<InterfaceConfig, InterfaceFactoryError> {
    let invalid = |field: &str, message: &str| InterfaceFactoryError::InvalidValue {
        field: format!("{name}.{field}"),
        message: message.to_string(),
    };
    // Gateway unless set: a transport node then answers path requests for
    // its Bluetooth peers. synthesize_interface's own default is Full.
    let mode = if section.has("interface_mode") || section.has("mode") {
        section
            .get("interface_mode")
            .or_else(|| section.get("mode"))
            .and_then(parse_interface_mode)
            .unwrap_or(InterfaceMode::Full)
    } else {
        InterfaceMode::Gateway
    };
    let advertise = parse_bool_strict(name, "advertise", section, true)?;
    let connect = parse_bool_strict(name, "connect", section, true)?;
    if !advertise && !connect {
        return Err(invalid(
            "connect",
            "advertise and connect are both off, so the interface would do nothing",
        ));
    }
    let max_peers = if section.has("max_peers") {
        section
            .get_int("max_peers")
            .filter(|peers| (1..=64).contains(peers))
            .ok_or_else(|| invalid("max_peers", "expected a whole number from 1 to 64"))?
            as usize
    } else {
        rns_interface::ble_peer::MAX_PEERS
    };
    let min_rssi = if section.has("min_rssi") {
        Some(
            section
                .get_int("min_rssi")
                .filter(|rssi| (-127..=0).contains(rssi))
                .ok_or_else(|| invalid("min_rssi", "expected a whole number from -127 to 0"))?
                as i16,
        )
    } else {
        None
    };
    let adapter = match section.get("adapter").map(str::trim) {
        None => None,
        Some("") => return Err(invalid("adapter", "expected an adapter name such as hci0")),
        Some(adapter) => Some(adapter.to_string()),
    };
    Ok(InterfaceConfig::BlePeer(BlePeerInterfaceConfig {
        name: name.to_string(),
        mode,
        advertise,
        connect,
        max_peers,
        min_rssi,
        adapter,
    }))
}

fn synthesize_local(
    name: &str,
    section: &ConfigSection,
    mode: InterfaceMode,
) -> Result<InterfaceConfig, InterfaceFactoryError> {
    let port =
        parse_port_opt(name, "port", section)?.unwrap_or(crate::constants::LOCAL_INTERFACE_PORT);

    Ok(InterfaceConfig::Local(LocalInterfaceConfig {
        name: name.to_string(),
        port,
        mode,
    }))
}

fn synthesize_i2p(
    name: &str,
    section: &ConfigSection,
    mode: InterfaceMode,
) -> Result<InterfaceConfig, InterfaceFactoryError> {
    let connectable = section.get_bool("connectable").unwrap_or(false);
    // Python `as_list`: each item is a peer (I2PInterface.py).
    let peers = section.get_list("peers").unwrap_or_default();
    // Python has neither key and runs the interface idle; nothing to register.
    if !connectable && peers.is_empty() {
        warn!(interface = %name, "I2PInterface has neither connectable nor peers; nothing to do");
        return Err(InterfaceFactoryError::Idle(name.to_string()));
    }
    // Rust-only keys first, then i2plib's `I2P_SAM_ADDRESS` (i2plib/utils.py).
    let env_address = std::env::var("I2P_SAM_ADDRESS").ok().and_then(|value| {
        let (host, port) = value.split_once(':')?;
        Some((
            host.to_string(),
            port.split(':').next()?.parse::<u16>().ok()?,
        ))
    });
    let i2p_sam_host = section
        .get("i2p_sam_host")
        .map(str::to_string)
        .or_else(|| env_address.as_ref().map(|(host, _)| host.clone()))
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let i2p_sam_port = parse_port_opt(name, "i2p_sam_port", section)?
        .or(env_address.map(|(_, port)| port))
        .unwrap_or(7656);

    Ok(InterfaceConfig::I2P(I2PInterfaceConfig {
        name: name.to_string(),
        connectable,
        peers,
        i2p_sam_host,
        i2p_sam_port,
        mode,
    }))
}

fn synthesize_pipe(
    name: &str,
    section: &ConfigSection,
    mode: InterfaceMode,
) -> Result<InterfaceConfig, InterfaceFactoryError> {
    let command = section
        .get("command")
        .ok_or_else(|| InterfaceFactoryError::MissingField {
            name: name.to_string(),
            field: "command".to_string(),
        })?
        .to_string();

    let respawn_delay = match section.get("respawn_delay") {
        None => rns_interface::pipe::DEFAULT_RESPAWN_DELAY,
        Some(_) => section
            .get_float("respawn_delay")
            .filter(|delay| delay.is_finite() && *delay >= 0.0)
            .ok_or_else(|| InterfaceFactoryError::InvalidValue {
                field: format!("{name}.respawn_delay"),
                message: "must be a non-negative number of seconds".into(),
            })?,
    };

    Ok(InterfaceConfig::Pipe(PipeInterfaceConfig {
        name: name.to_string(),
        command,
        respawn_delay,
        mode,
    }))
}

#[cfg(feature = "serial")]
fn synthesize_rnode_multi(
    name: &str,
    section: &ConfigSection,
    mode: InterfaceMode,
) -> Result<InterfaceConfig, InterfaceFactoryError> {
    let port = section
        .get("port")
        .ok_or_else(|| InterfaceFactoryError::MissingField {
            name: name.to_string(),
            field: "port".to_string(),
        })?
        .to_string();

    let baud_rate = section
        .get_uint("speed")
        .or_else(|| section.get_uint("baud_rate"))
        .unwrap_or(115200) as u32;

    let (id_interval, id_callsign) = parse_rnode_station_id(name, section)?;

    let mut subinterfaces = Vec::new();
    let mut seen_vports = std::collections::HashSet::new();
    for (sub_name, sub_section) in &section.subsections {
        if let Some(key) = sub_section.invalid_enable_key() {
            return Err(InterfaceFactoryError::InvalidValue {
                field: format!("{sub_name}.{key}"),
                message: "expected yes or no".to_string(),
            });
        }
        // Upstream enables a subinterface by its own `interface_enabled` or the
        // parent's `enabled`; an explicit subinterface flag wins, as upstream
        // documents, so a radio switched off never transmits.
        let enabled = if sub_section.has_enable_key() {
            sub_section.interface_enabled()
        } else {
            section.get_bool("enabled") == Some(true)
        };
        if !enabled {
            continue;
        }

        let vport =
            sub_section
                .get_uint("vport")
                .ok_or_else(|| InterfaceFactoryError::MissingField {
                    name: format!("{name}/{sub_name}"),
                    field: "vport".to_string(),
                })? as u8;
        if vport as usize >= rns_interface::rnode_multi::MAX_SUBINTERFACES {
            return Err(InterfaceFactoryError::InvalidValue {
                field: format!("{sub_name}.vport"),
                message: format!(
                    "virtual port {} is outside 0..{}",
                    vport,
                    rns_interface::rnode_multi::MAX_SUBINTERFACES - 1
                ),
            });
        }
        if !seen_vports.insert(vport) {
            return Err(InterfaceFactoryError::InvalidValue {
                field: format!("{sub_name}.vport"),
                message: format!("duplicate virtual port {vport}"),
            });
        }

        let sub_full_name = format!("{name}/{sub_name}");
        let (frequency, bandwidth, spreading_factor, coding_rate, tx_power) =
            require_rnode_radio_params(&sub_full_name, sub_section)?;
        let flow_control = sub_section.get_bool("flow_control").unwrap_or(false);
        let outgoing = sub_section.get_bool("outgoing").unwrap_or(true);
        let st_alock = parse_generic_rnode_airtime_value(
            sub_name,
            sub_section,
            &["airtime_limit_short", "st_alock"],
        )?;
        let lt_alock = parse_generic_rnode_airtime_value(
            sub_name,
            sub_section,
            &["airtime_limit_long", "lt_alock"],
        )?;

        let parsed = RNodeSubInterfaceConfig {
            name: sub_name.clone(),
            frequency,
            bandwidth,
            spreading_factor,
            coding_rate,
            tx_power,
            vport,
            enabled,
            flow_control,
            outgoing,
            st_alock,
            lt_alock,
        };
        validate_rnode_multi_subinterface(name, &parsed)?;
        subinterfaces.push(parsed);
    }

    if subinterfaces.is_empty() {
        return Err(InterfaceFactoryError::InvalidValue {
            field: "subinterfaces".to_string(),
            message: format!("RNodeMultiInterface '{name}' has no enabled subinterfaces"),
        });
    }

    if subinterfaces.len() > rns_interface::rnode_multi::MAX_SUBINTERFACES {
        return Err(InterfaceFactoryError::InvalidValue {
            field: "subinterfaces".to_string(),
            message: format!(
                "{} enabled subinterfaces exceeds max {}",
                subinterfaces.len(),
                rns_interface::rnode_multi::MAX_SUBINTERFACES
            ),
        });
    }
    subinterfaces.sort_by_key(|sub| sub.vport);

    Ok(InterfaceConfig::RNodeMulti(RNodeMultiInterfaceConfig {
        name: name.to_string(),
        port,
        baud_rate,
        subinterfaces,
        mode,
        id_interval,
        id_callsign,
    }))
}

#[cfg(feature = "serial")]
fn validate_rnode_multi_subinterface(
    parent: &str,
    sub: &RNodeSubInterfaceConfig,
) -> Result<(), InterfaceFactoryError> {
    if !(-9..=37).contains(&sub.tx_power) {
        return Err(InterfaceFactoryError::InvalidValue {
            field: format!("{}.txpower", sub.name),
            message: format!("{} is outside -9..=37 dBm", sub.tx_power),
        });
    }
    if !(7_800..=1_625_000).contains(&sub.bandwidth) {
        return Err(InterfaceFactoryError::InvalidValue {
            field: format!("{}.bandwidth", sub.name),
            message: format!("{} is outside 7800..=1625000 Hz", sub.bandwidth),
        });
    }
    if !(5..=12).contains(&sub.spreading_factor) {
        return Err(InterfaceFactoryError::InvalidValue {
            field: format!("{}.spreadingfactor", sub.name),
            message: format!("{} is outside 5..=12", sub.spreading_factor),
        });
    }
    if !(5..=8).contains(&sub.coding_rate) {
        return Err(InterfaceFactoryError::InvalidValue {
            field: format!("{}.codingrate", sub.name),
            message: format!("{} is outside 5..=8", sub.coding_rate),
        });
    }
    if let Some(v) = sub.st_alock
        && !(0.0..=100.0).contains(&v)
    {
        return Err(InterfaceFactoryError::InvalidValue {
            field: format!("{}.airtime_limit_short", sub.name),
            message: format!("{v} is outside 0..=100 percent"),
        });
    }
    if let Some(v) = sub.lt_alock
        && !(0.0..=100.0).contains(&v)
    {
        return Err(InterfaceFactoryError::InvalidValue {
            field: format!("{}.airtime_limit_long", sub.name),
            message: format!("{v} is outside 0..=100 percent"),
        });
    }
    if sub.frequency == 0 {
        return Err(InterfaceFactoryError::InvalidValue {
            field: format!("{}.frequency", sub.name),
            message: format!(
                "RNodeMultiInterface '{parent}' subinterface frequency must be non-zero"
            ),
        });
    }
    Ok(())
}

#[cfg(feature = "serial")]
fn synthesize_ax25kiss(
    name: &str,
    section: &ConfigSection,
    mode: InterfaceMode,
) -> Result<InterfaceConfig, InterfaceFactoryError> {
    let port = section
        .get("port")
        .ok_or_else(|| InterfaceFactoryError::MissingField {
            name: name.to_string(),
            field: "port".to_string(),
        })?
        .to_string();

    let callsign = section
        .get("callsign")
        .ok_or_else(|| InterfaceFactoryError::MissingField {
            name: name.to_string(),
            field: "callsign".to_string(),
        })?
        .to_string();

    let baud_rate = parse_serial_line_value(name, section, &["speed", "baud_rate"], 9600u32)?;

    // Python AX25KISSInterface requires an explicit 0..=15 SSID
    // (default -1 fails validation, AX25KISSInterface.py).
    let ssid_raw = section
        .get_int("ssid")
        .ok_or_else(|| InterfaceFactoryError::MissingField {
            name: name.to_string(),
            field: "ssid".to_string(),
        })?;
    if !(0..=15).contains(&ssid_raw) {
        return Err(InterfaceFactoryError::InvalidValue {
            field: format!("{name}.ssid"),
            message: format!("{ssid_raw} is outside 0..=15"),
        });
    }
    let ssid = ssid_raw as u8;

    // Python defaults: 350/20/64/20 (AX25KISSInterface.py).
    let tnc = parse_kiss_tnc_params(name, section)?;
    let preamble = u32::from(tnc.preamble_ms);
    let txtail = u32::from(tnc.txtail_ms);
    let persistence = u32::from(tnc.persistence);
    let slottime = u32::from(tnc.slottime_ms);
    let flow_control = section.get_bool("flow_control").unwrap_or(false);

    Ok(InterfaceConfig::AX25KISS(AX25KISSInterfaceConfig {
        name: name.to_string(),
        port,
        baud_rate,
        data_bits: parse_serial_line_value(name, section, &["databits"], 8u8)?,
        parity: section.get("parity").unwrap_or("N").to_string(),
        stop_bits: parse_serial_line_value(name, section, &["stopbits"], 1u8)?,
        callsign,
        ssid,
        preamble,
        txtail,
        persistence,
        slottime,
        flow_control,
        mode,
    }))
}

// `target_host`/`remote` selects client mode; otherwise listen.
fn synthesize_backbone(
    name: &str,
    section: &ConfigSection,
    mode: InterfaceMode,
    client_type: bool,
) -> Result<InterfaceConfig, InterfaceFactoryError> {
    // Reticulum.py: `listen_on`, `remote` and `port` overwrite
    // `listen_ip`, `target_host` and both ports; `target_host` or the client
    // type selects a client.
    let listen_ip = section
        .get("listen_on")
        .or_else(|| section.get("listen_ip"))
        .map(|s| s.to_string());
    let target_host = section
        .get("remote")
        .or_else(|| section.get("target_host"))
        .map(|s| s.to_string());
    let client = client_type || target_host.is_some();
    if client && target_host.is_none() {
        return Err(InterfaceFactoryError::MissingField {
            name: name.to_string(),
            field: "target_host".to_string(),
        });
    }
    let port_field = if client { "target_port" } else { "listen_port" };
    let port = match parse_port_opt(name, "port", section)? {
        Some(port) => port,
        None => parse_port_opt(name, port_field, section)?.ok_or_else(|| {
            InterfaceFactoryError::MissingField {
                name: name.to_string(),
                field: "port".to_string(),
            }
        })?,
    };
    if !client && listen_ip.is_none() && !section.has("device") {
        return Err(InterfaceFactoryError::MissingField {
            name: name.to_string(),
            field: "listen_ip".to_string(),
        });
    }
    let device = section.get("device").map(|s| s.to_string());
    let prefer_ipv6 = section.get_bool("prefer_ipv6").unwrap_or(false);
    let connect_timeout = section.get_uint("connect_timeout").unwrap_or(5);
    let max_reconnect_tries = section.get_uint("max_reconnect_tries").map(|v| v as usize);
    let i2p_tunneled = section.get_bool("i2p_tunneled").unwrap_or(false);
    let block_fast_flapping = parse_bool_strict(
        name,
        "block_fast_flapping",
        section,
        rns_interface::backbone::BLOCK_FAST_FLAPPING,
    )?;
    let fast_flapping_threshold = parse_duration_strict(
        name,
        "fast_flapping_threshold",
        section,
        1.0,
        rns_interface::backbone::FAST_FLAPPING_THRESHOLD,
    )?;
    let fast_flapping_grace = parse_uint_strict(
        name,
        "fast_flapping_grace",
        section,
        rns_interface::backbone::FAST_FLAPPING_GRACE,
    )?;
    let fast_flapping_block_time = parse_duration_strict(
        name,
        "fast_flapping_block_time",
        section,
        60.0,
        rns_interface::backbone::FAST_FLAPPING_BLOCK_TIME,
    )?;
    let client_limit = match parse_int_strict(name, "client_limit", section, 0)? {
        0 => rns_interface::backbone::CLIENT_LIMIT,
        limit => u64::try_from(limit).unwrap_or(0),
    };
    let post_init = InterfacePostInit::try_from_section(section)?.with_default_ifac_size(16);
    let (bitrate, ifac_size) =
        receive_sizing(section, &post_init, rns_interface::backbone::BITRATE_GUESS);

    Ok(InterfaceConfig::Backbone(BackboneInterfaceConfig {
        name: name.to_string(),
        listen_on: listen_ip,
        target_host,
        port,
        device,
        prefer_ipv6,
        mode,
        connect_timeout,
        max_reconnect_tries,
        i2p_tunneled,
        block_fast_flapping,
        fast_flapping_threshold,
        fast_flapping_grace,
        fast_flapping_block_time,
        client_limit,
        bitrate,
        ifac_size,
    }))
}

/// Python parses the stamp cost keys before checking `enabled`, so a bad value
/// aborts startup even on a disabled interface (Reticulum.py).
pub fn validate_stamp_costs(
    name: &str,
    section: &ConfigSection,
) -> Result<(), InterfaceFactoryError> {
    for field in ["destination_cost", "pr_cost"] {
        if section.has(field) && section.get_float(field).is_none() {
            return Err(InterfaceFactoryError::InvalidValue {
                field: format!("{name}.{field}"),
                message: "value is not a float".into(),
            });
        }
    }
    Ok(())
}

/// Options shared across interface variants, applied post-construction.
pub struct InterfacePostInit {
    pub outgoing: bool,
    pub bitrate: Option<u64>,
    /// Normalized fraction of interface bitrate, parsed from file percentages.
    /// `None` uses the runtime default; for example, file value `2` becomes `0.02`.
    pub announce_cap: Option<f64>,
    pub announce_rate_target: Option<u64>,
    pub announce_rate_grace: Option<u32>,
    pub announce_rate_penalty: Option<u64>,
    pub ifac_network_name: Option<String>,
    /// This owned copy is wiped on drop. The input `ConfigSection` retains its
    /// separate ordinary `String` copy.
    pub ifac_passphrase: Option<zeroize::Zeroizing<String>>,
    /// Effective IFAC tag length in bytes, already decoded from file units.
    pub ifac_size: Option<usize>,
    /// IFAC size in bytes used when `ifac_size` is unset. `try_from_section`
    /// starts at 8; apply `with_default_ifac_size(default_ifac_size_for(config))`
    /// for the selected interface class.
    pub default_ifac_size: usize,
    pub ingress_control: bool,
    /// Serial, KISS, AX.25 KISS, RNode and RNodeMulti interfaces never hold
    /// announces in Python; they override `should_ingress_limit`.
    pub announce_ingress_exempt: bool,
    /// The interface classes Python marks `shared_medium`: Serial, KISS,
    /// AX.25 KISS, RNode (every port), RNodeMulti, UDP and Pipe.
    pub shared_medium: bool,
    /// Per-interface ingress/egress overrides parsed from `ic_*`, `ec_pr_freq`
    /// and `egress_control` settings.
    pub ingress_overrides: rns_transport::ingress::IngressOverrides,
    /// Allow recursive discovery of unknown destinations regardless of interface
    /// mode. Transport enablement, ingress limiting and discovery admission
    /// still apply. Parser default: false.
    pub recursive_prs: bool,
    /// Allow relaying non-local announces whose next hop is an Internal-mode
    /// interface. Other relay policy gates still apply; locally originated
    /// announces bypass this option. Parser default: true.
    pub announces_from_internal: bool,
    /// Configured `announces_to_internal`; unset is Python's `None`.
    pub announces_to_internal: Option<bool>,
    /// Configured `gravity`; `None` takes `[reticulum] default_gravity`.
    pub gravity: Option<i64>,
    /// Configured `hop_limiter`, clamped to `0..=PATHFINDER_M`; 0 is `None`, off.
    pub hop_limiter: Option<u8>,
    /// Whether connections this interface accepts copy `hop_limiter`: TCP
    /// server, Backbone and I2P listeners do, AutoInterface peers do not
    /// (TCPInterface.py, BackboneInterface.py, I2PInterface.py).
    pub spawned_hop_limiter: bool,
    /// Required announce stamp value on this interface, clamped to the stamp
    /// cost cap. `None` follows the global `[stamps] destination_cost`.
    pub destination_cost: Option<f64>,
    /// Required path request stamp value on this interface, clamped to the
    /// stamp cost cap. `None` follows the global `[stamps] pr_cost`.
    pub pr_cost: Option<f64>,
    /// The network identity, in hex, that announced an auto-connected
    /// interface (Python `autoconnect_source`, Discovery.py). Discovery sets
    /// it; no configuration key does.
    pub autoconnect_source: Option<String>,
}

impl InterfacePostInit {
    pub fn try_from_section(section: &ConfigSection) -> Result<Self, InterfaceFactoryError> {
        let ifac_size = parse_ifac_size(section)?;
        for field in ["destination_cost", "pr_cost"] {
            config_float(section, field)?;
        }
        let ingress_control = config_bool(section, "ingress_control")?.unwrap_or(true);
        let announce_rate_target = config_int(section, "announce_rate_target")?
            .filter(|v| *v > 0)
            .map(|v| v as u64);
        let announce_rate_grace = config_int(section, "announce_rate_grace")?
            .filter(|v| *v >= 0)
            .map(|v| u32::try_from(v).unwrap_or(u32::MAX))
            .or_else(|| announce_rate_target.map(|_| 0));
        let announce_rate_penalty = config_int(section, "announce_rate_penalty")?
            .filter(|v| *v >= 0)
            .map(|v| v as u64)
            .or_else(|| announce_rate_target.map(|_| 0));
        let ingress_overrides = rns_transport::ingress::IngressOverrides {
            enabled: if ingress_control { None } else { Some(false) },
            burst_freq_new: config_float(section, "ic_burst_freq_new")?,
            burst_freq: config_float(section, "ic_burst_freq")?,
            pr_burst_freq_new: config_float(section, "ic_pr_burst_freq_new")?,
            pr_burst_freq: config_float(section, "ic_pr_burst_freq")?,
            new_time: config_ingress_duration(section, "ic_new_time")?,
            burst_hold: config_ingress_duration(section, "ic_burst_hold")?,
            burst_penalty: config_ingress_duration(section, "ic_burst_penalty")?,
            // A negative limit never holds, as in Python.
            max_held: config_int(section, "ic_max_held_announces")?
                .map(|v| usize::try_from(v).unwrap_or(0)),
            held_release_interval: config_ingress_duration(section, "ic_held_release_interval")?,
            ec_pr_freq: config_float(section, "ec_pr_freq")?,
            egress_control: config_bool(section, "egress_control")?,
        };
        ingress_overrides
            .validate()
            .map_err(|error| InterfaceFactoryError::InvalidValue {
                field: error.field.into(),
                message: error.to_string(),
            })?;
        let bitrate = config_int(section, "bitrate")?
            .filter(|v| *v >= MINIMUM_BITRATE)
            .map(|v| v as u64);
        let announce_cap = config_float(section, "announce_cap")?;
        let outgoing = config_bool(section, "outgoing")?.unwrap_or(true);
        let recursive_prs = config_bool(section, "recursive_prs")?.unwrap_or(false);
        let announces_from_internal =
            config_bool(section, "announces_from_internal")?.unwrap_or(true);
        Ok(Self {
            outgoing,
            bitrate,
            announce_cap: announce_cap.and_then(normalize_announce_cap_percent),
            announce_rate_target,
            announce_rate_grace,
            announce_rate_penalty,
            ifac_network_name: ifac_credential(
                section,
                "networkname",
                "network_name",
                "network name",
            ),
            ifac_passphrase: ifac_credential(section, "passphrase", "pass_phrase", "passphrase")
                .map(zeroize::Zeroizing::new),
            ifac_size,
            default_ifac_size: 8,
            ingress_control,
            announce_ingress_exempt: matches!(
                section.get("type"),
                Some(
                    "SerialInterface"
                        | "KISSInterface"
                        | "AX25KISSInterface"
                        | "RNodeInterface"
                        | "RNodeMultiInterface"
                )
            ),
            shared_medium: matches!(
                section.get("type"),
                Some(
                    "SerialInterface"
                        | "KISSInterface"
                        | "AX25KISSInterface"
                        | "RNodeInterface"
                        | "RNodeMultiInterface"
                        | "UDPInterface"
                        | "PipeInterface"
                        // Peers can't hear each other: announces go back out
                        // to reach the rest.
                        | "BLEPeerInterface"
                )
            ),
            ingress_overrides,
            recursive_prs,
            announces_from_internal,
            announces_to_internal: config_bool(section, "announces_to_internal")?,
            gravity: config_int(section, "gravity")?,
            hop_limiter: config_int(section, "hop_limiter")?
                .map(rns_transport::destination_filter::FilterPolicy::clamp_hop_limiter)
                .filter(|limit| *limit > 0),
            spawned_hop_limiter: matches!(
                section.get("type"),
                Some("TCPServerInterface" | "BackboneInterface" | "I2PInterface")
            ),
            destination_cost: section
                .get_float("destination_cost")
                .map(rns_transport::stamps::StampPolicy::clamp_cost),
            pr_cost: section
                .get_float("pr_cost")
                .map(rns_transport::stamps::StampPolicy::clamp_cost),
            autoconnect_source: None,
        })
    }

    pub fn with_default_ifac_size(mut self, size: usize) -> Self {
        self.default_ifac_size = size;
        self
    }
}

/// `Reticulum.MINIMUM_BITRATE`: smaller configured bitrates are ignored.
const MINIMUM_BITRATE: i64 = 5;

fn normalize_announce_cap_percent(value: f64) -> Option<f64> {
    if value > 0.0 && value <= 100.0 {
        Some(value / 100.0)
    } else {
        None
    }
}

/// Default IFAC tag length in bytes: 16 for TCP, UDP, Auto, I2P and Backbone;
/// 8 for the remaining built-in interface classes. This does not activate IFAC.
pub fn default_ifac_size_for(config: &InterfaceConfig) -> usize {
    match config {
        InterfaceConfig::TcpClient(_)
        | InterfaceConfig::TcpServer(_)
        | InterfaceConfig::Udp(_)
        | InterfaceConfig::Auto(_)
        | InterfaceConfig::I2P(_)
        | InterfaceConfig::Backbone(_) => 16,
        #[cfg(feature = "serial")]
        InterfaceConfig::Serial(_)
        | InterfaceConfig::KissSerial(_)
        | InterfaceConfig::RNodeMulti(_)
        | InterfaceConfig::AX25KISS(_) => 8,
        #[cfg(any(feature = "serial", feature = "rnode-tcp", target_os = "android"))]
        InterfaceConfig::RNode(_) => 8,
        InterfaceConfig::Local(_) | InterfaceConfig::Pipe(_) => 8,
        #[cfg(feature = "ble")]
        InterfaceConfig::BleRNode(_) | InterfaceConfig::BlePeer(_) => 8,
    }
}

#[cfg(test)]
mod tests {

    /// The classes that set `shared_medium = True` in Python 1.6.1
    /// (`RNS/Interfaces/*.py`); the base class leaves it false.
    #[test]
    fn shared_medium_follows_the_python_interface_class() {
        for (kind, shared) in [
            ("SerialInterface", true),
            ("KISSInterface", true),
            ("AX25KISSInterface", true),
            ("RNodeInterface", true),
            ("RNodeMultiInterface", true),
            ("UDPInterface", true),
            ("PipeInterface", true),
            ("TCPClientInterface", false),
            ("TCPServerInterface", false),
            ("BackboneInterface", false),
            ("BackboneClientInterface", false),
            ("AutoInterface", false),
            ("LocalInterface", false),
            ("I2PInterface", false),
        ] {
            let mut section = ConfigSection::new();
            section.set("type", kind);
            let post_init = InterfacePostInit::try_from_section(&section).unwrap();
            assert_eq!(post_init.shared_medium, shared, "{kind}");
        }
    }

    #[cfg(feature = "ble")]
    fn ble_peer(keys: &[(&str, &str)]) -> Result<BlePeerInterfaceConfig, InterfaceFactoryError> {
        let mut section = ConfigSection::new();
        section.set("type", "BLEPeerInterface");
        section.set("enabled", "yes");
        for (key, value) in keys {
            section.set(key, value);
        }
        match synthesize_interface("Bluetooth Peer", &section)? {
            InterfaceConfig::BlePeer(config) => Ok(config),
            other => panic!("not a Bluetooth Peer config: {other:?}"),
        }
    }

    #[cfg(feature = "ble")]
    #[test]
    fn ble_peer_defaults_to_gateway_and_both_roles() {
        let config = ble_peer(&[]).unwrap();
        assert_eq!(config.mode, InterfaceMode::Gateway);
        assert!(config.advertise && config.connect);
        assert_eq!(config.max_peers, rns_interface::ble_peer::MAX_PEERS);
        assert_eq!(config.min_rssi, None);
        assert_eq!(config.adapter, None);

        let config = ble_peer(&[
            ("mode", "full"),
            ("advertise", "no"),
            ("max_peers", "3"),
            ("min_rssi", "-90"),
            ("adapter", "hci1"),
        ])
        .unwrap();
        assert_eq!(config.mode, InterfaceMode::Full);
        assert!(!config.advertise && config.connect);
        assert_eq!(config.max_peers, 3);
        assert_eq!(config.min_rssi, Some(-90));
        assert_eq!(config.adapter.as_deref(), Some("hci1"));
        assert_eq!(
            ble_peer(&[("interface_mode", "access_point")])
                .unwrap()
                .mode,
            InterfaceMode::AccessPoint
        );
    }

    #[cfg(feature = "ble")]
    #[test]
    fn ble_peer_refuses_settings_it_cannot_run() {
        for keys in [
            &[("advertise", "no"), ("connect", "no")][..],
            &[("advertise", "maybe")],
            &[("connect", "2")],
            &[("max_peers", "0")],
            &[("max_peers", "many")],
            &[("min_rssi", "-128")],
            &[("min_rssi", "5")],
            &[("min_rssi", "-80.5")],
            &[("adapter", " ")],
        ] {
            assert!(
                matches!(
                    ble_peer(keys),
                    Err(InterfaceFactoryError::InvalidValue { .. })
                ),
                "{keys:?}"
            );
        }
    }

    #[test]
    fn ble_peer_shares_its_medium() {
        let mut section = ConfigSection::new();
        section.set("type", "BLEPeerInterface");
        assert!(
            InterfacePostInit::try_from_section(&section)
                .unwrap()
                .shared_medium
        );
    }

    #[cfg(feature = "serial")]
    #[test]
    fn android_usb_serial_ports_are_refused_off_android() {
        for kind in ["SerialInterface", "KISSInterface", "AX25KISSInterface"] {
            let mut s = ConfigSection::new();
            for (k, v) in [
                ("type", kind),
                ("enabled", "yes"),
                ("port", "androidusb:///dev/bus/usb/001/002"),
                ("callsign", "N0CALL"),
                ("ssid", "0"),
            ] {
                s.set(k, v);
            }
            let parsed = synthesize_interface("usb", &s);
            assert!(
                matches!(parsed, Err(InterfaceFactoryError::Disabled(_))),
                "{kind}: {parsed:?}"
            );
        }
    }

    #[test]
    fn android_rnode_keys_select_the_transport_like_upstream() {
        let section = |keys: &[(&str, &str)]| {
            let mut s = ConfigSection::new();
            for (k, v) in keys {
                s.set(k, v);
            }
            s
        };
        let port = |keys: &[(&str, &str)]| android_rnode_port("rn", &section(keys)).unwrap();
        assert_eq!(
            port(&[("ble_name", "RNode A1B2")]),
            Some("ble://RNode A1B2".into())
        );
        assert_eq!(
            port(&[
                ("ble_name", "RNode A1B2"),
                ("ble_addr", "AA:BB:CC:DD:EE:FF")
            ]),
            Some("ble://AA:BB:CC:DD:EE:FF".into())
        );
        assert_eq!(port(&[("force_ble", "no")]), Some("ble://".into()));
        assert_eq!(
            port(&[("tcp_host", "10.0.0.2")]),
            Some("tcp://10.0.0.2".into())
        );
        assert_eq!(
            port(&[("tcp_host", "10.0.0.2"), ("ble_name", "RNode A1B2")]),
            Some("ble://RNode A1B2".into())
        );
        assert_eq!(port(&[]), None);
        assert!(matches!(
            android_rnode_port("rn", &section(&[("allow_bluetooth", "yes")])),
            Err(InterfaceFactoryError::Disabled(_))
        ));
    }
    use super::*;

    /// Fixtures are enabled unless a test says otherwise; upstream skips a
    /// section with no `enabled` key.
    fn enabled_section() -> ConfigSection {
        let mut section = ConfigSection::new();
        section.set("enabled", "yes");
        section
    }

    #[test]
    fn test_synthesize_tcp_client() {
        let mut section = enabled_section();
        section.set("type", "TCPClientInterface");
        section.set("target_host", "127.0.0.1");
        section.set("target_port", "4242");

        let config = synthesize_interface("test_tcp", &section).unwrap();
        match config {
            InterfaceConfig::TcpClient(c) => {
                assert_eq!(c.target_host, "127.0.0.1");
                assert_eq!(c.target_port, 4242);
                assert!(!c.kiss_framing);
            }
            _ => panic!("expected TcpClient"),
        }
    }

    #[test]
    fn tcp_client_parses_i2p_tunneled_from_config() {
        for (setting, expected) in [
            ("", false),
            ("i2p_tunneled = yes\n", true),
            ("i2p_tunneled = no\n", false),
        ] {
            let config = crate::config::Config::parse(&format!(
                "[interfaces]\n[[tunnel]]\ntype = TCPClientInterface\nenabled = yes\ntarget_host = 127.0.0.1\ntarget_port = 4242\n{setting}"
            )).unwrap();
            let section = config.subsection("interfaces", "tunnel").unwrap();
            let InterfaceConfig::TcpClient(config) =
                synthesize_interface("tunnel", section).unwrap()
            else {
                panic!("expected TcpClient");
            };
            assert_eq!(config.i2p_tunneled, expected);
        }
    }

    #[test]
    fn tcp_client_rejects_invalid_i2p_tunneled() {
        let config = crate::config::Config::parse(
            "[interfaces]\n[[tunnel]]\ntype = TCPClientInterface\nenabled = yes\ntarget_host = 127.0.0.1\ntarget_port = 4242\ni2p_tunneled = fish\n"
        ).unwrap();
        let section = config.subsection("interfaces", "tunnel").unwrap();
        assert!(matches!(
            synthesize_interface("tunnel", section),
            Err(InterfaceFactoryError::InvalidValue { field, .. }) if field == "tunnel.i2p_tunneled"
        ));
    }

    #[test]
    fn test_synthesize_tcp_server() {
        let mut section = enabled_section();
        section.set("type", "TCPServerInterface");
        section.set("listen_port", "4242");
        // Upstream requires `listen_ip` or `device` (TCPInterface.py).
        assert!(matches!(
            synthesize_interface("test_srv", &section),
            Err(InterfaceFactoryError::MissingField { field, .. }) if field == "listen_ip"
        ));
        section.set("listen_ip", "0.0.0.0");

        let config = synthesize_interface("test_srv", &section).unwrap();
        match config {
            InterfaceConfig::TcpServer(c) => {
                assert_eq!(c.listen_ip.as_deref(), Some("0.0.0.0"));
                assert_eq!(c.listen_port, 4242);
                assert_eq!(c.client_limit, None);
            }
            _ => panic!("expected TcpServer"),
        }
        section.set("client_limit", "64");
        let InterfaceConfig::TcpServer(c) = synthesize_interface("test_srv", &section).unwrap()
        else {
            panic!("expected TcpServer");
        };
        assert_eq!(c.client_limit, Some(64));
    }

    #[test]
    fn test_synthesize_udp() {
        let mut section = enabled_section();
        section.set("type", "UDPInterface");
        section.set("listen_ip", "0.0.0.0");
        section.set("listen_port", "4242");
        section.set("forward_ip", "255.255.255.255");
        section.set("forward_port", "4242");

        let config = synthesize_interface("test_udp", &section).unwrap();
        match config {
            InterfaceConfig::Udp(c) => {
                assert_eq!(c.listen_ip.as_deref(), Some("0.0.0.0"));
                assert_eq!(c.listen_port, Some(4242));
                assert_eq!(c.forward_ip.as_deref(), Some("255.255.255.255"));
            }
            _ => panic!("expected Udp"),
        }
    }

    #[test]
    fn test_disabled_interface() {
        let mut section = enabled_section();
        section.set("type", "TCPClientInterface");
        section.set("enabled", "no");
        section.set("target_host", "127.0.0.1");
        section.set("target_port", "4242");

        match synthesize_interface("disabled", &section) {
            Err(InterfaceFactoryError::Disabled(_)) => {}
            other => panic!("expected Disabled, got {other:?}"),
        }
    }

    #[test]
    fn test_unknown_type() {
        let mut section = enabled_section();
        section.set("type", "FooInterface");

        match synthesize_interface("unknown", &section) {
            Err(InterfaceFactoryError::UnknownType(t)) => assert_eq!(t, "FooInterface"),
            other => panic!("expected UnknownType, got {other:?}"),
        }
    }

    /// T1-11: ports over 65535 are config errors, never silent u16 wraps.
    #[test]
    fn test_out_of_range_port_rejected() {
        let mut section = enabled_section();
        section.set("type", "TCPClientInterface");
        section.set("target_host", "127.0.0.1");
        section.set("target_port", "70000");
        match synthesize_interface("tcp_badport", &section) {
            Err(InterfaceFactoryError::InvalidValue { field, message }) => {
                assert_eq!(field, "tcp_badport.target_port");
                assert!(message.contains("70000"));
            }
            other => panic!("expected InvalidValue, got {other:?}"),
        }

        let mut section = enabled_section();
        section.set("type", "UDPInterface");
        section.set("listen_ip", "0.0.0.0");
        section.set("listen_port", "65536");
        match synthesize_interface("udp_badport", &section) {
            Err(InterfaceFactoryError::InvalidValue { field, .. }) => {
                assert_eq!(field, "udp_badport.listen_port");
            }
            other => panic!("expected InvalidValue, got {other:?}"),
        }

        let mut section = enabled_section();
        section.set("type", "AutoInterface");
        section.set("discovery_port", "99999");
        match synthesize_interface("auto_badport", &section) {
            Err(InterfaceFactoryError::InvalidValue { field, .. }) => {
                assert_eq!(field, "auto_badport.discovery_port");
            }
            other => panic!("expected InvalidValue, got {other:?}"),
        }
    }

    /// A plain `ifac_size` is bits floor-divided by 8 as in Python; values
    /// below 8 select the class default and non-integers are config errors.
    #[test]
    fn test_ifac_size_bits_parse_like_python() {
        for (bits, bytes) in [
            ("0", None),
            ("7", None),
            ("12", Some(1)),
            ("65", Some(8)),
            ("4096", Some(512)),
        ] {
            let mut section = enabled_section();
            section.set("ifac_size", bits);
            let post = InterfacePostInit::try_from_section(&section).unwrap();
            assert_eq!(post.ifac_size, bytes, "ifac_size = {bits}");
        }
        let mut section = enabled_section();
        section.set("type", "TCPClientInterface");
        section.set("target_host", "127.0.0.1");
        section.set("target_port", "4242");
        section.set("ifac_size", "abc");
        match synthesize_interface("tcp_ifac", &section) {
            Err(InterfaceFactoryError::InvalidValue { field, .. }) => {
                assert_eq!(field, "tcp_ifac.ifac_size");
            }
            other => panic!("expected InvalidValue for ifac_size=abc, got {other:?}"),
        }

        // In-range sizes still parse.
        let mut section = enabled_section();
        section.set("type", "TCPClientInterface");
        section.set("target_host", "127.0.0.1");
        section.set("target_port", "4242");
        section.set("ifac_size", "512");
        section.set("ifac_size_unit", "bits");
        assert!(synthesize_interface("tcp_ifac_ok", &section).is_ok());
    }

    #[test]
    fn test_missing_type() {
        let section = enabled_section();
        match synthesize_interface("no_type", &section) {
            Err(InterfaceFactoryError::MissingField { field, .. }) => {
                assert_eq!(field, "type");
            }
            other => panic!("expected MissingField, got {other:?}"),
        }
    }

    #[test]
    fn test_interface_mode_parsing() {
        assert_eq!(parse_interface_mode("full"), Some(InterfaceMode::Full));
        assert_eq!(
            parse_interface_mode("access_point"),
            Some(InterfaceMode::AccessPoint)
        );
        assert_eq!(
            parse_interface_mode("accesspoint"),
            Some(InterfaceMode::AccessPoint)
        );
        assert_eq!(parse_interface_mode("ap"), Some(InterfaceMode::AccessPoint));
        assert_eq!(
            parse_interface_mode("pointtopoint"),
            Some(InterfaceMode::PointToPoint)
        );
        assert_eq!(
            parse_interface_mode("roaming"),
            Some(InterfaceMode::Roaming)
        );
        assert_eq!(
            parse_interface_mode("boundary"),
            Some(InterfaceMode::Boundary)
        );
        assert_eq!(
            parse_interface_mode("gateway"),
            Some(InterfaceMode::Gateway)
        );
        assert_eq!(parse_interface_mode("gw"), Some(InterfaceMode::Gateway));
        assert_eq!(parse_interface_mode("unknown"), None);
    }

    #[test]
    fn test_tcp_client_with_options() {
        let mut section = enabled_section();
        section.set("type", "TCPClientInterface");
        section.set("target_host", "10.0.0.1");
        section.set("target_port", "5555");
        section.set("kiss_framing", "yes");
        section.set("connect_timeout", "10");
        section.set("max_reconnect_tries", "3");
        section.set("interface_mode", "gateway");

        let config = synthesize_interface("tcp_opts", &section).unwrap();
        match config {
            InterfaceConfig::TcpClient(c) => {
                assert!(c.kiss_framing);
                assert_eq!(c.connect_timeout_secs, 10);
                assert_eq!(c.max_reconnect_tries, Some(3));
                assert_eq!(c.mode, InterfaceMode::Gateway);
            }
            _ => panic!("expected TcpClient"),
        }
    }

    #[test]
    fn test_post_init_defaults() {
        let section = ConfigSection::new();
        let pi = InterfacePostInit::try_from_section(&section).unwrap();
        assert!(pi.outgoing);
        assert!(pi.ingress_control);
        assert!(pi.bitrate.is_none());
        assert!(pi.ifac_network_name.is_none());
    }

    #[test]
    fn test_announce_rate_target_defaults_grace_and_penalty() {
        let mut section = enabled_section();
        section.set("announce_rate_target", "2");

        let pi = InterfacePostInit::try_from_section(&section).unwrap();

        assert_eq!(pi.announce_rate_target, Some(2));
        assert_eq!(pi.announce_rate_grace, Some(0));
        assert_eq!(pi.announce_rate_penalty, Some(0));
    }

    /// Python KISSInterface.py defaults: 350/20/64/20, 8N1, no beacon.
    #[cfg(feature = "serial")]
    #[test]
    fn test_synthesize_kiss_defaults_match_python() {
        let mut section = enabled_section();
        section.set("type", "KISSInterface");
        section.set("port", "/dev/ttyUSB1");

        match synthesize_interface("kiss_defaults", &section).unwrap() {
            InterfaceConfig::KissSerial(c) => {
                assert_eq!(c.preamble_ms, 350);
                assert_eq!(c.txtail_ms, 20);
                assert_eq!(c.persistence, 64);
                assert_eq!(c.slottime_ms, 20);
                assert_eq!((c.data_bits, c.parity.as_str(), c.stop_bits), (8, "N", 1));
                assert!(!c.flow_control);
                assert!(c.id_interval.is_none() && c.id_callsign.is_none());
            }
            _ => panic!("expected KissSerial"),
        }
    }

    #[cfg(feature = "serial")]
    #[test]
    fn test_synthesize_kiss_full_params_and_beacon() {
        let mut section = enabled_section();
        section.set("type", "KISSInterface");
        section.set("port", "/dev/ttyUSB1");
        section.set("preamble", "150");
        section.set("txtail", "10");
        section.set("persistence", "200");
        section.set("slottime", "30");
        section.set("flow_control", "true");
        section.set("id_interval", "600");
        section.set("id_callsign", "MYCALL-0");

        match synthesize_interface("kiss_full", &section).unwrap() {
            InterfaceConfig::KissSerial(c) => {
                assert_eq!(c.preamble_ms, 150);
                assert_eq!(c.txtail_ms, 10);
                assert_eq!(c.persistence, 200);
                assert_eq!(c.slottime_ms, 30);
                assert!(c.flow_control);
                assert_eq!(c.id_interval, Some(600));
                assert_eq!(c.id_callsign.as_deref(), Some("MYCALL-0"));
            }
            _ => panic!("expected KissSerial"),
        }
    }

    /// Python AX25KISSInterface.py defaults + 0..=15 SSID requirement.
    #[cfg(feature = "serial")]
    #[test]
    fn test_synthesize_ax25kiss_defaults_and_ssid() {
        let mut section = enabled_section();
        section.set("type", "AX25KISSInterface");
        section.set("port", "/dev/ttyUSB2");
        section.set("callsign", "NO1CLL");
        section.set("ssid", "0");

        match synthesize_interface("ax25_defaults", &section).unwrap() {
            InterfaceConfig::AX25KISS(c) => {
                assert_eq!(c.preamble, 350);
                assert_eq!(c.txtail, 20);
                assert_eq!(c.persistence, 64);
                assert_eq!(c.slottime, 20);
            }
            _ => panic!("expected AX25KISS"),
        }

        let mut no_ssid = enabled_section();
        no_ssid.set("type", "AX25KISSInterface");
        no_ssid.set("port", "/dev/ttyUSB2");
        no_ssid.set("callsign", "NO1CLL");
        assert!(matches!(
            synthesize_interface("ax25_no_ssid", &no_ssid),
            Err(InterfaceFactoryError::MissingField { field, .. }) if field == "ssid"
        ));

        section.set("ssid", "16");
        assert!(matches!(
            synthesize_interface("ax25_bad_ssid", &section),
            Err(InterfaceFactoryError::InvalidValue { field, .. }) if field.ends_with("ssid")
        ));
    }

    #[test]
    fn test_synthesize_tcp_fixed_mtu_and_device() {
        let mut client = enabled_section();
        client.set("type", "TCPClientInterface");
        client.set("target_host", "example.com");
        client.set("target_port", "4242");
        client.set("fixed_mtu", "1064");
        match synthesize_interface("tcp_fixed", &client).unwrap() {
            InterfaceConfig::TcpClient(c) => assert_eq!(c.fixed_mtu, Some(1064)),
            _ => panic!("expected TcpClient"),
        }

        client.set("fixed_mtu", "400");
        assert!(matches!(
            synthesize_interface("tcp_small_mtu", &client),
            Err(InterfaceFactoryError::InvalidValue { field, .. }) if field.ends_with("fixed_mtu")
        ));

        let mut server = enabled_section();
        server.set("type", "TCPServerInterface");
        server.set("listen_port", "4242");
        server.set("device", "eth0");
        match synthesize_interface("tcp_dev", &server).unwrap() {
            InterfaceConfig::TcpServer(c) => assert_eq!(c.device.as_deref(), Some("eth0")),
            _ => panic!("expected TcpServer"),
        }
    }

    #[test]
    fn fixed_mtu_needs_an_integer_of_at_least_500_with_or_without_ifac() {
        let mut client = enabled_section();
        client.set("type", "TCPClientInterface");
        client.set("target_host", "example.com");
        client.set("target_port", "4242");
        for invalid in ["", "NaN", "1.5", "-1", "499", "4294967296"] {
            client.set("fixed_mtu", invalid);
            assert!(synthesize_interface("tcp", &client).is_err(), "{invalid}");
        }
        client.set("fixed_mtu", "0");
        match synthesize_interface("tcp", &client).unwrap() {
            InterfaceConfig::TcpClient(c) => assert_eq!(c.fixed_mtu, None),
            _ => panic!("expected TcpClient"),
        }
        for valid in ["500", "16384", "400000"] {
            client.set("fixed_mtu", valid);
            assert!(synthesize_interface("tcp", &client).is_ok(), "{valid}");
            let mut active = client.clone();
            active.set("network_name", "net");
            assert!(
                synthesize_interface("tcp", &active).is_ok(),
                "{valid} with IFAC"
            );
        }
    }

    #[cfg(feature = "serial")]
    #[test]
    fn test_synthesize_rnode_beacon_keys() {
        let mut section = enabled_section();
        section.set("type", "RNodeInterface");
        section.set("port", "/dev/ttyACM0");
        section.set("frequency", "868000000");
        set_rnode_radio_params(&mut section);
        section.set("id_interval", "600");
        section.set("id_callsign", "MYCALL-0");

        match synthesize_interface("rnode_beacon", &section).unwrap() {
            InterfaceConfig::RNode(c) => {
                assert_eq!(c.id_interval, Some(600));
                assert_eq!(c.id_callsign.as_deref(), Some("MYCALL-0"));
            }
            _ => panic!("expected RNode"),
        }
    }

    #[cfg(feature = "serial")]
    #[test]
    fn test_synthesize_rnode_airtime_and_flow_control() {
        let mut section = enabled_section();
        section.set("type", "RNodeInterface");
        section.set("port", "/dev/ttyACM0");
        section.set("frequency", "868000000");
        set_rnode_radio_params(&mut section);
        section.set("flow_control", "true");
        section.set("airtime_limit_short", "33");
        section.set("airtime_limit_long", "3.3");

        let config = synthesize_interface("rnode_airtime", &section).unwrap();
        match config {
            InterfaceConfig::RNode(c) => {
                assert!(c.flow_control);
                assert_eq!(c.st_alock, Some(33.0));
                assert_eq!(c.lt_alock, Some(3.3));
            }
            _ => panic!("expected RNode"),
        }
    }

    /// Python parity: flow_control defaults off, airtime limits unset.
    #[cfg(feature = "serial")]
    #[test]
    fn test_synthesize_rnode_airtime_defaults() {
        let mut section = enabled_section();
        section.set("type", "RNodeInterface");
        section.set("port", "/dev/ttyACM0");
        section.set("frequency", "868000000");
        set_rnode_radio_params(&mut section);

        let config = synthesize_interface("rnode_defaults", &section).unwrap();
        match config {
            InterfaceConfig::RNode(c) => {
                assert!(!c.flow_control);
                assert!(c.st_alock.is_none());
                assert!(c.lt_alock.is_none());
            }
            _ => panic!("expected RNode"),
        }
    }

    #[cfg(feature = "serial")]
    #[test]
    fn test_synthesize_rnode_airtime_out_of_range() {
        let mut section = enabled_section();
        section.set("type", "RNodeInterface");
        section.set("port", "/dev/ttyACM0");
        section.set("frequency", "868000000");
        set_rnode_radio_params(&mut section);
        section.set("airtime_limit_long", "101");

        match synthesize_interface("rnode_bad_alock", &section) {
            Err(InterfaceFactoryError::InvalidValue { field, .. }) => {
                assert!(field.ends_with("airtime_limit_long"));
            }
            other => panic!("expected InvalidValue, got {other:?}"),
        }
    }

    #[cfg(feature = "serial")]
    #[test]
    fn test_synthesize_serial() {
        let mut section = enabled_section();
        section.set("type", "SerialInterface");
        section.set("port", "/dev/ttyUSB0");
        section.set("speed", "115200");
        section.set("databits", "8");
        section.set("parity", "N");
        section.set("stopbits", "1");

        let config = synthesize_interface("test_serial", &section).unwrap();
        match config {
            InterfaceConfig::Serial(c) => {
                assert_eq!(c.name, "test_serial");
                assert_eq!(c.port, "/dev/ttyUSB0");
                assert_eq!(c.baud_rate, 115200);
                assert_eq!(c.data_bits, 8);
                assert_eq!(c.parity, "N");
                assert_eq!(c.stop_bits, 1);
            }
            _ => panic!("expected Serial"),
        }
    }

    #[cfg(feature = "serial")]
    #[test]
    fn test_synthesize_serial_defaults() {
        let mut section = enabled_section();
        section.set("type", "SerialInterface");
        section.set("port", "/dev/ttyS0");

        let config = synthesize_interface("serial_defaults", &section).unwrap();
        match config {
            InterfaceConfig::Serial(c) => {
                assert_eq!(c.baud_rate, 9600);
                assert_eq!(c.data_bits, 8);
                assert_eq!(c.parity, "N");
                assert_eq!(c.stop_bits, 1);
            }
            _ => panic!("expected Serial"),
        }
    }

    #[cfg(feature = "serial")]
    #[test]
    fn test_synthesize_serial_missing_port() {
        let mut section = enabled_section();
        section.set("type", "SerialInterface");

        match synthesize_interface("serial_no_port", &section) {
            Err(InterfaceFactoryError::MissingField { field, .. }) => {
                assert_eq!(field, "port");
            }
            other => panic!("expected MissingField, got {other:?}"),
        }
    }

    #[cfg(feature = "serial")]
    #[test]
    fn test_synthesize_kiss_serial() {
        let mut section = enabled_section();
        section.set("type", "KISSInterface");
        section.set("port", "/dev/ttyUSB1");
        section.set("speed", "57600");

        let config = synthesize_interface("test_kiss", &section).unwrap();
        match config {
            InterfaceConfig::KissSerial(c) => {
                assert_eq!(c.name, "test_kiss");
                assert_eq!(c.port, "/dev/ttyUSB1");
                assert_eq!(c.baud_rate, 57600);
            }
            _ => panic!("expected KissSerial"),
        }
    }

    #[cfg(feature = "serial")]
    #[test]
    fn test_synthesize_kiss_serial_defaults() {
        let mut section = enabled_section();
        section.set("type", "KISSInterface");
        section.set("port", "/dev/ttyS0");

        let config = synthesize_interface("kiss_defaults", &section).unwrap();
        match config {
            InterfaceConfig::KissSerial(c) => {
                assert_eq!(c.baud_rate, 9600);
            }
            _ => panic!("expected KissSerial"),
        }
    }

    #[test]
    fn test_synthesize_auto() {
        let mut section = enabled_section();
        section.set("type", "AutoInterface");
        section.set("group_id", "mygroup");
        section.set("discovery_port", "30000");
        section.set("data_port", "40000");

        let config = synthesize_interface("test_auto", &section).unwrap();
        match config {
            InterfaceConfig::Auto(c) => {
                assert_eq!(c.name, "test_auto");
                assert_eq!(c.group_id, "mygroup");
                assert_eq!(c.discovery_port, 30000);
                assert_eq!(c.data_port, 40000);
            }
            _ => panic!("expected Auto"),
        }
    }

    #[test]
    fn test_synthesize_auto_defaults() {
        let mut section = enabled_section();
        section.set("type", "AutoInterface");

        let config = synthesize_interface("auto_defaults", &section).unwrap();
        match config {
            InterfaceConfig::Auto(c) => {
                assert_eq!(c.group_id, "reticulum");
                assert_eq!(c.discovery_port, 29716);
                assert_eq!(c.data_port, 42671);
                assert_eq!(c.discovery_scope, rns_interface::auto::DiscoveryScope::Link);
                assert_eq!(
                    c.multicast_address_type,
                    rns_interface::auto::McastAddrType::Temporary
                );
                assert!(c.devices.is_none());
                assert!(c.ignored_devices.is_empty());
                assert!(c.configured_bitrate.is_none());
            }
            _ => panic!("expected Auto"),
        }
    }

    #[test]
    fn test_synthesize_auto_reads_parsed_device_lists() {
        let config = crate::config::Config::parse(
            "[interfaces]\n  [[Local Network]]\n    type = AutoInterface\n    enabled = yes\n    devices = en0, en1\n    ignored_devices = bridge0, awdl0\n",
        )
        .unwrap();
        let section = config.subsection("interfaces", "Local Network").unwrap();
        let InterfaceConfig::Auto(config) = synthesize_interface("Local Network", section).unwrap()
        else {
            panic!("expected Auto");
        };
        assert_eq!(
            (config.devices, config.ignored_devices),
            (
                Some(vec!["en0".to_string(), "en1".to_string()]),
                vec!["bridge0".to_string(), "awdl0".to_string()],
            )
        );
    }

    /// Python reads both lists with `as_list`, and an empty whitelist allows
    /// every interface (AutoInterface.py).
    #[test]
    fn auto_device_lists_read_like_python_as_list() {
        let lists = |devices: &str, ignored: &str| {
            let text = format!(
                "[interfaces]\n  [[Local]]\n    type = AutoInterface\n    enabled = yes\n    devices = {devices}\n    ignored_devices = {ignored}\n"
            );
            let config = crate::config::Config::parse(&text).unwrap();
            let section = config.subsection("interfaces", "Local").unwrap();
            let InterfaceConfig::Auto(config) = synthesize_interface("Local", section).unwrap()
            else {
                panic!("expected Auto");
            };
            (config.devices, config.ignored_devices)
        };
        let names = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        assert_eq!(lists(",", ","), (None, vec![]));
        assert_eq!(
            lists("\"eth0,wlan0\"", "\"vmnet1,docker0\""),
            (Some(names(&["eth0,wlan0"])), names(&["vmnet1,docker0"]))
        );
        assert_eq!(lists("", ""), (Some(names(&[""])), names(&[""])));
    }

    #[test]
    fn test_synthesize_auto_advanced_options() {
        let mut section = enabled_section();
        section.set("type", "AutoInterface");
        section.set("group_id", "campus");
        section.set("discovery_scope", "site");
        section.set("multicast_address_type", "permanent");
        section.set_list(
            "devices",
            vec!["eth0".into(), "wlan0".into(), "br-lan".into()],
        );
        section.set_list("ignored_devices", vec!["vmnet1".into(), "docker0".into()]);
        section.set("bitrate", "100000000");

        let config = synthesize_interface("campus_auto", &section).unwrap();
        match config {
            InterfaceConfig::Auto(c) => {
                assert_eq!(c.group_id, "campus");
                assert_eq!(c.discovery_scope, rns_interface::auto::DiscoveryScope::Site);
                assert_eq!(
                    c.multicast_address_type,
                    rns_interface::auto::McastAddrType::Permanent
                );
                let devices = c.devices.expect("devices set");
                assert_eq!(devices, vec!["eth0", "wlan0", "br-lan"]);
                assert_eq!(c.ignored_devices, vec!["vmnet1", "docker0"]);
                assert_eq!(c.configured_bitrate, Some(100_000_000));
            }
            _ => panic!("expected Auto"),
        }
    }

    #[cfg(feature = "serial")]
    #[test]
    fn test_synthesize_rnode() {
        let mut section = enabled_section();
        section.set("type", "RNodeInterface");
        section.set("port", "/dev/ttyACM0");
        section.set("frequency", "868000000");
        set_rnode_radio_params(&mut section);
        section.set("bandwidth", "125000");
        section.set("spreadingfactor", "7");
        section.set("codingrate", "5");
        section.set("txpower", "14");
        section.set("interface_mode", "access_point");

        let config = synthesize_interface("test_rnode", &section).unwrap();
        match config {
            InterfaceConfig::RNode(c) => {
                assert_eq!(c.name, "test_rnode");
                assert_eq!(c.port, "/dev/ttyACM0");
                assert_eq!(c.baud_rate, 115200);
                assert_eq!(c.frequency, 868000000);
                assert_eq!(c.bandwidth, 125000);
                assert_eq!(c.spreading_factor, 7);
                assert_eq!(c.coding_rate, 5);
                assert_eq!(c.tx_power, 14);
                assert_eq!(c.mode, InterfaceMode::AccessPoint);
            }
            _ => panic!("expected RNode"),
        }
    }

    #[cfg(any(feature = "serial", feature = "rnode-tcp"))]
    fn set_rnode_radio_params(section: &mut ConfigSection) {
        section.set("bandwidth", "125000");
        section.set("spreadingfactor", "7");
        section.set("codingrate", "5");
        section.set("txpower", "17");
    }

    #[cfg(any(feature = "serial", feature = "rnode-tcp"))]
    fn complete_rnode_section() -> ConfigSection {
        let mut section = enabled_section();
        section.set("type", "RNodeInterface");
        section.set("port", "tcp://rnode.local");
        section.set("frequency", "868000000");
        set_rnode_radio_params(&mut section);
        section
    }

    #[cfg(any(feature = "serial", feature = "rnode-tcp"))]
    fn complete_rnode_alias_section() -> ConfigSection {
        let mut section = enabled_section();
        section.set("type", "RNodeInterface");
        section.set("port", "tcp://rnode.local");
        section.set("frequency", "868000000");
        section.set("bandwidth", "125000");
        section.set("spreading_factor", "7");
        section.set("coding_rate", "5");
        section.set("tx_power", "17");
        section
    }

    #[cfg(any(feature = "serial", feature = "rnode-tcp"))]
    fn assert_invalid_rnode_field(section: &ConfigSection, expected_field: &str) {
        match synthesize_interface("rnode_invalid", section) {
            Err(InterfaceFactoryError::InvalidValue { field, .. }) => {
                assert_eq!(field, format!("rnode_invalid.{expected_field}"));
            }
            other => panic!("expected InvalidValue for {expected_field}, got {other:?}"),
        }
    }

    #[cfg(any(feature = "serial", feature = "rnode-tcp"))]
    #[test]
    fn test_synthesize_rnode_accepts_all_inclusive_rf_boundaries() {
        let mut section = complete_rnode_section();
        section.set("frequency", "137000000");
        section.set("bandwidth", "7800");
        section.set("spreadingfactor", "5");
        section.set("codingrate", "5");
        section.set("txpower", "0");
        section.set("airtime_limit_short", "0");
        section.set("airtime_limit_long", "0");
        assert!(synthesize_interface("rnode_min", &section).is_ok());

        section.set("frequency", "3000000000");
        section.set("bandwidth", "1625000");
        section.set("spreadingfactor", "12");
        section.set("codingrate", "8");
        section.set("txpower", "37");
        section.set("airtime_limit_short", "100");
        section.set("airtime_limit_long", "100");
        assert!(synthesize_interface("rnode_max", &section).is_ok());
    }

    #[cfg(any(feature = "serial", feature = "rnode-tcp"))]
    #[test]
    fn test_synthesize_rnode_rejects_every_just_outside_boundary() {
        for (field, value) in [
            ("frequency", "136999999"),
            ("frequency", "3000000001"),
            ("bandwidth", "7799"),
            ("bandwidth", "1625001"),
            ("spreadingfactor", "4"),
            ("spreadingfactor", "13"),
            ("codingrate", "4"),
            ("codingrate", "9"),
            ("txpower", "-1"),
            ("txpower", "38"),
            ("airtime_limit_short", "-0.0001"),
            ("airtime_limit_short", "100.0001"),
            ("airtime_limit_long", "-0.0001"),
            ("airtime_limit_long", "100.0001"),
        ] {
            let mut section = complete_rnode_section();
            section.set(field, value);
            assert_invalid_rnode_field(&section, field);
        }
    }

    #[cfg(any(feature = "serial", feature = "rnode-tcp"))]
    #[test]
    fn test_synthesize_rnode_rejects_integer_narrowing_and_negative_unsigned_values() {
        for (field, value) in [
            ("frequency", "4294967296"),
            ("frequency", "-1"),
            ("bandwidth", "4294967296"),
            ("bandwidth", "-1"),
            ("spreadingfactor", "256"),
            ("spreadingfactor", "-1"),
            ("codingrate", "256"),
            ("codingrate", "-1"),
            ("txpower", "128"),
            ("txpower", "-129"),
            ("txpower", "18446744073709551616"),
        ] {
            let mut section = complete_rnode_section();
            section.set(field, value);
            assert_invalid_rnode_field(&section, field);
        }
    }

    #[cfg(any(feature = "serial", feature = "rnode-tcp"))]
    #[test]
    fn test_synthesize_rnode_rejects_non_finite_airtime() {
        for field in ["airtime_limit_short", "airtime_limit_long"] {
            for value in ["NaN", "inf", "-inf"] {
                let mut section = complete_rnode_section();
                section.set(field, value);
                assert_invalid_rnode_field(&section, field);
            }
        }
    }

    #[cfg(any(feature = "serial", feature = "rnode-tcp"))]
    #[test]
    fn test_synthesize_rnode_reports_airtime_alias_that_was_supplied() {
        for (field, value) in [("st_alock", "-1"), ("lt_alock", "inf")] {
            let mut section = complete_rnode_section();
            section.set(field, value);
            assert_invalid_rnode_field(&section, field);
        }
    }

    #[cfg(any(feature = "serial", feature = "rnode-tcp"))]
    #[test]
    fn test_synthesize_rnode_reports_rf_alias_that_was_supplied() {
        assert!(synthesize_interface("rnode_aliases", &complete_rnode_alias_section()).is_ok());

        for (field, value) in [
            ("spreading_factor", "13"),
            ("coding_rate", "9"),
            ("tx_power", "-1"),
        ] {
            let mut section = complete_rnode_alias_section();
            section.set(field, value);
            assert_invalid_rnode_field(&section, field);
        }
    }

    #[cfg(any(feature = "serial", feature = "rnode-tcp"))]
    #[test]
    fn test_synthesize_rnode_error_does_not_repeat_field_name() {
        let mut section = complete_rnode_section();
        section.set("frequency", "136999999");
        match synthesize_interface("rnode_invalid", &section) {
            Err(InterfaceFactoryError::InvalidValue { field, message }) => {
                assert_eq!(field, "rnode_invalid.frequency");
                assert!(!message.contains("frequency"), "{message}");
            }
            other => panic!("expected InvalidValue, got {other:?}"),
        }
    }

    #[cfg(any(feature = "serial", feature = "rnode-tcp"))]
    #[test]
    fn test_manual_runtime_rnode_config_cannot_wrap_negative_tx_power() {
        let mut config = match synthesize_interface("rnode_manual", &complete_rnode_section())
            .expect("valid baseline")
        {
            InterfaceConfig::RNode(config) => config,
            other => panic!("expected RNode, got {other:?}"),
        };
        config.tx_power = -1;

        match config.to_rnode_config() {
            Err(InterfaceFactoryError::InvalidValue { field, .. }) => {
                assert_eq!(field, "rnode_manual.txpower");
            }
            other => panic!("expected InvalidValue, got {other:?}"),
        }
    }

    /// Python parity: all radio params required — no invented defaults.
    #[cfg(feature = "serial")]
    #[test]
    fn test_synthesize_rnode_requires_radio_params() {
        let mut section = enabled_section();
        section.set("type", "RNodeInterface");
        section.set("port", "/dev/ttyACM0");
        section.set("frequency", "915000000");

        assert!(matches!(
            synthesize_interface("rnode_missing", &section),
            Err(InterfaceFactoryError::MissingField { field, .. }) if field == "bandwidth"
        ));

        set_rnode_radio_params(&mut section);
        let config = synthesize_interface("rnode_full", &section).unwrap();
        match config {
            InterfaceConfig::RNode(c) => {
                assert_eq!(c.bandwidth, 125000);
                assert_eq!(c.spreading_factor, 7);
                assert_eq!(c.coding_rate, 5);
                assert_eq!(c.tx_power, 17);
            }
            _ => panic!("expected RNode"),
        }
    }

    #[cfg(any(feature = "serial", feature = "rnode-tcp"))]
    #[test]
    fn test_synthesize_rnode_tcp() {
        let mut section = enabled_section();
        section.set("type", "RNodeInterface");
        section.set("port", "tcp://rnode.local");
        section.set("frequency", "915000000");
        section.set("speed", "230400");
        set_rnode_radio_params(&mut section);

        let config = synthesize_interface("rnode_tcp", &section).unwrap();
        match config {
            InterfaceConfig::RNode(c) => {
                assert_eq!(c.name, "rnode_tcp");
                assert_eq!(c.port, "tcp://rnode.local");
                assert_eq!(c.baud_rate, 230400);
                assert_eq!(c.frequency, 915000000);
            }
            _ => panic!("expected RNode"),
        }
    }

    #[cfg(all(
        not(target_os = "android"),
        any(feature = "serial", feature = "rnode-tcp")
    ))]
    #[test]
    fn test_android_usb_rnode_is_not_synthesized_off_android() {
        let mut section = complete_rnode_section();
        section.set("port", "androidusb:///dev/bus/usb/001/002");
        assert!(matches!(
            synthesize_interface("android_usb", &section),
            Err(InterfaceFactoryError::Disabled(message))
                if message.contains("non-Android build")
        ));
    }

    #[cfg(any(feature = "serial", feature = "rnode-tcp"))]
    #[test]
    fn test_synthesize_rnode_missing_port() {
        let mut section = enabled_section();
        section.set("type", "RNodeInterface");
        section.set("frequency", "868000000");

        match synthesize_interface("rnode_no_port", &section) {
            Err(InterfaceFactoryError::MissingField { field, .. }) => {
                assert_eq!(field, "port");
            }
            other => panic!("expected MissingField, got {other:?}"),
        }
    }

    #[cfg(any(feature = "serial", feature = "rnode-tcp"))]
    #[test]
    fn android_usb_stable_selector_and_station_id_round_trip_through_factory() {
        let mut section = enabled_section();
        for (key, value) in [
            ("port", "androidusb:///dev/bus/usb/001/002"),
            ("frequency", "915000000"),
            ("bandwidth", "125000"),
            ("spreadingfactor", "8"),
            ("codingrate", "6"),
            ("txpower", "17"),
            ("usb_vendor_id", "12346"),
            ("usb_product_id", "4097"),
            ("usb_serial_number", "ABC123"),
            ("id_interval", "900"),
            ("id_callsign", "N0CALL"),
        ] {
            section.set(key, value);
        }
        let config = synthesize_rnode("USB RNode", &section, InterfaceMode::Roaming)
            .expect("stable Android USB config");
        let InterfaceConfig::RNode(config) = config else {
            panic!("expected RNode config")
        };
        assert_eq!(config.usb_vendor_id, Some(0x303a));
        assert_eq!(config.usb_product_id, Some(0x1001));
        assert_eq!(config.usb_serial_number.as_deref(), Some("ABC123"));
        assert_eq!(config.id_interval, Some(900));
        assert_eq!(config.id_callsign.as_deref(), Some("N0CALL"));
    }

    #[cfg(any(feature = "serial", feature = "rnode-tcp"))]
    #[test]
    fn android_usb_stable_selector_rejects_partial_or_narrowed_ids() {
        let base = |vendor: &str, product: Option<&str>| {
            let mut section = enabled_section();
            for (key, value) in [
                ("port", "androidusb:///dev/bus/usb/001/002"),
                ("frequency", "915000000"),
                ("bandwidth", "125000"),
                ("spreadingfactor", "8"),
                ("codingrate", "6"),
                ("txpower", "17"),
                ("usb_vendor_id", vendor),
            ] {
                section.set(key, value);
            }
            if let Some(product) = product {
                section.set("usb_product_id", product);
            }
            section
        };
        assert!(synthesize_rnode("partial", &base("12346", None), InterfaceMode::Full).is_err());
        assert!(
            synthesize_rnode(
                "narrowed",
                &base("65536", Some("4097")),
                InterfaceMode::Full,
            )
            .is_err()
        );
    }

    #[cfg(any(feature = "serial", feature = "rnode-tcp"))]
    #[test]
    fn test_synthesize_rnode_missing_frequency() {
        let mut section = enabled_section();
        section.set("type", "RNodeInterface");
        section.set("port", "tcp://rnode.local");

        match synthesize_interface("rnode_no_freq", &section) {
            Err(InterfaceFactoryError::MissingField { field, .. }) => {
                assert_eq!(field, "frequency");
            }
            other => panic!("expected MissingField, got {other:?}"),
        }
    }

    #[test]
    fn test_synthesize_local() {
        let mut section = enabled_section();
        section.set("type", "LocalInterface");
        section.set("port", "12345");

        let config = synthesize_interface("test_local", &section).unwrap();
        match config {
            InterfaceConfig::Local(c) => {
                assert_eq!(c.name, "test_local");
                assert_eq!(c.port, 12345);
            }
            _ => panic!("expected Local"),
        }
    }

    #[test]
    fn test_synthesize_local_default_port() {
        let mut section = enabled_section();
        section.set("type", "LocalInterface");

        let config = synthesize_interface("local_defaults", &section).unwrap();
        match config {
            InterfaceConfig::Local(c) => {
                assert_eq!(c.port, 37428);
                assert_eq!(c.mode, InterfaceMode::Full);
            }
            _ => panic!("expected Local"),
        }
    }

    #[cfg(feature = "serial")]
    #[test]
    fn test_interface_config_variants_construction() {
        let _tcp_client = InterfaceConfig::TcpClient(TcpClientConfig::new("tc", "127.0.0.1", 4242));
        let _tcp_server = InterfaceConfig::TcpServer(TcpServerConfig::new("ts", "0.0.0.0", 4242));
        let _udp = InterfaceConfig::Udp(UdpInterfaceConfig::new("udp"));
        let _serial = InterfaceConfig::Serial(SerialInterfaceConfig {
            name: "s".to_string(),
            port: "/dev/ttyS0".to_string(),
            baud_rate: 9600,
            data_bits: 8,
            parity: "N".to_string(),
            stop_bits: 1,
            mode: InterfaceMode::Full,
        });
        let _kiss = InterfaceConfig::KissSerial(KissSerialConfig {
            name: "k".to_string(),
            port: "/dev/ttyS0".to_string(),
            baud_rate: 9600,
            data_bits: 8,
            parity: "N".to_string(),
            stop_bits: 1,
            mode: InterfaceMode::Full,
            preamble_ms: 350,
            txtail_ms: 20,
            persistence: 64,
            slottime_ms: 20,
            flow_control: false,
            id_interval: None,
            id_callsign: None,
        });
        let _auto = InterfaceConfig::Auto(AutoInterfaceConfig {
            name: "a".to_string(),
            group_id: "test".to_string(),
            discovery_scope: rns_interface::auto::DiscoveryScope::Link,
            discovery_port: 29716,
            data_port: 42671,
            multicast_address_type: rns_interface::auto::McastAddrType::Temporary,
            devices: None,
            ignored_devices: Vec::new(),
            configured_bitrate: None,
            mode: InterfaceMode::Full,
        });
        let _rnode = InterfaceConfig::RNode(RNodeInterfaceConfig {
            name: "r".to_string(),
            port: "/dev/ttyACM0".to_string(),
            usb_vendor_id: None,
            usb_product_id: None,
            usb_serial_number: None,
            baud_rate: 115200,
            frequency: 868000000,
            bandwidth: 125000,
            spreading_factor: 7,
            coding_rate: 5,
            tx_power: 17,
            mode: InterfaceMode::Full,
            flow_control: false,
            st_alock: None,
            lt_alock: None,
            id_interval: None,
            id_callsign: None,
        });
        let _local = InterfaceConfig::Local(LocalInterfaceConfig {
            name: "l".to_string(),
            port: 37428,
            mode: InterfaceMode::Full,
        });
    }

    #[test]
    fn test_post_init_with_values() {
        let mut section = enabled_section();
        section.set("outgoing", "no");
        section.set("bitrate", "115200");
        section.set("networkname", "testnet");
        section.set("passphrase", "secret");
        section.set("ifac_size", "128");
        section.set("ifac_size_unit", "bits");
        section.set("ingress_control", "false");
        section.set("announce_cap", "5.0");
        section.set("ic_pr_burst_freq_new", "4.5");
        section.set("ic_pr_burst_freq", "9.5");
        section.set("ec_pr_freq", "6.5");
        section.set("egress_control", "Yes");

        let pi = InterfacePostInit::try_from_section(&section).unwrap();
        assert!(!pi.outgoing);
        assert_eq!(pi.bitrate, Some(115200));
        assert_eq!(pi.ifac_network_name.as_deref(), Some("testnet"));
        assert_eq!(
            pi.ifac_passphrase.as_deref().map(String::as_str),
            Some("secret")
        );
        assert_eq!(pi.ifac_size, Some(16));
        assert!(!pi.ingress_control);
        assert!((pi.announce_cap.unwrap() - 0.05).abs() < f64::EPSILON);
        assert_eq!(pi.ingress_overrides.enabled, Some(false));
        assert_eq!(pi.ingress_overrides.pr_burst_freq_new, Some(4.5));
        assert_eq!(pi.ingress_overrides.pr_burst_freq, Some(9.5));
        assert_eq!(pi.ingress_overrides.ec_pr_freq, Some(6.5));
        assert_eq!(pi.ingress_overrides.egress_control, Some(true));
    }

    #[test]
    fn announce_cap_config_uses_python_percent_shape() {
        let mut section = enabled_section();
        section.set("announce_cap", "2");
        let pi = InterfacePostInit::try_from_section(&section).unwrap();
        assert_eq!(pi.announce_cap, Some(0.02));

        section.set("announce_cap", "100");
        let pi = InterfacePostInit::try_from_section(&section).unwrap();
        assert_eq!(pi.announce_cap, Some(1.0));

        section.set("announce_cap", "0");
        let pi = InterfacePostInit::try_from_section(&section).unwrap();
        assert_eq!(pi.announce_cap, None);

        section.set("announce_cap", "101");
        let pi = InterfacePostInit::try_from_section(&section).unwrap();
        assert_eq!(pi.announce_cap, None);
    }

    /// Python takes each `as_list` item as a peer (I2PInterface.py).
    #[test]
    fn i2p_peers_read_like_python_as_list() {
        let peers = |value: &str| {
            let text = format!(
                "[interfaces]\n  [[I2P]]\n    type = I2PInterface\n    enabled = yes\n    connectable = yes\n    peers = {value}\n"
            );
            let config = crate::config::Config::parse(&text).unwrap();
            let section = config.subsection("interfaces", "I2P").unwrap();
            let InterfaceConfig::I2P(config) = synthesize_interface("I2P", section).unwrap() else {
                panic!("expected I2P");
            };
            config.peers
        };
        assert_eq!(peers(","), Vec::<String>::new());
        assert_eq!(
            peers("\"a.b32.i2p,b.b32.i2p\", c.b32.i2p"),
            ["a.b32.i2p,b.b32.i2p", "c.b32.i2p"]
        );
        assert_eq!(peers(""), [""]);
    }

    #[test]
    fn test_synthesize_i2p() {
        let mut section = enabled_section();
        section.set("type", "I2PInterface");
        section.set("connectable", "yes");
        section.set_list(
            "peers",
            vec!["abc123.b32.i2p".into(), "def456.b32.i2p".into()],
        );

        let config = synthesize_interface("test_i2p", &section).unwrap();
        match config {
            InterfaceConfig::I2P(c) => {
                assert_eq!(c.name, "test_i2p");
                assert!(c.connectable);
                assert_eq!(c.peers.len(), 2);
                assert_eq!(c.peers[0], "abc123.b32.i2p");
                assert_eq!(c.peers[1], "def456.b32.i2p");
                assert_eq!(c.i2p_sam_host, "127.0.0.1");
                assert_eq!(c.i2p_sam_port, 7656);
            }
            _ => panic!("expected I2P"),
        }
    }

    #[test]
    fn test_synthesize_i2p_reads_every_configured_peer() {
        let config = crate::config::Config::parse(
            "[interfaces]\n  [[Golden I2P]]\n    type = I2PInterface\n    enabled = yes\n    peers = peera.b32.i2p, peerb.b32.i2p\n",
        )
        .unwrap();
        let section = config.subsection("interfaces", "Golden I2P").unwrap();
        match synthesize_interface("Golden I2P", section).unwrap() {
            InterfaceConfig::I2P(c) => assert_eq!(c.peers, ["peera.b32.i2p", "peerb.b32.i2p"]),
            _ => panic!("expected I2P"),
        }
    }

    #[test]
    fn test_synthesize_i2p_defaults() {
        let mut section = enabled_section();
        section.set("type", "I2PInterface");
        // Neither key: upstream runs it idle, so there is nothing to start.
        assert!(matches!(
            synthesize_interface("i2p_defaults", &section),
            Err(InterfaceFactoryError::Idle(_))
        ));
        section.set("connectable", "yes");

        let config = synthesize_interface("i2p_defaults", &section).unwrap();
        match config {
            InterfaceConfig::I2P(c) => {
                assert!(c.connectable);
                assert!(c.peers.is_empty());
                assert_eq!(c.i2p_sam_host, "127.0.0.1");
                assert_eq!(c.i2p_sam_port, 7656);
            }
            _ => panic!("expected I2P"),
        }
    }

    #[test]
    fn test_synthesize_pipe() {
        let mut section = enabled_section();
        section.set("type", "PipeInterface");
        section.set("command", "netcat -l 5757");
        section.set("respawn_delay", "10");

        let config = synthesize_interface("test_pipe", &section).unwrap();
        match config {
            InterfaceConfig::Pipe(c) => {
                assert_eq!(c.name, "test_pipe");
                assert_eq!(c.command, "netcat -l 5757");
                assert_eq!(c.respawn_delay, 10.0);
            }
            _ => panic!("expected Pipe"),
        }
    }

    #[test]
    fn test_synthesize_pipe_defaults() {
        let mut section = enabled_section();
        section.set("type", "PipeInterface");
        section.set("command", "cat");

        let config = synthesize_interface("pipe_defaults", &section).unwrap();
        match config {
            InterfaceConfig::Pipe(c) => {
                assert_eq!(c.respawn_delay, 5.0);
            }
            _ => panic!("expected Pipe"),
        }
    }

    #[test]
    fn test_synthesize_pipe_missing_command() {
        let mut section = enabled_section();
        section.set("type", "PipeInterface");

        match synthesize_interface("pipe_no_cmd", &section) {
            Err(InterfaceFactoryError::MissingField { field, .. }) => {
                assert_eq!(field, "command");
            }
            other => panic!("expected MissingField, got {other:?}"),
        }
    }

    #[test]
    fn test_synthesize_backbone_client() {
        let mut section = enabled_section();
        section.set("type", "BackboneInterface");
        section.set("target_host", "amsterdam.connect.reticulum.network");
        section.set("target_port", "4251");

        let config = synthesize_interface("test_backbone", &section).unwrap();
        match config {
            InterfaceConfig::Backbone(c) => {
                assert_eq!(c.name, "test_backbone");
                assert_eq!(
                    c.target_host.as_deref(),
                    Some("amsterdam.connect.reticulum.network")
                );
                assert_eq!(c.port, 4251);
                assert!(c.listen_on.is_none());
            }
            _ => panic!("expected Backbone"),
        }
    }

    #[test]
    fn test_synthesize_backbone_listener() {
        let mut section = enabled_section();
        section.set("type", "BackboneInterface");
        section.set("listen_on", "0.0.0.0");
        section.set("port", "4242");

        let config = synthesize_interface("backbone_listen", &section).unwrap();
        match config {
            InterfaceConfig::Backbone(c) => {
                assert_eq!(c.listen_on.as_deref(), Some("0.0.0.0"));
                assert_eq!(c.port, 4242);
                assert!(c.target_host.is_none());
            }
            _ => panic!("expected Backbone"),
        }
    }

    #[test]
    fn test_synthesize_backbone_with_remote() {
        let mut section = enabled_section();
        section.set("type", "BackboneInterface");
        section.set("remote", "some.host.network");
        section.set("target_port", "4343");
        section.set("prefer_ipv6", "yes");

        let config = synthesize_interface("backbone_remote", &section).unwrap();
        match config {
            InterfaceConfig::Backbone(c) => {
                assert_eq!(c.target_host.as_deref(), Some("some.host.network"));
                assert_eq!(c.port, 4343);
                assert!(c.prefer_ipv6);
            }
            _ => panic!("expected Backbone"),
        }
    }

    #[test]
    fn test_synthesize_backbone_defaults() {
        let mut section = enabled_section();
        section.set("type", "BackboneInterface");

        // Python BackboneInterface errors without an explicit port.
        assert!(matches!(
            synthesize_interface("backbone_no_port", &section),
            Err(InterfaceFactoryError::MissingField { field, .. }) if field == "port"
        ));

        section.set("port", "4242");
        // A listener needs `listen_ip` or `device` (BackboneInterface.py).
        assert!(matches!(
            synthesize_interface("backbone_defaults", &section),
            Err(InterfaceFactoryError::MissingField { field, .. }) if field == "listen_ip"
        ));
        section.set("device", "eth0");
        let config = synthesize_interface("backbone_defaults", &section).unwrap();
        match config {
            InterfaceConfig::Backbone(c) => {
                assert_eq!(c.port, 4242);
                assert!(!c.prefer_ipv6);
                assert!(c.listen_on.is_none());
                assert!(c.target_host.is_none());
                assert_eq!(c.device.as_deref(), Some("eth0"));
                assert_eq!(c.connect_timeout, 5);
                assert!(c.max_reconnect_tries.is_none());
                assert!(!c.i2p_tunneled);
                assert!(c.block_fast_flapping);
                assert_eq!(c.fast_flapping_threshold, Duration::from_secs(20));
                assert_eq!(c.fast_flapping_grace, 5);
                assert_eq!(c.fast_flapping_block_time, Duration::from_secs(720 * 60));
                assert_eq!(c.client_limit, 500);
            }
            _ => panic!("expected Backbone"),
        }
    }

    /// Python `int(c["client_limit"]) or CLIENT_LIMIT` (BackboneInterface.py:140,
    /// :160): 0 is the default, and a negative limit refuses every client.
    #[test]
    fn test_synthesize_backbone_client_limit() {
        for (value, expected) in [
            ("0", Some(500)),
            ("12", Some(12)),
            (" 7 ", Some(7)),
            ("-3", Some(0)),
            ("1.5", None),
            ("many", None),
        ] {
            let mut section = enabled_section();
            section.set("type", "BackboneInterface");
            section.set("listen_on", "0.0.0.0");
            section.set("port", "4242");
            section.set("client_limit", value);
            match (synthesize_interface("backbone_limit", &section), expected) {
                (Ok(InterfaceConfig::Backbone(c)), Some(limit)) => {
                    assert_eq!(c.client_limit, limit, "{value}")
                }
                (Err(InterfaceFactoryError::InvalidValue { field, .. }), None) => {
                    assert_eq!(field, "backbone_limit.client_limit")
                }
                (other, _) => panic!("client_limit={value}: {other:?}"),
            }
        }
    }

    #[test]
    fn test_synthesize_backbone_fast_flap_overrides_allow_fractions() {
        let mut section = enabled_section();
        section.set("type", "BackboneInterface");
        section.set("listen_on", "0.0.0.0");
        section.set("port", "4242");
        section.set("block_fast_flapping", "no");
        section.set("fast_flapping_threshold", "1.25");
        section.set("fast_flapping_grace", "9");
        section.set("fast_flapping_block_time", "0.5");

        let config = synthesize_interface("backbone_flap_overrides", &section).unwrap();
        match config {
            InterfaceConfig::Backbone(c) => {
                assert!(!c.block_fast_flapping);
                assert_eq!(c.fast_flapping_threshold, Duration::from_millis(1250));
                assert_eq!(c.fast_flapping_grace, 9);
                assert_eq!(c.fast_flapping_block_time, Duration::from_secs(30));
            }
            _ => panic!("expected Backbone"),
        }
    }

    #[test]
    fn test_synthesize_backbone_rejects_invalid_fast_flap_values() {
        for (field, value) in [
            ("block_fast_flapping", "sometimes"),
            ("fast_flapping_threshold", "not-a-number"),
            ("fast_flapping_threshold", "NaN"),
            ("fast_flapping_threshold", "-0.1"),
            ("fast_flapping_threshold", "1e30"),
            ("fast_flapping_grace", "-1"),
            ("fast_flapping_grace", "1.5"),
            ("fast_flapping_grace", "18446744073709551616"),
            ("fast_flapping_block_time", "inf"),
            ("fast_flapping_block_time", "-1"),
            ("fast_flapping_block_time", "1e307"),
        ] {
            let mut section = enabled_section();
            section.set("type", "BackboneInterface");
            section.set("listen_on", "0.0.0.0");
            section.set("port", "4242");
            section.set(field, value);

            match synthesize_interface("backbone_invalid_flap", &section) {
                Err(InterfaceFactoryError::InvalidValue {
                    field: error_field, ..
                }) => assert_eq!(error_field, format!("backbone_invalid_flap.{field}")),
                other => panic!("expected InvalidValue for {field}={value}, got {other:?}"),
            }
        }
    }

    #[test]
    fn test_synthesize_backbone_connect_timeout() {
        let mut section = enabled_section();
        section.set("type", "BackboneInterface");
        section.set("target_host", "host.example");
        section.set("target_port", "4242");
        section.set("connect_timeout", "12");

        let config = synthesize_interface("bb_to", &section).unwrap();
        match config {
            InterfaceConfig::Backbone(c) => assert_eq!(c.connect_timeout, 12),
            _ => panic!("expected Backbone"),
        }
    }

    #[test]
    fn test_synthesize_backbone_max_reconnect_tries() {
        let mut section = enabled_section();
        section.set("type", "BackboneInterface");
        section.set("target_host", "host.example");
        section.set("target_port", "4242");
        section.set("max_reconnect_tries", "7");

        let config = synthesize_interface("bb_retries", &section).unwrap();
        match config {
            InterfaceConfig::Backbone(c) => assert_eq!(c.max_reconnect_tries, Some(7)),
            _ => panic!("expected Backbone"),
        }
    }

    #[test]
    fn test_synthesize_backbone_i2p_tunneled() {
        let mut section = enabled_section();
        section.set("type", "BackboneInterface");
        section.set("target_host", "host.example");
        section.set("target_port", "4242");
        section.set("i2p_tunneled", "yes");

        let config = synthesize_interface("bb_i2p", &section).unwrap();
        match config {
            InterfaceConfig::Backbone(c) => assert!(c.i2p_tunneled),
            _ => panic!("expected Backbone"),
        }
    }

    #[test]
    fn test_synthesize_backbone_listen_port_alias() {
        let mut section = enabled_section();
        section.set("type", "BackboneInterface");
        section.set("listen_on", "0.0.0.0");
        section.set("listen_port", "5151");

        let config = synthesize_interface("bb_listen_alias", &section).unwrap();
        match config {
            InterfaceConfig::Backbone(c) => assert_eq!(c.port, 5151),
            _ => panic!("expected Backbone"),
        }
    }

    #[cfg(feature = "serial")]
    #[test]
    fn test_synthesize_ax25kiss() {
        let mut section = enabled_section();
        section.set("type", "AX25KISSInterface");
        section.set("port", "/dev/ttyUSB2");
        section.set("callsign", "NO1CLL");
        section.set("ssid", "0");
        section.set("speed", "115200");
        section.set("preamble", "150");
        section.set("txtail", "10");
        section.set("persistence", "200");
        section.set("slottime", "20");

        let config = synthesize_interface("test_ax25", &section).unwrap();
        match config {
            InterfaceConfig::AX25KISS(c) => {
                assert_eq!(c.name, "test_ax25");
                assert_eq!(c.port, "/dev/ttyUSB2");
                assert_eq!(c.callsign, "NO1CLL");
                assert_eq!(c.ssid, 0);
                assert_eq!(c.baud_rate, 115200);
                assert_eq!(c.preamble, 150);
                assert_eq!(c.txtail, 10);
                assert_eq!(c.persistence, 200);
                assert_eq!(c.slottime, 20);
                assert!(!c.flow_control);
            }
            _ => panic!("expected AX25KISS"),
        }
    }

    #[cfg(feature = "serial")]
    #[test]
    fn test_synthesize_ax25kiss_missing_callsign() {
        let mut section = enabled_section();
        section.set("type", "AX25KISSInterface");
        section.set("port", "/dev/ttyUSB2");

        match synthesize_interface("ax25_no_call", &section) {
            Err(InterfaceFactoryError::MissingField { field, .. }) => {
                assert_eq!(field, "callsign");
            }
            other => panic!("expected MissingField, got {other:?}"),
        }
    }

    #[test]
    fn interfaces_start_only_when_an_enable_key_is_true() {
        let synthesize = |pairs: &[(&str, &str)]| {
            let mut section = ConfigSection::new();
            section.set("type", "AutoInterface");
            for (key, value) in pairs {
                section.set(key, value);
            }
            synthesize_interface("auto", &section)
        };
        for skipped in [
            &[][..],
            &[("enabled", "no")],
            &[("interface_enabled", "off")],
        ] {
            assert!(
                matches!(synthesize(skipped), Err(InterfaceFactoryError::Disabled(_))),
                "{skipped:?}"
            );
        }
        for started in [
            &[("enabled", "yes")][..],
            &[("interface_enabled", "True")],
            &[("enabled", "no"), ("interface_enabled", "yes")],
            &[("enabled", "yes"), ("interface_enabled", "no")],
        ] {
            assert!(synthesize(started).is_ok(), "{started:?}");
        }
        assert!(matches!(
            synthesize(&[("enabled", "maybe")]),
            Err(InterfaceFactoryError::InvalidValue { field, .. }) if field == "auto.enabled"
        ));
    }

    #[cfg(feature = "serial")]
    #[test]
    fn rnode_multi_subinterfaces_follow_upstream_unless_flagged() {
        let radio = |vport: &str, flag: Option<(&str, &str)>| {
            let mut sub = ConfigSection::new();
            if let Some((key, value)) = flag {
                sub.set(key, value);
            }
            sub.set("vport", vport);
            sub.set("frequency", "865600000");
            sub.set("bandwidth", "125000");
            sub.set("txpower", "14");
            sub.set("spreadingfactor", "7");
            sub.set("codingrate", "5");
            sub
        };
        let vports = |parent: (&str, &str), subs: Vec<ConfigSection>| {
            let mut section = ConfigSection::new();
            section.set(parent.0, parent.1);
            section.set("type", "RNodeMultiInterface");
            section.set("port", "/dev/ttyACM0");
            for (i, sub) in subs.into_iter().enumerate() {
                section.subsections.insert(format!("sub{i}"), sub);
            }
            match synthesize_interface("multi", &section) {
                Ok(InterfaceConfig::RNodeMulti(c)) => {
                    c.subinterfaces.iter().map(|s| s.vport).collect::<Vec<_>>()
                }
                other => panic!("expected RNodeMulti, got {other:?}"),
            }
        };
        // A parent `enabled = yes` enables flagless subinterfaces, as upstream;
        // a subinterface switched off stays off (upstream would enable it).
        assert_eq!(
            vports(
                ("enabled", "yes"),
                vec![radio("0", None), radio("1", Some(("enabled", "no")))]
            ),
            vec![0]
        );
        // A parent `interface_enabled` enables none by itself, as upstream; a
        // subinterface's own `enabled = yes` is honored (upstream ignores it).
        assert_eq!(
            vports(
                ("interface_enabled", "yes"),
                vec![radio("0", None), radio("1", Some(("enabled", "yes")))]
            ),
            vec![1]
        );
    }

    #[cfg(feature = "serial")]
    #[test]
    fn test_synthesize_rnode_multi() {
        let mut section = enabled_section();
        section.set("type", "RNodeMultiInterface");
        section.set("port", "/dev/ttyACM0");
        section.set("baud_rate", "230400");
        section.set("flow_control", "yes");

        let mut high = enabled_section();
        high.set("enabled", "yes");
        high.set("vport", "1");
        high.set("frequency", "2400000000");
        high.set("bandwidth", "1625000");
        high.set("txpower", "0");
        high.set("spreadingfactor", "5");
        high.set("codingrate", "5");
        high.set("flow_control", "no");
        high.set("outgoing", "no");
        high.set("airtime_limit_short", "33.5");
        high.set("airtime_limit_long", "88");
        section
            .subsections
            .insert("High Datarate".to_string(), high);

        let mut low = enabled_section();
        low.set("enabled", "yes");
        low.set("vport", "0");
        low.set("frequency", "865600000");
        low.set("bandwidth", "125000");
        low.set("tx_power", "14");
        low.set("spreading_factor", "7");
        low.set("coding_rate", "5");
        section.subsections.insert("Low Datarate".to_string(), low);

        let config = synthesize_interface("test_rnodemulti", &section).unwrap();
        match config {
            InterfaceConfig::RNodeMulti(c) => {
                assert_eq!(c.name, "test_rnodemulti");
                assert_eq!(c.port, "/dev/ttyACM0");
                assert_eq!(c.baud_rate, 230400);
                assert_eq!(c.subinterfaces.len(), 2);

                let low = &c.subinterfaces[0];
                assert_eq!(low.name, "Low Datarate");
                assert_eq!(low.vport, 0);
                assert_eq!(low.frequency, 865600000);
                assert_eq!(low.bandwidth, 125000);
                assert_eq!(low.spreading_factor, 7);
                assert_eq!(low.coding_rate, 5);
                assert_eq!(low.tx_power, 14);
                assert!(!low.flow_control, "parent flow_control is not inherited");
                assert!(low.outgoing);

                let high = &c.subinterfaces[1];
                assert_eq!(high.name, "High Datarate");
                assert_eq!(high.vport, 1);
                assert_eq!(high.frequency, 2400000000);
                assert_eq!(high.bandwidth, 1625000);
                assert_eq!(high.spreading_factor, 5);
                assert_eq!(high.coding_rate, 5);
                assert_eq!(high.tx_power, 0);
                assert!(!high.flow_control);
                assert!(!high.outgoing);
                assert_eq!(high.st_alock, Some(33.5));
                assert_eq!(high.lt_alock, Some(88.0));
            }
            _ => panic!("expected RNodeMulti"),
        }
    }

    #[cfg(feature = "serial")]
    #[test]
    fn test_synthesize_rnode_multi_no_enabled_subinterfaces() {
        let mut section = enabled_section();
        section.set("type", "RNodeMultiInterface");
        section.set("port", "/dev/ttyACM0");

        let mut disabled = enabled_section();
        disabled.set("enabled", "no");
        disabled.set("vport", "0");
        disabled.set("frequency", "865600000");
        section.subsections.insert("Disabled".to_string(), disabled);

        match synthesize_interface("test_rnodemulti", &section) {
            Err(InterfaceFactoryError::InvalidValue { field, .. }) => {
                assert_eq!(field, "subinterfaces");
            }
            other => panic!("expected InvalidValue, got {other:?}"),
        }
    }

    #[cfg(feature = "serial")]
    #[test]
    fn test_synthesize_rnode_multi_rejects_first_out_of_range_vport() {
        let mut section = enabled_section();
        section.set("type", "RNodeMultiInterface");
        section.set("port", "/dev/ttyACM0");

        let mut sub = enabled_section();
        sub.set(
            "vport",
            &rns_interface::rnode_multi::MAX_SUBINTERFACES.to_string(),
        );
        sub.set("frequency", "865600000");
        sub.set("bandwidth", "125000");
        sub.set("txpower", "14");
        sub.set("spreadingfactor", "7");
        sub.set("codingrate", "5");
        section.subsections.insert("Invalid".to_string(), sub);

        assert!(matches!(
            synthesize_interface("test_rnodemulti", &section),
            Err(InterfaceFactoryError::InvalidValue { field, .. }) if field == "Invalid.vport"
        ));
    }

    #[cfg(feature = "serial")]
    #[test]
    fn test_synthesize_rnode_multi_duplicate_vport() {
        let mut section = enabled_section();
        section.set("type", "RNodeMultiInterface");
        section.set("port", "/dev/ttyACM0");

        for name in ["a", "b"] {
            let mut sub = enabled_section();
            sub.set("vport", "0");
            sub.set("frequency", "865600000");
            sub.set("bandwidth", "125000");
            sub.set("spreadingfactor", "7");
            sub.set("codingrate", "5");
            sub.set("txpower", "14");
            section.subsections.insert(name.to_string(), sub);
        }

        match synthesize_interface("test_rnodemulti", &section) {
            Err(InterfaceFactoryError::InvalidValue { field, message }) => {
                assert!(field.ends_with(".vport"));
                assert!(message.contains("duplicate"));
            }
            other => panic!("expected InvalidValue, got {other:?}"),
        }
    }

    #[cfg(feature = "serial")]
    #[test]
    fn test_synthesize_rnode_multi_missing_port() {
        let mut section = enabled_section();
        section.set("type", "RNodeMultiInterface");

        match synthesize_interface("rnodemulti_no_port", &section) {
            Err(InterfaceFactoryError::MissingField { field, .. }) => {
                assert_eq!(field, "port");
            }
            other => panic!("expected MissingField, got {other:?}"),
        }
    }

    fn standalone_tcp_client_config(port: u16) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("config"),
            format!(
                "[reticulum]\nshare_instance = No\nenable_transport = No\n\n[interfaces]\n\n\
                 [[Uplink]]\ntype = TCPClientInterface\nenabled = yes\n\
                 target_host = 127.0.0.1\ntarget_port = {port}\n"
            ),
        )
        .unwrap();
        dir
    }

    async fn start_standalone(
        dir: &tempfile::TempDir,
    ) -> (
        crate::reticulum::ReticulumHandle,
        crate::lifecycle::ShutdownSignal,
    ) {
        let _starting = crate::destination_stamper::test_settings::starting().await;
        start_standalone_held(dir).await
    }

    /// As `start_standalone`, for a caller already holding the stamper settings.
    async fn start_standalone_held(
        dir: &tempfile::TempDir,
    ) -> (
        crate::reticulum::ReticulumHandle,
        crate::lifecycle::ShutdownSignal,
    ) {
        let shutdown = crate::lifecycle::ShutdownSignal::new();
        let handle = crate::reticulum::init(
            Some(dir.path().to_str().unwrap()),
            Some(dir.path().join("sockets")),
            shutdown.clone(),
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
        )
        .await
        .unwrap();
        (handle, shutdown)
    }

    #[tokio::test]
    async fn tcp_client_path_request_issued_at_startup_reaches_listening_server() {
        // A full accept queue drops the client's first SYN, so its connect
        // completes on the retransmit about a second later.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(0).unwrap();
        let addr = listener.local_addr().unwrap();
        let _filler = tokio::net::TcpStream::connect(addr).await.unwrap();
        let accepting = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let filler = listener.accept().await.unwrap();
            let client = listener.accept().await.unwrap().0;
            (filler, client)
        });
        let dir = standalone_tcp_client_config(addr.port());
        let (handle, shutdown) = start_standalone(&dir).await;
        let destination = [0x5a; 16];
        handle
            .request_path(destination, Default::default())
            .await
            .unwrap();

        let (_filler, mut socket) = tokio::time::timeout(Duration::from_secs(8), accepting)
            .await
            .unwrap()
            .unwrap();
        let mut received = Vec::new();
        let found = tokio::time::timeout(Duration::from_secs(5), async {
            let mut buf = [0u8; 4096];
            loop {
                let n = tokio::io::AsyncReadExt::read(&mut socket, &mut buf)
                    .await
                    .unwrap();
                assert!(n > 0, "client closed before the path request arrived");
                received.extend_from_slice(&buf[..n]);
                if rns_interface::hdlc::unescape(&received)
                    .windows(16)
                    .any(|w| w == destination)
                {
                    break;
                }
            }
        })
        .await;
        shutdown.trigger();
        assert!(found.is_ok(), "path request never reached the server");
    }

    #[cfg(feature = "ble")]
    #[tokio::test]
    async fn the_ble_peer_switch_finds_the_configured_section() {
        // Both off, so nothing touches the Bluetooth radio.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("config"),
            "[reticulum]\nshare_instance = No\nenable_transport = No\n\n[interfaces]\n\
             [[Pi Mesh]]\ntype = BLEPeerInterface\nenabled = no\n\
             [[Spare]]\ntype = BLEPeerInterface\nenabled = no\n",
        )
        .unwrap();
        let (handle, shutdown) = start_standalone(&dir).await;
        assert_eq!(
            handle.configured_ble_peer_name().as_deref(),
            Some("Pi Mesh")
        );
        assert_eq!(handle.set_ble_peer_enabled(false).await, Some(true));
        std::fs::write(
            dir.path().join("config"),
            "[reticulum]\nshare_instance = No\nenable_transport = No\n\n[interfaces]\n",
        )
        .unwrap();
        assert_eq!(handle.configured_ble_peer_name(), None);
        assert_eq!(handle.set_ble_peer_enabled(true).await, None);
        shutdown.trigger();
    }

    #[tokio::test]
    async fn startup_with_unreachable_tcp_client_returns_within_initial_connect_timeout() {
        // Held across both starts, so waiting for the stamper settings is not start-up time.
        let _starting = crate::destination_stamper::test_settings::starting().await;
        // Start-up's own cost on this machine, so a slow runner is not a failure.
        let quiet = tempfile::tempdir().unwrap();
        std::fs::write(
            quiet.path().join("config"),
            "[reticulum]\nshare_instance = No\nenable_transport = No\n\n[interfaces]\n",
        )
        .unwrap();
        let started = std::time::Instant::now();
        let (_, shutdown) = start_standalone_held(&quiet).await;
        let baseline = started.elapsed();
        shutdown.trigger();

        // An address that never answers makes the attempt run to its timeout.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("config"),
            "[reticulum]\nshare_instance = No\nenable_transport = No\n\n[interfaces]\n\n\
             [[Uplink]]\ntype = TCPClientInterface\nenabled = yes\n\
             target_host = 192.0.2.1\ntarget_port = 4242\n",
        )
        .unwrap();
        let started = std::time::Instant::now();
        let (handle, shutdown) = start_standalone_held(&dir).await;
        let elapsed = started.elapsed();
        let stats = handle.interface_stats().await.unwrap();
        shutdown.trigger();
        let bound = baseline + Duration::from_secs(rns_interface::tcp::INITIAL_CONNECT_TIMEOUT + 3);
        assert!(
            elapsed < bound,
            "start-up took {elapsed:?}; without the client {baseline:?}"
        );
        assert!(
            stats
                .interfaces
                .iter()
                .any(|entry| entry.name.contains("Uplink") && !entry.online),
            "unreachable client must register offline: {:?}",
            stats.interfaces
        );
    }
}
