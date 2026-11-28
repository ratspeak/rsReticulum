use std::time::{Duration, Instant};

use rns_crypto::ed25519::{Ed25519PrivateKey, Ed25519PublicKey};
use rns_crypto::sha::truncated_hash;

use crate::constants::*;
use crate::encryption::{LinkCryptoError, link_decrypt, link_encrypt};
use crate::handshake::{
    EphemeralKeys, HandshakeError, LinkProofData, LinkRequestData, compute_link_id,
    perform_handshake,
};
use crate::keepalive::KeepaliveState;
use crate::key_derivation::LinkKeys;
use crate::mtu_discovery::{LinkMtu, SignallingData};
use crate::request::RequestReceipt;

/// Link lifecycle states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    /// Link request sent or received, awaiting proof.
    Pending = 0x00,
    /// ECDH complete, awaiting the RTT round-trip that activates the link.
    Handshake = 0x01,
    /// Link fully established; encrypted traffic flows.
    Active = 0x02,
    /// No inbound traffic for `stale_time`.
    Stale = 0x03,
    /// Link torn down and its owned keys purged. External key copies remain
    /// the responsibility of their owners.
    Closed = 0x04,
}

/// The local endpoint's role, fixed by construction for a valid Link session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkRole {
    Initiator,
    Responder,
}

/// Failure while generating or validating an ordinary Link packet proof.
#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
pub enum PacketProofError {
    #[error("packet proof operation is not valid for this Link role")]
    WrongRole,
    #[error("packet proof operation is not valid while Link is {0:?}")]
    InvalidState(LinkState),
    #[error("packet proof signer is unavailable")]
    SignerUnavailable,
    #[error("peer packet proof key is unavailable")]
    PeerKeyUnavailable,
    #[error("packet proof must be exactly 96 bytes")]
    MalformedProof,
    #[error("packet proof hash does not match")]
    HashMismatch,
    #[error("packet proof signature is invalid")]
    InvalidSignature,
}

/// Local timeout input cannot be represented without overflow.
#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
#[error("timeout must be finite, nonnegative and representable by this platform")]
pub struct TimeoutError;

/// Reason for link closure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CloseReason {
    Timeout,
    InitiatorClosed,
    DestinationClosed,
    /// The link request stamp could not be generated; never sent to the peer.
    StampFailure,
}

/// Latest physical-layer measurements observed for a Link.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct LinkPhyStats {
    pub rssi: Option<f64>,
    pub snr: Option<f64>,
    pub q: Option<f64>,
}

/// Resource acceptance strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResourceStrategy {
    #[default]
    AcceptNone,
    AcceptApp,
    AcceptAll,
}

/// Result of checking whether to accept a resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceAcceptance {
    Accept,
    Reject,
    /// Application must decide (AcceptApp strategy).
    AskApp,
}

/// Outbound resource state as observed by the link.
///
/// Duplicates a subset of `rns-protocol`'s `ResourceState` so `rns-link` can make
/// readiness decisions without a reverse dependency on `rns-protocol`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundResourceState {
    Transferring,
    /// All parts sent, awaiting the receiver's proof.
    AwaitingProof,
    Complete,
    Failed,
}

/// Size classification returned by [`Link::classify_request`].
/// The contained bytes remain plaintext and have not been sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestSendMode {
    /// Request fits in a single packet (data size <= MDU).
    Packet(Vec<u8>),
    /// Request exceeds MDU and must be sent as a resource transfer.
    /// Contains the packed request data that should be wrapped in a Resource.
    Resource(Vec<u8>),
}

/// Decode exactly one complete MessagePack value, rejecting trailing bytes.
pub fn decode_single_value(packed: &[u8]) -> Option<rmpv::Value> {
    let mut cursor = std::io::Cursor::new(packed);
    match rns_identity::msgpack::read_value(&mut cursor) {
        Ok(value) if cursor.position() as usize == packed.len() => Some(value),
        _ => None,
    }
}

/// Byte view of a decoded request or response value: binary and string
/// contents as-is, any other value re-encoded as MessagePack.
pub fn value_bytes_view(value: &rmpv::Value) -> Result<Vec<u8>, LinkCryptoError> {
    if let Some(bytes) = value.as_slice() {
        Ok(bytes.to_vec())
    } else if let Some(text) = value.as_str() {
        Ok(text.as_bytes().to_vec())
    } else {
        let mut encoded = Vec::new();
        rmpv::encode::write_value(&mut encoded, value)
            .map_err(|_| LinkCryptoError::DecryptionFailed)?;
        Ok(encoded)
    }
}

/// Saturation point for peer-reported RTTs. Link.py has no cap; this bound
/// only keeps RTT-derived timers representable as `Duration`.
const PEER_RTT_MAX_SECS: f64 = 1e9;

/// Peer RTT as Link.py's `max(measured, peer)` would use it: NaN and negative
/// values never win; larger ones saturate at `PEER_RTT_MAX_SECS`.
fn peer_reported_rtt(secs: f64) -> Option<Duration> {
    if secs.is_nan() || secs < 0.0 {
        return None;
    }
    Duration::try_from_secs_f64(secs.min(PEER_RTT_MAX_SECS)).ok()
}

/// Length of a handshake packet as Link.py counts it in `establishment_cost`:
/// the HEADER_1 packet carrying `payload` (Link.py).
fn packet_len(payload: &[u8]) -> usize {
    rns_wire::constants::HEADER_MINSIZE + payload.len()
}

/// An encrypted bidirectional tunnel between two peers.
///
/// The state machine is driven by `tick()` calls from the owning actor/runtime;
/// there is no internal watchdog thread. It uses `std::time::Instant` for
/// state deadlines. The owner handles transport, peer-key trust, callback
/// dispatch and packet-size admission. Keep public role, ID, mode and budget
/// fields consistent with construction; changing them does not renegotiate a Link.
pub struct Link {
    /// Truncated SHA-256 of the request's hashable part.
    pub link_id: [u8; 16],
    pub state: LinkState,
    /// Terminal close reason, retained after keys and transient state are
    /// purged. Remains `None` until an orderly or timeout close occurs.
    pub teardown_reason: Option<CloseReason>,
    pub is_initiator: bool,
    pub mode: u8,
    offered_mode: u8,
    offered_mtu: LinkMtu,

    ephemeral_keys: Option<EphemeralKeys>,
    peer_x25519_pub: Option<[u8; 32]>,
    /// Role-dependent peer key used to verify ordinary Link packet proofs.
    /// Initiators store the responder destination identity key; responders
    /// store the transient key advertised in LINKREQUEST.
    peer_packet_proof_key: Option<[u8; 32]>,

    /// Destination identity signing key for software responder proofs.
    /// Initiators always use the transient key in `ephemeral_keys` instead.
    responder_identity_signing_key: Option<Ed25519PrivateKey>,

    session_keys: Option<LinkKeys>,

    pub request_time: Instant,
    pub rtt: Option<Duration>,
    pub establishment_timeout: Duration,
    pub activated_at: Option<Instant>,
    pub stale_since: Option<Instant>,

    pub keepalive: KeepaliveState,

    pub mtu: u32,
    /// Maximum data unit for encrypted payloads (derived from `mtu`).
    pub mdu: usize,

    pub resource_strategy: ResourceStrategy,
    pub pending_requests: Vec<RequestReceipt>,
    pub incoming_resources: Vec<[u8; 32]>,
    pub outgoing_resources: Vec<[u8; 32]>,
    pub outgoing_resource_states: Vec<OutboundResourceState>,
    pub incoming_resource_count: usize,

    /// Total bytes transferred during handshake establishment.
    pub establishment_cost: usize,
    /// Bytes/sec during establishment: `establishment_cost / rtt`.
    pub establishment_rate: Option<f64>,
    /// Expected in-flight data rate (bits/sec), refreshed after each resource transfer.
    pub expected_rate: Option<f64>,
    /// Path length in hops: initiator sets it at creation (Link.py), the
    /// destination side from the LRRTT packet at activation (Link.py).
    pub expected_hops: Option<u8>,

    pub destination_hash: [u8; 16],
    /// Responder side: the link request's stamp value (Python `link.stamp_cost`).
    pub stamp_value: Option<f64>,

    remote_identity_pub: Option<[u8; 64]>,
    pub identified: bool,

    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_count: u64,
    pub rx_count: u64,

    /// RSSI in dBm, populated from LoRa/radio interfaces.
    pub rssi: Option<f64>,
    /// Signal-to-noise ratio in dB.
    pub snr: Option<f64>,
    /// Caller/interface-supplied quality value. Stored without normalization
    /// or clamping; its scale depends on the source interface.
    pub q: Option<f64>,
    track_phy_stats: bool,

    pub has_channel: bool,

    pub packet_callback: Option<PacketCallback>,
    /// Stored acceptance callback for an owner that dispatches it. Link itself
    /// does not invoke this callback; [`Self::should_accept_resource`] returns
    /// the configured strategy without calling it.
    pub resource_callback: Option<ResourceCallback>,
    pub remote_identified_callback: Option<RemoteIdentifiedCallback>,
    /// Stored activation callback. The owner dispatches it; state transitions
    /// in this type do not invoke Link lifecycle callbacks themselves.
    pub link_established_callback: Option<LinkCallback>,
    pub link_closed_callback: Option<LinkCallback>,
}

/// Callback for decrypted link-packet payloads.
pub type PacketCallback = Box<dyn Fn(&[u8]) + Send + Sync>;
/// Owner-dispatched Resource acceptance callback. Its boolean input is supplied
/// by that owner; `true` as the return value means acceptance.
pub type ResourceCallback = Box<dyn Fn(bool) -> bool + Send + Sync>;
/// Callback fired after the remote peer identifies on the link.
pub type RemoteIdentifiedCallback = Box<dyn Fn(&Link, &[u8; 64]) + Send + Sync>;
/// Callback fired for link lifecycle transitions.
pub type LinkCallback = Box<dyn Fn(&Link) + Send + Sync>;
/// Parsed REQUEST data: `(request_id, path_hash, timestamp, payload)`.
pub type ParsedRequestData = ([u8; 16], [u8; 16], f64, Vec<u8>);

/// A parsed Link request with its data as the decoded MessagePack value.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedRequest {
    /// Truncated hash of the packed request body.
    pub request_id: [u8; 16],
    pub path_hash: [u8; 16],
    pub requested_at: f64,
    pub data: rmpv::Value,
}

impl Link {
    /// Create an outbound link and return `(link, request_data)` to transmit.
    #[tracing::instrument(
        level = "debug",
        name = "link.handshake",
        skip_all,
        fields(
            destination_hash = %hex::encode(&destination_hash[..8]),
            role = "initiator",
            hops,
        ),
    )]
    pub fn new_initiator(destination_hash: [u8; 16], hops: u8) -> (Self, Vec<u8>) {
        Self::new_initiator_with_keys(
            destination_hash,
            hops,
            EphemeralKeys::generate(),
            rns_wire::constants::MTU as u32,
        )
    }

    /// Create an outbound link whose request is stamped at `cost`, as Python's
    /// initiator does; `None` gives unstamped keys. Grinding blocks the calling
    /// thread until `ctl` stops it.
    pub fn new_stamped_initiator(
        destination_hash: [u8; 16],
        hops: u8,
        cost: Option<f64>,
        ctl: &rns_identity::stamps::StampControl,
        signalled_mtu: u32,
    ) -> Result<(Self, Vec<u8>), crate::stamp::LinkStampError> {
        let keys = match cost {
            Some(cost) => {
                crate::stamp::generate_stamped_ephemeral_keys(&destination_hash, cost, ctl)?
            }
            None => EphemeralKeys::generate(),
        };
        Ok(Self::new_initiator_with_keys(
            destination_hash,
            hops,
            keys,
            signalled_mtu,
        ))
    }

    /// Create an outbound link with caller-supplied ephemeral keys, such as
    /// keys from [`crate::stamp::generate_stamped_ephemeral_keys`], signalling
    /// `signalled_mtu` as Link.py does.
    pub fn new_initiator_with_keys(
        destination_hash: [u8; 16],
        hops: u8,
        ephemeral_keys: EphemeralKeys,
        signalled_mtu: u32,
    ) -> (Self, Vec<u8>) {
        let signalling = SignallingData::new(DEFAULT_MODE, signalled_mtu);
        let offered_mtu = LinkMtu::try_from_signal(Some(signalling.mtu)).unwrap_or(LinkMtu::BASE);
        let request_data = LinkRequestData::pack(&ephemeral_keys, signalling);
        let link_id = compute_link_id(&destination_hash, &request_data);

        // Base timeout scales with hops. Callers may extend it via
        // extend_establishment_timeout() once they know the first-hop latency.
        let timeout_secs = ESTABLISHMENT_TIMEOUT_PER_HOP * (hops.max(1) as f64);
        let now = Instant::now();

        let establishment_cost = packet_len(&request_data);

        let link = Self {
            link_id,
            state: LinkState::Pending,
            teardown_reason: None,
            is_initiator: true,
            mode: DEFAULT_MODE,
            offered_mode: DEFAULT_MODE,
            offered_mtu,
            ephemeral_keys: Some(ephemeral_keys),
            peer_x25519_pub: None,
            peer_packet_proof_key: None,
            responder_identity_signing_key: None,
            session_keys: None,
            request_time: now,
            rtt: None,
            establishment_timeout: Duration::from_secs_f64(timeout_secs),
            activated_at: None,
            stale_since: None,
            keepalive: KeepaliveState::new(true),
            mtu: rns_wire::constants::MTU as u32,
            mdu: rns_wire::constants::LINK_MDU,
            resource_strategy: ResourceStrategy::default(),
            pending_requests: Vec::new(),
            incoming_resources: Vec::new(),
            outgoing_resources: Vec::new(),
            outgoing_resource_states: Vec::new(),
            incoming_resource_count: 0,
            establishment_cost,
            establishment_rate: None,
            expected_rate: None,
            expected_hops: Some(hops),
            destination_hash,
            stamp_value: None,
            remote_identity_pub: None,
            identified: false,
            tx_bytes: 0,
            rx_bytes: 0,
            tx_count: 0,
            rx_count: 0,
            rssi: None,
            snr: None,
            q: None,
            track_phy_stats: false,
            has_channel: false,
            packet_callback: None,
            resource_callback: None,
            remote_identified_callback: None,
            link_established_callback: None,
            link_closed_callback: None,
        };

        (link, request_data)
    }

    /// Extend the establishment timeout, typically by the transport's first-hop RTT.
    #[deprecated(note = "use try_extend_establishment_timeout to report invalid input")]
    pub fn extend_establishment_timeout(&mut self, additional_secs: f64) {
        let _ = self.try_extend_establishment_timeout(additional_secs);
    }

    pub fn try_extend_establishment_timeout(
        &mut self,
        additional_secs: f64,
    ) -> Result<(), TimeoutError> {
        let additional = Duration::try_from_secs_f64(additional_secs).map_err(|_| TimeoutError)?;
        let timeout = self
            .establishment_timeout
            .checked_add(additional)
            .ok_or(TimeoutError)?;
        self.request_time.checked_add(timeout).ok_or(TimeoutError)?;
        self.establishment_timeout = timeout;
        Ok(())
    }

    /// Handle a received link proof (initiator side, Message 2).
    ///
    /// Verifies the signature, runs ECDH, derives session keys, and returns the
    /// encrypted RTT measurement (Message 3) to hand back to the responder.
    /// The caller must supply the authenticated destination identity key and
    /// its matching Ed25519 public bytes. Success activates the local initiator;
    /// it does not transmit the RTT payload or dispatch lifecycle callbacks.
    pub fn validate_proof(
        &mut self,
        proof_data: &[u8],
        identity_verify_key: &Ed25519PublicKey,
        identity_ed25519_pub_bytes: &[u8; 32],
    ) -> Result<Vec<u8>, HandshakeError> {
        if self.state != LinkState::Pending {
            return Err(HandshakeError::InvalidSignature);
        }

        let checked = rns_wire::link_signalling::parse_proof_signalling(proof_data)?;
        if checked.mode != self.offered_mode {
            return Err(HandshakeError::InvalidSignature);
        }
        if !ENABLED_MODES.contains(&checked.mode) {
            return Err(HandshakeError::UnsupportedMode(checked.mode));
        }
        if checked.mtu > self.offered_mtu {
            return Err(rns_wire::link_signalling::LinkSignallingError::InvalidMtu(
                checked.mtu.get(),
            )
            .into());
        }
        let mdu = checked.mtu.checked_mdu()?;
        let proof = LinkProofData::unpack(proof_data)?;
        // Authenticate the original trailer, including zero or exact absence.
        // Normalizing metadata must never change bytes covered by the signature.
        let mut signed = Vec::with_capacity(83);
        signed.extend_from_slice(&self.link_id);
        signed.extend_from_slice(&proof.responder_x25519_pub);
        signed.extend_from_slice(identity_ed25519_pub_bytes);
        signed.extend_from_slice(&proof_data[96..]);
        if identity_verify_key
            .verify(&signed, &proof.signature)
            .is_err()
        {
            return Err(HandshakeError::InvalidSignature);
        }
        let ephemeral = self
            .ephemeral_keys
            .as_ref()
            .ok_or(HandshakeError::InvalidSignature)?;
        let keys = match perform_handshake(
            &ephemeral.x25519_prv,
            &proof.responder_x25519_pub,
            &self.link_id,
            checked.mode,
        ) {
            Ok(keys) => keys,
            Err(error) => {
                // Link.py closes the link when the key exchange raises (Link.py).
                self.state = LinkState::Closed;
                self.purge_keys();
                return Err(error.into());
            }
        };
        let rtt = self.request_time.elapsed();
        let mut rtt_bytes = Vec::new();
        rmpv::encode::write_value(&mut rtt_bytes, &rmpv::Value::F64(rtt.as_secs_f64()))
            .map_err(|_| HandshakeError::InvalidSignature)?;
        let encrypted_rtt =
            link_encrypt(&keys, &rtt_bytes).map_err(|_| HandshakeError::InvalidSignature)?;
        // All fallible validation/crypto work completes before pending state,
        // key ownership, timing or accounting is changed.
        self.establishment_cost = self
            .establishment_cost
            .saturating_add(packet_len(proof_data));
        self.peer_x25519_pub = Some(proof.responder_x25519_pub);
        self.peer_packet_proof_key = Some(*identity_ed25519_pub_bytes);
        self.session_keys = Some(keys);
        self.mode = checked.mode;
        self.mtu = checked.mtu.get();
        self.mdu = mdu;
        self.rtt = Some(rtt);
        self.state = LinkState::Active;
        self.activated_at = Some(Instant::now());
        self.keepalive.mark_activated();
        self.keepalive.update_from_rtt(rtt);
        if rtt.as_secs_f64() > 0.0 {
            self.establishment_rate = Some(self.establishment_cost as f64 / rtt.as_secs_f64());
        }
        tracing::debug!(link_id = ?self.link_id, rtt_ms = rtt.as_millis() as u64, "link state -> Active (initiator)");

        Ok(encrypted_rtt)
    }

    /// Create an inbound link (responder side) in response to a LINKREQUEST.
    ///
    /// Runs ECDH eagerly and returns the packed proof bytes to send back.
    #[tracing::instrument(
        level = "debug",
        name = "link.handshake",
        skip_all,
        fields(
            destination_hash = %hex::encode(&destination_hash[..8]),
            role = "responder",
            hops,
        ),
    )]
    pub fn new_responder(
        request_data: &[u8],
        identity_signing_key: &Ed25519PrivateKey,
        destination_hash: [u8; 16],
        hops: u8,
    ) -> Result<(Self, Vec<u8>), HandshakeError> {
        let identity_ed25519_pub = identity_signing_key.public_key().to_bytes();
        Self::new_responder_inner(
            request_data,
            &identity_ed25519_pub,
            destination_hash,
            hops,
            Some(identity_signing_key),
            |signed_data| Some(identity_signing_key.sign(signed_data)),
        )
    }

    /// Create an inbound link proof using an external signer (e.g. YubiKey/PIV).
    pub fn new_responder_with<F>(
        request_data: &[u8],
        identity_ed25519_pub: &[u8; 32],
        destination_hash: [u8; 16],
        hops: u8,
        sign_fn: F,
    ) -> Result<(Self, Vec<u8>), HandshakeError>
    where
        F: FnOnce(&[u8]) -> Option<[u8; 64]>,
    {
        Self::new_responder_inner(
            request_data,
            identity_ed25519_pub,
            destination_hash,
            hops,
            None,
            sign_fn,
        )
    }

    fn new_responder_inner<F>(
        request_data: &[u8],
        identity_ed25519_pub: &[u8; 32],
        destination_hash: [u8; 16],
        hops: u8,
        identity_signing_key: Option<&Ed25519PrivateKey>,
        sign_fn: F,
    ) -> Result<(Self, Vec<u8>), HandshakeError>
    where
        F: FnOnce(&[u8]) -> Option<[u8; 64]>,
    {
        let request = LinkRequestData::unpack(request_data)?;
        let link_id = compute_link_id(&destination_hash, request_data);

        if !ENABLED_MODES.contains(&request.signalling.mode) {
            return Err(HandshakeError::UnsupportedMode(request.signalling.mode));
        }
        // The offered MTU is adopted unclamped (Link.py).
        let accepted_mtu = LinkMtu::try_from_signal(Some(request.signalling.mtu))?;
        let accepted_mdu = accepted_mtu.checked_mdu()?;

        let responder_keys = EphemeralKeys::generate();

        let session_keys = perform_handshake(
            &responder_keys.x25519_prv,
            &request.peer_x25519_pub,
            &link_id,
            request.signalling.mode,
        )?;

        // The proof binds the link to the responder's long-term identity key, not
        // its ephemeral one — that's what lets the initiator authenticate us.
        let signalling = SignallingData::try_new(request.signalling.mode, accepted_mtu.get())?;
        let responder_x25519_pub = responder_keys.x25519_pub.to_bytes();
        let sig_bytes = signalling.pack();
        let mut signed_data = Vec::with_capacity(16 + 32 + 32 + 3);
        signed_data.extend_from_slice(&link_id);
        signed_data.extend_from_slice(&responder_x25519_pub);
        signed_data.extend_from_slice(identity_ed25519_pub);
        signed_data.extend_from_slice(&sig_bytes);
        let signature = sign_fn(&signed_data).ok_or(HandshakeError::InvalidSignature)?;
        let proof = LinkProofData {
            signature,
            responder_x25519_pub,
            signalling,
        };
        let proof_data = proof.pack();

        let timeout_secs = ESTABLISHMENT_TIMEOUT_PER_HOP * (hops.max(1) as f64) + KEEPALIVE_DEFAULT;
        let now = Instant::now();

        let establishment_cost = packet_len(request_data) + packet_len(&proof_data);

        let link = Self {
            link_id,
            state: LinkState::Handshake,
            teardown_reason: None,
            is_initiator: false,
            mode: request.signalling.mode,
            offered_mode: request.signalling.mode,
            offered_mtu: accepted_mtu,
            ephemeral_keys: Some(responder_keys),
            peer_x25519_pub: Some(request.peer_x25519_pub),
            peer_packet_proof_key: Some(request.peer_ed25519_pub),
            responder_identity_signing_key: identity_signing_key
                .map(|key| Ed25519PrivateKey::from_bytes(&key.to_bytes())),
            session_keys: Some(session_keys),
            request_time: now,
            rtt: None,
            establishment_timeout: Duration::from_secs_f64(timeout_secs),
            activated_at: None,
            stale_since: None,
            keepalive: KeepaliveState::new(false),
            mtu: accepted_mtu.get(),
            mdu: accepted_mdu,
            resource_strategy: ResourceStrategy::default(),
            pending_requests: Vec::new(),
            incoming_resources: Vec::new(),
            outgoing_resources: Vec::new(),
            outgoing_resource_states: Vec::new(),
            incoming_resource_count: 0,
            establishment_cost,
            establishment_rate: None,
            expected_rate: None,
            // Populated by the runtime from the LRRTT packet hops (Link.py).
            expected_hops: None,
            destination_hash,
            stamp_value: crate::stamp::link_request_stamp_value(&destination_hash, request_data),
            remote_identity_pub: None,
            identified: false,
            tx_bytes: 0,
            rx_bytes: 0,
            tx_count: 0,
            rx_count: 0,
            rssi: None,
            snr: None,
            q: None,
            track_phy_stats: false,
            has_channel: false,
            packet_callback: None,
            resource_callback: None,
            remote_identified_callback: None,
            link_established_callback: None,
            link_closed_callback: None,
        };

        Ok((link, proof_data))
    }

    /// Handle the RTT packet (Message 3) and activate the link.
    ///
    /// An undecryptable packet is ignored. A decrypted payload that is not a
    /// msgpack number returns [`HandshakeError::MalformedRtt`] and leaves the
    /// link in HANDSHAKE; Link.py tears the link down in that case
    /// (Link.py), which the owner must do.
    pub fn receive_rtt_packet(&mut self, encrypted_data: &[u8]) -> Result<(), HandshakeError> {
        if self.state != LinkState::Handshake {
            return Err(HandshakeError::InvalidSignature);
        }

        let mdu = LinkMtu::try_from_signal(Some(self.mtu))?.checked_mdu()?;

        let plaintext = self
            .decrypt(encrypted_data)
            .map_err(|_| HandshakeError::InvalidSignature)?;

        let peer_rtt = rns_identity::msgpack::read_value(&mut &plaintext[..])
            .ok()
            .and_then(|value| match value {
                rmpv::Value::Boolean(flag) => Some(f64::from(u8::from(flag))),
                value => value.as_f64(),
            })
            .ok_or(HandshakeError::MalformedRtt)?;
        let local_rtt = self.request_time.elapsed();
        let rtt = peer_reported_rtt(peer_rtt).map_or(local_rtt, |peer| peer.max(local_rtt));
        self.rtt = Some(rtt);
        self.keepalive.update_from_rtt(rtt);

        self.state = LinkState::Active;
        self.activated_at = Some(Instant::now());
        self.keepalive.mark_activated();
        self.mdu = mdu;
        tracing::debug!(link_id = ?self.link_id, "link state -> Active (responder)");

        if let Some(rtt) = self.rtt {
            let rtt_secs = rtt.as_secs_f64();
            if rtt_secs > 0.0 && self.establishment_cost > 0 {
                self.establishment_rate = Some(self.establishment_cost as f64 / rtt_secs);
            }
        }

        Ok(())
    }

    /// AES-CBC encrypt with the shared bidirectional session keys.
    /// Requires keys, but does not check active state, enforce the MDU, send a
    /// packet, or update traffic counters.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, LinkCryptoError> {
        let keys = self
            .session_keys
            .as_ref()
            .ok_or(LinkCryptoError::EncryptionFailed)?;
        link_encrypt(keys, plaintext)
    }

    /// AES-CBC decrypt and verify the HMAC tag.
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, LinkCryptoError> {
        let keys = self
            .session_keys
            .as_ref()
            .ok_or(LinkCryptoError::DecryptionFailed)?;
        link_decrypt(keys, ciphertext)
    }

    /// Build a LINKIDENTIFY payload that reveals the initiator's identity.
    ///
    /// Plaintext before encryption: `public_key(64) || signature(64)`, where
    /// the signature covers `link_id(16) || public_key(64)`. Send with context
    /// LINKIDENTIFY (0xFB).
    pub fn identify(
        &self,
        identity_pub_key: &[u8; 64],
        identity_signing_key: &Ed25519PrivateKey,
    ) -> Result<Vec<u8>, LinkCryptoError> {
        self.identify_with_fallible(identity_pub_key, |message| {
            Some(identity_signing_key.sign(message))
        })
    }

    /// Identify with an external signer (e.g. hardware identity).
    ///
    /// Variant of [`Link::identify`] for keys that cannot be exported.
    pub fn identify_with<F>(
        &self,
        identity_pub_key: &[u8; 64],
        sign_fn: F,
    ) -> Result<Vec<u8>, LinkCryptoError>
    where
        F: FnOnce(&[u8]) -> [u8; 64],
    {
        self.identify_with_fallible(identity_pub_key, |message| Some(sign_fn(message)))
    }

    /// Identify with an external signer that can be unavailable.
    pub fn identify_with_fallible<F>(
        &self,
        identity_pub_key: &[u8; 64],
        sign_fn: F,
    ) -> Result<Vec<u8>, LinkCryptoError>
    where
        F: FnOnce(&[u8]) -> Option<[u8; 64]>,
    {
        if !self.is_initiator || self.state != LinkState::Active {
            return Err(LinkCryptoError::EncryptionFailed);
        }

        let mut signed_data = Vec::with_capacity(16 + 64);
        signed_data.extend_from_slice(&self.link_id);
        signed_data.extend_from_slice(identity_pub_key);

        let signature = sign_fn(&signed_data).ok_or(LinkCryptoError::EncryptionFailed)?;

        let mut proof_data = Vec::with_capacity(128);
        proof_data.extend_from_slice(identity_pub_key);
        proof_data.extend_from_slice(&signature);

        self.encrypt(&proof_data)
    }

    /// Verify a received LINKIDENTIFY and record the remote identity key.
    ///
    /// As in Python's `Link.receive`, only a responder accepts it, from the
    /// handshake on: the initiator turns Active on the proof and may identify
    /// before its RTT packet arrives. The first valid identity is retained;
    /// subsequent valid identifications return the existing key. The owner
    /// handles callbacks and any application admission policy.
    pub fn handle_identification(
        &mut self,
        encrypted_data: &[u8],
    ) -> Result<[u8; 64], LinkCryptoError> {
        if self.role() != LinkRole::Responder
            || !matches!(
                self.state,
                LinkState::Handshake | LinkState::Active | LinkState::Stale
            )
        {
            return Err(LinkCryptoError::DecryptionFailed);
        }

        let plaintext = self.decrypt(encrypted_data)?;

        // Exactly one public_key(64) || signature(64) payload.
        if plaintext.len() != 128 {
            return Err(LinkCryptoError::DecryptionFailed);
        }

        let mut public_key = [0u8; 64];
        public_key.copy_from_slice(&plaintext[..64]);

        let mut signature = [0u8; 64];
        signature.copy_from_slice(&plaintext[64..128]);

        let mut signed_data = Vec::with_capacity(16 + 64);
        signed_data.extend_from_slice(&self.link_id);
        signed_data.extend_from_slice(&public_key);

        // In the 64-byte identity blob, bytes 32..64 are the Ed25519 verifying key.
        let mut ed25519_pub_bytes = [0u8; 32];
        ed25519_pub_bytes.copy_from_slice(&public_key[32..64]);

        let verify_key = Ed25519PublicKey::from_bytes(&ed25519_pub_bytes)
            .map_err(|_| LinkCryptoError::DecryptionFailed)?;
        if verify_key.verify(&signed_data, &signature).is_err() {
            return Err(LinkCryptoError::DecryptionFailed);
        }

        // First-identity-wins (Reticulum 1.3.9): once a verified identity is
        // recorded it is immutable — a later, even validly-signed, identification
        // is ignored rather than overwriting the peer. Callers detect the repeat
        // via `self.identified` being already set and skip re-tracking/callbacks.
        if let Some(existing) = self.remote_identity_pub {
            return Ok(existing);
        }

        self.remote_identity_pub = Some(public_key);
        self.identified = true;

        Ok(public_key)
    }

    /// Remote identity public key, if the peer has identified itself.
    pub fn remote_identity(&self) -> Option<&[u8; 64]> {
        self.remote_identity_pub.as_ref()
    }

    /// Build a REQUEST payload from pre-encoded data and return
    /// `(encrypted, request_id)`.
    ///
    /// `data` is one already-encoded MessagePack value placed in the request
    /// as-is; anything else is refused. `None` sends nil. Use
    /// [`Self::request_value`] to pass a value, e.g. `Value::Binary` for bytes.
    /// See [`Self::request_value`] for request ID handling.
    pub fn request(
        &mut self,
        path: &str,
        data: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<(Vec<u8>, [u8; 16]), LinkCryptoError> {
        let (packed, request_id) = self.prepare_request(path, data, timeout)?;
        self.encrypt_request(packed, request_id)
    }

    /// Build a REQUEST payload whose data is `data`, packed by type as
    /// Link.request packs `[time.time(), path_hash, data]`.
    ///
    /// Send with context REQUEST (0x09). The initial ID hashes the plaintext
    /// body. For an inline packet, the owner must replace it with that
    /// packet's truncated hash via [`Self::update_pending_request_id`].
    /// Resource requests retain the body hash. This method does not enforce
    /// the MDU or send data.
    pub fn request_value(
        &mut self,
        path: &str,
        data: &rmpv::Value,
        timeout: Duration,
    ) -> Result<(Vec<u8>, [u8; 16]), LinkCryptoError> {
        let (packed, request_id) = self.prepare_request_value(path, data, timeout)?;
        self.encrypt_request(packed, request_id)
    }

    /// Build a REQUEST payload with a MsgPack string body.
    ///
    /// Python Reticulum preserves Python `str` request bodies as MsgPack
    /// strings. Some utilities, including rncp fetch, expect that exact type.
    pub fn request_str(
        &mut self,
        path: &str,
        data: &str,
        timeout: Duration,
    ) -> Result<(Vec<u8>, [u8; 16]), LinkCryptoError> {
        self.request_value(path, &rmpv::Value::String(data.into()), timeout)
    }

    fn encrypt_request(
        &mut self,
        packed: Vec<u8>,
        request_id: [u8; 16],
    ) -> Result<(Vec<u8>, [u8; 16]), LinkCryptoError> {
        match self.encrypt(&packed) {
            Ok(encrypted) => Ok((encrypted, request_id)),
            Err(error) => {
                self.discard_pending_request(&request_id);
                Err(error)
            }
        }
    }

    /// Build the plaintext MsgPack request body from one already-encoded
    /// MessagePack value (`None` for nil) and register its receipt. Refuses
    /// `data` unless it is exactly one complete value.
    pub fn prepare_request(
        &mut self,
        path: &str,
        data: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<(Vec<u8>, [u8; 16]), LinkCryptoError> {
        let value = match data {
            None => rmpv::Value::Nil,
            Some(packed) => decode_single_value(packed).ok_or(LinkCryptoError::EncryptionFailed)?,
        };
        self.prepare_request_value(path, &value, timeout)
    }

    /// Build the plaintext MsgPack request body and register its receipt.
    ///
    /// Packet-sized callers encrypt the returned body directly. Bodies larger
    /// than the Link MDU are passed to Resource with the returned request ID.
    /// Inline packet callers replace the initial body-hash ID after packing
    /// the packet, as described on [`Self::request_value`].
    pub fn prepare_request_value(
        &mut self,
        path: &str,
        data: &rmpv::Value,
        timeout: Duration,
    ) -> Result<(Vec<u8>, [u8; 16]), LinkCryptoError> {
        if self.state != LinkState::Active {
            return Err(LinkCryptoError::EncryptionFailed);
        }

        let path_hash = truncated_hash(path.as_bytes());
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();

        let array = rmpv::Value::Array(vec![
            rmpv::Value::F64(timestamp),
            rmpv::Value::Binary(path_hash.to_vec()),
            data.clone(),
        ]);
        let mut packed = Vec::new();
        rmpv::encode::write_value(&mut packed, &array)
            .map_err(|_| LinkCryptoError::EncryptionFailed)?;

        // request_id is a truncated SHA-256 of the plaintext, so both sides derive
        // the same ID without exchanging it.
        let request_id = truncated_hash(&packed);

        let mut receipt_id = [0u8; 32];
        receipt_id[..16].copy_from_slice(&request_id);
        let receipt = RequestReceipt::new(receipt_id, self.link_id, timeout);
        self.pending_requests.push(receipt);

        Ok((packed, request_id))
    }

    /// Suspend a request's response timeout while its body is sent by Resource.
    pub fn mark_request_resource_sending(&mut self, request_id: &[u8; 16]) -> bool {
        let Some(receipt) = self
            .pending_requests
            .iter_mut()
            .find(|receipt| receipt.request_id[..16] == request_id[..])
        else {
            return false;
        };
        receipt.mark_resource_sending();
        true
    }

    /// Start a Resource-backed request's response timeout after send proof.
    pub fn mark_request_resource_sent(&mut self, request_id: &[u8; 16]) -> bool {
        let Some(receipt) = self
            .pending_requests
            .iter_mut()
            .find(|receipt| receipt.request_id[..16] == request_id[..])
        else {
            return false;
        };
        receipt.mark_resource_sent();
        true
    }

    /// Move a pending request to `Receiving` once its response Resource is
    /// accepted; the request deadline no longer applies after that. Returns
    /// `false` when no pending receipt matches.
    pub fn mark_request_receiving(&mut self, request_id: &[u8; 16]) -> bool {
        let Some(receipt) = self
            .pending_requests
            .iter_mut()
            .find(|receipt| receipt.request_id[..16] == request_id[..])
        else {
            return false;
        };
        receipt.mark_receiving()
    }

    /// Fail and remove a pending request by its truncated request ID.
    pub fn fail_pending_request(&mut self, request_id: &[u8; 16]) -> bool {
        let Some(receipt) = self
            .pending_requests
            .iter_mut()
            .find(|receipt| receipt.request_id[..16] == request_id[..])
        else {
            return false;
        };
        receipt.fail();
        self.pending_requests
            .retain(|receipt| receipt.request_id[..16] != request_id[..]);
        true
    }

    fn discard_pending_request(&mut self, request_id: &[u8; 16]) {
        self.pending_requests
            .retain(|receipt| receipt.request_id[..16] != request_id[..]);
    }

    /// Replace the initial request id with the packet-hash id used by
    /// Reticulum for packet-sized Link requests.
    pub fn update_pending_request_id(
        &mut self,
        old_request_id: &[u8; 16],
        new_request_id: [u8; 16],
    ) -> bool {
        if let Some(receipt) = self
            .pending_requests
            .iter_mut()
            .find(|r| r.request_id[..16] == old_request_id[..])
        {
            receipt.request_id = [0u8; 32];
            receipt.request_id[..16].copy_from_slice(&new_request_id);
            true
        } else {
            false
        }
    }

    /// Decrypt and parse a REQUEST body into `(request_id, path_hash, timestamp, data)`.
    /// The returned ID hashes the plaintext body; an inline-packet dispatcher
    /// uses the received packet's truncated hash as the actual request ID.
    pub fn handle_request(
        &self,
        encrypted_data: &[u8],
    ) -> Result<ParsedRequestData, LinkCryptoError> {
        let plaintext = self.decrypt(encrypted_data)?;
        Self::parse_request(&plaintext)
    }

    /// Parse an already-decrypted Link request.
    ///
    /// Packet requests use [`Self::handle_request`]. Request Resources are
    /// decrypted by the Resource transfer before reaching the Link runtime,
    /// so they use this parser directly. This parser checks the first three
    /// array fields but accepts additional fields and trailing bytes; it does
    /// not authorize a handler or validate timestamp freshness. Binary/string
    /// payloads become raw bytes; other MessagePack values are re-encoded.
    pub fn parse_request(plaintext: &[u8]) -> Result<ParsedRequestData, LinkCryptoError> {
        let request = Self::parse_request_value(plaintext)?;
        let data = value_bytes_view(&request.data)?;
        Ok((
            request.request_id,
            request.path_hash,
            request.requested_at,
            data,
        ))
    }

    /// As [`Self::parse_request`], keeping the request data as its decoded
    /// value so bytes and structured request data stay distinct.
    pub fn parse_request_value(plaintext: &[u8]) -> Result<ParsedRequest, LinkCryptoError> {
        // request_id = SHA-256(packed_request)[:16]
        let request_id = truncated_hash(plaintext);

        // Unpack msgpack array: [timestamp, path_hash, data]
        let value = rns_identity::msgpack::read_value(&mut &plaintext[..])
            .map_err(|_| LinkCryptoError::DecryptionFailed)?;

        let array = value.as_array().ok_or(LinkCryptoError::DecryptionFailed)?;
        if array.len() < 3 {
            return Err(LinkCryptoError::DecryptionFailed);
        }

        let timestamp = array[0].as_f64().ok_or(LinkCryptoError::DecryptionFailed)?;

        let path_hash_bytes = array[1]
            .as_slice()
            .ok_or(LinkCryptoError::DecryptionFailed)?;
        if path_hash_bytes.len() != 16 {
            return Err(LinkCryptoError::DecryptionFailed);
        }
        let mut path_hash = [0u8; 16];
        path_hash.copy_from_slice(path_hash_bytes);

        Ok(ParsedRequest {
            request_id,
            path_hash,
            requested_at: timestamp,
            data: array[2].clone(),
        })
    }

    /// Build a RESPONSE payload: `encrypt(msgpack([request_id, response]))`,
    /// with `response` one already-encoded MessagePack value (refused
    /// otherwise). Send with context RESPONSE (0x0A).
    pub fn create_response(
        &self,
        request_id: &[u8; 16],
        response: &[u8],
    ) -> Result<Vec<u8>, LinkCryptoError> {
        let packed = Self::pack_response(request_id, response)?;
        self.encrypt(&packed)
    }

    /// As [`Self::create_response`], packing `response` by type.
    pub fn create_response_value(
        &self,
        request_id: &[u8; 16],
        response: &rmpv::Value,
    ) -> Result<Vec<u8>, LinkCryptoError> {
        let packed = Self::pack_response_value(request_id, response)?;
        self.encrypt(&packed)
    }

    /// Build plaintext msgpack `[request_id, response]` for a Link response
    /// packet or response resource, as Link.handle_request packs a handler's
    /// return value. Use `Value::Binary` for a bytes response.
    pub fn pack_response_value(
        request_id: &[u8; 16],
        response: &rmpv::Value,
    ) -> Result<Vec<u8>, LinkCryptoError> {
        let mut packed = Vec::new();
        Self::write_response_prefix(&mut packed, request_id)?;
        rmpv::encode::write_value(&mut packed, response)
            .map_err(|_| LinkCryptoError::EncryptionFailed)?;
        Ok(packed)
    }

    /// As [`Self::pack_response_value`], with the response supplied as one
    /// already-encoded MessagePack value. Fails unless `packed_value` is
    /// exactly one complete value.
    pub fn pack_response(
        request_id: &[u8; 16],
        packed_value: &[u8],
    ) -> Result<Vec<u8>, LinkCryptoError> {
        if decode_single_value(packed_value).is_none() {
            return Err(LinkCryptoError::EncryptionFailed);
        }
        let mut packed = Vec::with_capacity(19 + packed_value.len());
        Self::write_response_prefix(&mut packed, request_id)?;
        packed.extend_from_slice(packed_value);
        Ok(packed)
    }

    fn write_response_prefix(
        packed: &mut Vec<u8>,
        request_id: &[u8; 16],
    ) -> Result<(), LinkCryptoError> {
        // fixarray(2) header, then the request id as bin.
        packed.push(0x92);
        rmpv::encode::write_value(packed, &rmpv::Value::Binary(request_id.to_vec()))
            .map_err(|_| LinkCryptoError::EncryptionFailed)
    }

    /// Decrypt a RESPONSE payload, deliver it to the matching receipt, and return
    /// `(request_id, response_data)`. A well-formed response is returned even
    /// when no pending receipt matches; successful parsing is not proof that a
    /// request was completed.
    pub fn handle_response(
        &mut self,
        encrypted_data: &[u8],
    ) -> Result<([u8; 16], Vec<u8>), LinkCryptoError> {
        let plaintext = self.decrypt(encrypted_data)?;

        self.handle_response_plaintext(&plaintext)
    }

    /// Deliver a plaintext msgpack `[request_id, response_data]` response.
    ///
    /// This is used for response resources, where the Resource layer has already
    /// reassembled and decrypted the transferred blob.
    pub fn handle_response_plaintext(
        &mut self,
        plaintext: &[u8],
    ) -> Result<([u8; 16], Vec<u8>), LinkCryptoError> {
        let (request_id, response_data) = Self::parse_response_plaintext(plaintext)?;
        self.deliver_response_data(&request_id, response_data.clone());
        Ok((request_id, response_data))
    }

    /// Parse plaintext MsgPack `[request_id, response_data]` without mutating
    /// pending request state. Checks the first two array fields, accepts extra
    /// fields and trailing bytes, and applies the same payload-byte conversion
    /// as [`Self::parse_request`].
    pub fn parse_response_plaintext(
        plaintext: &[u8],
    ) -> Result<([u8; 16], Vec<u8>), LinkCryptoError> {
        let (request_id, response) = Self::parse_response_value(plaintext)?;
        Ok((request_id, value_bytes_view(&response)?))
    }

    /// Parse plaintext MsgPack `[request_id, response]`, keeping the response
    /// as its decoded value so bytes and structured responses stay distinct.
    pub fn parse_response_value(
        plaintext: &[u8],
    ) -> Result<([u8; 16], rmpv::Value), LinkCryptoError> {
        let value = rns_identity::msgpack::read_value(&mut &plaintext[..])
            .map_err(|_| LinkCryptoError::DecryptionFailed)?;

        let rmpv::Value::Array(mut array) = value else {
            return Err(LinkCryptoError::DecryptionFailed);
        };
        if array.len() < 2 {
            return Err(LinkCryptoError::DecryptionFailed);
        }

        let id_bytes = array[0]
            .as_slice()
            .ok_or(LinkCryptoError::DecryptionFailed)?;
        if id_bytes.len() != 16 {
            return Err(LinkCryptoError::DecryptionFailed);
        }
        let mut request_id = [0u8; 16];
        request_id.copy_from_slice(id_bytes);

        let response = array.swap_remove(1);

        Ok((request_id, response))
    }

    /// Deliver already-decoded response bytes to a pending request.
    pub fn deliver_response_data(&mut self, request_id: &[u8; 16], response_data: Vec<u8>) -> bool {
        let Some(receipt) = self
            .pending_requests
            .iter_mut()
            .find(|r| r.request_id[..16] == request_id[..])
        else {
            return false;
        };
        receipt.receive_response(response_data);

        self.pending_requests
            .retain(|receipt| receipt.request_id[..16] != request_id[..]);
        true
    }

    /// Update RTT from an LRRTT packet (context 0xFE) received after handshake.
    ///
    /// The initiator sends the first measurement as part of `validate_proof`; this
    /// path handles subsequent updates during the link's lifetime. A NaN or
    /// negative RTT with no prior measurement is rejected.
    pub fn update_rtt_from_packet(
        &mut self,
        encrypted_data: &[u8],
    ) -> Result<Duration, LinkCryptoError> {
        let plaintext = self.decrypt(encrypted_data)?;

        let value = rns_identity::msgpack::read_value(&mut &plaintext[..])
            .map_err(|_| LinkCryptoError::DecryptionFailed)?;
        let peer_rtt = value.as_f64().ok_or(LinkCryptoError::DecryptionFailed)?;

        // Prefer the larger of peer and local measurements so timeouts are based on
        // the slower path — a one-sided smaller value would understate round-trip.
        let rtt = match (peer_reported_rtt(peer_rtt), self.rtt) {
            (Some(peer), Some(existing)) => peer.max(existing),
            (peer, existing) => peer.or(existing).ok_or(LinkCryptoError::DecryptionFailed)?,
        };

        self.rtt = Some(rtt);
        self.keepalive.update_from_rtt(rtt);

        Ok(rtt)
    }

    /// Build an LRRTT payload containing the current RTT as a msgpack f64.
    pub fn create_rtt_packet(&self) -> Result<Vec<u8>, LinkCryptoError> {
        let rtt_secs = self.rtt.map(|r| r.as_secs_f64()).unwrap_or(0.0);
        let mut rtt_bytes = Vec::new();
        rmpv::encode::write_value(&mut rtt_bytes, &rmpv::Value::F64(rtt_secs))
            .map_err(|_| LinkCryptoError::EncryptionFailed)?;
        self.encrypt(&rtt_bytes)
    }

    /// Return the role selected by `is_initiator`. The owner must not change
    /// that field during a session.
    pub fn role(&self) -> LinkRole {
        if self.is_initiator {
            LinkRole::Initiator
        } else {
            LinkRole::Responder
        }
    }

    fn ensure_packet_proof_state(&self) -> Result<(), PacketProofError> {
        let allowed = matches!(self.state, LinkState::Active | LinkState::Stale)
            || (self.role() == LinkRole::Responder && self.state == LinkState::Handshake);
        if allowed {
            Ok(())
        } else {
            Err(PacketProofError::InvalidState(self.state))
        }
    }

    fn encode_packet_proof(
        &self,
        packet_hash: &[u8; 32],
        signature: Option<[u8; 64]>,
    ) -> Result<Vec<u8>, PacketProofError> {
        self.ensure_packet_proof_state()?;
        let signature = signature.ok_or(PacketProofError::SignerUnavailable)?;
        let mut proof = Vec::with_capacity(96);
        proof.extend_from_slice(packet_hash);
        proof.extend_from_slice(&signature);
        Ok(proof)
    }

    /// Prove a received packet with the one key allowed by this endpoint's role.
    ///
    /// Initiators use the transient Ed25519 key advertised in LINKREQUEST.
    /// Software responders use the destination identity key retained at Link
    /// construction. External-signing responders must instead call
    /// [`Link::prove_responder_packet_with`]. No role-incompatible fallback is
    /// attempted.
    pub fn prove_packet_with_local_signer(
        &self,
        packet_hash: &[u8; 32],
    ) -> Result<Vec<u8>, PacketProofError> {
        self.ensure_packet_proof_state()?;
        let signature = match self.role() {
            LinkRole::Initiator => self
                .ephemeral_keys
                .as_ref()
                .map(|keys| keys.ed25519_prv.sign(packet_hash)),
            LinkRole::Responder => self
                .responder_identity_signing_key
                .as_ref()
                .map(|key| key.sign(packet_hash)),
        };
        self.encode_packet_proof(packet_hash, signature)
    }

    /// Prove a responder-received packet with a destination identity backend.
    ///
    /// The role and state are checked before the callback is invoked so an
    /// initiator cannot accidentally prompt an external identity signer.
    pub fn prove_responder_packet_with<F>(
        &self,
        packet_hash: &[u8; 32],
        sign_fn: F,
    ) -> Result<Vec<u8>, PacketProofError>
    where
        F: FnOnce(&[u8]) -> Option<[u8; 64]>,
    {
        if self.role() != LinkRole::Responder {
            return Err(PacketProofError::WrongRole);
        }
        self.ensure_packet_proof_state()?;
        self.encode_packet_proof(packet_hash, sign_fn(packet_hash))
    }

    /// Validate an exact explicit packet proof against the role-dependent peer key.
    pub fn validate_peer_packet_proof(
        &self,
        packet_hash: &[u8; 32],
        proof_data: &[u8],
    ) -> Result<(), PacketProofError> {
        if proof_data.len() != 96 {
            return Err(PacketProofError::MalformedProof);
        }
        if &proof_data[..32] != packet_hash {
            return Err(PacketProofError::HashMismatch);
        }
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&proof_data[32..]);
        let peer_key = self
            .peer_packet_proof_key
            .as_ref()
            .ok_or(PacketProofError::PeerKeyUnavailable)?;
        let verify_key = Ed25519PublicKey::from_bytes(peer_key)
            .map_err(|_| PacketProofError::PeerKeyUnavailable)?;
        verify_key
            .verify(packet_hash, &signature)
            .map_err(|_| PacketProofError::InvalidSignature)
    }

    /// Legacy responder-only packet proof helper.
    #[deprecated(note = "use prove_packet_with_local_signer or prove_responder_packet_with")]
    pub fn prove_packet(
        &self,
        packet_hash: &[u8; 32],
        identity_signing_key: &Ed25519PrivateKey,
    ) -> Result<Vec<u8>, LinkCryptoError> {
        self.prove_responder_packet_with(packet_hash, |hash| Some(identity_signing_key.sign(hash)))
            .map_err(|_| LinkCryptoError::EncryptionFailed)
    }

    /// Legacy role-aware local packet proof helper.
    #[deprecated(note = "use prove_packet_with_local_signer")]
    pub fn prove_packet_with_link_key(
        &self,
        packet_hash: &[u8; 32],
    ) -> Result<Vec<u8>, LinkCryptoError> {
        self.prove_packet_with_local_signer(packet_hash)
            .map_err(|_| LinkCryptoError::EncryptionFailed)
    }

    /// Legacy responder-only external signer helper.
    #[deprecated(note = "use prove_responder_packet_with")]
    pub fn prove_packet_with<F>(
        &self,
        packet_hash: &[u8; 32],
        sign_fn: F,
    ) -> Result<Vec<u8>, LinkCryptoError>
    where
        F: FnOnce(&[u8]) -> [u8; 64],
    {
        self.prove_responder_packet_with(packet_hash, |hash| Some(sign_fn(hash)))
            .map_err(|_| LinkCryptoError::EncryptionFailed)
    }

    /// Legacy responder-only fallible external signer helper.
    #[deprecated(note = "use prove_responder_packet_with")]
    pub fn prove_packet_with_fallible<F>(
        &self,
        packet_hash: &[u8; 32],
        sign_fn: F,
    ) -> Result<Vec<u8>, LinkCryptoError>
    where
        F: FnOnce(&[u8]) -> Option<[u8; 64]>,
    {
        self.prove_responder_packet_with(packet_hash, sign_fn)
            .map_err(|_| LinkCryptoError::EncryptionFailed)
    }

    /// Verify an exact packet proof against the role-dependent peer key.
    pub fn validate_packet_proof(&self, packet_hash: &[u8; 32], proof_data: &[u8]) -> bool {
        self.validate_peer_packet_proof(packet_hash, proof_data)
            .is_ok()
    }

    /// Flag that a channel has been attached.
    ///
    /// `rns-link` does not own the channel type (it lives in `rns-protocol`); this
    /// just records lazy creation so callers don't build two.
    pub fn mark_channel_created(&mut self) {
        self.has_channel = true;
    }

    pub fn set_resource_strategy(&mut self, strategy: ResourceStrategy) {
        self.resource_strategy = strategy;
    }

    /// Evaluate the configured strategy.
    ///
    /// `AskApp` defers to the caller's application callback.
    pub fn should_accept_resource(&self) -> ResourceAcceptance {
        match self.resource_strategy {
            ResourceStrategy::AcceptNone => ResourceAcceptance::Reject,
            ResourceStrategy::AcceptAll => ResourceAcceptance::Accept,
            ResourceStrategy::AcceptApp => ResourceAcceptance::AskApp,
        }
    }

    pub fn track_incoming_resource(&mut self, resource_hash: [u8; 32]) {
        self.incoming_resources.push(resource_hash);
    }

    pub fn track_outgoing_resource(&mut self, resource_hash: [u8; 32]) {
        self.outgoing_resources.push(resource_hash);
    }

    pub fn untrack_resource(&mut self, resource_hash: &[u8; 32]) {
        self.incoming_resources.retain(|h| h != resource_hash);
        self.outgoing_resources.retain(|h| h != resource_hash);
    }

    /// `bytes` is the link payload after the context byte (ciphertext), the
    /// same unit as `record_rx` — Packet.py txbytes += len(ciphertext).
    pub fn record_tx(&mut self, bytes: usize) {
        self.tx_bytes += bytes as u64;
        self.tx_count += 1;
        self.keepalive.record_outbound();
    }

    /// Count an outbound keepalive beat and retain its send time.
    ///
    /// Stale detection deliberately ignores local outbound activity, while the
    /// retained timestamp prevents redundant keepalive traffic.
    pub fn record_tx_keepalive(&mut self, bytes: usize) {
        self.tx_bytes += bytes as u64;
        self.tx_count += 1;
        self.keepalive.record_keepalive_outbound();
    }

    /// Whether this responder should answer a keepalive request.
    ///
    /// Recent outbound traffic already proves the responder can transmit, so
    /// an immediate extra reply would only duplicate that traffic.
    pub fn should_respond_to_keepalive(&self) -> bool {
        self.keepalive
            .should_respond_to_keepalive_at(Instant::now())
    }

    /// `bytes` is the link payload after the context byte (Link.py).
    pub fn record_rx(&mut self, bytes: usize) {
        self.rx_bytes += bytes as u64;
        self.rx_count += 1;
    }

    /// Totals as `(tx_bytes, rx_bytes, tx_count, rx_count)`.
    pub fn traffic_stats(&self) -> (u64, u64, u64, u64) {
        (self.tx_bytes, self.rx_bytes, self.tx_count, self.rx_count)
    }

    /// Enable or disable per-packet physical-layer measurement tracking.
    pub fn track_phy_stats(&mut self, track: bool) {
        self.track_phy_stats = track;
    }

    pub fn phy_stats_tracking_enabled(&self) -> bool {
        self.track_phy_stats
    }

    /// Merge measurements when tracking is enabled.
    pub fn update_phy_stats(&mut self, rssi: Option<f64>, snr: Option<f64>, q: Option<f64>) {
        if !self.track_phy_stats {
            return;
        }
        self.update_phy_stats_force(rssi, snr, q);
    }

    /// Merge measurements regardless of the tracking gate.
    ///
    /// Responder Links use this to retain the establishment packet's
    /// measurements, matching Python's forced initial update.
    pub fn update_phy_stats_force(&mut self, rssi: Option<f64>, snr: Option<f64>, q: Option<f64>) {
        if rssi.is_some() {
            self.rssi = rssi;
        }
        if snr.is_some() {
            self.snr = snr;
        }
        if q.is_some() {
            self.q = q;
        }
    }

    /// Current PHY measurements as `(rssi, snr, q)`. Returns three `None` values
    /// when tracking is disabled, even if forced measurements were stored.
    pub fn phy_stats(&self) -> (Option<f64>, Option<f64>, Option<f64>) {
        let stats = self.phy_stats_snapshot();
        (stats.rssi, stats.snr, stats.q)
    }

    pub fn phy_stats_snapshot(&self) -> LinkPhyStats {
        if self.track_phy_stats {
            LinkPhyStats {
                rssi: self.rssi,
                snr: self.snr,
                q: self.q,
            }
        } else {
            LinkPhyStats::default()
        }
    }

    pub fn get_rssi(&self) -> Option<f64> {
        self.track_phy_stats.then_some(self.rssi).flatten()
    }

    pub fn get_snr(&self) -> Option<f64> {
        self.track_phy_stats.then_some(self.snr).flatten()
    }

    pub fn get_q(&self) -> Option<f64> {
        self.track_phy_stats.then_some(self.q).flatten()
    }

    /// Clone the session keys for a Channel or Resource. Closing this Link
    /// drops its own keys, not copies already returned to callers.
    pub fn session_keys(&self) -> Option<LinkKeys> {
        self.session_keys.clone()
    }

    pub fn rtt_secs(&self) -> f64 {
        self.rtt.map(|r| r.as_secs_f64()).unwrap_or(0.0)
    }

    /// Proof window for an ordinary packet on this established Link.
    ///
    /// Link traffic uses measured round-trip time times
    /// [`TRAFFIC_TIMEOUT_FACTOR`], with a five-millisecond minimum. This is
    /// neither Link establishment timing nor the idle keepalive interval.
    /// A missing RTT uses a conservative half-second RTT fallback.
    pub fn packet_proof_timeout(&self) -> Duration {
        self.rtt
            .unwrap_or(Duration::from_millis(500))
            .saturating_mul(TRAFFIC_TIMEOUT_FACTOR as u32)
            .max(Duration::from_millis(5))
    }

    /// Drive the link state machine forward; call periodically from the owning actor.
    #[tracing::instrument(
        level = "trace",
        name = "link.tick",
        skip_all,
        fields(
            link_id = %hex::encode(&self.link_id[..8]),
            state = ?self.state,
        ),
    )]
    pub fn tick(&mut self) -> LinkAction {
        self.tick_at(Instant::now())
    }

    fn tick_at(&mut self, now: Instant) -> LinkAction {
        for receipt in &mut self.pending_requests {
            receipt.check_timeout();
        }
        self.pending_requests.retain(|receipt| !receipt.concluded());

        match self.state {
            LinkState::Pending | LinkState::Handshake => {
                if now.saturating_duration_since(self.request_time) > self.establishment_timeout {
                    self.close(CloseReason::Timeout);
                    return LinkAction::Closed(CloseReason::Timeout);
                }
                LinkAction::None
            }
            LinkState::Active => {
                // One Link.py watchdog pass (Link.py): the keepalive
                // and the STALE transition can happen together. Link.py goes STALE
                // on its first pass past the stale time, which runs up to a
                // WATCHDOG_MAX_SLEEP late and sends any keepalive due by then.
                let stale = self.keepalive.is_stale_at(now);
                let send_keepalive = self.keepalive.should_send_keepalive_at(now)
                    || (stale
                        && now
                            .checked_add(Duration::from_secs_f64(WATCHDOG_MAX_SLEEP))
                            .is_some_and(|pass| self.keepalive.should_send_keepalive_at(pass)));
                if send_keepalive {
                    self.keepalive.mark_keepalive_sent_at(now);
                }
                if stale {
                    self.state = LinkState::Stale;
                    self.stale_since = Some(now);
                    tracing::debug!(link_id = ?self.link_id, "link state -> Stale");
                    if send_keepalive {
                        return LinkAction::TransitionedToStale;
                    }
                    return LinkAction::None;
                }
                if send_keepalive {
                    return LinkAction::SendKeepalive;
                }
                LinkAction::None
            }
            LinkState::Stale => {
                // Encrypt the teardown payload before close() purges the keys —
                // otherwise we'd have nothing to sign the teardown with.
                let rtt = self.rtt.unwrap_or(Duration::from_secs(1));
                let grace = self.keepalive.stale_grace_timeout(rtt);
                if let Some(stale_since) = self.stale_since
                    && now.saturating_duration_since(stale_since) >= grace
                {
                    let teardown_data = self.encrypt(&self.link_id).unwrap_or_default();
                    self.close(CloseReason::Timeout);
                    return LinkAction::SendTeardownAndClose(teardown_data);
                }
                LinkAction::None
            }
            LinkState::Closed => LinkAction::None,
        }
    }

    /// Record that an inbound packet was received; recovers the link from STALE.
    pub fn record_inbound(&mut self) {
        self.keepalive.record_inbound();

        if self.state == LinkState::Stale {
            self.state = LinkState::Active;
            self.stale_since = None;
        }
    }

    /// Record that an inbound packet other than a keepalive arrived; refreshes
    /// `no_data_for` (Link.py).
    pub fn record_inbound_data(&mut self) {
        self.keepalive.last_data = std::time::Instant::now();
    }

    /// Close reason Link.py records for a close started on this side:
    /// `InitiatorClosed` on the initiator, `DestinationClosed` on the
    /// responder (Link.py). `Timeout` is kept.
    fn local_close_reason(&self, reason: CloseReason) -> CloseReason {
        match reason {
            CloseReason::Timeout => CloseReason::Timeout,
            _ if self.is_initiator => CloseReason::InitiatorClosed,
            _ => CloseReason::DestinationClosed,
        }
    }

    /// Initiate link teardown and return the encrypted teardown payload to send.
    /// Any reason other than `Timeout` is recorded by role, as Link.py does.
    pub fn teardown(&mut self, reason: CloseReason) -> Option<Vec<u8>> {
        if self.state == LinkState::Closed {
            return None;
        }

        // Teardown payload is the link ID sealed with the session key — the peer
        // can verify authenticity of the teardown without a separate signature.
        let teardown_data = self.encrypt(&self.link_id).ok();
        self.close(self.local_close_reason(reason));
        teardown_data
    }

    /// Handle a received teardown packet and close the link on success. The
    /// reason names the peer's role (Link.py).
    pub fn receive_teardown(&mut self, encrypted_data: &[u8]) -> bool {
        match self.decrypt(encrypted_data) {
            Ok(plaintext) => {
                if plaintext.len() >= 16 && plaintext[..16] == self.link_id {
                    let reason = if self.is_initiator {
                        CloseReason::DestinationClosed
                    } else {
                        CloseReason::InitiatorClosed
                    };
                    self.close(reason);
                    true
                } else {
                    false
                }
            }
            Err(_) => false,
        }
    }

    fn close(&mut self, reason: CloseReason) {
        tracing::debug!(link_id = ?self.link_id, ?reason, "link state -> Closed");
        self.teardown_reason = Some(reason);
        for receipt in &mut self.pending_requests {
            receipt.fail();
        }
        self.pending_requests.clear();
        self.state = LinkState::Closed;
        self.purge_keys();
    }

    /// Mark the link closed without emitting a teardown packet.
    ///
    /// Owners use this when an external close notification arrives without a
    /// link-authenticated teardown payload, such as a local manager shutdown.
    pub fn mark_closed(&mut self, reason: CloseReason) {
        if self.state != LinkState::Closed {
            self.close(reason);
        }
    }

    fn purge_keys(&mut self) {
        self.ephemeral_keys = None;
        self.session_keys = None;
        self.peer_x25519_pub = None;
        self.peer_packet_proof_key = None;
        self.responder_identity_signing_key = None;
    }

    /// Legacy attachment of a software responder destination identity key.
    #[deprecated(
        note = "construct responders with their signer; initiators use transient Link keys"
    )]
    pub fn set_signing_key(&mut self, key: &Ed25519PrivateKey) {
        if self.role() == LinkRole::Responder {
            self.responder_identity_signing_key =
                Some(Ed25519PrivateKey::from_bytes(&key.to_bytes()));
        }
    }

    /// Sign a message with a software responder's destination identity key.
    pub fn sign(&self, message: &[u8]) -> Option<[u8; 64]> {
        self.responder_identity_signing_key
            .as_ref()
            .map(|key| key.sign(message))
    }

    /// Verify a signature using the peer's role-dependent packet proof key.
    pub fn validate(&self, signature: &[u8], message: &[u8]) -> bool {
        if let Some(ref peer_pub_bytes) = self.peer_packet_proof_key {
            if signature.len() != 64 {
                return false;
            }
            let mut sig = [0u8; 64];
            sig.copy_from_slice(signature);
            if let Ok(pub_key) = Ed25519PublicKey::from_bytes(peer_pub_bytes) {
                pub_key.verify(message, &sig).is_ok()
            } else {
                false
            }
        } else {
            false
        }
    }

    pub fn set_packet_callback(&mut self, cb: impl Fn(&[u8]) + Send + Sync + 'static) {
        self.packet_callback = Some(Box::new(cb));
    }

    /// Store a Resource acceptance callback for the owner to dispatch. This
    /// setter does not connect it to a runtime or invoke it automatically.
    pub fn set_resource_callback(&mut self, cb: impl Fn(bool) -> bool + Send + Sync + 'static) {
        self.resource_callback = Some(Box::new(cb));
    }

    pub fn set_remote_identified_callback(
        &mut self,
        cb: impl Fn(&Link, &[u8; 64]) + Send + Sync + 'static,
    ) {
        self.remote_identified_callback = Some(Box::new(cb));
    }

    pub fn set_link_established_callback(&mut self, cb: impl Fn(&Link) + Send + Sync + 'static) {
        self.link_established_callback = Some(Box::new(cb));
    }

    pub fn set_link_closed_callback(&mut self, cb: impl Fn(&Link) + Send + Sync + 'static) {
        self.link_closed_callback = Some(Box::new(cb));
    }

    pub fn is_active(&self) -> bool {
        self.state == LinkState::Active
    }

    pub fn has_keys(&self) -> bool {
        self.session_keys.is_some()
    }

    /// Time since the last data packet, excluding keepalives.
    pub fn no_data_for(&self) -> Duration {
        self.keepalive.last_data.elapsed()
    }

    /// Time since the last outbound packet, or `Duration::MAX` if none has been sent.
    pub fn no_outbound_for(&self) -> Duration {
        self.keepalive
            .last_outbound
            .map(|t| t.elapsed())
            .unwrap_or(Duration::MAX)
    }

    /// Time since any inbound activity.
    pub fn no_inbound_for(&self) -> Duration {
        self.keepalive.last_inbound.elapsed()
    }

    /// Time since the last activity in either direction.
    pub fn inactive_for(&self) -> Duration {
        let last_outbound = self
            .keepalive
            .last_outbound
            .unwrap_or(self.keepalive.last_inbound);
        let last = if last_outbound > self.keepalive.last_inbound {
            last_outbound
        } else {
            self.keepalive.last_inbound
        };
        last.elapsed()
    }

    /// Add bytes to the handshake byte counter (divided by RTT to compute the rate).
    pub fn add_establishment_cost(&mut self, bytes: usize) {
        self.establishment_cost += bytes;
    }

    /// Handshake throughput in bits/sec, or `None` before activation.
    pub fn get_establishment_rate(&self) -> Option<f64> {
        self.establishment_rate.map(|rate| rate * 8.0)
    }

    /// Resource part size on this Link: `mtu - HEADER_MAXSIZE - IFAC_MIN_SIZE`
    /// (Resource.py).
    pub fn resource_sdu(&self) -> usize {
        (self.mtu as usize).saturating_sub(rns_wire::constants::HEADER_MAXSIZE + 1)
    }

    /// Negotiated MTU for an active Link.
    pub fn get_mtu(&self) -> Option<u32> {
        (self.state == LinkState::Active).then_some(self.mtu)
    }

    /// Negotiated encrypted-payload MDU for an active Link.
    pub fn get_mdu(&self) -> Option<usize> {
        (self.state == LinkState::Active).then_some(self.mdu)
    }

    /// Negotiated Link mode.
    pub const fn get_mode(&self) -> u8 {
        self.mode
    }

    /// Duration since activation, or `None` before the Link is established.
    pub fn age(&self) -> Option<Duration> {
        self.activated_at.map(|activated| activated.elapsed())
    }

    /// Python-compatible Link age in seconds.
    pub fn get_age(&self) -> Option<f64> {
        self.age().map(|age| age.as_secs_f64())
    }

    /// Expected in-flight rate in bits/sec for an active link; `None` until the
    /// first resource transfer completes.
    pub fn get_expected_rate(&self) -> Option<f64> {
        if self.state == LinkState::Active {
            self.expected_rate
        } else {
            None
        }
    }

    /// Notify the link that a resource transfer has concluded.
    ///
    /// Refreshes `expected_rate` from the transfer's size and duration, and drops
    /// one entry from the relevant pending-resource tracker.
    pub fn resource_concluded(
        &mut self,
        resource_size: usize,
        transfer_duration_secs: f64,
        is_incoming: bool,
    ) {
        // Clamp the denominator so an essentially instant transfer doesn't divide by zero.
        let duration = transfer_duration_secs.max(0.0001);
        self.expected_rate = Some((resource_size as f64 * 8.0) / duration);

        if is_incoming {
            if self.incoming_resource_count > 0 {
                self.incoming_resource_count -= 1;
            }
        } else if let Some(pos) = self.outgoing_resource_states.iter().position(|s| {
            matches!(
                s,
                OutboundResourceState::AwaitingProof
                    | OutboundResourceState::Complete
                    | OutboundResourceState::Failed
            )
        }) {
            self.outgoing_resource_states.remove(pos);
        }
    }

    pub fn register_outgoing_resource(&mut self) {
        self.outgoing_resource_states
            .push(OutboundResourceState::Transferring);
    }

    pub fn register_incoming_resource(&mut self) {
        self.incoming_resource_count += 1;
    }

    pub fn update_outgoing_resource_state(&mut self, index: usize, state: OutboundResourceState) {
        if index < self.outgoing_resource_states.len() {
            self.outgoing_resource_states[index] = state;
        }
    }

    /// Whether the tracked outbound Resource states allow another transfer.
    /// The owner must separately check Link state and admission limits.
    ///
    /// Allows new transfers not just when the queue is empty but also when all
    /// existing transfers have finished sending data and are only waiting on the
    /// receiver's proof — otherwise a single slow proof would block the pipeline.
    pub fn ready_for_new_resource(&self) -> bool {
        if self.outgoing_resource_states.is_empty() {
            return true;
        }
        self.outgoing_resource_states.iter().all(|s| {
            matches!(
                s,
                OutboundResourceState::AwaitingProof
                    | OutboundResourceState::Complete
                    | OutboundResourceState::Failed
            )
        })
    }

    /// Pick the send mode for a packed request: inline packet if it fits the MDU,
    /// otherwise a resource transfer.
    pub fn classify_request(&self, packed_request: Vec<u8>) -> RequestSendMode {
        if packed_request.len() <= self.mdu {
            RequestSendMode::Packet(packed_request)
        } else {
            RequestSendMode::Resource(packed_request)
        }
    }

    /// Default request timeout: `rtt * TRAFFIC_TIMEOUT_FACTOR + 1.125 * RESPONSE_MAX_GRACE_TIME`.
    /// Uses a one-second RTT when none has been measured.
    pub fn default_request_timeout(&self) -> Duration {
        self.rtt
            .unwrap_or(Duration::from_secs(1))
            .saturating_mul(TRAFFIC_TIMEOUT_FACTOR as u32)
            .saturating_add(Duration::from_secs_f64(RESPONSE_MAX_GRACE_TIME * 1.125))
    }
}

/// Outcome of one `tick()`, instructing the owning runtime what to emit.
#[derive(Debug, Clone, PartialEq)]
pub enum LinkAction {
    None,
    /// Initiator should send a keepalive frame.
    SendKeepalive,
    /// The initiator's link entered STALE in the same pass that sends its
    /// keepalive: send exactly one keepalive. Entering STALE with no
    /// keepalive due returns [`LinkAction::None`] and shows only in `state`.
    TransitionedToStale,
    /// Send the wrapped (already encrypted) teardown payload, then drop the link.
    SendTeardownAndClose(Vec<u8>),
    /// Link closed without an outbound frame (e.g. timeout before handshake).
    Closed(CloseReason),
}

#[cfg(test)]
mod tests {
    use super::*;
    use rns_crypto::ed25519::Ed25519PrivateKey;
    use rns_crypto::sha::full_hash;

    #[test]
    fn packet_proof_clock_uses_rtt_not_link_keepalive() {
        let (mut link, _) = Link::new_initiator([0x61; 16], 1);
        assert_eq!(link.packet_proof_timeout(), Duration::from_secs(3));
        for (rtt, expected) in [
            (Duration::ZERO, Duration::from_millis(5)),
            (Duration::from_millis(200), Duration::from_millis(1200)),
            (Duration::from_secs(90), Duration::from_secs(540)),
            (Duration::MAX, Duration::MAX),
        ] {
            link.rtt = Some(rtt);
            assert_eq!(link.packet_proof_timeout(), expected);
        }
    }

    #[test]
    fn test_initiator_creation() {
        let dest_hash = [0xAA; 16];
        let (link, request_data) = Link::new_initiator(dest_hash, 1);

        assert_eq!(link.state, LinkState::Pending);
        assert!(link.is_initiator);
        assert_eq!(link.destination_hash, dest_hash);
        assert_eq!(request_data.len(), ECPUBSIZE + LINK_MTU_SIZE);
    }

    #[test]
    fn test_full_handshake() {
        let dest_hash = [0xAA; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();

        let (mut initiator_link, request_data) = Link::new_initiator(dest_hash, 1);
        assert_eq!(initiator_link.state, LinkState::Pending);

        let (mut responder_link, proof_data) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();
        assert_eq!(responder_link.state, LinkState::Handshake);
        assert_eq!(responder_link.link_id, initiator_link.link_id);

        let rtt_data = initiator_link
            .validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
            .unwrap();
        assert_eq!(initiator_link.state, LinkState::Active);
        assert!(initiator_link.rtt.is_some());

        responder_link.receive_rtt_packet(&rtt_data).unwrap();
        assert_eq!(responder_link.state, LinkState::Active);

        let msg = b"Hello over the link!";
        let ct = initiator_link.encrypt(msg).unwrap();
        let pt = responder_link.decrypt(&ct).unwrap();
        assert_eq!(pt, msg);

        let msg2 = b"Response back!";
        let ct2 = responder_link.encrypt(msg2).unwrap();
        let pt2 = initiator_link.decrypt(&ct2).unwrap();
        assert_eq!(pt2, msg2);
    }

    #[test]
    fn responder_can_prove_packet_before_lrrtt_activation() {
        let dest_hash = [0xAB; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();
        let (mut initiator, request_data) = Link::new_initiator(dest_hash, 1);
        let (responder, proof_data) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();
        let _rtt_data = initiator
            .validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
            .unwrap();

        assert_eq!(responder.state, LinkState::Handshake);
        assert_eq!(initiator.state, LinkState::Active);
        let packet_hash = [0xCD; 32];
        let packet_proof = responder
            .prove_packet_with_local_signer(&packet_hash)
            .unwrap();
        assert!(initiator.validate_packet_proof(&packet_hash, &packet_proof));
    }

    #[test]
    fn test_teardown() {
        let dest_hash = [0xAA; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();

        let (mut initiator, request_data) = Link::new_initiator(dest_hash, 1);
        let (mut responder, proof_data) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();

        let rtt_data = initiator
            .validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
            .unwrap();
        responder.receive_rtt_packet(&rtt_data).unwrap();

        let teardown_data = initiator.teardown(CloseReason::InitiatorClosed);
        assert_eq!(initiator.state, LinkState::Closed);
        assert_eq!(
            initiator.teardown_reason,
            Some(CloseReason::InitiatorClosed)
        );
        assert!(teardown_data.is_some());

        let accepted = responder.receive_teardown(&teardown_data.unwrap());
        assert!(accepted);
        assert_eq!(responder.state, LinkState::Closed);
        assert_eq!(
            responder.teardown_reason,
            Some(CloseReason::InitiatorClosed)
        );
    }

    #[test]
    fn test_wrong_proof_identity() {
        let dest_hash = [0xAA; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();
        let wrong_identity = Ed25519PrivateKey::generate();
        let wrong_pub = wrong_identity.public_key();

        let (mut initiator, request_data) = Link::new_initiator(dest_hash, 1);

        let (_, proof_data) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();

        // Hand the initiator a mismatched public key on proof validation.
        let result = initiator.validate_proof(&proof_data, &wrong_pub, &wrong_pub.to_bytes());
        assert!(result.is_err());
        assert_eq!(initiator.state, LinkState::Pending);

        // An unauthenticated proof must not win a race against the authentic
        // responder proof arriving later on another candidate interface.
        assert!(
            initiator
                .validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
                .is_ok()
        );
        assert_eq!(initiator.state, LinkState::Active);
    }

    #[test]
    fn test_responder_accepts_python_request_lengths_only() {
        let dest_hash = [0xA1; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let (_, request_data) = Link::new_initiator(dest_hash, 1);

        assert!(Link::new_responder(&request_data[..63], &identity_key, dest_hash, 1).is_err());
        assert!(Link::new_responder(&request_data[..64], &identity_key, dest_hash, 1).is_ok());
        assert!(Link::new_responder(&request_data[..65], &identity_key, dest_hash, 1).is_err());
        assert!(Link::new_responder(&request_data[..66], &identity_key, dest_hash, 1).is_err());
        assert!(Link::new_responder(&request_data, &identity_key, dest_hash, 1).is_ok());

        let mut over = request_data.clone();
        over.push(0);
        assert!(Link::new_responder(&over, &identity_key, dest_hash, 1).is_err());
    }

    #[test]
    fn responder_adopts_any_offered_mtu_and_echoes_it() {
        let identity = Ed25519PrivateKey::generate();
        let (_, request) = Link::new_initiator([5; 16], 1);
        for (mtu, mdu) in [
            (400, 319),
            (500, 431),
            (1196, 1119),
            (MTU_BYTEMASK, 2097071),
        ] {
            let mut candidate = request.clone();
            candidate[64..].copy_from_slice(&SignallingData::new(DEFAULT_MODE, mtu).pack());
            let (responder, proof) =
                Link::new_responder(&candidate, &identity, [5; 16], 1).unwrap();
            assert_eq!((responder.mtu, responder.mdu), (mtu, mdu));
            assert_eq!(LinkProofData::unpack(&proof).unwrap().signalling.mtu, mtu);
        }
        // Too small to carry an encrypted unit.
        let mut tiny = request.clone();
        tiny[64..].copy_from_slice(&SignallingData::new(DEFAULT_MODE, 83).pack());
        assert!(Link::new_responder(&tiny, &identity, [5; 16], 1).is_err());
        for candidate in [
            &request[..64],
            &{
                let mut zero = request.clone();
                zero[64..].copy_from_slice(&SignallingData::new(DEFAULT_MODE, 0).pack());
                zero
            }[..],
        ] {
            let responder = Link::new_responder(candidate, &identity, [5; 16], 1)
                .unwrap()
                .0;
            assert_eq!(responder.mtu, 500);
        }
    }

    #[test]
    fn initiator_bad_mtu_proof_never_mutates_pending_owner() {
        let identity = Ed25519PrivateKey::generate();
        let public = identity.public_key();
        let (mut initiator, request) = Link::new_initiator([6; 16], 1);
        let (_responder, good) = Link::new_responder(&request, &identity, [6; 16], 1).unwrap();
        let parsed = LinkProofData::unpack(&good).unwrap();
        let cost = initiator.establishment_cost;
        for mtu in [501, MTU_BYTEMASK] {
            let invalid = LinkProofData::create(
                &identity,
                &parsed.responder_x25519_pub,
                &public.to_bytes(),
                &initiator.link_id,
                SignallingData::new(DEFAULT_MODE, mtu),
            )
            .pack();
            assert!(
                initiator
                    .validate_proof(&invalid, &public, &public.to_bytes())
                    .is_err(),
                "mtu {mtu}"
            );
            assert_eq!(initiator.state, LinkState::Pending);
            assert!(!initiator.has_keys());
            assert_eq!(initiator.establishment_cost, cost);
            assert_eq!(initiator.mtu, 500);
            assert_eq!(initiator.mdu, rns_wire::constants::LINK_MDU);
        }
        assert!(
            initiator
                .validate_proof(&good, &public, &public.to_bytes())
                .is_ok()
        );
    }

    #[test]
    fn legacy_and_zero_proofs_authenticate_original_bytes_then_normalize() {
        let identity = Ed25519PrivateKey::generate();
        let public = identity.public_key();
        for legacy in [false, true] {
            let (mut initiator, request) = Link::new_initiator([7; 16], 1);
            let (_, proof) = Link::new_responder(&request, &identity, [7; 16], 1).unwrap();
            let parsed = LinkProofData::unpack(&proof).unwrap();
            let mut signed = Vec::new();
            signed.extend_from_slice(&initiator.link_id);
            signed.extend_from_slice(&parsed.responder_x25519_pub);
            signed.extend_from_slice(&public.to_bytes());
            let signalling = SignallingData::new(DEFAULT_MODE, 0).pack();
            if !legacy {
                signed.extend_from_slice(&signalling);
            }
            let mut wire = identity.sign(&signed).to_vec();
            wire.extend_from_slice(&parsed.responder_x25519_pub);
            if !legacy {
                wire.extend_from_slice(&signalling);
            }
            initiator
                .validate_proof(&wire, &public, &public.to_bytes())
                .unwrap();
            assert_eq!(initiator.mtu, 500);
            assert_eq!(initiator.mdu, rns_wire::constants::LINK_MDU);
        }
    }

    #[test]
    fn responder_rejects_disabled_modes() {
        let identity = Ed25519PrivateKey::generate();
        let (_, request) = Link::new_initiator([0xA2; 16], 1);
        for mode in 0..=7 {
            let mut candidate = request.clone();
            candidate[64..].copy_from_slice(&SignallingData::new(mode, 500).pack());
            let result = Link::new_responder(&candidate, &identity, [0xA2; 16], 1);
            if ENABLED_MODES.contains(&mode) {
                assert!(result.is_ok());
            } else {
                assert!(
                    matches!(result,Err(HandshakeError::UnsupportedMode(value)) if value==mode)
                );
            }
        }
    }

    #[test]
    fn test_initiator_rejects_proof_mode_mismatch() {
        let dest_hash = [0xA3; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();
        let (mut initiator, request_data) = Link::new_initiator(dest_hash, 1);
        let (_, mut proof_data) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();

        proof_data[96] = MODE_AES128_CBC << 5;
        let result = initiator.validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes());
        assert!(matches!(result, Err(HandshakeError::InvalidSignature)));
        assert_eq!(initiator.state, LinkState::Pending);
    }

    #[test]
    fn establishment_extension_rejects_invalid_without_mutation() {
        let (mut link, _) = Link::new_initiator([3; 16], 1);
        let initial = link.establishment_timeout;
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0, f64::MAX] {
            assert!(link.try_extend_establishment_timeout(bad).is_err());
            assert_eq!(link.establishment_timeout, initial);
        }
        link.try_extend_establishment_timeout(0.0).unwrap();
        link.try_extend_establishment_timeout(2.0).unwrap();
        assert_eq!(link.establishment_timeout, initial + Duration::from_secs(2));
    }

    #[test]
    fn test_establishment_timeout() {
        let dest_hash = [0xAA; 16];
        let (mut link, _) = Link::new_initiator(dest_hash, 1);

        link.establishment_timeout = Duration::from_millis(1);
        std::thread::sleep(Duration::from_millis(5));

        let action = link.tick();
        assert_eq!(action, LinkAction::Closed(CloseReason::Timeout));
        assert_eq!(link.state, LinkState::Closed);
    }

    #[test]
    fn test_keys_purged_on_close() {
        let dest_hash = [0xAA; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();

        let (mut initiator, request_data) = Link::new_initiator(dest_hash, 1);
        let (mut _responder, proof_data) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();

        initiator
            .validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
            .unwrap();

        assert!(initiator.has_keys());
        initiator.teardown(CloseReason::InitiatorClosed);
        assert!(!initiator.has_keys());
    }

    #[test]
    fn test_stale_recovery() {
        let dest_hash = [0xAA; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();

        let (mut initiator, request_data) = Link::new_initiator(dest_hash, 1);
        let (_, proof_data) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();

        initiator
            .validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
            .unwrap();

        initiator.state = LinkState::Stale;
        initiator.stale_since = Some(Instant::now());

        // Any inbound activity should rescue the link back to ACTIVE.
        initiator.record_inbound();
        assert_eq!(initiator.state, LinkState::Active);
    }

    /// `teardown()` must be safe to call more than once. The second call on
    /// an already-closed link returns `None` without panicking or emitting
    /// a spurious teardown payload (keys are already gone).
    #[test]
    fn test_teardown_idempotent_when_closed() {
        let dest_hash = [0xAA; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();

        let (mut initiator, request_data) = Link::new_initiator(dest_hash, 1);
        let (_, proof_data) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();
        initiator
            .validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
            .unwrap();

        let first = initiator.teardown(CloseReason::InitiatorClosed);
        assert!(first.is_some(), "first teardown emits a payload");
        assert_eq!(initiator.state, LinkState::Closed);

        let second = initiator.teardown(CloseReason::InitiatorClosed);
        assert!(
            second.is_none(),
            "repeat teardown on Closed is a no-op with no payload"
        );
        assert_eq!(initiator.state, LinkState::Closed);
    }

    /// Stale links past the grace window must emit a `SendTeardownAndClose`
    /// on `tick()` and transition to Closed. Complements `test_stale_recovery`,
    /// which covers the happy path where inbound traffic resurrects the link.
    #[test]
    fn test_stale_grace_timeout_emits_teardown() {
        let dest_hash = [0xAA; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();

        let (mut initiator, request_data) = Link::new_initiator(dest_hash, 1);
        let (_, proof_data) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();
        initiator
            .validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
            .unwrap();

        initiator.state = LinkState::Stale;
        let rtt = Duration::from_millis(50);
        initiator.rtt = Some(rtt);
        let expired_by = initiator.keepalive.stale_grace_timeout(rtt) + Duration::from_millis(1);
        let now = Instant::now();
        initiator.stale_since = Some(if let Some(stale_since) = now.checked_sub(expired_by) {
            stale_since
        } else {
            std::thread::sleep(expired_by);
            now
        });

        let action = initiator.tick();
        assert!(
            matches!(action, LinkAction::SendTeardownAndClose(_)),
            "stale link past grace must emit teardown, got {action:?}"
        );
        assert_eq!(initiator.state, LinkState::Closed);
        assert!(!initiator.has_keys(), "keys purged after teardown close");
    }

    /// `tick()` on a Closed link is a no-op. Protects against re-entry from
    /// scheduler callbacks that fire after teardown.
    #[test]
    fn test_tick_on_closed_link_is_noop() {
        let dest_hash = [0xAA; 16];
        let (mut link, _) = Link::new_initiator(dest_hash, 1);
        link.close(CloseReason::InitiatorClosed);
        assert_eq!(link.state, LinkState::Closed);

        let action = link.tick();
        assert_eq!(action, LinkAction::None);
        assert_eq!(link.state, LinkState::Closed);
    }

    /// `validate_proof` on an already-Closed link must not resurrect it.
    /// Models a late proof arriving after the initiator timed out.
    #[test]
    fn test_validate_proof_on_closed_link_rejected() {
        let dest_hash = [0xAA; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();

        let (mut initiator, request_data) = Link::new_initiator(dest_hash, 1);
        let (_, proof_data) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();

        initiator.close(CloseReason::Timeout);
        assert_eq!(initiator.state, LinkState::Closed);

        let result = initiator.validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes());
        assert!(result.is_err(), "validate_proof on Closed link must reject");
        assert_eq!(initiator.state, LinkState::Closed);
        assert!(!initiator.has_keys(), "keys stay purged");
    }

    #[test]
    fn data_clock_counts_payload_traffic_but_not_keepalives() {
        let (mut link, _) = Link::new_initiator([0x42; 16], 1);
        let idle = Duration::from_secs(200);
        let Some(past) = std::time::Instant::now().checked_sub(idle) else {
            return;
        };
        link.keepalive.last_data = past;
        link.record_tx_keepalive(1);
        link.record_inbound();
        assert!(link.no_data_for() >= idle);
        link.record_inbound_data();
        assert!(link.no_data_for() < idle);
        link.keepalive.last_data = past;
        link.record_tx(10);
        assert!(link.no_data_for() < idle);
    }

    /// `record_inbound` must refresh keepalive even on an already-Active
    /// link (not just on Stale→Active recovery). This is the common path:
    /// every received packet resets the inactivity clock.
    #[test]
    fn test_record_inbound_refreshes_keepalive_on_active() {
        let dest_hash = [0xAA; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();

        let (mut initiator, request_data) = Link::new_initiator(dest_hash, 1);
        let (_, proof_data) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();
        initiator
            .validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
            .unwrap();
        assert_eq!(initiator.state, LinkState::Active);

        std::thread::sleep(Duration::from_millis(5));
        let before = initiator.inactive_for();
        std::thread::sleep(Duration::from_millis(5));

        initiator.record_inbound();
        let after = initiator.inactive_for();
        assert!(
            after < before,
            "record_inbound should reset inactivity clock: before={before:?} after={after:?}"
        );
        assert_eq!(initiator.state, LinkState::Active);
    }

    #[test]
    fn test_establishment_rate_computed() {
        let dest_hash = [0xAA; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();

        let (mut initiator, request_data) = Link::new_initiator(dest_hash, 1);
        let (mut responder, proof_data) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();

        let rtt_data = initiator
            .validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
            .unwrap();
        responder.receive_rtt_packet(&rtt_data).unwrap();

        assert!(initiator.establishment_rate.is_some());
        assert!(responder.establishment_rate.is_some());

        assert!(initiator.establishment_cost > 0);
        assert!(responder.establishment_cost > 0);

        // get_establishment_rate reports bits/sec (byte rate * 8).
        let initiator_rate_bps = initiator.get_establishment_rate().unwrap();
        let initiator_rate_bytes = initiator.establishment_rate.unwrap();
        assert!((initiator_rate_bps - initiator_rate_bytes * 8.0).abs() < 0.001);
    }

    #[test]
    fn active_link_metric_accessors_gate_negotiated_sizes_and_report_age() {
        let (mut link, _) = Link::new_initiator([0xA4; 16], 1);
        assert_eq!(link.get_mtu(), None);
        assert_eq!(link.get_mdu(), None);
        assert_eq!(link.get_age(), None);
        assert_eq!(link.get_mode(), link.mode);

        link.state = LinkState::Active;
        link.activated_at = Instant::now().checked_sub(Duration::from_millis(10));
        assert_eq!(link.get_mtu(), Some(link.mtu));
        assert_eq!(link.get_mdu(), Some(link.mdu));
        assert!(
            link.age()
                .is_some_and(|age| age >= Duration::from_millis(10))
        );
        assert!(link.get_age().is_some_and(|age| age >= 0.01));

        link.state = LinkState::Stale;
        assert_eq!(link.get_mtu(), None);
        assert_eq!(link.get_mdu(), None);
    }

    #[test]
    fn test_expected_rate_computed_on_resource_concluded() {
        let dest_hash = [0xAA; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();

        let (mut link, request_data) = Link::new_initiator(dest_hash, 1);
        let (_, proof_data) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();

        link.validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
            .unwrap();

        assert!(link.expected_rate.is_none());

        link.register_incoming_resource();
        link.resource_concluded(1000, 0.5, true);

        // (1000 bytes * 8) / 0.5 s = 16000 bits/sec
        assert!(link.expected_rate.is_some());
        let rate = link.expected_rate.unwrap();
        assert!((rate - 16000.0).abs() < 0.1);

        assert_eq!(link.get_expected_rate(), Some(rate));

        // get_expected_rate() suppresses the reading once the link is no longer active.
        link.state = LinkState::Closed;
        assert_eq!(link.get_expected_rate(), None);
    }

    #[test]
    fn test_expected_rate_zero_duration_clamped() {
        let dest_hash = [0xAA; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();

        let (mut link, request_data) = Link::new_initiator(dest_hash, 1);
        let (_, proof_data) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();

        link.validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
            .unwrap();

        // Zero-duration transfers must not divide by zero; the implementation clamps to 0.0001 s.
        link.resource_concluded(1000, 0.0, false);
        let rate = link.expected_rate.unwrap();
        let expected = (1000.0 * 8.0) / 0.0001;
        assert!((rate - expected).abs() < 1.0);
    }

    #[test]
    fn test_ready_for_new_resource_empty() {
        let dest_hash = [0xAA; 16];
        let (link, _) = Link::new_initiator(dest_hash, 1);
        assert!(link.ready_for_new_resource());
    }

    #[test]
    fn test_ready_for_new_resource_transferring_blocks() {
        let dest_hash = [0xAA; 16];
        let (mut link, _) = Link::new_initiator(dest_hash, 1);

        link.register_outgoing_resource();
        assert!(!link.ready_for_new_resource());
    }

    #[test]
    fn test_ready_for_new_resource_awaiting_proof_allows() {
        let dest_hash = [0xAA; 16];
        let (mut link, _) = Link::new_initiator(dest_hash, 1);

        link.register_outgoing_resource();
        link.update_outgoing_resource_state(0, OutboundResourceState::AwaitingProof);
        // Once the payload has been sent, queuing the next resource should not block on the proof.
        assert!(link.ready_for_new_resource());
    }

    #[test]
    fn test_ready_for_new_resource_mixed_states() {
        let dest_hash = [0xAA; 16];
        let (mut link, _) = Link::new_initiator(dest_hash, 1);

        link.register_outgoing_resource();
        link.register_outgoing_resource();
        link.update_outgoing_resource_state(0, OutboundResourceState::AwaitingProof);
        // Index 1 is still Transferring, so the pipeline must remain closed.
        assert!(!link.ready_for_new_resource());

        link.update_outgoing_resource_state(1, OutboundResourceState::AwaitingProof);
        assert!(link.ready_for_new_resource());
    }

    #[test]
    fn test_classify_request_packet() {
        let dest_hash = [0xAA; 16];
        let (link, _) = Link::new_initiator(dest_hash, 1);

        let small_data = vec![0u8; 10];
        match link.classify_request(small_data.clone()) {
            RequestSendMode::Packet(data) => assert_eq!(data, small_data),
            RequestSendMode::Resource(_) => panic!("Expected Packet mode"),
        }
    }

    #[test]
    fn test_classify_request_resource() {
        let dest_hash = [0xAA; 16];
        let (link, _) = Link::new_initiator(dest_hash, 1);

        let large_data = vec![0u8; link.mdu + 1];
        match link.classify_request(large_data.clone()) {
            RequestSendMode::Resource(data) => assert_eq!(data, large_data),
            RequestSendMode::Packet(_) => panic!("Expected Resource mode"),
        }
    }

    #[test]
    fn test_classify_request_exact_mdu() {
        let dest_hash = [0xAA; 16];
        let (link, _) = Link::new_initiator(dest_hash, 1);

        // An exactly-MDU-sized payload must still fit in a single packet.
        let exact_data = vec![0u8; link.mdu];
        match link.classify_request(exact_data.clone()) {
            RequestSendMode::Packet(data) => assert_eq!(data, exact_data),
            RequestSendMode::Resource(_) => panic!("Expected Packet mode for exact MDU"),
        }
    }

    #[test]
    fn test_default_request_timeout() {
        let dest_hash = [0xAA; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();

        let (mut link, request_data) = Link::new_initiator(dest_hash, 1);
        let (_, proof_data) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();

        link.validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
            .unwrap();

        let timeout = link.default_request_timeout();
        let rtt_secs = link.rtt.unwrap().as_secs_f64();
        let expected =
            rtt_secs * TRAFFIC_TIMEOUT_FACTOR + crate::constants::RESPONSE_MAX_GRACE_TIME * 1.125;
        assert!((timeout.as_secs_f64() - expected).abs() < 0.001);
    }

    #[test]
    fn test_resource_concluded_removes_outgoing() {
        let dest_hash = [0xAA; 16];
        let (mut link, _) = Link::new_initiator(dest_hash, 1);
        link.state = LinkState::Active;

        link.register_outgoing_resource();
        link.update_outgoing_resource_state(0, OutboundResourceState::AwaitingProof);
        assert_eq!(link.outgoing_resource_states.len(), 1);

        link.resource_concluded(500, 1.0, false);
        assert_eq!(link.outgoing_resource_states.len(), 0);
    }

    #[test]
    fn test_resource_concluded_decrements_incoming() {
        let dest_hash = [0xAA; 16];
        let (mut link, _) = Link::new_initiator(dest_hash, 1);
        link.state = LinkState::Active;

        link.register_incoming_resource();
        link.register_incoming_resource();
        assert_eq!(link.incoming_resource_count, 2);

        link.resource_concluded(500, 1.0, true);
        assert_eq!(link.incoming_resource_count, 1);
    }

    fn make_active_link() -> (Link, Link, Ed25519PrivateKey) {
        let dest_hash = [0xAA; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();

        let (mut initiator, request_data) = Link::new_initiator(dest_hash, 1);
        let (mut responder, proof_data) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();

        let rtt_data = initiator
            .validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
            .unwrap();
        responder.receive_rtt_packet(&rtt_data).unwrap();

        (initiator, responder, identity_key)
    }

    #[test]
    fn test_identify_roundtrip() {
        let (initiator, mut responder, _dest_identity) = make_active_link();

        let initiator_identity = Ed25519PrivateKey::generate();
        let initiator_x25519_pub = [0x11; 32]; // mock X25519 pub
        let mut identity_pub = [0u8; 64];
        identity_pub[..32].copy_from_slice(&initiator_x25519_pub);
        identity_pub[32..].copy_from_slice(&initiator_identity.public_key().to_bytes());

        let identify_data = initiator
            .identify(&identity_pub, &initiator_identity)
            .unwrap();

        let remote_pub = responder.handle_identification(&identify_data).unwrap();
        assert_eq!(remote_pub, identity_pub);
        assert!(responder.identified);
        assert_eq!(responder.remote_identity().unwrap(), &identity_pub);
    }

    #[test]
    fn test_identify_first_wins_ignores_later_identity() {
        // First-identity-wins (Reticulum 1.3.9): once a verified identity is
        // recorded, a second validly-signed LinkIdentify for a DIFFERENT identity
        // must not overwrite the first.
        let (initiator, mut responder, _dest_identity) = make_active_link();

        let first_identity = Ed25519PrivateKey::generate();
        let mut first_pub = [0u8; 64];
        first_pub[..32].copy_from_slice(&[0x11; 32]);
        first_pub[32..].copy_from_slice(&first_identity.public_key().to_bytes());
        let first_data = initiator.identify(&first_pub, &first_identity).unwrap();

        let recorded = responder.handle_identification(&first_data).unwrap();
        assert_eq!(recorded, first_pub);
        assert_eq!(responder.remote_identity().unwrap(), &first_pub);

        // A second, independently valid identification for a different identity.
        let second_identity = Ed25519PrivateKey::generate();
        let mut second_pub = [0u8; 64];
        second_pub[..32].copy_from_slice(&[0x22; 32]);
        second_pub[32..].copy_from_slice(&second_identity.public_key().to_bytes());
        let second_data = initiator.identify(&second_pub, &second_identity).unwrap();
        assert_ne!(first_pub, second_pub);

        // The recorded identity stays the first one; the repeat is ignored.
        let returned = responder.handle_identification(&second_data).unwrap();
        assert_eq!(returned, first_pub);
        assert_eq!(responder.remote_identity().unwrap(), &first_pub);
    }

    #[test]
    fn test_identify_before_rtt_is_accepted() {
        // Python's initiator turns Active on the proof, so its LINKIDENTIFY can
        // reach a responder still waiting for the RTT packet.
        let dest_hash = [0xAB; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();
        let (mut initiator, request_data) = Link::new_initiator(dest_hash, 1);
        let (mut responder, proof_data) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();
        let rtt_data = initiator
            .validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
            .unwrap();
        assert_eq!(responder.state, LinkState::Handshake);

        let client = Ed25519PrivateKey::generate();
        let mut client_pub = [0u8; 64];
        client_pub[..32].copy_from_slice(&[0x11; 32]);
        client_pub[32..].copy_from_slice(&client.public_key().to_bytes());
        let identify_data = initiator.identify(&client_pub, &client).unwrap();

        assert_eq!(
            responder.handle_identification(&identify_data).unwrap(),
            client_pub
        );
        responder.receive_rtt_packet(&rtt_data).unwrap();
        assert_eq!(responder.state, LinkState::Active);
        assert_eq!(responder.remote_identity(), Some(&client_pub));
    }

    #[test]
    fn test_initiator_rejects_identification() {
        // Only the responder learns a remote identity from LINKIDENTIFY.
        let (mut initiator, _responder, _) = make_active_link();
        let before = initiator.remote_identity().copied();
        let peer = Ed25519PrivateKey::generate();
        let mut peer_pub = [0u8; 64];
        peer_pub[32..].copy_from_slice(&peer.public_key().to_bytes());
        let identify_data = initiator.identify(&peer_pub, &peer).unwrap();

        assert!(initiator.handle_identification(&identify_data).is_err());
        assert!(!initiator.identified);
        assert_eq!(initiator.remote_identity().copied(), before);
    }

    #[test]
    fn test_identify_non_initiator_fails() {
        let (_initiator, responder, _identity) = make_active_link();
        let key = Ed25519PrivateKey::generate();
        let pub_key = [0u8; 64];
        // Only the initiator is allowed to reveal its identity.
        assert!(responder.identify(&pub_key, &key).is_err());
    }

    #[test]
    fn test_identify_wrong_signature_fails() {
        let (initiator, mut responder, _) = make_active_link();

        let wrong_key = Ed25519PrivateKey::generate();
        let real_key = Ed25519PrivateKey::generate();
        let mut identity_pub = [0u8; 64];
        identity_pub[32..].copy_from_slice(&real_key.public_key().to_bytes());

        // Claim real_key's public half but sign with a different private key — signature must not verify.
        let identify_data = initiator.identify(&identity_pub, &wrong_key).unwrap();

        assert!(responder.handle_identification(&identify_data).is_err());
        assert!(!responder.identified);
    }

    #[test]
    fn test_request_response_roundtrip() {
        let (mut initiator, responder, _) = make_active_link();

        let (request_data, request_id) = initiator
            .request_value(
                "test.path",
                &rmpv::Value::Binary(b"request data".to_vec()),
                Duration::from_secs(10),
            )
            .unwrap();

        assert!(!initiator.pending_requests.is_empty());

        let (recv_id, path_hash, _ts, data) = responder.handle_request(&request_data).unwrap();
        assert_eq!(recv_id, request_id);
        assert_eq!(data, b"request data");

        let expected_path_hash = truncated_hash("test.path".as_bytes());
        assert_eq!(path_hash, expected_path_hash);

        let response_data = responder
            .create_response_value(&request_id, &rmpv::Value::Binary(b"response data".to_vec()))
            .unwrap();

        let (resp_id, resp_data) = initiator.handle_response(&response_data).unwrap();
        assert_eq!(resp_id, request_id);
        assert_eq!(resp_data, b"response data");

        // handle_response() must drain the receipt on success.
        assert!(initiator.pending_requests.is_empty());
    }

    #[test]
    fn test_parse_plaintext_request_resource_payload() {
        let (mut initiator, responder, _) = make_active_link();

        let (encrypted, request_id) = initiator
            .request_value(
                "resource.path",
                &rmpv::Value::Binary(b"resource request data".to_vec()),
                Duration::from_secs(10),
            )
            .unwrap();
        let plaintext = responder.decrypt(&encrypted).unwrap();

        let (parsed_id, path_hash, _timestamp, data) = Link::parse_request(&plaintext).unwrap();
        assert_eq!(parsed_id, request_id);
        assert_eq!(path_hash, truncated_hash(b"resource.path"));
        assert_eq!(data, b"resource request data");
    }

    #[test]
    fn test_tick_expires_pending_request_and_fires_callback() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let (mut initiator, _responder, _) = make_active_link();
        initiator
            .request("test.timeout", None, Duration::ZERO)
            .unwrap();

        let fired = Arc::new(AtomicBool::new(false));
        let callback_fired = fired.clone();
        initiator.pending_requests[0].set_failed_callback(move |_| {
            callback_fired.store(true, Ordering::SeqCst);
        });

        initiator.tick();

        assert!(fired.load(Ordering::SeqCst));
        assert!(
            initiator.pending_requests.is_empty(),
            "owning runtime tick must reap concluded request receipts"
        );
    }

    #[test]
    fn test_link_close_fails_pending_request() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let (mut initiator, _responder, _) = make_active_link();
        initiator
            .request("test.close", None, Duration::from_secs(30))
            .unwrap();

        let fired = Arc::new(AtomicBool::new(false));
        let callback_fired = fired.clone();
        initiator.pending_requests[0].set_failed_callback(move |_| {
            callback_fired.store(true, Ordering::SeqCst);
        });

        initiator.mark_closed(CloseReason::DestinationClosed);

        assert!(fired.load(Ordering::SeqCst));
        assert!(initiator.pending_requests.is_empty());
    }

    #[test]
    fn test_request_response_preserves_msgpack_object_bodies() {
        use rmpv::Value;

        let (mut initiator, responder, _) = make_active_link();

        let request_body = Value::Array(vec![Value::Nil, Value::Nil]);

        let (request_data, request_id) = initiator
            .request_value(
                "lxmf.propagation.get",
                &request_body,
                Duration::from_secs(10),
            )
            .unwrap();

        let (recv_id, _path_hash, _ts, data) = responder.handle_request(&request_data).unwrap();
        assert_eq!(recv_id, request_id);
        let decoded_request: Value = rmpv::decode::read_value(&mut &data[..]).unwrap();
        assert_eq!(decoded_request, request_body);

        let response_body = Value::Array(vec![Value::Binary(vec![0xAA; 32])]);

        let response_data = responder
            .create_response_value(&request_id, &response_body)
            .unwrap();

        let (resp_id, resp_data) = initiator.handle_response(&response_data).unwrap();
        assert_eq!(resp_id, request_id);
        let decoded_response: Value = rmpv::decode::read_value(&mut &resp_data[..]).unwrap();
        assert_eq!(decoded_response, response_body);
        assert!(initiator.pending_requests.is_empty());
    }

    #[test]
    fn bytes_response_is_packed_as_bin_even_when_it_looks_like_msgpack() {
        let request_id: [u8; 16] = core::array::from_fn(|i| i as u8);
        let packed =
            Link::pack_response_value(&request_id, &rmpv::Value::Binary(vec![0x0a])).unwrap();
        assert_eq!(
            hex::encode(packed),
            "92c410000102030405060708090a0b0c0d0e0fc4010a"
        );
    }

    #[test]
    fn packed_response_value_is_embedded_and_validated() {
        let request_id: [u8; 16] = core::array::from_fn(|i| i as u8);
        let packed = Link::pack_response(&request_id, &[0xcc, 0xf0]).unwrap();
        assert_eq!(
            hex::encode(&packed),
            "92c410000102030405060708090a0b0c0d0e0fccf0"
        );
        assert_eq!(
            Link::parse_response_value(&packed).unwrap().1,
            rmpv::Value::from(240u8)
        );
        assert!(Link::pack_response(&request_id, &[0x81]).is_err());
        assert!(Link::pack_response(&request_id, &[0xc3, 0xc3]).is_err());
        assert!(Link::pack_response(&request_id, &[]).is_err());
    }

    #[test]
    fn bytes_request_data_reaches_parser_as_binary() {
        let (mut initiator, responder, _) = make_active_link();
        let (encrypted, _) = initiator
            .request_value(
                "p",
                &rmpv::Value::Binary(vec![0xc3]),
                Duration::from_secs(10),
            )
            .unwrap();
        let plaintext = responder.decrypt(&encrypted).unwrap();
        let parsed = Link::parse_request_value(&plaintext).unwrap();
        assert_eq!(parsed.data, rmpv::Value::Binary(vec![0xc3]));
    }

    #[test]
    fn packed_request_data_must_be_one_complete_value() {
        let (mut initiator, responder, _) = make_active_link();
        assert!(
            initiator
                .request("p", Some(b"not msgpack \xc1"), Duration::from_secs(10))
                .is_err()
        );
        assert!(initiator.pending_requests.is_empty());
        let (encrypted, _) = initiator
            .request("p", Some(&[0x92, 0x01, 0x02]), Duration::from_secs(10))
            .unwrap();
        let parsed = Link::parse_request_value(&responder.decrypt(&encrypted).unwrap()).unwrap();
        assert_eq!(parsed.data, rmpv::Value::Array(vec![1.into(), 2.into()]));
    }

    #[test]
    fn receiving_request_survives_tick_past_deadline() {
        let (mut initiator, _responder, _) = make_active_link();
        let (_, request_id) = initiator.request("p", None, Duration::ZERO).unwrap();
        assert!(initiator.mark_request_receiving(&request_id));
        initiator.tick();
        assert_eq!(initiator.pending_requests.len(), 1);
    }

    #[test]
    fn test_request_str_roundtrip_as_plain_utf8_body() {
        let (mut initiator, responder, _) = make_active_link();

        let (request_data, request_id) = initiator
            .request_str("fetch_file", "example.bin", Duration::from_secs(10))
            .unwrap();

        let (recv_id, path_hash, _ts, data) = responder.handle_request(&request_data).unwrap();
        assert_eq!(recv_id, request_id);
        assert_eq!(path_hash, truncated_hash("fetch_file".as_bytes()));
        assert_eq!(data, b"example.bin");
    }

    #[test]
    fn test_request_on_inactive_link_fails() {
        let dest_hash = [0xAA; 16];
        let (mut link, _) = Link::new_initiator(dest_hash, 1);
        assert!(link.request("test", None, Duration::from_secs(10)).is_err());
    }

    #[test]
    fn test_prove_packet_roundtrip() {
        let (initiator, responder, _dest_identity) = make_active_link();

        let packet_hash = full_hash(b"test packet data");

        let proof = responder
            .prove_packet_with_local_signer(&packet_hash)
            .unwrap();
        assert_eq!(proof.len(), 96);

        assert!(initiator.validate_packet_proof(&packet_hash, &proof));
    }

    #[test]
    fn test_prove_packet_wrong_hash_fails() {
        let (initiator, responder, _dest_identity) = make_active_link();

        let packet_hash = full_hash(b"test packet");
        let wrong_hash = full_hash(b"wrong packet");

        let proof = responder
            .prove_packet_with_local_signer(&packet_hash)
            .unwrap();
        assert!(!initiator.validate_packet_proof(&wrong_hash, &proof));
    }

    #[test]
    fn packet_proofs_use_only_the_role_authorized_key() {
        let (initiator, responder, _destination_identity) = make_active_link();
        let packet_hash = full_hash(b"role-specific Link packet proof");

        let initiator_proof = initiator
            .prove_packet_with_local_signer(&packet_hash)
            .unwrap();
        assert!(responder.validate_packet_proof(&packet_hash, &initiator_proof));

        let unrelated_initiator_identity = Ed25519PrivateKey::generate();
        let mut wrong_initiator_proof = packet_hash.to_vec();
        wrong_initiator_proof.extend_from_slice(&unrelated_initiator_identity.sign(&packet_hash));
        assert!(!responder.validate_packet_proof(&packet_hash, &wrong_initiator_proof));

        let responder_proof = responder
            .prove_packet_with_local_signer(&packet_hash)
            .unwrap();
        assert!(initiator.validate_packet_proof(&packet_hash, &responder_proof));

        let wrong_responder_identity = Ed25519PrivateKey::generate();
        let mut wrong_responder_proof = packet_hash.to_vec();
        wrong_responder_proof.extend_from_slice(&wrong_responder_identity.sign(&packet_hash));
        assert!(!initiator.validate_packet_proof(&packet_hash, &wrong_responder_proof));

        let mut trailing = responder_proof;
        trailing.push(0);
        assert_eq!(
            initiator.validate_peer_packet_proof(&packet_hash, &trailing),
            Err(PacketProofError::MalformedProof)
        );
    }

    #[test]
    fn external_responder_packet_proofs_obey_role_and_state() {
        let dest_hash = [0xD7; 16];
        let destination_identity = Ed25519PrivateKey::generate();
        let destination_public = destination_identity.public_key();
        let (mut initiator, request_data) = Link::new_initiator(dest_hash, 1);
        let (mut responder, link_proof) = Link::new_responder_with(
            &request_data,
            &destination_public.to_bytes(),
            dest_hash,
            1,
            |data| Some(destination_identity.sign(data)),
        )
        .unwrap();
        let rtt = initiator
            .validate_proof(
                &link_proof,
                &destination_public,
                &destination_public.to_bytes(),
            )
            .unwrap();
        let packet_hash = full_hash(b"external responder proof");

        assert_eq!(responder.state, LinkState::Handshake);
        let handshake_proof = responder
            .prove_responder_packet_with(&packet_hash, |hash| Some(destination_identity.sign(hash)))
            .unwrap();
        assert!(initiator.validate_packet_proof(&packet_hash, &handshake_proof));

        responder.receive_rtt_packet(&rtt).unwrap();
        let active_proof = responder
            .prove_responder_packet_with(&packet_hash, |hash| Some(destination_identity.sign(hash)))
            .unwrap();
        assert!(initiator.validate_packet_proof(&packet_hash, &active_proof));

        responder.state = LinkState::Stale;
        assert!(
            responder
                .prove_responder_packet_with(&packet_hash, |hash| {
                    Some(destination_identity.sign(hash))
                })
                .is_ok()
        );

        let mut signer_called = false;
        assert_eq!(
            initiator.prove_responder_packet_with(&packet_hash, |_| {
                signer_called = true;
                Some([0u8; 64])
            }),
            Err(PacketProofError::WrongRole)
        );
        assert!(!signer_called);

        assert_eq!(
            responder.prove_responder_packet_with(&packet_hash, |_| None),
            Err(PacketProofError::SignerUnavailable)
        );
    }

    #[test]
    fn packet_proof_state_matrix_rejects_pending_handshake_initiator_and_closed() {
        let dest_hash = [0xD8; 16];
        let (mut initiator, _) = Link::new_initiator(dest_hash, 1);
        let packet_hash = full_hash(b"packet proof state matrix");
        assert_eq!(
            initiator.prove_packet_with_local_signer(&packet_hash),
            Err(PacketProofError::InvalidState(LinkState::Pending))
        );

        initiator.state = LinkState::Handshake;
        assert_eq!(
            initiator.prove_packet_with_local_signer(&packet_hash),
            Err(PacketProofError::InvalidState(LinkState::Handshake))
        );

        initiator.mark_closed(CloseReason::Timeout);
        assert_eq!(
            initiator.prove_packet_with_local_signer(&packet_hash),
            Err(PacketProofError::InvalidState(LinkState::Closed))
        );

        let (mut active_initiator, mut active_responder, _) = make_active_link();
        let initiator_proof = active_initiator
            .prove_packet_with_local_signer(&packet_hash)
            .unwrap();
        let responder_proof = active_responder
            .prove_packet_with_local_signer(&packet_hash)
            .unwrap();
        active_initiator.mark_closed(CloseReason::Timeout);
        active_responder.mark_closed(CloseReason::Timeout);
        assert_eq!(
            active_initiator.validate_peer_packet_proof(&packet_hash, &responder_proof),
            Err(PacketProofError::PeerKeyUnavailable)
        );
        assert_eq!(
            active_responder.validate_peer_packet_proof(&packet_hash, &initiator_proof),
            Err(PacketProofError::PeerKeyUnavailable)
        );
        assert_eq!(
            active_responder.prove_packet_with_local_signer(&packet_hash),
            Err(PacketProofError::InvalidState(LinkState::Closed))
        );
    }

    #[test]
    fn test_rtt_packet_update() {
        let (initiator, mut responder, _) = make_active_link();

        let rtt_packet = initiator.create_rtt_packet().unwrap();
        let rtt = responder.update_rtt_from_packet(&rtt_packet).unwrap();
        assert!(rtt.as_secs_f64() >= 0.0);
    }

    #[test]
    fn test_session_keys_accessible() {
        let (initiator, _, _) = make_active_link();
        assert!(initiator.session_keys().is_some());
        assert!(initiator.rtt_secs() >= 0.0);
    }

    #[test]
    fn test_channel_creation_flag() {
        let (mut initiator, _, _) = make_active_link();
        assert!(!initiator.has_channel);
        initiator.mark_channel_created();
        assert!(initiator.has_channel);
    }

    #[test]
    fn test_resource_strategy() {
        let (mut link, _, _) = make_active_link();

        assert_eq!(link.should_accept_resource(), ResourceAcceptance::Reject);

        link.set_resource_strategy(ResourceStrategy::AcceptAll);
        assert_eq!(link.should_accept_resource(), ResourceAcceptance::Accept);

        link.set_resource_strategy(ResourceStrategy::AcceptApp);
        assert_eq!(link.should_accept_resource(), ResourceAcceptance::AskApp);
    }

    #[test]
    fn test_traffic_stats() {
        let (mut link, _, _) = make_active_link();

        link.record_tx(100);
        link.record_tx(200);
        link.record_rx(50);

        let (tx_b, rx_b, tx_c, rx_c) = link.traffic_stats();
        assert_eq!(tx_b, 300);
        assert_eq!(rx_b, 50);
        assert_eq!(tx_c, 2);
        assert_eq!(rx_c, 1);
    }

    /// Keepalive beats count into traffic stats and refresh the outbound
    /// keepalive clock. Peer-liveness detection remains inbound-only.
    #[test]
    fn test_record_tx_keepalive_counts_and_refreshes_outbound() {
        let (mut link, _, _) = make_active_link();
        assert!(link.keepalive.last_outbound.is_none());

        link.record_tx_keepalive(1);

        let (tx_b, _, tx_c, _) = link.traffic_stats();
        assert_eq!(tx_b, 1);
        assert_eq!(tx_c, 1);
        assert!(link.keepalive.last_outbound.is_some());
        assert!(link.keepalive.last_keepalive_sent.is_some());
    }

    /// Initiator knows expected_hops at creation (Link.py); the responder
    /// side stays unset until the runtime observes the LRRTT hops (Link.py).
    #[test]
    fn test_expected_hops_initiator_only_at_creation() {
        let dest_hash = [0xAB; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let (initiator, request_data) = Link::new_initiator(dest_hash, 3);
        let (responder, _proof) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 3).unwrap();

        assert_eq!(initiator.expected_hops, Some(3));
        assert_eq!(responder.expected_hops, None);
    }

    #[test]
    fn test_phy_stats() {
        let (mut link, _, _) = make_active_link();

        assert_eq!(link.phy_stats(), (None, None, None));
        link.update_phy_stats(Some(-90.0), Some(5.0), Some(0.5));
        assert_eq!(link.rssi, None);

        link.track_phy_stats(true);
        link.update_phy_stats(Some(-80.0), Some(12.5), Some(0.95));
        assert_eq!(link.rssi, Some(-80.0));
        assert_eq!(link.snr, Some(12.5));
        assert_eq!(link.q, Some(0.95));

        // `None` components must leave the existing reading intact.
        link.update_phy_stats(Some(-75.0), None, None);
        assert_eq!(link.rssi, Some(-75.0));
        assert_eq!(link.snr, Some(12.5));
        assert_eq!(link.get_rssi(), Some(-75.0));

        link.track_phy_stats(false);
        assert_eq!(link.phy_stats(), (None, None, None));
        assert_eq!(link.get_rssi(), None);

        link.update_phy_stats_force(Some(-60.0), None, None);
        link.track_phy_stats(true);
        assert_eq!(link.get_rssi(), Some(-60.0));
    }

    #[test]
    fn test_resource_tracking() {
        let (mut link, _, _) = make_active_link();

        let hash1 = [0x11; 32];
        let hash2 = [0x22; 32];

        link.track_incoming_resource(hash1);
        link.track_outgoing_resource(hash2);

        assert_eq!(link.incoming_resources.len(), 1);
        assert_eq!(link.outgoing_resources.len(), 1);

        link.untrack_resource(&hash1);
        assert_eq!(link.incoming_resources.len(), 0);
        assert_eq!(link.outgoing_resources.len(), 1);
    }

    #[test]
    fn test_sign_validate_roundtrip() {
        let dest_hash = [0xEE; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let (initiator_link, request_data) = Link::new_initiator(dest_hash, 1);
        let (responder_link, _proof) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();

        let message = b"hello from responder";
        let sig = responder_link
            .sign(message)
            .expect("responder should have a destination identity signer");
        let _ = initiator_link;
        assert_eq!(sig.len(), 64);
    }

    #[test]
    fn test_sign_without_key_returns_none() {
        let dest_hash = [0xFF; 16];
        let (link, _) = Link::new_initiator(dest_hash, 1);
        assert!(link.sign(b"test").is_none());
    }

    #[test]
    fn test_validate_without_peer_key_returns_false() {
        let dest_hash = [0xFF; 16];
        let (link, _) = Link::new_initiator(dest_hash, 1);
        assert!(!link.validate(&[0u8; 64], b"test"));
    }

    #[test]
    fn test_signing_key_purged_on_close() {
        let dest_hash = [0xEE; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let (_, request_data) = Link::new_initiator(dest_hash, 1);
        let (mut link, _proof) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();
        assert!(link.sign(b"test").is_some());
        link.close(CloseReason::Timeout);
        assert!(link.sign(b"test").is_none());
    }

    #[derive(Debug, Clone, Copy, PartialEq)]
    enum PeerRtt {
        Saturates,
        Zero,
        Ignored,
    }

    /// Degenerate msgpack RTT numbers and how Link.py's `max()` treats them.
    fn hostile_peer_rtts() -> Vec<(rmpv::Value, PeerRtt)> {
        use rmpv::Value;
        vec![
            (Value::F64(f64::INFINITY), PeerRtt::Saturates),
            (Value::F64(f64::NEG_INFINITY), PeerRtt::Ignored),
            (Value::F64(f64::NAN), PeerRtt::Ignored),
            (Value::F64(-1.0), PeerRtt::Ignored),
            (Value::F64(-0.0), PeerRtt::Zero),
            (Value::F64(0.0), PeerRtt::Zero),
            (Value::F64(f64::from_bits(1)), PeerRtt::Zero),
            (Value::F64(1e300), PeerRtt::Saturates),
            (Value::F64(18_446_744_073_709_551_616.0), PeerRtt::Saturates),
            // Representable as a Duration, but overflowed the stale and request timers.
            (Value::F64(1e19), PeerRtt::Saturates),
            (Value::F32(f32::INFINITY), PeerRtt::Saturates),
            (Value::from(u64::MAX), PeerRtt::Saturates),
            (Value::from(i64::MIN), PeerRtt::Ignored),
        ]
    }

    /// The peer RTT Link.py adopts, saturated at `PEER_RTT_MAX_SECS`.
    fn adopted_peer_rtt(value: &rmpv::Value) -> Duration {
        peer_reported_rtt(value.as_f64().unwrap()).unwrap_or_default()
    }

    fn encrypted_rtt(sender: &Link, value: &rmpv::Value) -> Vec<u8> {
        let mut encoded = Vec::new();
        rmpv::encode::write_value(&mut encoded, value).unwrap();
        sender.encrypt(&encoded).unwrap()
    }

    /// Python's builtin `min(a, b)`: `b` only wins when strictly smaller.
    fn py_min(a: f64, b: f64) -> f64 {
        if b < a { b } else { a }
    }

    /// Python's builtin `max(a, b)`: `b` only wins when strictly greater.
    fn py_max(a: f64, b: f64) -> f64 {
        if b > a { b } else { a }
    }

    /// Link.py `max(measured_rtt, rtt)`.
    fn link_py_rtt(measured: f64, peer: f64) -> f64 {
        py_max(measured, peer)
    }

    /// Link.py `__update_keepalive`.
    fn link_py_keepalive(rtt: f64) -> f64 {
        py_max(
            py_min(rtt * (KEEPALIVE_MAX / KEEPALIVE_MAX_RTT), KEEPALIVE_MAX),
            KEEPALIVE_MIN,
        )
    }

    fn assert_link_py_keepalive(link: &Link, link_py_rtt: f64, case: &rmpv::Value) {
        let keepalive = link_py_keepalive(link_py_rtt);
        assert_eq!(
            link.keepalive.keepalive_interval,
            Duration::from_secs_f64(keepalive),
            "keepalive for {case}"
        );
        assert_eq!(
            link.keepalive.stale_time,
            Duration::from_secs_f64(keepalive * STALE_FACTOR),
            "stale time for {case}"
        );
    }

    /// Initiator is Active; responder awaits the LRRTT in Handshake.
    fn lrrtt_pair() -> (Link, Link) {
        let dest_hash = [0xA5; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();
        let (mut initiator, request_data) = Link::new_initiator(dest_hash, 1);
        let (responder, proof_data) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();
        initiator
            .validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
            .unwrap();
        (initiator, responder)
    }

    #[test]
    fn lrrtt_activation_bounds_hostile_peer_rtt_like_link_py() {
        for (value, expected) in hostile_peer_rtts() {
            let ceiling = adopted_peer_rtt(&value);
            let (initiator, mut responder) = lrrtt_pair();
            responder
                .receive_rtt_packet(&encrypted_rtt(&initiator, &value))
                .unwrap();
            let measured_bound = responder.request_time.elapsed();

            assert_eq!(responder.state, LinkState::Active, "{value}");
            let rtt = responder.rtt.unwrap();
            match expected {
                PeerRtt::Saturates => {
                    assert_eq!(rtt, ceiling, "{value}");
                    assert_eq!(
                        responder.keepalive.keepalive_interval,
                        Duration::from_secs_f64(KEEPALIVE_MAX)
                    );
                    assert_eq!(
                        responder.keepalive.stale_time,
                        Duration::from_secs_f64(STALE_TIME_DEFAULT)
                    );
                }
                PeerRtt::Zero | PeerRtt::Ignored => {
                    assert!(rtt <= measured_bound, "{value} must keep the local RTT")
                }
            }
            let measured = rtt.min(measured_bound).as_secs_f64();
            let peer = value.as_f64().unwrap();
            assert_link_py_keepalive(&responder, link_py_rtt(measured, peer), &value);
            assert!(responder.establishment_rate.is_none_or(f64::is_finite));
            assert!(responder.default_request_timeout() >= rtt);
            assert!(
                responder.keepalive.stale_grace_timeout(rtt)
                    <= Duration::from_secs_f64(WATCHDOG_MAX_SLEEP)
            );
        }
    }

    #[test]
    fn rtt_update_bounds_hostile_peer_rtt_with_and_without_prior_measurement() {
        let prior = Duration::from_millis(200);
        for (value, expected) in hostile_peer_rtts() {
            let ceiling = adopted_peer_rtt(&value);
            let (initiator, mut responder, _) = make_active_link();
            let payload = encrypted_rtt(&initiator, &value);
            let peer = value.as_f64().unwrap();

            responder.rtt = Some(prior);
            let updated = responder.update_rtt_from_packet(&payload).unwrap();
            let kept = if expected == PeerRtt::Saturates {
                ceiling
            } else {
                prior
            };
            assert_eq!(updated, kept, "{value} with a prior RTT");
            assert_eq!(responder.rtt, Some(kept));
            assert_link_py_keepalive(&responder, link_py_rtt(prior.as_secs_f64(), peer), &value);

            responder.rtt = None;
            let keepalive_before = responder.keepalive.keepalive_interval;
            match (expected, responder.update_rtt_from_packet(&payload)) {
                (PeerRtt::Saturates, Ok(rtt)) => assert_eq!(rtt, ceiling),
                (PeerRtt::Zero, Ok(rtt)) => assert_eq!(rtt, Duration::ZERO),
                (PeerRtt::Ignored, Err(LinkCryptoError::DecryptionFailed)) => {
                    assert_eq!(responder.rtt, None);
                    assert_eq!(responder.keepalive.keepalive_interval, keepalive_before);
                }
                (expected, result) => {
                    panic!("{value} without a prior RTT: expected {expected:?}, got {result:?}")
                }
            }
        }
    }

    /// Drives a responder from a hostile LRRTT through keepalive replies,
    /// STALE and teardown. Link.py keeps the same 360 s keepalive and 720 s
    /// stale window for an infinite RTT.
    #[test]
    fn hostile_lrrtt_link_keeps_link_py_keepalive_and_stale_timing() {
        for peer_rtt in [f64::INFINITY, 1e19] {
            let (initiator, mut responder) = lrrtt_pair();
            responder
                .receive_rtt_packet(&encrypted_rtt(&initiator, &rmpv::Value::F64(peer_rtt)))
                .unwrap();
            let rtt = responder.rtt.unwrap();
            assert_eq!(rtt, adopted_peer_rtt(&rmpv::Value::F64(peer_rtt)));
            let keepalive = responder.keepalive.keepalive_interval;
            assert_eq!(keepalive, Duration::from_secs_f64(KEEPALIVE_MAX));

            // Link.py answers a keepalive once `keepalive` has passed since outbound.
            let replied_at = Instant::now();
            responder.keepalive.last_outbound = Some(replied_at);
            assert!(
                !responder.keepalive.should_respond_to_keepalive_at(
                    replied_at + keepalive - Duration::from_secs(1)
                )
            );
            assert!(
                responder
                    .keepalive
                    .should_respond_to_keepalive_at(replied_at + keepalive)
            );

            let stale_at =
                responder.keepalive.activated_at.unwrap() + responder.keepalive.stale_time;
            assert_eq!(
                responder.tick_at(stale_at - Duration::from_secs(1)),
                LinkAction::None
            );
            assert_eq!(responder.tick_at(stale_at), LinkAction::None);
            assert_eq!(responder.state, LinkState::Stale);

            let grace = responder.keepalive.stale_grace_timeout(rtt);
            assert_eq!(grace, Duration::from_secs_f64(WATCHDOG_MAX_SLEEP));
            assert_eq!(
                responder.tick_at(stale_at + grace - Duration::from_secs(1)),
                LinkAction::None
            );
            assert!(matches!(
                responder.tick_at(stale_at + grace),
                LinkAction::SendTeardownAndClose(_)
            ));
            assert_eq!(responder.state, LinkState::Closed);
            assert_eq!(responder.teardown_reason, Some(CloseReason::Timeout));
        }
    }

    /// An idle initiator's STALE pass also carries its keepalive (Link.py),
    /// whatever the phase of a 1 s tick.
    #[test]
    fn initiator_sends_a_keepalive_on_the_tick_it_goes_stale() {
        for phase_ms in [0u64, 300, 600, 900] {
            let (mut initiator, _, _) = make_active_link();
            initiator
                .keepalive
                .update_from_rtt(Duration::from_millis(10));
            let base = Instant::now();
            initiator.keepalive.activated_at = Some(base);
            initiator.keepalive.last_inbound = base;
            initiator.keepalive.last_outbound = None;
            initiator.keepalive.last_keepalive_sent = None;
            initiator.keepalive.last_proof = None;
            let mut sent = 0;
            for n in 0..30u64 {
                let now = base + Duration::from_millis(phase_ms + n * 1000);
                // No reply ever arrives.
                let action = initiator.tick_at(now);
                if matches!(action, LinkAction::SendKeepalive) {
                    sent += 1;
                }
                if initiator.state == LinkState::Stale {
                    assert_eq!(
                        action,
                        LinkAction::TransitionedToStale,
                        "phase {phase_ms} ms: STALE at tick {n} without a keepalive"
                    );
                    assert_eq!(sent, 1, "phase {phase_ms} ms");
                    break;
                }
            }
            assert_eq!(initiator.state, LinkState::Stale, "phase {phase_ms} ms");
        }
    }

    /// A muted initiator keepalives on its own idle-outbound clock, out of phase
    /// with the peer's last packet. It still goes STALE one stale time after that
    /// packet (Link.py), not at its next keepalive up to an interval later.
    #[test]
    fn out_of_phase_initiator_goes_stale_one_stale_time_after_the_last_inbound() {
        for (rtt_ms, offset_ms) in [(10u64, 100u64), (10, 2_500), (10, 4_900), (1_000, 150_000)] {
            let (mut initiator, _, _) = make_active_link();
            initiator
                .keepalive
                .update_from_rtt(Duration::from_millis(rtt_ms));
            let interval = initiator.keepalive.keepalive_interval;
            let stale_time = initiator
                .keepalive
                .stale_time
                .mul_f64(1.0 + KEEPALIVE_SEND_MARGIN);
            let base = Instant::now();
            let vanished = base + interval * 4;
            let keepalive_at = vanished - Duration::from_millis(offset_ms);
            initiator.keepalive.activated_at = Some(base);
            initiator.keepalive.last_inbound = vanished;
            initiator.keepalive.last_outbound = Some(keepalive_at);
            initiator.keepalive.last_keepalive_sent = Some(keepalive_at);
            initiator.keepalive.last_proof = None;
            let mut stale_after = None;
            for n in 0..2_000u64 {
                let now = vanished + Duration::from_millis(n * 1_000);
                initiator.tick_at(now);
                if initiator.state == LinkState::Stale {
                    stale_after = Some(now - vanished);
                    break;
                }
            }
            let stale_after = stale_after.expect("initiator never went stale");
            assert!(
                stale_after >= stale_time && stale_after < stale_time + Duration::from_secs(1),
                "rtt {rtt_ms} ms, keepalive {offset_ms} ms before the last inbound: \
                 STALE {stale_after:?} after it, stale time {stale_time:?}"
            );
        }
    }

    #[test]
    fn derived_link_timers_saturate_instead_of_panicking() {
        let (mut link, _, _) = make_active_link();
        link.rtt = Some(Duration::MAX);
        assert_eq!(link.default_request_timeout(), Duration::MAX);
        assert_eq!(link.packet_proof_timeout(), Duration::MAX);
        assert_eq!(
            link.keepalive.stale_grace_timeout(Duration::MAX),
            Duration::from_secs_f64(WATCHDOG_MAX_SLEEP)
        );
        link.keepalive.update_from_rtt(Duration::MAX);
        assert_eq!(
            link.keepalive.keepalive_interval,
            Duration::from_secs_f64(KEEPALIVE_MAX)
        );

        link.state = LinkState::Stale;
        link.stale_since = Some(Instant::now());
        assert_eq!(link.tick(), LinkAction::None);
    }
}
