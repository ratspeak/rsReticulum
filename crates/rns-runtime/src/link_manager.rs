//! Responder-side Reticulum Links: handshakes, encrypted packets, Channels,
//! requests and Resources. [`LinkManager`] owns the per-Link state and timers.
//! Run it continuously, or combine `step`/`try_step` with periodic `tick` calls.
//!
//! Configure application admission and event receivers before running. Request
//! allow-lists, ordinary-packet proof policy and ordinary-Resource acceptance
//! are separate controls; verifying a LinkIdentify does not authorize every
//! operation. Callbacks run on the manager task and must return promptly.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub use crate::deferred_request::{
    DeferredAdmission, DeferredRequestResponder, DeferredResponseError, DeferredResponseOutcome,
};
use crate::inbound_link_packet::{
    APPLICATION_PACKET_LIFETIME, Decision, PacketDispatch, PacketEpoch, PendingInboundPacket,
};
pub use crate::inbound_link_packet::{
    InboundLinkPacket, LinkPacketConfigurationError, LinkPacketReceipt, LinkPacketReceiptOutcome,
    LinkPacketRejection,
};
use crate::resource_source::{
    AutoCompress, PreparedResourceSegment, PreparedResourceSource, ResourceOptions, ResourceSource,
    ResourceSourceError,
};
use crate::resource_spool::ResourceSpool;
use bytes::Bytes;
use rns_identity::destination::ProofStrategy;
use tokio::sync::{mpsc, oneshot, watch};

use crate::link_session::{
    LinkSessionResourceError, LinkSessionResourceReceipt, PacketDeliveryOutcome,
};

use rns_crypto::ed25519::Ed25519PrivateKey;
use rns_crypto::sha::truncated_hash;
use rns_identity::destination::{AllowPolicy, DefaultAppData, DestType, Destination, Direction};
use rns_identity::identity::Identity;
use rns_identity::ratchet::PersistentRatchetRing;
use rns_link::link::{
    CloseReason, Link, LinkAction, LinkRole, LinkState, PacketProofError, ResourceStrategy,
};
use rns_protocol::channel::{ChannelError, HandlerId, LinkChannel, MessageCallback};
use rns_protocol::channel_message::{MessageBase, SMT_STREAM_DATA, SYSTEM_MESSAGE_TYPE_MIN};
use rns_protocol::resource::{
    DEFAULT_INBOUND_REASSEMBLY_LIMIT, InboundTransfer, MAX_EFFICIENT_SIZE, MultiSegmentInbound,
    MultiSegmentOutbound, OutboundTransfer, TransferAction,
};
use rns_protocol::resource_adv::ResourceAdvertisement;
use rns_transport::link_endpoint_dispatch::{
    LINK_ENDPOINT_ADMISSION_TIMEOUT_MAX, LinkEndpointDispatchCancellation,
};
use rns_transport::link_messages::{AnnounceRequest, DestinationEvent};
use rns_transport::messages::{
    InterfaceId, LinkEndpointBindResult, LinkEndpointBinding, LinkEndpointLifecycleEvent,
    LinkEndpointRole, LinkEndpointSendResult, LinkEndpointUnbindResult, OutboundRequest,
    TransportMessage, TransportQuery,
};

const MAX_PENDING_DESTINATION_ANNOUNCES: usize = 256;
/// How long an announce asked for in its predecessor's second waits (Destination.py).
const TIMEBASE_DEFER: std::time::Duration = std::time::Duration::from_millis(2500);
/// Link proofs and Resource control packets are emitted after local protocol
/// state has already advanced. Retain a bounded ordered tail when transport
/// ingress is momentarily full so the peer is not left waiting for evidence
/// or flow-control that this manager already committed to sending.
const MAX_PENDING_LINK_CONTROL: usize = 256;

/// Legacy application channels are bounded for API compatibility, but these
/// notifications represent terminal protocol facts. Retain them across local
/// backpressure instead of silently losing a validated proof or Link close.
enum LegacyTerminalNotification {
    PacketProof(LinkPacketProof),
    ResourceProof(LinkResourceProof),
    LinkClosed([u8; 16]),
}

/// Remaining segments of an outbound split Resource: prepared up front, or
/// read from a source on the blocking pool one segment ahead of the transfer.
enum OutboundSplitQueue {
    Prebuilt(VecDeque<OutboundTransfer>),
    Source(Box<StreamedSegments>),
}

/// A streamed source between segments. The source is absent while a blocking
/// job prepares the next segment, as Resource prepares it while advertising.
#[derive(Default)]
struct StreamedSegments {
    source: Option<Box<PreparedResourceSource>>,
    ready: Option<Box<OutboundTransfer>>,
    /// The current segment was proved before the next one was ready.
    proved: bool,
    failed: Option<String>,
}

enum NextSegment {
    Start {
        transfer: Box<OutboundTransfer>,
        prepare: Option<Box<PreparedResourceSource>>,
        exhausted: bool,
    },
    Pending,
    Done,
    Failed(String),
}

/// An outbound Resource admitted while another one holds the link, as a
/// Python Resource waits in `QUEUED` until the link is ready for it.
struct QueuedOutboundResource {
    resource_id: [u8; 32],
    first: OutboundTransfer,
    rest: Option<OutboundSplitQueue>,
}

/// Bound on outbound Resources waiting for a link, matching the lxmd bridge.
const MAX_QUEUED_OUTBOUND_RESOURCES: usize = 256;

impl OutboundSplitQueue {
    /// What to do once the current segment is proved.
    fn next(&mut self) -> NextSegment {
        match self {
            Self::Prebuilt(queue) => match queue.pop_front() {
                Some(transfer) => NextSegment::Start {
                    transfer: Box::new(transfer),
                    prepare: None,
                    exhausted: queue.is_empty(),
                },
                None => NextSegment::Done,
            },
            Self::Source(streamed) => {
                if let Some(reason) = streamed.failed.take() {
                    return NextSegment::Failed(reason);
                }
                let Some(transfer) = streamed.ready.take() else {
                    streamed.proved = true;
                    return NextSegment::Pending;
                };
                let prepare = streamed
                    .source
                    .take()
                    .filter(|source| !source.is_exhausted());
                NextSegment::Start {
                    transfer,
                    exhausted: prepare.is_none(),
                    prepare,
                }
            }
        }
    }
}

enum SegmentJobOutput {
    First(Result<(Box<PreparedResourceSource>, PreparedResourceSegment), String>),
    Next(
        Box<PreparedResourceSource>,
        Result<PreparedResourceSegment, String>,
    ),
}

enum SegmentJobKind {
    First {
        request_id: [u8; 16],
        lease: Option<Arc<crate::deferred_request::RequestLease>>,
    },
    Next {
        resource_id: [u8; 32],
    },
}

/// File response work running on the blocking pool.
struct SegmentJob {
    link_id: [u8; 16],
    kind: SegmentJobKind,
    output: oneshot::Receiver<SegmentJobOutput>,
}

const NIL: u8 = 0xc0;

/// Why a request handler's reply was not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReplyError {
    #[error("reply is not exactly one MessagePack value")]
    NotOneValue,
    #[error("reply could not be packed")]
    Pack,
}

fn pack_reply(request_id: &[u8; 16], packed_value: &[u8]) -> Result<Vec<u8>, ReplyError> {
    if rns_link::link::decode_single_value(packed_value).is_none() {
        return Err(ReplyError::NotOneValue);
    }
    Link::pack_response(request_id, packed_value).map_err(|_| ReplyError::Pack)
}

/// Run a request handler on the manager task. A panic fails only that request
/// with no response, as an exception ends Link.handle_request's thread.
fn run_request_handler(
    link_id: [u8; 16],
    request_id: [u8; 16],
    handler: impl FnOnce() -> RequestOutcome,
) -> RequestOutcome {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(handler)).unwrap_or_else(|_| {
        tracing::error!(
            link_id = hex::encode(link_id),
            request_id = hex::encode(request_id),
            "link request handler panicked; no response sent"
        );
        RequestOutcome::Drop
    })
}

fn prepare_next_segment(
    source: &mut PreparedResourceSource,
    keys: &rns_link::key_derivation::LinkKeys,
    rtt: std::time::Duration,
    link_sdu: usize,
) -> Result<PreparedResourceSegment, String> {
    source
        .next_segment(keys, rtt, link_sdu)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "Resource source ended early".to_string())
}

/// Run `job` on the blocking pool and wake the manager when it is done.
fn spawn_segment_job(
    notify: &Arc<tokio::sync::Notify>,
    job: impl FnOnce() -> SegmentJobOutput + Send + 'static,
) -> oneshot::Receiver<SegmentJobOutput> {
    let (output_tx, output) = oneshot::channel();
    let notify = Arc::clone(notify);
    let run = move || {
        let _ = output_tx.send(job());
        notify.notify_one();
    };
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => {
            runtime.spawn_blocking(run);
        }
        // Manual loops without a runtime prepare inline.
        Err(_) => run(),
    }
    output
}

struct ActiveLink {
    link: Link,
    _interface_id: u64,
    interface_owner: Option<rns_transport::messages::InterfaceOwnerId>,
    endpoint_authority: Option<rns_transport::link_endpoint_dispatch::LinkEndpointDispatchToken>,
    /// Created lazily on first CHANNEL packet.
    channel: Option<LinkChannel>,
    inbound_resources: HashMap<[u8; 32], InboundTransfer>,
    outbound_resources: HashMap<[u8; 32], OutboundTransfer>,
    outbound_split_queues: HashMap<[u8; 32], OutboundSplitQueue>,
    /// Split-resource reassembly keyed by `original_hash`; dropped on full delivery or cancel.
    inbound_split_resources: HashMap<[u8; 32], MultiSegmentInbound>,
    /// Reverse index per-segment `resource_hash` → coordinator; routes assembled
    /// bytes without re-parsing the ADV.
    segment_routing: HashMap<[u8; 32], SegmentRoute>,
    /// Files of inbound Resources above the in-memory limit, keyed by logical
    /// hash. Dropping an entry removes its partial file.
    inbound_spools: HashMap<[u8; 32], ResourceSpool>,
    /// The Link's packet callback, moved onto its own thread at the first packet.
    packet_delivery: Option<crate::link_packet_delivery::PacketDelivery>,
}

struct PendingResponderEndpointBind {
    ownership: ResponderEndpointOwnership,
    result_rx: ResponderBindReceiver,
    register_link: TransportMessage,
    proof: TransportMessage,
    proof_len: usize,
}

enum ResponderBindReceiver {
    Legacy(
        oneshot::Receiver<LinkEndpointBindResult>,
        Option<Result<LinkEndpointBindResult, oneshot::error::RecvError>>,
    ),
    Exact(rns_transport::link_endpoint_dispatch::LinkEndpointDispatchBindReceipt),
}

impl ResponderBindReceiver {
    /// Readiness without consuming the reply; `try_recv` still publishes it.
    fn poll_ready(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<()> {
        use std::future::Future;
        match self {
            Self::Legacy(rx, ready) => {
                if ready.is_none()
                    && let std::task::Poll::Ready(result) = std::pin::Pin::new(rx).poll(cx)
                {
                    *ready = Some(result);
                }
                if ready.is_some() {
                    std::task::Poll::Ready(())
                } else {
                    std::task::Poll::Pending
                }
            }
            Self::Exact(receipt) => receipt.poll_ready(cx),
        }
    }

    fn try_recv(
        &mut self,
    ) -> Result<
        (
            LinkEndpointBindResult,
            Option<rns_transport::link_endpoint_dispatch::LinkEndpointDispatchToken>,
        ),
        oneshot::error::TryRecvError,
    > {
        match self {
            Self::Legacy(rx, ready) => match ready.take() {
                Some(result) => result
                    .map(|result| (result, None))
                    .map_err(|_| oneshot::error::TryRecvError::Closed),
                None => rx.try_recv().map(|result| (result, None)),
            },
            Self::Exact(rx) => rx.try_recv().map(|result| match result {
                Ok(token) => (LinkEndpointBindResult::Bound, Some(token)),
                Err(result) => (result, None),
            }),
        }
    }
}

/// Answers a send without a receipt once transport has admitted it.
pub(crate) type AdmissionReply =
    oneshot::Sender<Result<crate::link_session::PacketAdmission, LinkSendError>>;

struct PendingPacketDispatch {
    receipt: LinkPacketSendReceipt,
    /// False for a send without a receipt: no proof accounting.
    receipted: bool,
    admission: Option<AdmissionReply>,
    generation: Option<u64>,
    started_at: std::time::Instant,
    cancellation: LinkEndpointDispatchCancellation,
    result_rx:
        oneshot::Receiver<rns_transport::link_endpoint_dispatch::LinkEndpointDispatchOutcome>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ResponderEndpointOwnership {
    binding: LinkEndpointBinding,
    generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndpointCleanupKind {
    Explicit,
    Atomic { accepted: bool },
}

/// A verified LINKIDENTIFY waiting for the blackhole answer; later packets on
/// the Link wait with it so they see the identity Link.py would have set.
struct PendingIdentityCheck {
    remote_pub: [u8; 64],
    result_rx: oneshot::Receiver<rns_transport::messages::TransportQueryResponse>,
    blackholed: Option<bool>,
    buffered: VecDeque<DestinationEvent>,
}

/// A responder answers requests that overtake the initiator's LRRTT, so their
/// Resource responses may start before activation too.
fn request_resource_state_ready(link: &Link) -> bool {
    matches!(link.state, LinkState::Active | LinkState::Stale)
        || (!link.is_initiator && link.state == LinkState::Handshake)
}

async fn wait_identity_checks(pending: &mut HashMap<[u8; 16], PendingIdentityCheck>) {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::Poll;
    std::future::poll_fn(|cx| {
        for check in pending.values_mut() {
            if check.blackholed.is_some() {
                return Poll::Ready(());
            }
            if let Poll::Ready(result) = Pin::new(&mut check.result_rx).poll(cx) {
                check.blackholed = Some(matches!(
                    result,
                    Ok(rns_transport::messages::TransportQueryResponse::BoolResult(
                        true
                    ))
                ));
                return Poll::Ready(());
            }
        }
        Poll::Pending
    })
    .await
}

/// Wakes an event loop when a responder endpoint bind completes, so LRPROOF
/// leaves at once as in Python `Link.validate_request`.
async fn wait_endpoint_binds(pending: &mut HashMap<[u8; 16], PendingResponderEndpointBind>) {
    std::future::poll_fn(|cx| {
        for bind in pending.values_mut() {
            if bind.result_rx.poll_ready(cx).is_ready() {
                return std::task::Poll::Ready(());
            }
        }
        std::task::Poll::Pending
    })
    .await
}

struct ResponderEndpointTombstone {
    ownership: ResponderEndpointOwnership,
    kind: EndpointCleanupKind,
    lifecycle_seen: bool,
    lifecycle_required: bool,
    barrier_acknowledged: bool,
    finalization_rx: Option<oneshot::Receiver<rns_transport::messages::TransportQueryResponse>>,
}

struct PendingResponderEndpointCleanup {
    ownership: ResponderEndpointOwnership,
    deregister_on_success: bool,
    result_rx: oneshot::Receiver<LinkEndpointUnbindResult>,
}

#[derive(Debug, Clone, Copy)]
struct SegmentRoute {
    original_hash: [u8; 32],
    segment_index: usize,
}

/// [`LinkManager::set_resource_file_channel`].
struct ResourceFiles {
    dir: PathBuf,
    min_size: usize,
    tx: mpsc::Sender<ResourceFileCompletion>,
}

#[derive(Debug, Clone)]
struct InboundResourceLifecycle {
    data_size: usize,
    total_segments: usize,
    current_segment: Option<[u8; 32]>,
    is_request: bool,
    is_response: bool,
    request_id: Option<Vec<u8>>,
    inter_segment_deadline: Option<std::time::Instant>,
}

#[derive(Debug)]
pub struct LinkResponse {
    pub link_id: [u8; 16],
    pub request_id: [u8; 16],
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct LinkChannelMessage {
    pub link_id: [u8; 16],
    pub msg_type: u16,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ChannelSendReceipt {
    pub link_id: [u8; 16],
    pub sequence: u16,
    pub packet_hash: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct LinkPacketSendReceipt {
    pub link_id: [u8; 16],
    pub packet_hash: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct LinkResourceSendReceipt {
    pub link_id: [u8; 16],
    pub resource_hash: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct LinkPacketProof {
    pub link_id: [u8; 16],
    pub packet_hash: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct LinkResourceProof {
    pub link_id: [u8; 16],
    pub resource_hash: [u8; 32],
}

/// Valid delivery proof for an application-registered non-Link packet.
///
/// The transport verifies the proof against the receipt's destination signing
/// key before emitting this event. The message identifier is the opaque value
/// supplied with [`TransportMessage::RegisterReceipt`] or
/// [`TransportMessage::RegisterReceiptWithProof`]. This does not acknowledge
/// remote application processing or persistence.
#[derive(Debug, Clone)]
pub struct DestinationDeliveryProof {
    pub msg_id: String,
    pub rtt: Option<std::time::Duration>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkResourceDirection {
    Inbound,
    Outbound,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkResourceConclusion {
    Complete,
    Cancelled,
    Rejected,
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkResourceEvent {
    Started {
        link_id: [u8; 16],
        resource_id: [u8; 32],
        direction: LinkResourceDirection,
        data_size: usize,
        total_segments: usize,
    },
    Progress {
        link_id: [u8; 16],
        resource_id: [u8; 32],
        direction: LinkResourceDirection,
        transferred: usize,
        total: usize,
    },
    Concluded {
        link_id: [u8; 16],
        resource_id: [u8; 32],
        direction: LinkResourceDirection,
        conclusion: LinkResourceConclusion,
    },
}

#[derive(Debug, Clone)]
pub enum LinkPayloadSendReceipt {
    Packet(LinkPacketSendReceipt),
    Resource(LinkResourceSendReceipt),
}

#[derive(Debug, thiserror::Error)]
pub enum ChannelSendError {
    #[error("link not found")]
    LinkNotFound,
    #[error("link is not active")]
    LinkNotActive,
    #[error("link session keys are unavailable")]
    NoSessionKeys,
    #[error("channel error: {0}")]
    Channel(#[from] ChannelError),
    #[error("transport channel is full")]
    TransportUnavailable,
    #[error("transport channel is closed")]
    TransportClosed,
}

#[derive(Debug, thiserror::Error)]
pub enum LinkSendError {
    #[error("link not found")]
    LinkNotFound,
    #[error("link is not active")]
    LinkNotActive,
    #[error("link session keys are unavailable")]
    NoSessionKeys,
    #[error("the manager has no signing identity")]
    IdentityUnavailable,
    #[error("link identification is unavailable for this link role or state")]
    IdentificationUnavailable,
    #[error("transport channel is full or closed")]
    TransportUnavailable,
    #[error("resource transfer could not be started")]
    ResourceStartFailed,
}

#[non_exhaustive]
pub enum LinkManagerCommand {
    SendChannelMessage {
        link_id: [u8; 16],
        message: Box<dyn MessageBase>,
        result_tx: Option<oneshot::Sender<Result<ChannelSendReceipt, ChannelSendError>>>,
    },
    /// Open the Link's Channel for Buffer streams (Python `link.get_channel()`
    /// plus the `StreamDataMessage` system type) and reply with its MDU.
    OpenStreamChannel {
        link_id: [u8; 16],
        result_tx: oneshot::Sender<Result<usize, ChannelSendError>>,
    },
    AddChannelHandler {
        link_id: [u8; 16],
        handler: MessageCallback,
        result_tx: oneshot::Sender<Result<HandlerId, ChannelSendError>>,
    },
    RemoveChannelHandler {
        link_id: [u8; 16],
        id: HandlerId,
        result_tx: Option<oneshot::Sender<bool>>,
    },
    /// Payload budget of one Channel message on the Link (Python `channel.mdu`).
    ChannelMdu {
        link_id: [u8; 16],
        result_tx: oneshot::Sender<Option<usize>>,
    },
    /// The Link's measured RTT in seconds (`link.rtt`), `None` for an unknown Link.
    LinkRtt {
        link_id: [u8; 16],
        result_tx: oneshot::Sender<Option<f64>>,
    },
    /// The interface an established Link is attached to ([`LinkManager::link_interface`]),
    /// `None` for an unknown Link.
    LinkInterface {
        link_id: [u8; 16],
        result_tx: oneshot::Sender<Option<InterfaceId>>,
    },
    /// Channel readiness and the Python Buffer close wait, `link.rtt * len(tx_ring)`.
    ChannelCloseWait {
        link_id: [u8; 16],
        result_tx: oneshot::Sender<Option<(bool, f64)>>,
    },
    SendLinkPacket {
        link_id: [u8; 16],
        payload: Vec<u8>,
        result_tx: Option<oneshot::Sender<Result<LinkPacketSendReceipt, LinkSendError>>>,
    },
    /// Python's `create_receipt=False`: no proof is awaited. `result_tx`
    /// gets the admission once transport has handled the packet.
    SendLinkPacketWithoutReceipt {
        link_id: [u8; 16],
        payload: Vec<u8>,
        result_tx: Option<AdmissionReply>,
    },
    SendLinkResource {
        link_id: [u8; 16],
        payload: Vec<u8>,
        auto_compress: bool,
        result_tx: Option<oneshot::Sender<Result<LinkResourceSendReceipt, LinkSendError>>>,
    },
    SendLinkPayload {
        link_id: [u8; 16],
        payload: Vec<u8>,
        auto_compress: bool,
        result_tx: Option<oneshot::Sender<Result<LinkPayloadSendReceipt, LinkSendError>>>,
    },
    /// Python `Packet(link, data).send()` with its receipt: `outcome`
    /// gets the delivery, as [`crate::link_session::PacketDeliveryReceipt`]
    /// reports it, once the proof arrives or the Link's proof timeout passes.
    SendLinkPacketWithReceipt {
        link_id: [u8; 16],
        payload: Vec<u8>,
        outcome: oneshot::Sender<PacketDeliveryOutcome>,
        result_tx: oneshot::Sender<Result<LinkPacketSendReceipt, LinkSendError>>,
    },
    /// Python `RNS.Resource(data, link, ...)` with its callback: `conclusion`
    /// gets the Resource's end and `progress` its progress in `[0.0, 1.0]`.
    /// `options` carries compression, metadata and the application flag.
    SendLinkResourceWithReceipt {
        link_id: [u8; 16],
        payload: Vec<u8>,
        options: ResourceOptions,
        progress: watch::Sender<f64>,
        conclusion: oneshot::Sender<Result<LinkSessionResourceReceipt, LinkSessionResourceError>>,
        result_tx: oneshot::Sender<Result<LinkResourceSendReceipt, LinkSendError>>,
    },
    /// Python `link.no_data_for()`, `None` for an unknown Link.
    LinkNoDataFor {
        link_id: [u8; 16],
        result_tx: oneshot::Sender<Option<std::time::Duration>>,
    },
    CancelLinkResource {
        link_id: [u8; 16],
        resource_id: [u8; 32],
        direction: LinkResourceDirection,
        result_tx: Option<oneshot::Sender<bool>>,
    },
    CloseLink {
        link_id: [u8; 16],
        reason: CloseReason,
        send_teardown: bool,
    },
    /// Request an announce through the custom announce handler, if installed,
    /// otherwise through the owned Destination.
    Announce,
    /// Build an announce with explicit app data, path-response, tag,
    /// interface and ratchet options. Success means local staging, possibly
    /// in the manager retry queue; it does not confirm transmission.
    AnnounceWith {
        options: DestinationAnnounceOptions,
        result_tx: Option<oneshot::Sender<Result<(), DestinationControlError>>>,
    },
    /// Change whether the owned Destination accepts new inbound Links.
    SetAcceptsLinks {
        accepts: bool,
        result_tx: Option<oneshot::Sender<Result<(), DestinationControlError>>>,
    },
    /// Set the owned Destination's target stamp value (Python `set_value`).
    /// Takes effect at the next announce.
    SetStampValue {
        value: f64,
        result_tx: Option<oneshot::Sender<Result<(), DestinationControlError>>>,
    },
    /// Set the link-request cost the owned Destination announces (Python
    /// `set_link_cost`); 0 means links are not stamped.
    SetLinkCost {
        cost: f64,
        result_tx: Option<oneshot::Sender<Result<(), DestinationControlError>>>,
    },
    /// Set or clear the owned Destination's default announce app data, used
    /// whenever an announce (including a path response) carries none.
    SetDefaultAppData {
        app_data: Option<Vec<u8>>,
        result_tx: Option<oneshot::Sender<Result<(), DestinationControlError>>>,
    },
    /// Register or replace a per-path handler with its own admission policy.
    /// See [`LinkManager::register_request_handler`].
    RegisterRequestHandler {
        path: String,
        allow: AllowPolicy,
        allowed_list: Vec<[u8; 16]>,
        auto_compress: AutoCompress,
        handler: DestinationRequestHandler,
        result_tx: Option<oneshot::Sender<bool>>,
    },
    /// Register or replace a deferred per-path handler.
    /// See [`LinkManager::register_deferred_request_handler`].
    RegisterDeferredRequestHandler {
        path: String,
        allow: AllowPolicy,
        allowed_list: Vec<[u8; 16]>,
        auto_compress: AutoCompress,
        admission: DeferredAdmission,
        handler: DeferredRequestHandler,
        result_tx: Option<oneshot::Sender<bool>>,
    },
    /// Set or clear Destination.max_request_size.
    SetMaxRequestSize {
        limit: Option<usize>,
        result_tx: Option<oneshot::Sender<()>>,
    },
    /// [`LinkManager::set_resource_file_channel`].
    SetResourceFileChannel {
        dir: PathBuf,
        min_size: usize,
        files_tx: mpsc::Sender<ResourceFileCompletion>,
        result_tx: Option<oneshot::Sender<()>>,
    },
    /// Remove a per-path request handler.
    DeregisterRequestHandler {
        path: String,
        result_tx: Option<oneshot::Sender<bool>>,
    },
    Shutdown,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DestinationAnnounceOptions {
    pub app_data: Option<Vec<u8>>,
    pub path_response: bool,
    pub attached_interface: Option<rns_transport::messages::InterfaceId>,
    pub tag: Option<Vec<u8>>,
    /// Public ratchet key to advertise. With a manager-owned persistent ring,
    /// an explicitly supplied key must match its current key.
    pub ratchet: Option<[u8; 32]>,
}

#[derive(Debug, thiserror::Error)]
pub enum DestinationControlError {
    #[error("link manager does not own a destination")]
    DestinationUnavailable,
    #[error("link manager does not own a signing identity")]
    IdentityUnavailable,
    #[error("destination operation failed: {0}")]
    Destination(#[from] rns_identity::destination::DestinationError),
    #[error("destination ratchet persistence failed: {0}")]
    RatchetPersistence(#[from] std::io::Error),
    #[error("caller-supplied announce ratchet does not match the managed ring")]
    ManagedRatchetMismatch,
    #[error("transport channel is full or closed")]
    TransportUnavailable,
}

/// Completed inbound payload with its logical Resource hash and optional
/// sender metadata. Automatic completion stages a proof before application
/// processing; the application still owns validation and persistence.
#[derive(Debug, Clone)]
pub struct ResourceCompletion {
    pub link_id: [u8; 16],
    /// Logical hash: Python's `original_hash`.
    pub resource_hash: [u8; 32],
    /// Hash of the final segment: Python's `get_hash()` in the concluded callback.
    pub last_segment_hash: [u8; 32],
    pub data: Vec<u8>,
    /// Opaque metadata bytes, if supplied by the sender. Applications such
    /// as rncp use MessagePack; this type does not validate that encoding.
    pub metadata: Option<Vec<u8>>,
}

/// A completed inbound Resource held in a file, as upstream hands the
/// application `resource.data` as an open file (Resource.py). Sent on the
/// channel given to [`LinkManager::set_resource_file_channel`].
#[derive(Debug)]
#[non_exhaustive]
pub struct ResourceFileCompletion {
    /// The Link the Resource arrived on.
    pub link_id: [u8; 16],
    /// Logical hash: Python's `original_hash`.
    pub resource_hash: [u8; 32],
    /// Hash of the final segment: Python's `get_hash()` in the concluded callback.
    pub last_segment_hash: [u8; 32],
    /// The received payload. The receiver owns this file: move it or remove it.
    pub path: PathBuf,
    /// Payload bytes in the file.
    pub size: u64,
    /// Opaque metadata bytes, if supplied by the sender.
    pub metadata: Option<Vec<u8>>,
}

/// Ordered Link accounting notifications on an opt-in unbounded channel.
///
/// The stream includes ordinary Link-packet proofs, Resource starts and
/// conclusions, inbound completion payloads, Link closure and outbound wait
/// windows in manager-observation order. Progress uses the separate bounded
/// Resource-event channel. A live receiver prevents capacity drops, but does
/// not guarantee consumption or persistence; drain it to avoid memory growth.
/// Request Resources retain lifecycle events and dispatch to request handlers,
/// without a [`LinkManagerAccountingEvent::ResourceCompletion`].
#[derive(Clone)]
#[non_exhaustive]
pub enum LinkManagerAccountingEvent {
    /// A local-admission or peer-proof wait window for an ordinary packet.
    /// Retain `started_at` when consuming a delayed event. Exact dispatch
    /// starts the proof window at driver admission; the legacy queued path
    /// uses an allowance and retains `awaiting_admission`. These observations
    /// are not on-air or remote-delivery acknowledgments.
    OutboundPacketWait {
        receipt: LinkPacketSendReceipt,
        started_at: std::time::Instant,
        timeout: std::time::Duration,
        awaiting_admission: bool,
        cancellation: Option<LinkEndpointDispatchCancellation>,
    },
    /// The current protocol wait window for an outbound logical Resource.
    /// Emitted when its deadline changes. Delayed consumers must retain
    /// `started_at` rather than restarting the clock on receipt.
    OutboundResourceWait {
        link_id: [u8; 16],
        resource_id: [u8; 32],
        started_at: std::time::Instant,
        timeout: std::time::Duration,
    },
    /// A validated proof for an ordinary application Link packet.
    LinkPacketProof(LinkPacketProof),
    /// Resource start or terminal conclusion; progress is omitted.
    ResourceEvent(LinkResourceEvent),
    /// Complete ordinary inbound Resource data and metadata.
    ResourceCompletion(ResourceCompletion),
    /// The owning Link reached a terminal state.
    LinkClosed { link_id: [u8; 16] },
}

impl std::fmt::Debug for LinkManagerAccountingEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OutboundPacketWait {
                receipt,
                started_at,
                timeout,
                awaiting_admission,
                cancellation,
            } => f
                .debug_struct("OutboundPacketWait")
                .field("awaiting_admission", awaiting_admission)
                .field("cancellable", &cancellation.is_some())
                .field("receipt", receipt)
                .field("started_at", started_at)
                .field("timeout", timeout)
                .finish(),
            Self::OutboundResourceWait {
                link_id,
                resource_id,
                started_at,
                timeout,
            } => f
                .debug_struct("OutboundResourceWait")
                .field("link_id", &hex::encode(link_id))
                .field("resource_id", &hex::encode(resource_id))
                .field("started_at", started_at)
                .field("timeout", timeout)
                .finish(),
            Self::LinkPacketProof(proof) => f
                .debug_struct("LinkPacketProof")
                .field("link_id", &hex::encode(proof.link_id))
                .field("packet_hash", &hex::encode(proof.packet_hash))
                .finish(),
            Self::ResourceEvent(event) => f.debug_tuple("ResourceEvent").field(event).finish(),
            Self::ResourceCompletion(completion) => f
                .debug_struct("ResourceCompletion")
                .field("link_id", &hex::encode(completion.link_id))
                .field("resource_hash", &hex::encode(completion.resource_hash))
                .field("data_len", &completion.data.len())
                .field(
                    "metadata_len",
                    &completion.metadata.as_ref().map(std::vec::Vec::len),
                )
                .finish(),
            Self::LinkClosed { link_id } => f
                .debug_struct("LinkClosed")
                .field("link_id", &hex::encode(link_id))
                .finish(),
        }
    }
}

/// Request-handler response, packed as Link.handle_request packs a handler's
/// return value. `ReplyBytes` and `ReplyValue` use a RESPONSE packet or, when
/// the packed response exceeds the Link MDU, a response Resource.
/// `ReplyWithResource` stages the acknowledgment and a separate ordinary
/// Resource, as used by rncp fetch. Neither staging operation confirms
/// delivery; arrival order is not guaranteed.
pub enum RequestOutcome {
    /// A byte string, received by a Python requester as `bytes`.
    ReplyBytes(Vec<u8>),
    /// Exactly one already-encoded MessagePack value (a list, map, int, bool,
    /// ...). Nil sends no response, as a handler returning None. A reply that
    /// is not one complete value is not sent ([`ReplyError::NotOneValue`]).
    ReplyValue(Vec<u8>),
    /// A file response: one response Resource correlated with the request,
    /// as a handler returning `[file, metadata]` sends. The source is read one
    /// segment at a time. `metadata` is the packed MessagePack metadata; with
    /// `None` the requester receives a plain response Resource, as for a
    /// handler returning `[file]`.
    ReplyFile {
        source: Box<dyn ResourceSource>,
        metadata: Option<Vec<u8>>,
    },
    ReplyWithResource {
        /// One already-encoded MessagePack value sent as the response.
        ack: Vec<u8>,
        /// Resource contents, read one segment at a time.
        source: Box<dyn ResourceSource>,
        /// Optional opaque Resource metadata. rncp expects a MessagePack map
        /// such as `{"name": "file.bin"}`; the manager does not validate it.
        metadata: Option<Vec<u8>>,
        auto_compress: bool,
    },
    /// Send no response. A waiting requester can time out; no explicit denial
    /// is sent.
    Drop,
}

impl std::fmt::Debug for RequestOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReplyBytes(data) => f.debug_tuple("ReplyBytes").field(&data.len()).finish(),
            Self::ReplyValue(data) => f.debug_tuple("ReplyValue").field(&data.len()).finish(),
            Self::ReplyFile { metadata, .. } => f
                .debug_struct("ReplyFile")
                .field("metadata_len", &metadata.as_ref().map(Vec::len))
                .finish_non_exhaustive(),
            Self::ReplyWithResource {
                ack,
                metadata,
                auto_compress,
                ..
            } => f
                .debug_struct("ReplyWithResource")
                .field("ack_len", &ack.len())
                .field("metadata_len", &metadata.as_ref().map(Vec::len))
                .field("auto_compress", auto_compress)
                .finish_non_exhaustive(),
            Self::Drop => f.write_str("Drop"),
        }
    }
}

/// Context for a per-path Destination request handler. `remote_identity`
/// comes from verified LinkIdentify, when present; the registered `AllowPolicy`
/// is applied separately. `requested_at` is the sender's timestamp, not a
/// trusted local arrival time.
#[derive(Clone)]
pub struct DestinationRequest {
    pub path: String,
    /// Byte view of the request data: binary and string contents as-is, any
    /// other value re-encoded as MessagePack. Use `value` to tell them apart.
    pub data: Vec<u8>,
    /// The request data as sent, e.g. `Value::Binary` for Python `bytes`.
    pub value: rmpv::Value,
    pub request_id: [u8; 16],
    pub link_id: [u8; 16],
    pub remote_identity: Option<Identity>,
    pub requested_at: f64,
}

pub type DestinationRequestHandler =
    Box<dyn Fn(DestinationRequest) -> RequestOutcome + Send + 'static>;

type RequestHandler = Box<dyn Fn([u8; 16], [u8; 16], Vec<u8>) -> Option<Vec<u8>> + Send>;
type RequestHandlerEx = Box<dyn Fn([u8; 16], [u8; 16], Vec<u8>) -> RequestOutcome + Send>;
type LinkIdentityGate = Box<dyn Fn([u8; 16], [u8; 16]) -> bool + Send>;
type ResourceAcceptHandler = Box<dyn Fn([u8; 16], &ResourceAdvertisement) -> bool + Send>;

type DeferredRequestHandler =
    Box<dyn Fn(DestinationRequest, DeferredRequestResponder) + Send + 'static>;
enum RegisteredHandler {
    Immediate(DestinationRequestHandler),
    Deferred {
        admission: DeferredAdmission,
        handler: DeferredRequestHandler,
    },
}
struct PendingDeferredRequest {
    link_id: [u8; 16],
    request_id: [u8; 16],
    path_hash: [u8; 16],
    generation: u64,
    owner: Option<rns_transport::messages::InterfaceOwnerId>,
    auto_compress: AutoCompress,
    response: crate::deferred_request::PendingResponse,
}
struct DeferredResourceLease {
    link_id: [u8; 16],
    resource_id: [u8; 32],
    _lease: Arc<crate::deferred_request::RequestLease>,
}
struct RegisteredRequestHandler {
    path: String,
    allow: AllowPolicy,
    allowed_list: Vec<[u8; 16]>,
    auto_compress: AutoCompress,
    handler: RegisteredHandler,
}

struct ResourceTransferStart {
    data: Vec<u8>,
    metadata: Option<Vec<u8>>,
    auto_compress: bool,
    app_flag: bool,
    request_id: Option<Vec<u8>>,
    is_response: bool,
    allow_handshake: bool,
}

/// An outbound Resource sent with its own conclusion, as the callback of a
/// Python `RNS.Resource`.
struct TrackedOutboundResource {
    data_size: usize,
    total_segments: usize,
    transfer_size: usize,
    last_segment_hash: [u8; 32],
    progress: watch::Sender<f64>,
    conclusion: oneshot::Sender<Result<LinkSessionResourceReceipt, LinkSessionResourceError>>,
}

type TrackedOutboundResources = HashMap<([u8; 16], [u8; 32]), TrackedOutboundResource>;

/// Every Resource lifecycle event passes here, so tracked Resources conclude
/// with the event that concludes them.
#[derive(Default)]
struct ResourceEvents {
    tx: Option<mpsc::Sender<LinkResourceEvent>>,
    tracked: std::sync::Mutex<TrackedOutboundResources>,
}

impl ResourceEvents {
    fn tracked(&self) -> std::sync::MutexGuard<'_, TrackedOutboundResources> {
        self.tracked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn track(&self, link_id: [u8; 16], resource_id: [u8; 32], tracked: TrackedOutboundResource) {
        self.tracked().insert((link_id, resource_id), tracked);
    }

    fn segment_proved(
        &self,
        link_id: [u8; 16],
        resource_id: [u8; 32],
        segment_hash: [u8; 32],
        transfer_size: usize,
    ) {
        if let Some(tracked) = self.tracked().get_mut(&(link_id, resource_id)) {
            tracked.transfer_size = tracked.transfer_size.saturating_add(transfer_size);
            tracked.last_segment_hash = segment_hash;
        }
    }

    fn observe(&self, event: &LinkResourceEvent) {
        match event {
            LinkResourceEvent::Progress {
                link_id,
                resource_id,
                direction: LinkResourceDirection::Outbound,
                transferred,
                total,
            } => {
                if let Some(tracked) = self.tracked().get(&(*link_id, *resource_id)) {
                    let progress = if *total == 0 {
                        1.0
                    } else {
                        (*transferred as f64 / *total as f64).clamp(0.0, 1.0)
                    };
                    tracked.progress.send_replace(progress);
                }
            }
            LinkResourceEvent::Concluded {
                link_id,
                resource_id,
                direction: LinkResourceDirection::Outbound,
                conclusion,
            } => {
                let Some(tracked) = self.tracked().remove(&(*link_id, *resource_id)) else {
                    return;
                };
                let result = match conclusion {
                    LinkResourceConclusion::Complete => {
                        tracked.progress.send_replace(1.0);
                        Ok(LinkSessionResourceReceipt {
                            link_id: *link_id,
                            resource_id: *resource_id,
                            last_segment_hash: tracked.last_segment_hash,
                            data_size: tracked.data_size,
                            total_segments: tracked.total_segments,
                            transfer_size: tracked.transfer_size,
                        })
                    }
                    LinkResourceConclusion::Cancelled => Err(LinkSessionResourceError::Cancelled),
                    LinkResourceConclusion::Rejected => Err(LinkSessionResourceError::Rejected),
                    LinkResourceConclusion::Failed(reason) => {
                        Err(LinkSessionResourceError::Failed(reason.clone()))
                    }
                };
                let _ = tracked.conclusion.send(result);
            }
            _ => {}
        }
    }

    /// A closed Link concludes whatever it still carried.
    fn link_closed(&self, link_id: [u8; 16], reason: &str) {
        let mut tracked = self.tracked();
        let closed: Vec<_> = tracked
            .keys()
            .filter(|(owner, _)| *owner == link_id)
            .copied()
            .collect();
        for key in closed {
            if let Some(resource) = tracked.remove(&key) {
                let _ = resource
                    .conclusion
                    .send(Err(LinkSessionResourceError::Failed(reason.to_string())));
            }
        }
    }
}

struct ParkedAnnounce {
    request: AnnounceRequest,
    app_data: Option<Vec<u8>>,
    ratchet: Option<[u8; 32]>,
}

/// Owns responder Links for one destination. Configure admission policies and
/// receivers before `run` or `run_with_commands`; callbacks execute on this
/// manager task. Ordinary Resources default to `AcceptAll`, independently of
/// LinkIdentify and per-path request authorization.
pub struct LinkManager {
    endpoint_dispatch: Option<rns_transport::link_endpoint_dispatch::LinkEndpointDispatchHandle>,
    endpoint_dispatch_tokens:
        HashMap<[u8; 16], rns_transport::link_endpoint_dispatch::LinkEndpointDispatchToken>,
    pending_packet_dispatches: Vec<PendingPacketDispatch>,
    ordinary_packet_strategy: Option<ProofStrategy>,
    inbound_link_packet_tx: Option<mpsc::Sender<InboundLinkPacket>>,
    inbound_packet_epochs: HashMap<[u8; 16], Arc<PacketEpoch>>,
    pending_inbound_packets: Vec<PendingInboundPacket>,
    rejecting_packet_links: HashSet<[u8; 16]>,
    inbound_packet_notify: Arc<tokio::sync::Notify>,
    inbound_packet_overloads: u64,
    transport_tx: mpsc::Sender<TransportMessage>,
    event_rx: mpsc::Receiver<DestinationEvent>,
    /// Destination announces accepted while the bounded transport ingress is
    /// momentarily full. Path responses are required to establish remote
    /// Links, so they must survive transient traffic bursts instead of being
    /// discarded by a best-effort `try_send`.
    pending_destination_announces: VecDeque<TransportMessage>,
    /// Announces parked while the destination stamp is generated.
    destination_stamps: crate::destination_stamper::DestinationStamps<ParkedAnnounce>,
    /// Python `Destination.announce_timebase`: the second the latest announce was built.
    announce_timebase: u64,
    /// Python `timebase_deferred_waiting`: one announce asked for in that same second waits
    /// [`TIMEBASE_DEFER`]; another while it waits is dropped.
    deferred_announce: Option<(std::time::Instant, ParkedAnnounce)>,
    /// The deferred announce is being sent; it still counts as waiting.
    releasing_deferred_announce: bool,
    pending_link_control: VecDeque<TransportMessage>,
    pending_endpoint_sends: Vec<crate::link_endpoint::PendingLinkEndpointSend>,
    pending_endpoint_cleanups: Vec<PendingResponderEndpointCleanup>,
    endpoint_lifecycle_tx: mpsc::UnboundedSender<LinkEndpointLifecycleEvent>,
    endpoint_lifecycle_rx: mpsc::UnboundedReceiver<LinkEndpointLifecycleEvent>,
    pending_endpoint_binds: HashMap<[u8; 16], PendingResponderEndpointBind>,
    owned_endpoint_bindings: HashMap<[u8; 16], ResponderEndpointOwnership>,
    active_endpoint_generations: HashMap<[u8; 16], u64>,
    endpoint_tombstones: HashMap<[u8; 16], ResponderEndpointTombstone>,
    next_endpoint_generation: u64,
    active_links: HashMap<[u8; 16], ActiveLink>,
    /// Raw software signing key, when available. Hardware-backed identities sign
    /// through `identity` instead.
    identity_key: Option<Ed25519PrivateKey>,
    pub destination_hash: [u8; 16],
    destination: Option<Destination>,
    identity: Option<Identity>,
    /// Private ratchets for a live inbound destination. The manager owns this
    /// alongside `destination` so enforced decryption cannot outlive its keys.
    destination_ratchets: std::sync::RwLock<Option<PersistentRatchetRing>>,
    /// `(link_id, path_hash, data) -> Option<packed MessagePack response>`.
    request_handler: Option<RequestHandler>,
    /// Destination.max_request_size: larger requests are ignored or rejected.
    max_request_size: Option<usize>,
    /// Largest advertised total size of an inbound Resource this manager
    /// reassembles in memory; `None` accepts any size.
    inbound_reassembly_limit: Option<usize>,
    /// Which ordinary Resources are assembled into files, where, and who
    /// receives them.
    resource_files: Option<ResourceFiles>,
    /// Python `Link.last_resource_window` / `last_resource_eifr`, per Link.
    last_inbound_resource: HashMap<[u8; 16], (usize, Option<f64>)>,
    deferred_request_notify: Arc<tokio::sync::Notify>,
    pending_deferred_requests: Vec<PendingDeferredRequest>,
    deferred_resource_leases: Vec<DeferredResourceLease>,
    /// File response segments being prepared on the blocking pool.
    segment_jobs: Vec<SegmentJob>,
    queued_outbound_resources: HashMap<[u8; 16], VecDeque<QueuedOutboundResource>>,
    /// Wins over `request_handler` when set; can schedule a resource transfer.
    request_handler_ex: Option<RequestHandlerEx>,
    /// Python-compatible Destination handlers keyed by truncated path hash.
    destination_request_handlers: HashMap<[u8; 16], RegisteredRequestHandler>,
    /// Accepted request Resources keyed by `(link_id, original_hash)`.
    pending_inbound_request_resources: HashSet<([u8; 16], [u8; 32])>,
    /// Exactly-once terminal ownership for accepted inbound logical Resources.
    /// Split transfers remain here between segment advertisements.
    active_inbound_lifecycles: HashMap<([u8; 16], [u8; 32]), InboundResourceLifecycle>,
    /// Called when the transport actor asks this destination to re-announce.
    announce_handler: Option<Box<dyn FnMut() + Send>>,
    response_tx: Option<mpsc::Sender<LinkResponse>>,
    /// Legacy LXMF completion notifier.
    resource_completed_tx: Option<mpsc::Sender<(Vec<u8>, [u8; 16])>>,
    /// Resource hash + metadata.
    resource_completion_tx: Option<mpsc::Sender<ResourceCompletion>>,
    /// Default policy applied to current and future responder Links. AcceptAll
    /// preserves the established LXMF DIRECT behavior.
    resource_strategy: ResourceStrategy,
    /// Application decision hook used only when the strategy is AcceptApp.
    resource_accept_handler: Option<ResourceAcceptHandler>,
    /// Fires when a link reaches the active state.
    link_established_tx: Option<mpsc::Sender<[u8; 16]>>,
    /// Best-effort notification on the first verified LinkIdentify.
    link_identified_tx: Option<mpsc::Sender<([u8; 16], [u8; 16])>>,
    /// Synchronous LinkIdentify gate. Returning false closes the link before
    /// later resource packets can be accepted.
    link_identity_gate: Option<LinkIdentityGate>,
    /// Decrypted link-packet stream (LXMF DIRECT). Unbounded: inbound link
    /// data is proved to the peer on receipt, so local delivery must not drop.
    link_packet_tx: Option<mpsc::UnboundedSender<(Vec<u8>, [u8; 16])>>,
    /// Valid proof for an application link packet sent through this manager.
    link_packet_proof_tx: Option<mpsc::Sender<LinkPacketProof>>,
    /// Valid proof for an application resource sent through this manager.
    outbound_resource_proof_tx: Option<mpsc::Sender<LinkResourceProof>>,
    pending_legacy_terminal_events: VecDeque<LegacyTerminalNotification>,
    /// Valid proof for a non-Link packet registered by the owning application.
    /// Unbounded because a validated terminal event must not be discarded after
    /// the network has already acknowledged delivery.
    destination_delivery_proof_tx: Option<mpsc::UnboundedSender<DestinationDeliveryProof>>,
    /// Unified inbound/outbound Resource lifecycle, and the receipts of
    /// Resources sent with their own conclusion.
    resource_events: ResourceEvents,
    /// Receipts of packets sent with their own conclusion (Transport.receipts).
    packet_receipts: crate::link_session::PendingProofs,
    /// Ordered non-progress accounting stream for owners that cannot tolerate
    /// capacity loss.
    accounting_event_tx: Option<mpsc::UnboundedSender<LinkManagerAccountingEvent>>,
    /// At most one entry per active outbound logical Resource; pruned each
    /// tick. Deadline changes, not tick frequency, produce observations.
    outbound_resource_waits:
        HashMap<([u8; 16], [u8; 32]), (std::time::Instant, std::time::Duration)>,
    /// Decrypted channel envelopes as `(link_id, msg_type, payload)`.
    channel_message_tx: Option<mpsc::Sender<LinkChannelMessage>>,
    /// User message types accepted by channels owned by this manager.
    ///
    /// Keeping this registration at the manager boundary lets responder
    /// applications declare their protocol before the first inbound envelope
    /// creates a channel.
    channel_message_types: Vec<u16>,
    /// Fires when an active link is closed or torn down.
    link_closed_tx: Option<mpsc::Sender<[u8; 16]>>,
    /// Raw pass-through for non-link packets (e.g. opportunistic LXMF).
    inbound_raw_tx: Option<mpsc::Sender<Vec<u8>>>,
    /// Whether destination delivery proofs contain only the signature.
    use_implicit_proof: bool,
    /// Tear down active Links with no payload data for this long (LXMRouter.clean_links).
    data_inactivity_timeout: Option<std::time::Duration>,
    /// Remote identity hash → link_id; populated on LinkIdentify for outbound reuse.
    backchannel_links: HashMap<[u8; 16], [u8; 16]>,
    /// Shared reverse map so sync request handlers can look up the authenticated peer.
    link_identities: Arc<Mutex<HashMap<[u8; 16], [u8; 16]>>>,
    pending_identity_checks: HashMap<[u8; 16], PendingIdentityCheck>,
}

impl LinkManager {
    /// Use exact generation-bound driver-admission receipts for subsequently
    /// accepted Links. The handle must belong to this manager's transport.
    pub fn set_link_endpoint_dispatch_handle(
        &mut self,
        handle: rns_transport::link_endpoint_dispatch::LinkEndpointDispatchHandle,
    ) {
        self.endpoint_dispatch = Some(handle);
    }

    /// Create a manager for an already-known destination hash, without owning
    /// its [`Destination`] or registering it with the transport. Supply a signing
    /// key to answer Link requests; use `with_destination` for destination
    /// callbacks, announcements and a backend-aware identity.
    pub fn new(
        transport_tx: mpsc::Sender<TransportMessage>,
        event_rx: mpsc::Receiver<DestinationEvent>,
        destination_hash: [u8; 16],
        identity_key: Option<Ed25519PrivateKey>,
    ) -> Self {
        let (endpoint_lifecycle_tx, endpoint_lifecycle_rx) = mpsc::unbounded_channel();
        Self {
            endpoint_dispatch: None,
            endpoint_dispatch_tokens: HashMap::new(),
            pending_packet_dispatches: Vec::new(),
            ordinary_packet_strategy: None,
            inbound_link_packet_tx: None,
            inbound_packet_epochs: HashMap::new(),
            pending_inbound_packets: Vec::new(),
            rejecting_packet_links: HashSet::new(),
            inbound_packet_notify: Arc::new(tokio::sync::Notify::new()),
            inbound_packet_overloads: 0,
            transport_tx,
            event_rx,
            pending_destination_announces: VecDeque::new(),
            destination_stamps: crate::destination_stamper::DestinationStamps::new(),
            announce_timebase: 0,
            deferred_announce: None,
            releasing_deferred_announce: false,
            pending_link_control: VecDeque::new(),
            pending_endpoint_sends: Vec::new(),
            pending_endpoint_cleanups: Vec::new(),
            endpoint_lifecycle_tx,
            endpoint_lifecycle_rx,
            pending_endpoint_binds: HashMap::new(),
            owned_endpoint_bindings: HashMap::new(),
            active_endpoint_generations: HashMap::new(),
            endpoint_tombstones: HashMap::new(),
            next_endpoint_generation: 1,
            active_links: HashMap::new(),
            identity_key,
            destination_hash,
            destination: None,
            identity: None,
            destination_ratchets: std::sync::RwLock::new(None),
            request_handler: None,
            max_request_size: None,
            inbound_reassembly_limit: Some(DEFAULT_INBOUND_REASSEMBLY_LIMIT),
            resource_files: None,
            last_inbound_resource: HashMap::new(),
            deferred_request_notify: Arc::new(tokio::sync::Notify::new()),
            pending_deferred_requests: Vec::new(),
            deferred_resource_leases: Vec::new(),
            segment_jobs: Vec::new(),
            queued_outbound_resources: HashMap::new(),
            request_handler_ex: None,
            destination_request_handlers: HashMap::new(),
            pending_inbound_request_resources: HashSet::new(),
            active_inbound_lifecycles: HashMap::new(),
            announce_handler: None,
            response_tx: None,
            resource_completed_tx: None,
            resource_completion_tx: None,
            resource_strategy: ResourceStrategy::AcceptAll,
            resource_accept_handler: None,
            link_established_tx: None,
            link_identified_tx: None,
            link_identity_gate: None,
            link_packet_tx: None,
            link_packet_proof_tx: None,
            outbound_resource_proof_tx: None,
            pending_legacy_terminal_events: VecDeque::new(),
            destination_delivery_proof_tx: None,
            resource_events: ResourceEvents::default(),
            packet_receipts: crate::link_session::PendingProofs::default(),
            accounting_event_tx: None,
            outbound_resource_waits: HashMap::new(),
            channel_message_tx: None,
            channel_message_types: Vec::new(),
            link_closed_tx: None,
            inbound_raw_tx: None,
            use_implicit_proof: true,
            data_inactivity_timeout: None,
            backchannel_links: HashMap::new(),
            link_identities: Arc::new(Mutex::new(HashMap::new())),
            pending_identity_checks: HashMap::new(),
        }
    }

    /// Create a manager with an inbound SINGLE [`Destination`] and its
    /// callbacks. This does not register the destination with the transport.
    /// Check `destination()` before use: invalid destination construction is
    /// logged and leaves `None` with an all-zero `destination_hash`.
    ///
    /// A software private identity or hardware backend is retained for signing.
    /// A public-only identity alone cannot supply that signer.
    pub fn with_destination(
        transport_tx: mpsc::Sender<TransportMessage>,
        event_rx: mpsc::Receiver<DestinationEvent>,
        identity: &Identity,
        app_name: &str,
        // `None` for hardware-backed identities (no extractable signing key);
        // link proofs are routed through the backend-aware `Identity`.
        identity_key: Option<Ed25519PrivateKey>,
    ) -> Self {
        let dest = match Destination::new(Some(identity), Direction::In, DestType::Single, app_name)
        {
            Ok(mut d) => {
                crate::destination_stamper::load_stored_stamp(&mut d, identity);
                Some(d)
            }
            Err(e) => {
                tracing::error!(error = %e, app_name, "Destination::new() failed — link manager will not accept links");
                None
            }
        };

        let destination_hash = dest.as_ref().map(|d| d.hash).unwrap_or([0; 16]);
        let manager_identity = clone_identity(identity);
        let (endpoint_lifecycle_tx, endpoint_lifecycle_rx) = mpsc::unbounded_channel();

        Self {
            endpoint_dispatch: None,
            endpoint_dispatch_tokens: HashMap::new(),
            pending_packet_dispatches: Vec::new(),
            ordinary_packet_strategy: None,
            inbound_link_packet_tx: None,
            inbound_packet_epochs: HashMap::new(),
            pending_inbound_packets: Vec::new(),
            rejecting_packet_links: HashSet::new(),
            inbound_packet_notify: Arc::new(tokio::sync::Notify::new()),
            inbound_packet_overloads: 0,
            transport_tx,
            event_rx,
            pending_destination_announces: VecDeque::new(),
            destination_stamps: crate::destination_stamper::DestinationStamps::new(),
            announce_timebase: 0,
            deferred_announce: None,
            releasing_deferred_announce: false,
            pending_link_control: VecDeque::new(),
            pending_endpoint_sends: Vec::new(),
            pending_endpoint_cleanups: Vec::new(),
            endpoint_lifecycle_tx,
            endpoint_lifecycle_rx,
            pending_endpoint_binds: HashMap::new(),
            owned_endpoint_bindings: HashMap::new(),
            active_endpoint_generations: HashMap::new(),
            endpoint_tombstones: HashMap::new(),
            next_endpoint_generation: 1,
            active_links: HashMap::new(),
            identity_key,
            destination_hash,
            destination: dest,
            identity: manager_identity,
            destination_ratchets: std::sync::RwLock::new(None),
            request_handler: None,
            max_request_size: None,
            inbound_reassembly_limit: Some(DEFAULT_INBOUND_REASSEMBLY_LIMIT),
            resource_files: None,
            last_inbound_resource: HashMap::new(),
            deferred_request_notify: Arc::new(tokio::sync::Notify::new()),
            pending_deferred_requests: Vec::new(),
            deferred_resource_leases: Vec::new(),
            segment_jobs: Vec::new(),
            queued_outbound_resources: HashMap::new(),
            request_handler_ex: None,
            destination_request_handlers: HashMap::new(),
            pending_inbound_request_resources: HashSet::new(),
            active_inbound_lifecycles: HashMap::new(),
            announce_handler: None,
            response_tx: None,
            resource_completed_tx: None,
            resource_completion_tx: None,
            resource_strategy: ResourceStrategy::AcceptAll,
            resource_accept_handler: None,
            link_established_tx: None,
            link_identified_tx: None,
            link_identity_gate: None,
            link_packet_tx: None,
            link_packet_proof_tx: None,
            outbound_resource_proof_tx: None,
            pending_legacy_terminal_events: VecDeque::new(),
            destination_delivery_proof_tx: None,
            resource_events: ResourceEvents::default(),
            packet_receipts: crate::link_session::PendingProofs::default(),
            accounting_event_tx: None,
            outbound_resource_waits: HashMap::new(),
            channel_message_tx: None,
            channel_message_types: Vec::new(),
            link_closed_tx: None,
            inbound_raw_tx: None,
            use_implicit_proof: true,
            data_inactivity_timeout: None,
            backchannel_links: HashMap::new(),
            link_identities: Arc::new(Mutex::new(HashMap::new())),
            pending_identity_checks: HashMap::new(),
        }
    }

    pub fn get_backchannel_link(&self, identity_hash: &[u8; 16]) -> Option<[u8; 16]> {
        self.backchannel_links.get(identity_hash).copied()
    }

    /// Enable a persistent ratchet ring for the owned destination. A current
    /// ratchet is persisted before it is advertised or enforced.
    ///
    /// This uses [`PersistentRatchetRing::open`], which also accepts the legacy
    /// format whose signature covers only its current public key. If full-ring
    /// authentication is required, first use
    /// [`rns_identity::ratchet::RatchetRing::load_verified`] and inspect its format;
    /// this wrapper does not expose that distinction.
    pub fn enable_persistent_ratchets(
        &mut self,
        path: impl AsRef<std::path::Path>,
        enforce: bool,
    ) -> Result<[u8; 32], DestinationControlError> {
        let identity = self
            .identity
            .as_ref()
            .ok_or(DestinationControlError::IdentityUnavailable)?;
        let destination = self
            .destination
            .as_mut()
            .ok_or(DestinationControlError::DestinationUnavailable)?;
        let mut ratchets = PersistentRatchetRing::open(path, identity)?;
        let current = ratchets.ensure_current(identity)?;
        destination.enable_ratchets(enforce);
        destination.set_local_ratchet(current);
        *self
            .destination_ratchets
            .get_mut()
            .unwrap_or_else(|e| e.into_inner()) = Some(ratchets);
        Ok(current)
    }

    /// Python `Destination.set_retained_ratchets`; false without a ring or for 0.
    pub fn set_retained_ratchets(&mut self, count: usize) -> bool {
        self.destination_ratchets
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
            .is_some_and(|ring| ring.set_retained_ratchets(count))
    }

    /// Python `Destination.set_ratchet_interval`; false without a ring or for 0.
    pub fn set_ratchet_interval(&mut self, interval: u64) -> bool {
        self.destination_ratchets
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
            .is_some_and(|ring| ring.set_ratchet_interval(interval))
    }

    /// Destination owned by a manager created with [`Self::with_destination`].
    pub fn destination(&self) -> Option<&Destination> {
        self.destination.as_ref()
    }

    /// Mutable destination access for installing packet/proof callbacks and
    /// selecting the destination proof strategy before the manager is run.
    pub fn destination_mut(&mut self) -> Option<&mut Destination> {
        self.destination.as_mut()
    }

    /// Tear down, with LINKCLOSE, every active Link whose `no_data_for` exceeds
    /// `timeout`, as LXMRouter.clean_links does for propagation links
    /// (LXMRouter.py). Keepalives do not count as data.
    pub fn set_data_inactivity_timeout(&mut self, timeout: Option<std::time::Duration>) {
        self.data_inactivity_timeout = timeout;
    }

    /// Match the runtime `use_implicit_proof` setting for destination proofs.
    pub fn set_use_implicit_proof(&mut self, use_implicit_proof: bool) {
        self.use_implicit_proof = use_implicit_proof;
    }

    /// Shared Link-id to peer-identity-hash map, populated on verified
    /// LinkIdentify and pruned on close. This is identity bookkeeping, not an
    /// authorization result: insertion precedes closing a rejected identity,
    /// and callers can mutate the returned map.
    pub fn link_identities_handle(&self) -> Arc<Mutex<HashMap<[u8; 16], [u8; 16]>>> {
        Arc::clone(&self.link_identities)
    }

    /// Poll local completions and handle at most one queued destination event.
    /// False can mean either no progress or a disconnected receiver; it is not
    /// a shutdown signal. Call `tick` periodically to advance protocol timers.
    pub fn try_step(&mut self) -> bool {
        let mut endpoint_progress = self.poll_link_endpoints();
        if let Some(outcome) = self.destination_stamps.try_recv() {
            self.on_destination_stamp(outcome);
            endpoint_progress = true;
        }
        self.flush_pending_link_control();
        self.flush_pending_destination_announces();
        self.flush_pending_legacy_terminal_notifications();
        match self.event_rx.try_recv() {
            Ok(event) => {
                self.handle_event(event);
                true
            }
            Err(mpsc::error::TryRecvError::Empty | mpsc::error::TryRecvError::Disconnected) => {
                endpoint_progress
            }
        }
    }

    /// Wait for a destination event or local completion. False indicates a
    /// closed receive branch. This does not schedule periodic protocol ticks;
    /// call `tick` separately, or use `run`/`run_with_commands`.
    pub async fn step(&mut self) -> bool {
        let endpoint_progress = self.poll_link_endpoints();
        self.flush_pending_link_control();
        self.flush_pending_destination_announces();
        self.flush_pending_legacy_terminal_notifications();
        if endpoint_progress {
            return true;
        }
        let inbound_deadline = self.inbound_packet_deadline();
        tokio::select! {
            outcome = self.destination_stamps.recv() => { self.on_destination_stamp(outcome); true }
            _ = self.deferred_request_notify.notified() => { self.poll_deferred_requests(); true }
            _ = self.inbound_packet_notify.notified() => { self.poll_inbound_packet_receipts(); true }
            _ = crate::inbound_link_packet::wait_dispatch(&mut self.pending_inbound_packets) => { self.poll_inbound_packet_receipts(); true }
            _ = wait_identity_checks(&mut self.pending_identity_checks) => { self.poll_identity_checks(); true }
            _ = wait_endpoint_binds(&mut self.pending_endpoint_binds) => { self.poll_link_endpoints(); true }
            _ = tokio::time::sleep_until(inbound_deadline.into()) => { self.poll_inbound_packet_receipts(); true }
            event = self.event_rx.recv() => {
                let Some(event) = event else { return false; };
                self.handle_event(event);
                true
            }
            lifecycle = self.endpoint_lifecycle_rx.recv() => {
                lifecycle.is_some_and(|event| {
                    self.handle_endpoint_terminal(event);
                    true
                })
            }
        }
    }

    /// Poll completions and advance Link, Channel and Resource timers.
    /// Manual event loops should call this regularly (the built-in loops target
    /// one second); a blocked callback delays timer work.
    pub fn tick(&mut self) {
        self.packet_receipts.poll(std::time::Instant::now());
        self.activate_queued_outbound_resources();
        self.poll_link_endpoints();
        self.flush_pending_link_control();
        self.flush_pending_destination_announces();
        self.flush_pending_legacy_terminal_notifications();
        self.poll_segment_jobs();
        self.on_tick();
        self.observe_outbound_resource_waits();
    }

    fn observe_outbound_resource_waits(&mut self) {
        let mut current = HashMap::new();
        for (link_id, active) in &self.active_links {
            for transfer in active.outbound_resources.values() {
                let Some(window) = transfer.timeout_window() else {
                    continue;
                };
                let key = (*link_id, Self::outbound_resource_identity(transfer).0);
                if self.outbound_resource_waits.get(&key) != Some(&window)
                    && let Some(tx) = &self.accounting_event_tx
                {
                    let _ = tx.send(LinkManagerAccountingEvent::OutboundResourceWait {
                        link_id: key.0,
                        resource_id: key.1,
                        started_at: window.0,
                        timeout: window.1,
                    });
                }
                current.insert(key, window);
            }
        }
        self.outbound_resource_waits = current;
    }

    /// Run event handling with one-second protocol ticks until the destination
    /// event channel closes, then close Links and drain endpoint ownership.
    /// Shutdown waits for transport cleanup without its own deadline.
    pub async fn run(mut self) {
        let mut tick_interval = tokio::time::interval(std::time::Duration::from_secs(1));

        loop {
            self.activate_queued_outbound_resources();
            self.poll_link_endpoints();
            self.flush_pending_link_control();
            self.flush_pending_destination_announces();
            self.flush_pending_legacy_terminal_notifications();
            let inbound_deadline = self.inbound_packet_deadline();
            tokio::select! {
                outcome = self.destination_stamps.recv() => { self.on_destination_stamp(outcome); }
                _ = self.deferred_request_notify.notified() => { self.poll_deferred_requests(); }
            _ = self.inbound_packet_notify.notified() => { self.poll_inbound_packet_receipts(); }
                _ = crate::inbound_link_packet::wait_dispatch(&mut self.pending_inbound_packets) => { self.poll_inbound_packet_receipts(); }
                _ = wait_identity_checks(&mut self.pending_identity_checks) => { self.poll_identity_checks(); }
                _ = wait_endpoint_binds(&mut self.pending_endpoint_binds) => {}
                _ = tokio::time::sleep_until(inbound_deadline.into()) => { self.poll_inbound_packet_receipts(); }
                event = self.event_rx.recv() => {
                    match event {
                        Some(evt) => self.handle_event(evt),
                        None => break,
                    }
                }
                lifecycle = self.endpoint_lifecycle_rx.recv() => {
                    if let Some(event) = lifecycle {
                        self.handle_endpoint_terminal(event);
                    }
                }
                _ = tick_interval.tick() => {
                    self.tick();
                }
            }
        }
        self.drain_shutdown_link_ownership().await;
    }

    /// Run events, commands and protocol ticks until `Shutdown` or command
    /// channel closure. Losing the destination event channel closes live Links
    /// but leaves destination commands available. Final endpoint cleanup has
    /// no deadline; keep the transport running until this future completes.
    pub async fn run_with_commands(mut self, mut command_rx: mpsc::Receiver<LinkManagerCommand>) {
        let mut last_tick = std::time::Instant::now();
        let mut events_closed = false;
        'run: loop {
            self.activate_queued_outbound_resources();
            self.poll_link_endpoints();
            self.flush_pending_link_control();
            self.flush_pending_destination_announces();
            self.release_deferred_announce();
            self.flush_pending_legacy_terminal_notifications();
            while let Ok(command) = command_rx.try_recv() {
                if !self.handle_command(command) {
                    break 'run;
                }
            }

            while self.try_step() {}
            if !events_closed && self.event_rx.is_closed() && self.event_rx.is_empty() {
                // The manager remains available for explicit destination
                // commands, but transport loss is terminal for every live Link.
                self.close_all_active_links(CloseReason::DestinationClosed);
                events_closed = true;
            }

            if last_tick.elapsed() >= std::time::Duration::from_secs(1) {
                self.tick();
                last_tick = std::time::Instant::now();
            }

            if command_rx.is_closed() && command_rx.is_empty() {
                break;
            }

            // Endpoint results without a waker are polled; an idle manager sleeps
            // until an event, a command, an inbound deadline or the next tick.
            let wake_at = if self.has_polled_endpoint_work() {
                std::time::Instant::now() + std::time::Duration::from_millis(10)
            } else {
                let next = (last_tick + std::time::Duration::from_secs(1))
                    .min(self.inbound_packet_deadline());
                self.deferred_announce
                    .as_ref()
                    .map_or(next, |(due, _)| next.min(*due))
            };
            tokio::select! {
                outcome = self.destination_stamps.recv() => { self.on_destination_stamp(outcome); }
                _ = self.deferred_request_notify.notified() => { self.poll_deferred_requests(); }
                _ = self.inbound_packet_notify.notified() => {},
                _ = crate::inbound_link_packet::wait_dispatch(&mut self.pending_inbound_packets) => {},
                _ = wait_identity_checks(&mut self.pending_identity_checks) => {},
                _ = wait_endpoint_binds(&mut self.pending_endpoint_binds) => {},
                command = command_rx.recv() => {
                    if let Some(command) = command
                        && !self.handle_command(command)
                    {
                        break 'run;
                    }
                }
                event = self.event_rx.recv(), if !events_closed => {
                    if let Some(event) = event {
                        self.handle_event(event);
                    }
                }
                lifecycle = self.endpoint_lifecycle_rx.recv() => {
                    if let Some(event) = lifecycle {
                        self.handle_endpoint_terminal(event);
                    }
                }
                _ = tokio::time::sleep_until(wake_at.into()) => {},
            }
        }
        self.drain_shutdown_link_ownership().await;
    }

    fn has_polled_endpoint_work(&self) -> bool {
        !self.pending_packet_dispatches.is_empty()
            || !self.pending_endpoint_binds.is_empty()
            || !self.pending_endpoint_sends.is_empty()
            || !self.pending_endpoint_cleanups.is_empty()
            || !self.pending_inbound_packets.is_empty()
            || !self.pending_deferred_requests.is_empty()
            || !self.pending_identity_checks.is_empty()
            || self
                .endpoint_tombstones
                .values()
                .any(|tombstone| tombstone.finalization_rx.is_some())
    }

    fn inbound_packet_deadline(&self) -> std::time::Instant {
        self.pending_inbound_packets
            .iter()
            .map(|p| p.deadline)
            .chain(
                self.pending_deferred_requests
                    .iter()
                    .map(|p| p.response.deadline()),
            )
            .min()
            .unwrap_or_else(|| std::time::Instant::now() + APPLICATION_PACKET_LIFETIME)
    }

    fn handle_ordinary_link_packet(
        &mut self,
        link_id: [u8; 16],
        raw: &[u8],
        header: &rns_wire::header::PacketHeader,
        data: &[u8],
    ) {
        if self.rejecting_packet_links.contains(&link_id) {
            return;
        }
        let strategy = self.ordinary_packet_proof_strategy();
        let Some(active) = self.active_links.get_mut(&link_id) else {
            return;
        };
        if active.link.state == LinkState::Closed {
            return;
        }
        let Ok(plaintext) = active.link.decrypt(data) else {
            return;
        };
        active.link.record_inbound();
        active.link.record_rx(data.len());
        let role = active.link.role();
        let packet_hash = rns_wire::hash::packet_hash(raw, header.flags.header_type);
        if strategy == ProofStrategy::ProveApp {
            if !self.endpoint_dispatch_tokens.contains_key(&link_id)
                || self.inbound_link_packet_tx.is_none()
            {
                return;
            }
            let Some(generation) = self.active_endpoint_generations.get(&link_id).copied() else {
                return;
            };
            let epoch = self
                .inbound_packet_epochs
                .entry(link_id)
                .or_insert_with(|| PacketEpoch::new(generation))
                .clone();
            if epoch.generation != generation
                || !epoch.alive.load(std::sync::atomic::Ordering::Acquire)
            {
                return;
            }
            let Some(lease) = epoch.reserve(plaintext.len()) else {
                self.inbound_packet_overloads = self.inbound_packet_overloads.saturating_add(1);
                return;
            };
            let (receipt, resolution) =
                LinkPacketReceipt::new(lease.clone(), self.inbound_packet_notify.clone());
            let state = receipt.state.clone();
            let event = InboundLinkPacket::new(
                plaintext,
                link_id,
                self.destination_hash,
                packet_hash,
                role,
                Some(receipt),
            );
            if self
                .inbound_link_packet_tx
                .as_ref()
                .unwrap()
                .try_send(event)
                .is_err()
            {
                crate::inbound_link_packet::set_terminal(&state, LinkPacketReceiptOutcome::Dropped);
                self.inbound_packet_overloads = self.inbound_packet_overloads.saturating_add(1);
                return;
            }
            self.pending_inbound_packets.push(PendingInboundPacket {
                link_id,
                packet_hash,
                epoch,
                deadline: std::time::Instant::now() + APPLICATION_PACKET_LIFETIME,
                state,
                _lease: lease,
                resolution,
                dispatch: None,
            });
            return;
        }
        if strategy == ProofStrategy::ProveAll
            && let Ok(proof) =
                Self::prove_received_link_packet(active, &packet_hash, self.identity.as_ref())
            && Self::send_link_packet_proof(
                &self.transport_tx,
                &mut self.pending_link_control,
                &mut self.pending_endpoint_sends,
                &link_id,
                role,
                &proof,
                rns_wire::context::PacketContext::None,
            )
        {
            active.link.record_tx(proof.len());
        }
        // Delivery is independent of signing/staging success.
        if active.packet_delivery.is_none()
            && let Some(callback) = active.link.packet_callback.take()
        {
            match crate::link_packet_delivery::PacketDelivery::spawn(callback) {
                Ok(delivery) => active.packet_delivery = Some(delivery),
                Err(error) => tracing::error!(%error, "cannot start the link packet callback"),
            }
        }
        if let Some(delivery) = &active.packet_delivery {
            delivery.push(plaintext.clone());
        }
        if let Some(tx) = &self.inbound_link_packet_tx {
            if tx
                .try_send(InboundLinkPacket::new(
                    plaintext,
                    link_id,
                    self.destination_hash,
                    packet_hash,
                    role,
                    None,
                ))
                .is_err()
            {
                self.inbound_packet_overloads = self.inbound_packet_overloads.saturating_add(1);
            }
        } else if let Some(tx) = &self.link_packet_tx {
            let _ = tx.send((plaintext, link_id));
        }
    }

    fn inbound_packet_epoch_current(&self, pending: &PendingInboundPacket) -> bool {
        pending
            .epoch
            .alive
            .load(std::sync::atomic::Ordering::Acquire)
            && self.active_endpoint_generations.get(&pending.link_id)
                == Some(&pending.epoch.generation)
            && self
                .inbound_packet_epochs
                .get(&pending.link_id)
                .is_some_and(|epoch| Arc::ptr_eq(epoch, &pending.epoch))
            && self.active_links.contains_key(&pending.link_id)
    }

    fn poll_inbound_packet_receipts(&mut self) -> bool {
        use rns_transport::link_endpoint_dispatch::LinkEndpointDispatchOutcome;
        let mut progressed = false;
        let mut waiting = Vec::new();
        let mut close = Vec::new();
        for mut pending in std::mem::take(&mut self.pending_inbound_packets) {
            if !self.inbound_packet_epoch_current(&pending) {
                pending.finish(LinkPacketReceiptOutcome::Closed);
                progressed = true;
                continue;
            }
            if let Some(dispatch) = &mut pending.dispatch {
                let result = match dispatch.ready.take() {
                    Some(result) => Some(result.map_err(|_| ())),
                    None => match dispatch.result.try_recv() {
                        Ok(result) => Some(Ok(result)),
                        Err(oneshot::error::TryRecvError::Closed) => Some(Err(())),
                        Err(oneshot::error::TryRecvError::Empty) => None,
                    },
                };
                let outcome = match result {
                    Some(Ok(LinkEndpointDispatchOutcome::Sent { packet_hash, .. }))
                        if packet_hash == dispatch.expected_hash =>
                    {
                        Some(LinkPacketReceiptOutcome::Sent)
                    }
                    Some(Ok(LinkEndpointDispatchOutcome::Expired)) => {
                        Some(LinkPacketReceiptOutcome::Expired)
                    }
                    Some(Ok(
                        LinkEndpointDispatchOutcome::Cancelled
                        | LinkEndpointDispatchOutcome::Rejected(
                            LinkEndpointSendResult::DroppedBackpressure,
                        ),
                    )) => Some(LinkPacketReceiptOutcome::Dropped),
                    Some(_) => Some(LinkPacketReceiptOutcome::Unavailable),
                    None if std::time::Instant::now() >= pending.deadline => {
                        Some(LinkPacketReceiptOutcome::Expired)
                    }
                    None => None,
                };
                if let Some(outcome) = outcome {
                    if outcome == LinkPacketReceiptOutcome::Sent
                        && let Some(active) = self.active_links.get_mut(&pending.link_id)
                    {
                        active.link.record_tx(dispatch.payload_len);
                    }
                    if dispatch.rejecting {
                        close.push((pending.link_id, outcome == LinkPacketReceiptOutcome::Sent));
                    }
                    pending.finish(outcome);
                    progressed = true;
                } else {
                    waiting.push(pending);
                }
                continue;
            }
            if std::time::Instant::now() >= pending.deadline {
                pending.finish(LinkPacketReceiptOutcome::Expired);
                progressed = true;
                continue;
            }
            let resolution = match pending.resolution.try_recv() {
                Ok(resolution) => resolution,
                Err(oneshot::error::TryRecvError::Empty) => {
                    waiting.push(pending);
                    continue;
                }
                Err(oneshot::error::TryRecvError::Closed) => {
                    pending.finish(LinkPacketReceiptOutcome::Dropped);
                    progressed = true;
                    continue;
                }
            };
            progressed = true;
            if matches!(resolution.decision, Decision::Drop) {
                pending.finish(LinkPacketReceiptOutcome::Dropped);
                if let Some(reply) = resolution.reply {
                    let _ = reply.send(LinkPacketReceiptOutcome::Dropped);
                }
                continue;
            }
            if self.rejecting_packet_links.contains(&pending.link_id) {
                pending.finish(LinkPacketReceiptOutcome::Closed);
                if let Some(reply) = resolution.reply {
                    let _ = reply.send(LinkPacketReceiptOutcome::Closed);
                }
                continue;
            }
            if matches!(resolution.decision, Decision::Close) {
                self.rejecting_packet_links.insert(pending.link_id);
                pending.finish(LinkPacketReceiptOutcome::Closed);
                if let Some(reply) = resolution.reply {
                    let _ = reply.send(LinkPacketReceiptOutcome::Closed);
                }
                close.push((pending.link_id, true));
                continue;
            }
            let rejecting = matches!(resolution.decision, Decision::Reject(_));
            if rejecting {
                self.rejecting_packet_links.insert(pending.link_id);
            }
            let active = self.active_links.get(&pending.link_id).unwrap();
            let body = if rejecting {
                active.link.encrypt(&[0x91, 0xcc, 0xf5]).ok()
            } else {
                Self::prove_received_link_packet(
                    active,
                    &pending.packet_hash,
                    self.identity.as_ref(),
                )
                .ok()
            };
            let payload_len = body.as_ref().map_or(0, Vec::len);
            let raw = body.map(|body| {
                let header = rns_wire::header::PacketHeader {
                    flags: rns_wire::flags::PacketFlags {
                        header_type: rns_wire::flags::HeaderType::Header1,
                        context_flag: false,
                        transport_type: rns_wire::flags::TransportType::Broadcast,
                        destination_type: rns_wire::flags::DestinationType::Link,
                        packet_type: if rejecting {
                            rns_wire::flags::PacketType::Data
                        } else {
                            rns_wire::flags::PacketType::Proof
                        },
                    },
                    hops: 0,
                    transport_id: None,
                    destination_hash: pending.link_id,
                    context: rns_wire::context::PacketContext::None,
                };
                let mut raw = header.pack();
                raw.extend_from_slice(&body);
                raw
            });
            let dispatch = raw.and_then(|raw| {
                let expected_hash =
                    rns_wire::hash::packet_hash(&raw, rns_wire::flags::HeaderType::Header1);
                let deadline = std::time::Instant::now() + LINK_ENDPOINT_ADMISSION_TIMEOUT_MAX;
                let token = self.endpoint_dispatch_tokens.get(&pending.link_id)?;
                let (result, cancellation) = token
                    .try_send_cancellable(
                        OutboundRequest {
                            raw: raw.into(),
                            destination_hash: pending.link_id,
                        },
                        deadline,
                    )
                    .ok()?;
                pending.deadline = deadline;
                Some((result, cancellation, expected_hash))
            });
            if let Some((result, cancellation, expected_hash)) = dispatch {
                pending.dispatch = Some(PacketDispatch {
                    result,
                    cancellation,
                    expected_hash,
                    payload_len,
                    rejecting,
                    reply: resolution.reply,
                    ready: None,
                });
                waiting.push(pending);
            } else {
                pending.finish(LinkPacketReceiptOutcome::Unavailable);
                if let Some(reply) = resolution.reply {
                    let _ = reply.send(LinkPacketReceiptOutcome::Unavailable);
                }
                if rejecting {
                    close.push((pending.link_id, false));
                }
            }
        }
        self.pending_inbound_packets = waiting;
        for (link_id, teardown) in close {
            self.close_active_link(link_id, CloseReason::DestinationClosed, teardown);
        }
        progressed
    }

    fn poll_packet_dispatches(&mut self) -> bool {
        use rns_transport::link_endpoint_dispatch::LinkEndpointDispatchOutcome;
        let mut progressed = false;
        let mut waiting = Vec::new();
        let mut failed_links = Vec::new();
        for mut pending in std::mem::take(&mut self.pending_packet_dispatches) {
            let link_id = pending.receipt.link_id;
            if self.active_endpoint_generations.get(&link_id).copied() != pending.generation {
                continue;
            }
            let Some(active) = self.active_links.get(&link_id) else {
                continue;
            };
            let outcome = pending.result_rx.try_recv();
            if !matches!(outcome, Err(oneshot::error::TryRecvError::Empty))
                && let Some(reply) = pending.admission.take()
            {
                let _ = reply.send(match &outcome {
                    Ok(LinkEndpointDispatchOutcome::Sent { packet_hash, .. })
                        if *packet_hash == pending.receipt.packet_hash =>
                    {
                        Ok(crate::link_session::PacketAdmission::Sent)
                    }
                    Ok(
                        LinkEndpointDispatchOutcome::Expired
                        | LinkEndpointDispatchOutcome::Cancelled
                        | LinkEndpointDispatchOutcome::Rejected(
                            LinkEndpointSendResult::DroppedBackpressure,
                        ),
                    ) => Ok(crate::link_session::PacketAdmission::Dropped),
                    _ => Err(LinkSendError::TransportUnavailable),
                });
            }
            let window = match outcome {
                Ok(LinkEndpointDispatchOutcome::Sent {
                    packet_hash,
                    dispatched_at,
                }) if packet_hash == pending.receipt.packet_hash => {
                    Some((dispatched_at, active.link.packet_proof_timeout(), false))
                }
                Ok(LinkEndpointDispatchOutcome::Expired) => Some((
                    pending.started_at,
                    LINK_ENDPOINT_ADMISSION_TIMEOUT_MAX,
                    true,
                )),
                // A full Link FIFO drops the packet and keeps the Link.
                Ok(
                    LinkEndpointDispatchOutcome::Cancelled
                    | LinkEndpointDispatchOutcome::Rejected(
                        LinkEndpointSendResult::DroppedBackpressure,
                    ),
                ) => Some((pending.started_at, std::time::Duration::ZERO, true)),
                Err(oneshot::error::TryRecvError::Empty) => {
                    waiting.push(pending);
                    continue;
                }
                Ok(_) | Err(oneshot::error::TryRecvError::Closed) => {
                    failed_links.push(link_id);
                    None
                }
            };
            progressed = true;
            if let Some((started_at, timeout, awaiting_admission)) = window
                && pending.receipted
                && let Some(tx) = &self.accounting_event_tx
            {
                let _ = tx.send(LinkManagerAccountingEvent::OutboundPacketWait {
                    receipt: pending.receipt,
                    started_at,
                    timeout,
                    awaiting_admission,
                    cancellation: None,
                });
            }
        }
        self.pending_packet_dispatches = waiting;
        for link_id in failed_links {
            self.close_active_link(link_id, CloseReason::DestinationClosed, false);
        }
        progressed
    }

    /// Ask transport whether a verified LINKIDENTIFY came from a blackholed
    /// identity before accepting it (Link.py).
    fn check_identity_blackhole(&mut self, link_id: [u8; 16], remote_pub: [u8; 64]) {
        let (response_tx, result_rx) = oneshot::channel();
        let staged = Self::stage_required_link_control(
            &self.transport_tx,
            &mut self.pending_link_control,
            TransportMessage::Rpc {
                query: TransportQuery::IsBlackholed {
                    hash: truncated_hash(&remote_pub),
                },
                response_tx,
            },
        );
        if !staged {
            self.accept_link_identity(link_id, remote_pub);
            return;
        }
        self.pending_identity_checks.insert(
            link_id,
            PendingIdentityCheck {
                remote_pub,
                result_rx,
                blackholed: None,
                buffered: VecDeque::new(),
            },
        );
    }

    fn poll_identity_checks(&mut self) -> bool {
        let mut resolved = Vec::new();
        for (link_id, pending) in &mut self.pending_identity_checks {
            if pending.blackholed.is_none() {
                pending.blackholed = match pending.result_rx.try_recv() {
                    Ok(response) => Some(matches!(
                        response,
                        rns_transport::messages::TransportQueryResponse::BoolResult(true)
                    )),
                    Err(oneshot::error::TryRecvError::Closed) => Some(false),
                    Err(oneshot::error::TryRecvError::Empty) => None,
                };
            }
            if pending.blackholed.is_some() {
                resolved.push(*link_id);
            }
        }
        for link_id in &resolved {
            let Some(pending) = self.pending_identity_checks.remove(link_id) else {
                continue;
            };
            if pending.blackholed == Some(true) {
                tracing::debug!(
                    link_id = hex::encode(link_id),
                    "terminating incoming link from blackholed identity"
                );
                self.close_active_link(*link_id, CloseReason::DestinationClosed, true);
                continue;
            }
            self.accept_link_identity(*link_id, pending.remote_pub);
            for event in pending.buffered {
                self.handle_event(event);
            }
        }
        !resolved.is_empty()
    }

    fn accept_link_identity(&mut self, link_id: [u8; 16], remote_pub: [u8; 64]) {
        let identity_hash = truncated_hash(&remote_pub);
        let accepted = self
            .link_identity_gate
            .as_ref()
            .map(|gate| gate(link_id, identity_hash))
            .unwrap_or(true);
        self.backchannel_links.insert(identity_hash, link_id);
        if let Ok(mut ids) = self.link_identities.lock() {
            ids.insert(link_id, identity_hash);
        }
        if let Some(ref tx) = self.link_identified_tx {
            let _ = tx.try_send((link_id, identity_hash));
        }
        tracing::info!(
            link_id = hex::encode(link_id),
            remote_pub = hex::encode(&remote_pub[..8]),
            identity_hash = hex::encode(identity_hash),
            "remote peer identified on link — backchannel tracked"
        );
        if let Some(active) = self.active_links.get(&link_id)
            && let Some(ref cb) = active.link.remote_identified_callback
        {
            cb(&active.link, &remote_pub);
        }
        if !accepted {
            let _ = self.close_active_link(link_id, CloseReason::DestinationClosed, true);
        }
    }

    fn poll_link_endpoints(&mut self) -> bool {
        let mut progressed = self.poll_identity_checks()
            | self.poll_deferred_requests()
            | self.poll_inbound_packet_receipts()
            | self.poll_packet_dispatches();
        let mut completed_binds = Vec::new();
        let link_ids: Vec<_> = self.pending_endpoint_binds.keys().copied().collect();
        for link_id in link_ids {
            let Some(pending) = self.pending_endpoint_binds.get_mut(&link_id) else {
                continue;
            };
            match pending.result_rx.try_recv() {
                Ok(result) => completed_binds.push((link_id, Some(result))),
                Err(oneshot::error::TryRecvError::Closed) => {
                    completed_binds.push((link_id, None));
                }
                Err(oneshot::error::TryRecvError::Empty) => {}
            }
        }
        for (link_id, result) in completed_binds {
            let Some(pending) = self.pending_endpoint_binds.remove(&link_id) else {
                continue;
            };
            progressed = true;
            match result {
                Some((LinkEndpointBindResult::Bound, token))
                    if self.active_links.contains_key(&link_id)
                        && self.active_endpoint_generations.get(&link_id)
                            == Some(&pending.ownership.generation) =>
                {
                    if let Some(token) = token {
                        if let Some(active) = self.active_links.get_mut(&link_id) {
                            active.endpoint_authority = Some(token.clone());
                        }
                        self.endpoint_dispatch_tokens.insert(link_id, token);
                    }
                    self.owned_endpoint_bindings
                        .insert(link_id, pending.ownership);
                    // Registering the route and publishing LRPROOF are a
                    // post-bind transaction. A conflicting owner must never
                    // observe either side effect.
                    Self::stage_required_link_control(
                        &self.transport_tx,
                        &mut self.pending_link_control,
                        pending.register_link,
                    );
                    Self::stage_required_link_control(
                        &self.transport_tx,
                        &mut self.pending_link_control,
                        pending.proof,
                    );
                    // LRPROOF is Link outbound traffic (Link.py prove(), Packet.py send()).
                    if let Some(active) = self.active_links.get_mut(&link_id) {
                        active.link.record_tx(pending.proof_len);
                    }
                }
                Some((LinkEndpointBindResult::Bound, _)) => {
                    // The candidate was closed while Bind was in flight. We
                    // own this fresh endpoint, but never published RegisterLink,
                    // so release it without deregistering another local role.
                    self.install_endpoint_tombstone(
                        pending.ownership,
                        EndpointCleanupKind::Explicit,
                    );
                    Self::stage_endpoint_cleanup(
                        &self.transport_tx,
                        &mut self.pending_link_control,
                        &mut self.pending_endpoint_cleanups,
                        pending.ownership,
                        false,
                    );
                }
                Some((result, _)) => {
                    tracing::error!(
                        link_id = %hex::encode(link_id),
                        result = ?result,
                        "responder Link endpoint binding failed"
                    );
                    // The candidate never acquired endpoint ownership. In
                    // particular, AlreadyBound/Conflict belong to a different
                    // owner and must not be unbound or deregistered here.
                    self.close_active_link(link_id, CloseReason::DestinationClosed, false);
                }
                None => {
                    tracing::error!(
                        link_id = %hex::encode(link_id),
                        "responder Link endpoint binding result channel closed"
                    );
                    self.close_active_link(link_id, CloseReason::DestinationClosed, false);
                }
            }
        }
        let mut completed_sends = Vec::new();
        let mut accepted_final_sends = Vec::new();
        let mut failed_sends = Vec::new();
        for (index, pending) in self.pending_endpoint_sends.iter_mut().enumerate() {
            match pending.result_rx.try_recv() {
                // A dropped packet is sent as far as the Link knows (Python's
                // `Packet.send`); its proof wait times out. Only a Link's final
                // packet is admitted past a full FIFO, so it is never dropped.
                Ok(
                    result @ (LinkEndpointSendResult::Sent
                    | LinkEndpointSendResult::Queued { .. }
                    | LinkEndpointSendResult::DroppedBackpressure),
                ) if !(pending.final_unbind
                    && result == LinkEndpointSendResult::DroppedBackpressure) =>
                {
                    if let Some(reply) = pending.admission.take() {
                        let _ = reply.send(Ok(match result {
                            LinkEndpointSendResult::Queued { depth } => {
                                crate::link_session::PacketAdmission::Queued { depth }
                            }
                            LinkEndpointSendResult::DroppedBackpressure => {
                                crate::link_session::PacketAdmission::Dropped
                            }
                            _ => crate::link_session::PacketAdmission::Sent,
                        }));
                    }
                    if let Some(packet_hash) = pending.packet_proof_hash
                        && let Some(active) = self.active_links.get(&pending.link_id)
                        && let Some(tx) = &self.accounting_event_tx
                    {
                        let _ = tx.send(LinkManagerAccountingEvent::OutboundPacketWait {
                            receipt: LinkPacketSendReceipt {
                                link_id: pending.link_id,
                                packet_hash,
                            },
                            started_at: std::time::Instant::now(),
                            timeout: active.link.packet_proof_timeout().saturating_add(
                                if matches!(result, LinkEndpointSendResult::Queued { .. }) {
                                    std::time::Duration::from_secs(10)
                                } else {
                                    std::time::Duration::ZERO
                                },
                            ),
                            awaiting_admission: matches!(
                                result,
                                LinkEndpointSendResult::Queued { .. }
                            ),
                            cancellation: None,
                        });
                    }
                    if pending.final_unbind {
                        accepted_final_sends.push((pending.link_id, pending.role));
                    }
                    completed_sends.push(index);
                    progressed = true;
                }
                Ok(result) => {
                    if let Some(reply) = pending.admission.take() {
                        let _ = reply.send(Err(LinkSendError::TransportUnavailable));
                    }
                    failed_sends.push((
                        pending.link_id,
                        pending.role,
                        pending.final_unbind,
                        result,
                    ));
                    completed_sends.push(index);
                    progressed = true;
                }
                Err(oneshot::error::TryRecvError::Closed) => {
                    if let Some(reply) = pending.admission.take() {
                        let _ = reply.send(Err(LinkSendError::TransportUnavailable));
                    }
                    failed_sends.push((
                        pending.link_id,
                        pending.role,
                        pending.final_unbind,
                        LinkEndpointSendResult::Terminated(
                            rns_transport::messages::LinkEndpointTerminalReason::TransportShutdown,
                        ),
                    ));
                    completed_sends.push(index);
                    progressed = true;
                }
                Err(oneshot::error::TryRecvError::Empty) => {}
            }
        }
        for index in completed_sends.into_iter().rev() {
            self.pending_endpoint_sends.swap_remove(index);
        }
        for (link_id, role) in accepted_final_sends {
            self.accept_atomic_endpoint_cleanup(link_id, role);
        }
        for (link_id, role, final_unbind, result) in failed_sends {
            tracing::error!(
                link_id = %hex::encode(link_id),
                role = ?role,
                result = ?result,
                final_unbind,
                "established Link endpoint rejected a staged send"
            );
            if final_unbind {
                if let Some(ownership) =
                    self.endpoint_tombstones
                        .get_mut(&link_id)
                        .and_then(|tombstone| {
                            (tombstone.ownership.binding.role == role).then(|| {
                                tombstone.kind = EndpointCleanupKind::Explicit;
                                tombstone.ownership
                            })
                        })
                {
                    Self::stage_endpoint_cleanup(
                        &self.transport_tx,
                        &mut self.pending_link_control,
                        &mut self.pending_endpoint_cleanups,
                        ownership,
                        true,
                    );
                }
            } else {
                self.close_active_link(link_id, CloseReason::DestinationClosed, false);
            }
        }
        let mut completed_cleanups = Vec::new();
        let mut cleanup_finalizations = Vec::new();
        for (index, pending) in self.pending_endpoint_cleanups.iter_mut().enumerate() {
            match pending.result_rx.try_recv() {
                Ok(LinkEndpointUnbindResult::Unbound) => {
                    // Transport publishes the exact endpoint lifecycle before
                    // acknowledging an owned explicit unbind. Require that
                    // event before retiring this generation.
                    cleanup_finalizations.push((
                        pending.ownership,
                        pending.deregister_on_success,
                        true,
                    ));
                    completed_cleanups.push(index);
                    progressed = true;
                }
                Ok(LinkEndpointUnbindResult::NotBound) => {
                    cleanup_finalizations.push((
                        pending.ownership,
                        pending.deregister_on_success,
                        false,
                    ));
                    completed_cleanups.push(index);
                    progressed = true;
                }
                Ok(LinkEndpointUnbindResult::RoleMismatch) => {
                    tracing::error!(
                        link_id = %hex::encode(pending.ownership.binding.link_id),
                        role = ?pending.ownership.binding.role,
                        "refusing to deregister Link destination owned by another endpoint role"
                    );
                    cleanup_finalizations.push((pending.ownership, false, false));
                    completed_cleanups.push(index);
                    progressed = true;
                }
                Err(oneshot::error::TryRecvError::Closed) => {
                    tracing::error!(
                        link_id = %hex::encode(pending.ownership.binding.link_id),
                        role = ?pending.ownership.binding.role,
                        "Link endpoint cleanup result channel closed"
                    );
                    completed_cleanups.push(index);
                    progressed = true;
                }
                Err(oneshot::error::TryRecvError::Empty) => {}
            }
        }
        for index in completed_cleanups.into_iter().rev() {
            self.pending_endpoint_cleanups.swap_remove(index);
        }
        for (ownership, deregister, lifecycle_required) in cleanup_finalizations {
            self.begin_endpoint_finalization(ownership, deregister, lifecycle_required);
        }
        // Poll the actor barrier before the final lifecycle drain. If the
        // acknowledgement arrives after this poll, the tombstone survives to
        // the next pass and another drain. If it is already ready, every
        // causally-prior lifecycle event is now queued and drained below.
        if self.poll_endpoint_finalizations() {
            progressed = true;
        }
        if self.drain_endpoint_lifecycle() {
            progressed = true;
        }
        if self.retire_endpoint_tombstones() {
            progressed = true;
        }
        progressed
    }

    fn handle_endpoint_terminal(&mut self, event: LinkEndpointLifecycleEvent) {
        if let Some(ownership) = self
            .endpoint_tombstones
            .get_mut(&event.binding.link_id)
            .and_then(|tombstone| {
                if tombstone.ownership.binding != event.binding {
                    return None;
                }
                tombstone.lifecycle_seen = true;
                matches!(
                    tombstone.kind,
                    EndpointCleanupKind::Atomic { accepted: true }
                )
                .then_some(tombstone.ownership)
            })
        {
            self.begin_endpoint_finalization(ownership, false, true);
            return;
        }
        if let Some(ownership) = self
            .pending_endpoint_binds
            .get(&event.binding.link_id)
            .map(|pending| pending.ownership)
            .filter(|ownership| {
                ownership.binding == event.binding
                    && self.active_endpoint_generations.get(&event.binding.link_id)
                        == Some(&ownership.generation)
            })
        {
            tracing::warn!(
                link_id = %hex::encode(event.binding.link_id),
                interface_id = event.binding.interface_id,
                role = ?event.binding.role,
                generation = ownership.generation,
                reason = ?event.reason,
                dropped_packets = event.dropped_packets,
                "pending responder Link endpoint became terminal before bind ownership transfer"
            );
            // Keep the pending Bind result receiver alive. If Bound was
            // already sent, the next poll will observe that the candidate's
            // generation is no longer active and release the dead endpoint
            // without publishing RegisterLink or LRPROOF.
            self.close_active_link(event.binding.link_id, CloseReason::DestinationClosed, false);
            return;
        }
        let Some(ownership) = self.owned_endpoint_bindings.get(&event.binding.link_id) else {
            return;
        };
        if ownership.binding != event.binding
            || self.active_endpoint_generations.get(&event.binding.link_id)
                != Some(&ownership.generation)
            || !self.active_links.contains_key(&event.binding.link_id)
        {
            return;
        }
        tracing::warn!(
            link_id = %hex::encode(event.binding.link_id),
            interface_id = event.binding.interface_id,
            role = ?event.binding.role,
            reason = ?event.reason,
            dropped_packets = event.dropped_packets,
            "responder Link endpoint became terminal"
        );
        self.close_active_link(event.binding.link_id, CloseReason::DestinationClosed, false);
    }

    fn handle_command(&mut self, command: LinkManagerCommand) -> bool {
        match command {
            LinkManagerCommand::SendChannelMessage {
                link_id,
                message,
                result_tx,
            } => {
                let result = self.send_channel_message(&link_id, message.as_ref());
                if let Some(tx) = result_tx {
                    let _ = tx.send(result);
                }
                true
            }
            LinkManagerCommand::OpenStreamChannel { link_id, result_tx } => {
                let _ = result_tx.send(self.open_stream_channel(&link_id));
                true
            }
            LinkManagerCommand::AddChannelHandler {
                link_id,
                handler,
                result_tx,
            } => {
                let _ = result_tx.send(self.add_channel_message_handler(&link_id, handler));
                true
            }
            LinkManagerCommand::RemoveChannelHandler {
                link_id,
                id,
                result_tx,
            } => {
                let removed = self.remove_channel_message_handler(&link_id, id);
                if let Some(tx) = result_tx {
                    let _ = tx.send(removed);
                }
                true
            }
            LinkManagerCommand::ChannelMdu { link_id, result_tx } => {
                let mdu = self
                    .active_links
                    .get(&link_id)
                    .map(|active| rns_protocol::channel::Channel::channel_mdu(active.link.mdu));
                let _ = result_tx.send(mdu);
                true
            }
            LinkManagerCommand::LinkRtt { link_id, result_tx } => {
                let rtt = self
                    .active_links
                    .get(&link_id)
                    .map(|active| active.link.rtt_secs());
                let _ = result_tx.send(rtt);
                true
            }
            LinkManagerCommand::LinkInterface { link_id, result_tx } => {
                let _ = result_tx.send(self.link_interface(&link_id));
                true
            }
            LinkManagerCommand::ChannelCloseWait { link_id, result_tx } => {
                let status = self.active_links.get(&link_id).and_then(|active| {
                    let channel = active.channel.as_ref()?;
                    let wait = active.link.rtt_secs() * channel.outstanding_count() as f64;
                    Some((channel.is_ready_to_send(), wait))
                });
                let _ = result_tx.send(status);
                true
            }
            LinkManagerCommand::SendLinkPacket {
                link_id,
                payload,
                result_tx,
            } => {
                if result_tx.as_ref().is_some_and(oneshot::Sender::is_closed) {
                    return true;
                }
                let result = self.send_link_packet(&link_id, &payload);
                if let Some(tx) = result_tx
                    && let Err(Ok(receipt)) = tx.send(result)
                {
                    self.cancel_unadmitted_packet(&receipt);
                }
                true
            }
            LinkManagerCommand::SendLinkPacketWithoutReceipt {
                link_id,
                payload,
                result_tx,
            } => {
                if result_tx.as_ref().is_some_and(oneshot::Sender::is_closed) {
                    return true;
                }
                if let Err((error, Some(tx))) =
                    self.stage_link_packet_without_receipt(&link_id, &payload, result_tx)
                {
                    let _ = tx.send(Err(error));
                }
                true
            }
            LinkManagerCommand::SendLinkResource {
                link_id,
                payload,
                auto_compress,
                result_tx,
            } => {
                let result = self.send_link_resource(&link_id, payload, auto_compress);
                if let Some(tx) = result_tx {
                    let _ = tx.send(result);
                }
                true
            }
            LinkManagerCommand::SendLinkPayload {
                link_id,
                payload,
                auto_compress,
                result_tx,
            } => {
                if result_tx.as_ref().is_some_and(oneshot::Sender::is_closed) {
                    return true;
                }
                let result = self.send_link_payload(&link_id, payload, auto_compress);
                if let Some(tx) = result_tx {
                    self.publish_link_payload_receipt(tx, result);
                }
                true
            }
            LinkManagerCommand::SendLinkPacketWithReceipt {
                link_id,
                payload,
                outcome,
                result_tx,
            } => {
                if result_tx.is_closed() {
                    return true;
                }
                let result = self.send_link_packet(&link_id, &payload);
                if let Ok(receipt) = &result
                    && let Some(active) = self.active_links.get(&link_id)
                {
                    let now = std::time::Instant::now();
                    self.packet_receipts.insert(
                        receipt.packet_hash,
                        now,
                        active.link.packet_proof_timeout(),
                    );
                    self.packet_receipts.track(&receipt.packet_hash, outcome);
                }
                if let Err(Ok(receipt)) = result_tx.send(result) {
                    self.cancel_unadmitted_packet(&receipt);
                }
                true
            }
            LinkManagerCommand::SendLinkResourceWithReceipt {
                link_id,
                payload,
                options,
                progress,
                conclusion,
                result_tx,
            } => {
                let result = self
                    .send_tracked_link_resource(&link_id, payload, options, progress, conclusion);
                if let Err(Ok(receipt)) = result_tx.send(result) {
                    self.cancel_link_resource(
                        &receipt.link_id,
                        &receipt.resource_hash,
                        LinkResourceDirection::Outbound,
                    );
                }
                true
            }
            LinkManagerCommand::LinkNoDataFor { link_id, result_tx } => {
                let _ = result_tx.send(
                    self.active_links
                        .get(&link_id)
                        .map(|active| active.link.no_data_for()),
                );
                true
            }
            LinkManagerCommand::CancelLinkResource {
                link_id,
                resource_id,
                direction,
                result_tx,
            } => {
                let result = self.cancel_link_resource(&link_id, &resource_id, direction);
                if let Some(tx) = result_tx {
                    let _ = tx.send(result);
                }
                true
            }
            LinkManagerCommand::CloseLink {
                link_id,
                reason,
                send_teardown,
            } => {
                self.close_active_link(link_id, reason, send_teardown);
                true
            }
            LinkManagerCommand::Announce => {
                if let Some(handler) = self.announce_handler.as_mut() {
                    handler();
                } else {
                    let app_name = self
                        .destination
                        .as_ref()
                        .map(|destination| destination.app_name.clone())
                        .unwrap_or_default();
                    let _ = self.send_destination_announce(
                        AnnounceRequest::normal(app_name),
                        None,
                        None,
                    );
                }
                true
            }
            LinkManagerCommand::AnnounceWith { options, result_tx } => {
                let app_name = self
                    .destination
                    .as_ref()
                    .map(|destination| destination.app_name.clone())
                    .unwrap_or_default();
                let request = AnnounceRequest {
                    app_name,
                    path_response: options.path_response,
                    tag: options.tag,
                    attached_interface: options.attached_interface,
                };
                let result = self.send_destination_announce(
                    request,
                    options.app_data.as_deref(),
                    options.ratchet.as_ref(),
                );
                if let Some(tx) = result_tx {
                    let _ = tx.send(result);
                }
                true
            }
            LinkManagerCommand::SetAcceptsLinks { accepts, result_tx } => {
                let result = self
                    .destination
                    .as_mut()
                    .ok_or(DestinationControlError::DestinationUnavailable)
                    .map(|destination| destination.set_accepts_links(accepts));
                if let Some(tx) = result_tx {
                    let _ = tx.send(result);
                }
                true
            }
            LinkManagerCommand::SetStampValue { value, result_tx } => {
                let destination_value = crate::destination_stamper::policy().destination_value;
                let result = self
                    .destination
                    .as_mut()
                    .ok_or(DestinationControlError::DestinationUnavailable)
                    .map(|destination| destination.set_value(value, destination_value));
                if let Some(tx) = result_tx {
                    let _ = tx.send(result);
                }
                true
            }
            LinkManagerCommand::SetLinkCost { cost, result_tx } => {
                let result = self
                    .destination
                    .as_mut()
                    .ok_or(DestinationControlError::DestinationUnavailable)
                    .map(|destination| destination.set_link_cost(cost));
                if let Some(tx) = result_tx {
                    let _ = tx.send(result);
                }
                true
            }
            LinkManagerCommand::SetDefaultAppData {
                app_data,
                result_tx,
            } => {
                let result = self
                    .destination
                    .as_mut()
                    .ok_or(DestinationControlError::DestinationUnavailable)
                    .map(|destination| match app_data {
                        Some(data) => {
                            destination.set_default_app_data(DefaultAppData::Static(data))
                        }
                        None => destination.clear_default_app_data(),
                    });
                if let Some(tx) = result_tx {
                    let _ = tx.send(result);
                }
                true
            }
            LinkManagerCommand::RegisterRequestHandler {
                path,
                allow,
                allowed_list,
                auto_compress,
                handler,
                result_tx,
            } => {
                let result = self.register_request_handler_boxed(
                    &path,
                    allow,
                    allowed_list,
                    auto_compress,
                    handler,
                );
                if let Some(tx) = result_tx {
                    let _ = tx.send(result);
                }
                true
            }
            LinkManagerCommand::RegisterDeferredRequestHandler {
                path,
                allow,
                allowed_list,
                auto_compress,
                admission,
                handler,
                result_tx,
            } => {
                let result = self.register_deferred_request_handler_with(
                    &path,
                    allow,
                    Some(allowed_list),
                    auto_compress,
                    admission,
                    handler,
                );
                if let Some(tx) = result_tx {
                    let _ = tx.send(result);
                }
                true
            }
            LinkManagerCommand::SetMaxRequestSize { limit, result_tx } => {
                self.set_max_request_size(limit);
                if let Some(tx) = result_tx {
                    let _ = tx.send(());
                }
                true
            }
            LinkManagerCommand::SetResourceFileChannel {
                dir,
                min_size,
                files_tx,
                result_tx,
            } => {
                self.set_resource_file_channel(dir, min_size, files_tx);
                if let Some(tx) = result_tx {
                    let _ = tx.send(());
                }
                true
            }
            LinkManagerCommand::DeregisterRequestHandler { path, result_tx } => {
                let result = self.deregister_request_handler(&path);
                if let Some(tx) = result_tx {
                    let _ = tx.send(result);
                }
                true
            }
            LinkManagerCommand::Shutdown => false,
        }
    }

    fn handle_event(&mut self, event: DestinationEvent) {
        if let DestinationEvent::InboundPacket { raw, .. } = &event
            && let Ok((header, _)) = rns_wire::header::PacketHeader::unpack(raw)
            && let Some(pending) = self
                .pending_identity_checks
                .get_mut(&header.destination_hash)
        {
            pending.buffered.push_back(event);
            return;
        }
        match event {
            DestinationEvent::LinkRequest {
                raw,
                interface_id,
                interface_owner,
                metrics,
            } => {
                self.handle_link_request_with_metrics(&raw, interface_id, interface_owner, metrics);
            }
            DestinationEvent::InboundPacket {
                raw,
                interface_id,
                interface_owner,
                metrics,
            } => {
                self.handle_inbound_packet_with_metrics(
                    &raw,
                    interface_id,
                    interface_owner,
                    metrics,
                );
            }
            DestinationEvent::LinkEstablished { link_id } => {
                if let Some(ref tx) = self.link_established_tx {
                    let _ = tx.try_send(link_id);
                }
                tracing::debug!(link_id = hex::encode(link_id), "link established event");
            }
            DestinationEvent::LinkClosed { link_id } => {
                if self.close_active_link(link_id, CloseReason::InitiatorClosed, true) {
                    tracing::debug!(link_id = hex::encode(link_id), "link closed");
                }
            }
            DestinationEvent::DeliveryProof { msg_id, rtt } => {
                if let Some(tx) = &self.destination_delivery_proof_tx {
                    if tx
                        .send(DestinationDeliveryProof {
                            msg_id: msg_id.clone(),
                            rtt,
                        })
                        .is_err()
                    {
                        tracing::warn!(msg_id = %msg_id, "destination delivery-proof receiver closed");
                    }
                } else {
                    tracing::debug!(msg_id = %msg_id, "delivery proof has no application receiver");
                }
            }
            DestinationEvent::AnnounceRequested(request) => {
                if request.path_response {
                    let _ = self.send_destination_announce(request, None, None);
                } else if let Some(handler) = self.announce_handler.as_mut() {
                    handler();
                } else {
                    let _ = self.send_destination_announce(request, None, None);
                }
            }
        }
    }

    /// Send the deferred announce once its wait is over. While it is sent it
    /// still counts as waiting, so a clock that moved back drops it (Destination.py).
    fn release_deferred_announce(&mut self) {
        if self
            .deferred_announce
            .as_ref()
            .is_none_or(|(due, _)| std::time::Instant::now() < *due)
        {
            return;
        }
        let Some((_, parked)) = self.deferred_announce.take() else {
            return;
        };
        self.releasing_deferred_announce = true;
        let _ = self.send_destination_announce(
            parked.request,
            parked.app_data.as_deref(),
            parked.ratchet.as_ref(),
        );
        self.releasing_deferred_announce = false;
    }

    /// Python `Link.inbound_dropped`: packets the Link's packet callback did not
    /// take in time (the oldest goes once 2048 wait).
    pub fn inbound_packets_dropped(&self, link_id: &[u8; 16]) -> u64 {
        self.active_links
            .get(link_id)
            .and_then(|active| active.packet_delivery.as_ref())
            .map_or(0, crate::link_packet_delivery::PacketDelivery::dropped)
    }

    fn send_destination_announce(
        &mut self,
        request: AnnounceRequest,
        app_data: Option<&[u8]>,
        ratchet: Option<&[u8; 32]>,
    ) -> Result<(), DestinationControlError> {
        if self.destination.is_none() {
            tracing::debug!(
                app_name = %request.app_name,
                path_response = request.path_response,
                "announce requested but no destination is configured"
            );
            return Err(DestinationControlError::DestinationUnavailable);
        }
        let Some(identity) = self.identity.as_ref() else {
            tracing::warn!(
                app_name = %request.app_name,
                path_response = request.path_response,
                "announce requested but no private identity is available"
            );
            return Err(DestinationControlError::IdentityUnavailable);
        };
        let destination = self
            .destination
            .as_ref()
            .expect("destination presence checked above");
        let parked = ParkedAnnounce {
            app_data: app_data.map(<[u8]>::to_vec),
            ratchet: ratchet.copied(),
            request,
        };
        let path_response = parked.request.path_response;
        // Destination.announce (1.6.2): receivers ignore a second announce from
        // the same second, so it waits once and any further one is dropped.
        if !path_response && unix_now() as u64 <= self.announce_timebase {
            if self.deferred_announce.is_some() || self.releasing_deferred_announce {
                tracing::warn!(
                    app_name = %parked.request.app_name,
                    "timebase-equivalent announce with one already deferred, dropping"
                );
            } else {
                tracing::debug!(
                    app_name = %parked.request.app_name,
                    "timebase-equivalent announce, deferring"
                );
                self.deferred_announce = Some((std::time::Instant::now() + TIMEBASE_DEFER, parked));
            }
            return Ok(());
        }
        match self
            .destination_stamps
            .admit(destination, identity, path_response, parked)
        {
            crate::destination_stamper::Admission::Ready(parked, ext) => {
                self.emit_destination_announce(parked, ext)
            }
            crate::destination_stamper::Admission::Queued
            | crate::destination_stamper::Admission::Dropped(_) => Ok(()),
        }
    }

    fn on_destination_stamp(&mut self, outcome: crate::destination_stamper::StampOutcome) {
        let (Some(destination), Some(identity)) =
            (self.destination.as_mut(), self.identity.as_ref())
        else {
            return;
        };
        for (parked, ext) in self
            .destination_stamps
            .complete(destination, identity, outcome)
        {
            if let Err(error) = self.emit_destination_announce(parked, ext) {
                tracing::warn!(%error, "failed to send announce after stamp generation");
            }
        }
    }

    fn emit_destination_announce(
        &mut self,
        parked: ParkedAnnounce,
        stamp_ext: Option<rns_identity::announce::AnnounceStampExt>,
    ) -> Result<(), DestinationControlError> {
        let ParkedAnnounce {
            request,
            app_data,
            ratchet,
        } = parked;
        let app_data = app_data.as_deref();
        let ratchet = ratchet.as_ref();
        let identity = self
            .identity
            .as_ref()
            .ok_or(DestinationControlError::IdentityUnavailable)?;

        let managed_ratchet = match self
            .destination_ratchets
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
        {
            Some(ratchets) => {
                let current = ratchets.ensure_current(identity)?;
                if ratchet.is_some_and(|supplied| supplied != &current) {
                    return Err(DestinationControlError::ManagedRatchetMismatch);
                }
                Some(current)
            }
            None => None,
        };
        let destination = self
            .destination
            .as_mut()
            .expect("destination presence checked above");
        if let Some(current) = managed_ratchet {
            destination.set_local_ratchet(current);
        }
        let announce_ratchet = managed_ratchet.as_ref().or(ratchet);
        let now = unix_now();
        self.announce_timebase = now as u64;
        let raw = destination.announce_packet_with_ext_at(
            identity,
            app_data,
            announce_ratchet,
            request.path_response,
            request.tag.as_deref(),
            rns_identity::destination::AnnounceTime::new(now as u64, now)?,
            stamp_ext.as_ref(),
        )?;

        let outbound = OutboundRequest {
            raw: Bytes::from(raw),
            destination_hash: self.destination_hash,
        };
        let message = if let Some(interface_id) = request.attached_interface {
            TransportMessage::OutboundAttached {
                request: outbound,
                interface_id,
            }
        } else {
            TransportMessage::Outbound(outbound)
        };
        self.queue_destination_announce(message, &request)
    }

    fn queue_destination_announce(
        &mut self,
        message: TransportMessage,
        request: &AnnounceRequest,
    ) -> Result<(), DestinationControlError> {
        if !self.pending_destination_announces.is_empty() {
            if self.pending_destination_announces.len() >= MAX_PENDING_DESTINATION_ANNOUNCES {
                tracing::warn!(
                    app_name = %request.app_name,
                    path_response = request.path_response,
                    pending = self.pending_destination_announces.len(),
                    "destination announce retry queue is full"
                );
                return Err(DestinationControlError::TransportUnavailable);
            }
            self.pending_destination_announces.push_back(message);
            self.flush_pending_destination_announces();
            return Ok(());
        }

        match self.transport_tx.try_send(message) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(message)) => {
                self.pending_destination_announces.push_back(message);
                tracing::debug!(
                    app_name = %request.app_name,
                    path_response = request.path_response,
                    "staged requested announce until transport ingress has capacity"
                );
                Ok(())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                tracing::warn!(
                    app_name = %request.app_name,
                    path_response = request.path_response,
                    "failed to queue requested announce: transport channel is closed"
                );
                Err(DestinationControlError::TransportUnavailable)
            }
        }
    }

    fn flush_pending_destination_announces(&mut self) {
        while let Some(message) = self.pending_destination_announces.pop_front() {
            match self.transport_tx.try_send(message) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(message)) => {
                    self.pending_destination_announces.push_front(message);
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    let discarded = self.pending_destination_announces.len() + 1;
                    self.pending_destination_announces.clear();
                    tracing::warn!(
                        discarded,
                        "discarding pending destination announces after transport shutdown"
                    );
                    break;
                }
            }
        }
    }

    fn stage_link_control(
        transport_tx: &mpsc::Sender<TransportMessage>,
        pending: &mut VecDeque<TransportMessage>,
        message: TransportMessage,
    ) -> bool {
        if pending.is_empty() {
            match transport_tx.try_send(message) {
                Ok(()) => return true,
                Err(mpsc::error::TrySendError::Full(message)) => {
                    pending.push_back(message);
                    return true;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => return false,
            }
        }

        if pending.len() >= MAX_PENDING_LINK_CONTROL {
            tracing::error!(
                pending = pending.len(),
                limit = MAX_PENDING_LINK_CONTROL,
                "link control retry queue is full"
            );
            return false;
        }
        pending.push_back(message);
        true
    }

    /// Stage ownership/cleanup control without dropping it at the ordinary
    /// protocol retry limit. These messages are finite per Link and must
    /// survive transient ingress backpressure to preserve endpoint ordering.
    fn stage_required_link_control(
        transport_tx: &mpsc::Sender<TransportMessage>,
        pending: &mut VecDeque<TransportMessage>,
        message: TransportMessage,
    ) -> bool {
        if pending.is_empty() {
            match transport_tx.try_send(message) {
                Ok(()) => return true,
                Err(mpsc::error::TrySendError::Full(message)) => {
                    pending.push_back(message);
                    return true;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => return false,
            }
        }
        pending.push_back(message);
        true
    }

    fn stage_endpoint_cleanup(
        transport_tx: &mpsc::Sender<TransportMessage>,
        pending_link_control: &mut VecDeque<TransportMessage>,
        pending_endpoint_cleanups: &mut Vec<PendingResponderEndpointCleanup>,
        ownership: ResponderEndpointOwnership,
        deregister_on_success: bool,
    ) {
        let (result_tx, result_rx) = oneshot::channel();
        let message = TransportMessage::UnbindLinkEndpoint {
            link_id: ownership.binding.link_id,
            role: ownership.binding.role,
            result_tx,
        };
        pending_endpoint_cleanups.push(PendingResponderEndpointCleanup {
            ownership,
            deregister_on_success,
            result_rx,
        });
        let _ = Self::stage_required_link_control(transport_tx, pending_link_control, message);
    }

    fn install_endpoint_tombstone(
        &mut self,
        ownership: ResponderEndpointOwnership,
        kind: EndpointCleanupKind,
    ) {
        self.endpoint_tombstones
            .entry(ownership.binding.link_id)
            .or_insert(ResponderEndpointTombstone {
                ownership,
                kind,
                lifecycle_seen: false,
                lifecycle_required: false,
                barrier_acknowledged: false,
                finalization_rx: None,
            });
    }

    fn accept_atomic_endpoint_cleanup(&mut self, link_id: [u8; 16], role: LinkEndpointRole) {
        let ownership = self
            .endpoint_tombstones
            .get_mut(&link_id)
            .and_then(|tombstone| {
                if tombstone.ownership.binding.role != role {
                    return None;
                }
                let EndpointCleanupKind::Atomic { accepted } = &mut tombstone.kind else {
                    return None;
                };
                *accepted = true;
                tombstone.lifecycle_seen.then_some(tombstone.ownership)
            });
        if let Some(ownership) = ownership {
            // Atomic transport cleanup already deregisters after final FIFO
            // drain; the barrier only proves that operation is fully ordered.
            self.begin_endpoint_finalization(ownership, false, true);
        }
    }

    fn begin_endpoint_finalization(
        &mut self,
        ownership: ResponderEndpointOwnership,
        deregister: bool,
        lifecycle_required: bool,
    ) {
        let link_id = ownership.binding.link_id;
        let can_finalize = self
            .endpoint_tombstones
            .get(&link_id)
            .is_some_and(|tombstone| {
                tombstone.ownership == ownership && tombstone.finalization_rx.is_none()
            });
        if !can_finalize {
            return;
        }
        if deregister {
            let _ = Self::stage_required_link_control(
                &self.transport_tx,
                &mut self.pending_link_control,
                TransportMessage::DeregisterDestination { hash: link_id },
            );
        }
        let (response_tx, response_rx) = oneshot::channel();
        let _ = Self::stage_required_link_control(
            &self.transport_tx,
            &mut self.pending_link_control,
            TransportMessage::Rpc {
                query: TransportQuery::HasPath { dest: link_id },
                response_tx,
            },
        );
        if let Some(tombstone) = self.endpoint_tombstones.get_mut(&link_id)
            && tombstone.ownership == ownership
        {
            tombstone.lifecycle_required |= lifecycle_required;
            tombstone.finalization_rx = Some(response_rx);
        }
    }

    fn poll_endpoint_finalizations(&mut self) -> bool {
        let mut progressed = false;
        for (link_id, tombstone) in &mut self.endpoint_tombstones {
            let Some(receiver) = tombstone.finalization_rx.as_mut() else {
                continue;
            };
            match receiver.try_recv() {
                Ok(_) => {
                    tombstone.barrier_acknowledged = true;
                    tombstone.finalization_rx = None;
                    progressed = true;
                }
                Err(oneshot::error::TryRecvError::Closed) => {
                    tracing::error!(
                        link_id = %hex::encode(link_id),
                        generation = tombstone.ownership.generation,
                        "Link endpoint cleanup barrier closed before acknowledgement"
                    );
                    tombstone.finalization_rx = None;
                }
                Err(oneshot::error::TryRecvError::Empty) => {}
            }
        }
        progressed
    }

    fn drain_endpoint_lifecycle(&mut self) -> bool {
        let mut progressed = false;
        while let Ok(event) = self.endpoint_lifecycle_rx.try_recv() {
            self.handle_endpoint_terminal(event);
            progressed = true;
        }
        progressed
    }

    fn retire_endpoint_tombstones(&mut self) -> bool {
        let before = self.endpoint_tombstones.len();
        if self.transport_tx.is_closed() {
            // Barriers and lifecycle events can no longer arrive, and there is
            // no transport left to order a reused Link id against.
            self.endpoint_tombstones.clear();
        } else {
            self.endpoint_tombstones.retain(|_, tombstone| {
                !tombstone.barrier_acknowledged
                    || (tombstone.lifecycle_required && !tombstone.lifecycle_seen)
            });
        }
        self.endpoint_tombstones.len() != before
    }

    fn endpoint_role(role: LinkRole) -> LinkEndpointRole {
        match role {
            LinkRole::Initiator => LinkEndpointRole::Initiator,
            LinkRole::Responder => LinkEndpointRole::Responder,
        }
    }

    fn endpoint_send_message(
        pending_endpoint_sends: &mut Vec<crate::link_endpoint::PendingLinkEndpointSend>,
        link_id: [u8; 16],
        role: LinkRole,
        raw: Bytes,
    ) -> TransportMessage {
        let (message, pending) =
            crate::link_endpoint::send_message(link_id, Self::endpoint_role(role), raw);
        pending_endpoint_sends.push(pending);
        message
    }

    fn active_endpoint_send_message(
        pending_endpoint_sends: &mut Vec<crate::link_endpoint::PendingLinkEndpointSend>,
        active: &ActiveLink,
        link_id: [u8; 16],
        raw: Bytes,
    ) -> TransportMessage {
        let message =
            Self::endpoint_send_message(pending_endpoint_sends, link_id, active.link.role(), raw);
        if let Some(authority) = &active.endpoint_authority
            && let TransportMessage::SendLinkEndpoint {
                request, result_tx, ..
            } = message
        {
            return TransportMessage::SendLinkEndpointExact {
                authority: authority.clone(),
                request,
                result_tx,
            };
        }
        message
    }

    fn endpoint_send_and_unbind_message(
        pending_endpoint_sends: &mut Vec<crate::link_endpoint::PendingLinkEndpointSend>,
        link_id: [u8; 16],
        role: LinkRole,
        raw: Bytes,
    ) -> TransportMessage {
        let (message, pending) =
            crate::link_endpoint::send_and_unbind_message(link_id, Self::endpoint_role(role), raw);
        pending_endpoint_sends.push(pending);
        message
    }

    fn build_link_data_packet(
        link_id: [u8; 16],
        context: rns_wire::context::PacketContext,
        data: &[u8],
    ) -> Vec<u8> {
        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(data);
        raw
    }

    fn stage_legacy_terminal_notification(
        packet_proof_tx: &Option<mpsc::Sender<LinkPacketProof>>,
        resource_proof_tx: &Option<mpsc::Sender<LinkResourceProof>>,
        link_closed_tx: &Option<mpsc::Sender<[u8; 16]>>,
        pending: &mut VecDeque<LegacyTerminalNotification>,
        event: LegacyTerminalNotification,
    ) {
        pending.push_back(event);
        Self::flush_legacy_terminal_notifications(
            packet_proof_tx,
            resource_proof_tx,
            link_closed_tx,
            pending,
        );
    }

    fn flush_legacy_terminal_notifications(
        packet_proof_tx: &Option<mpsc::Sender<LinkPacketProof>>,
        resource_proof_tx: &Option<mpsc::Sender<LinkResourceProof>>,
        link_closed_tx: &Option<mpsc::Sender<[u8; 16]>>,
        pending: &mut VecDeque<LegacyTerminalNotification>,
    ) {
        while let Some(event) = pending.pop_front() {
            let retry = match event {
                LegacyTerminalNotification::PacketProof(proof) => {
                    let Some(tx) = packet_proof_tx else {
                        continue;
                    };
                    match tx.try_send(proof) {
                        Ok(()) => None,
                        Err(mpsc::error::TrySendError::Full(proof)) => {
                            Some(LegacyTerminalNotification::PacketProof(proof))
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            tracing::debug!("legacy Link-packet proof receiver is closed");
                            None
                        }
                    }
                }
                LegacyTerminalNotification::ResourceProof(proof) => {
                    let Some(tx) = resource_proof_tx else {
                        continue;
                    };
                    match tx.try_send(proof) {
                        Ok(()) => None,
                        Err(mpsc::error::TrySendError::Full(proof)) => {
                            Some(LegacyTerminalNotification::ResourceProof(proof))
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            tracing::debug!("legacy Resource-proof receiver is closed");
                            None
                        }
                    }
                }
                LegacyTerminalNotification::LinkClosed(link_id) => {
                    let Some(tx) = link_closed_tx else {
                        continue;
                    };
                    match tx.try_send(link_id) {
                        Ok(()) => None,
                        Err(mpsc::error::TrySendError::Full(link_id)) => {
                            Some(LegacyTerminalNotification::LinkClosed(link_id))
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            tracing::debug!("legacy Link-close receiver is closed");
                            None
                        }
                    }
                }
            };
            if let Some(event) = retry {
                pending.push_front(event);
                break;
            }
        }
    }

    fn flush_pending_legacy_terminal_notifications(&mut self) {
        Self::flush_legacy_terminal_notifications(
            &self.link_packet_proof_tx,
            &self.outbound_resource_proof_tx,
            &self.link_closed_tx,
            &mut self.pending_legacy_terminal_events,
        );
    }

    fn flush_pending_link_control(&mut self) {
        while let Some(message) = self.pending_link_control.pop_front() {
            match self.transport_tx.try_send(message) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(message)) => {
                    self.pending_link_control.push_front(message);
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    let discarded = self.pending_link_control.len() + 1;
                    self.pending_link_control.clear();
                    tracing::warn!(
                        discarded,
                        "discarding pending link control after transport shutdown"
                    );
                    break;
                }
            }
        }
    }

    #[cfg(test)]
    fn handle_link_request(&mut self, raw: &[u8], interface_id: u64) {
        self.handle_link_request_with_metrics(raw, interface_id, None, Default::default());
    }

    fn handle_link_request_with_metrics(
        &mut self,
        raw: &[u8],
        interface_id: u64,
        interface_owner: Option<rns_transport::messages::InterfaceOwnerId>,
        metrics: rns_transport::link_messages::PacketMetrics,
    ) {
        let (header, data_offset) = match rns_wire::header::PacketHeader::unpack(raw) {
            Ok(h) => h,
            Err(_) => return,
        };

        if raw.len() <= data_offset {
            tracing::warn!("link request has no payload data");
            return;
        }
        let request_data = &raw[data_offset..];

        // Link.py reads packet.hops after Transport.py increments it;
        // the delivered raw is unadjusted.
        let hops = header.hops.saturating_add(1);

        if let Some(ref dest) = self.destination
            && !dest.accept_link_requests
        {
            tracing::debug!("link request rejected — destination not accepting links");
            return;
        }

        // Link.validate_request (Link.py): the cost is read now, so
        // a changed set_link_cost applies to the next request.
        let policy = crate::destination_stamper::policy();
        if policy.lr_stamps_enforced {
            let cost = self
                .destination
                .as_ref()
                .map_or(policy.lr_cost, |dest| dest.link_cost(policy.lr_cost));
            if !rns_link::stamp::link_request_stamp_valid(
                &self.destination_hash,
                request_data,
                cost,
            ) {
                tracing::debug!(
                    value = ?rns_link::stamp::link_request_stamp_value(&self.destination_hash, request_data),
                    cost,
                    "link request rejected — insufficient link request stamp value"
                );
                crate::stamp_events::count_link_request_refused();
                return;
            }
        }

        let responder = match (&self.identity_key, &self.identity) {
            (Some(identity_key), _) => {
                Link::new_responder(request_data, identity_key, self.destination_hash, hops)
            }
            (None, Some(identity)) => {
                let identity_ed25519_pub = identity_ed25519_public_key(identity);
                Link::new_responder_with(
                    request_data,
                    &identity_ed25519_pub,
                    self.destination_hash,
                    hops,
                    |signed_data| identity.sign(signed_data),
                )
            }
            (None, None) => {
                tracing::warn!("link request received but no identity signer configured");
                return;
            }
        };
        let (link, proof_data) = match responder {
            Ok(result) => result,
            Err(e) => {
                tracing::warn!(error = %e, "link handshake failed");
                return;
            }
        };

        let link_id = link.link_id;
        if self.active_links.contains_key(&link_id)
            || self.pending_endpoint_binds.contains_key(&link_id)
            || self.owned_endpoint_bindings.contains_key(&link_id)
            || self.endpoint_tombstones.contains_key(&link_id)
        {
            // A replay must never replace live Link/Resource ownership. The
            // transport deduplicates ordinary retries; preserve the established
            // responder state if one still reaches this layer.
            tracing::debug!(
                link_id = hex::encode(link_id),
                "ignoring duplicate Link request for an existing responder Link"
            );
            return;
        }

        let proof_flags = rns_wire::flags::PacketFlags {
            header_type: rns_wire::flags::HeaderType::Header1,
            context_flag: false,
            transport_type: rns_wire::flags::TransportType::Broadcast,
            destination_type: rns_wire::flags::DestinationType::Link,
            packet_type: rns_wire::flags::PacketType::Proof,
        };
        // Hops = 0 at origin (Python `Packet.__init__`).
        let proof_hops = 0;
        let proof_header = rns_wire::header::PacketHeader {
            flags: proof_flags,
            hops: proof_hops,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::Lrproof,
        };
        let mut proof_raw = proof_header.pack();
        proof_raw.extend_from_slice(&proof_data);

        tracing::info!(
            link_id = hex::encode(link_id),
            proof_len = proof_raw.len(),
            proof_data_len = proof_data.len(),
            "link proof packet built"
        );

        // Publish only the bind attempt now. RegisterLink and LRPROOF remain a
        // private post-bind transaction until the actor confirms this manager
        // acquired fresh endpoint ownership.
        let transport_tx = self.transport_tx.clone();
        let bind_permit = if self.endpoint_dispatch.is_some() {
            None
        } else {
            Some(match transport_tx.try_reserve() {
                Ok(permit) => permit,
                Err(error) => {
                    tracing::warn!(
                        link_id = hex::encode(link_id),
                        error = %error,
                        "link request rejected — transport queue cannot bind Link endpoint"
                    );
                    return;
                }
            })
        };

        // LXMF DIRECT uses resource transfer past `LINK_PACKET_MAX_CONTENT`;
        // the manager default remains AcceptAll for backwards compatibility,
        // but applications can explicitly select Python-style policies.
        let mut link = link;
        link.resource_strategy = self.resource_strategy;
        link.update_phy_stats_force(
            metrics.rssi.map(f64::from),
            metrics.snr.map(f64::from),
            metrics.q.map(f64::from),
        );

        let generation = self.next_endpoint_generation;
        self.next_endpoint_generation = self.next_endpoint_generation.wrapping_add(1).max(1);
        self.active_endpoint_generations.insert(link_id, generation);
        self.active_links.insert(
            link_id,
            ActiveLink {
                link,
                _interface_id: interface_id,
                interface_owner,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        if let Some(ref mut dest) = self.destination {
            dest.incoming_link_request(link_id);
        }

        // Required: transport drops link-addressed packets (LRRTT, Resource,
        // Keepalive...) as unroutable without this registration. The proof is
        // pinned to the ingress interface, matching Python responder Links.
        let binding = LinkEndpointBinding {
            link_id,
            interface_id,
            interface_owner,
            role: LinkEndpointRole::Responder,
        };
        let bind_result_rx = if let Some(handle) = &self.endpoint_dispatch {
            match handle.try_bind(binding, self.endpoint_lifecycle_tx.clone()) {
                Ok(receipt) => ResponderBindReceiver::Exact(receipt),
                Err(_) => {
                    self.close_active_link(link_id, CloseReason::DestinationClosed, false);
                    return;
                }
            }
        } else {
            let (result_tx, result_rx) = oneshot::channel();
            bind_permit
                .unwrap()
                .send(TransportMessage::BindLinkEndpoint {
                    binding,
                    lifecycle_tx: self.endpoint_lifecycle_tx.clone(),
                    result_tx,
                });
            ResponderBindReceiver::Legacy(result_rx, None)
        };
        self.pending_endpoint_binds.insert(
            link_id,
            PendingResponderEndpointBind {
                ownership: ResponderEndpointOwnership {
                    binding,
                    generation,
                },
                result_rx: bind_result_rx,
                register_link: TransportMessage::RegisterLink {
                    link_id,
                    destination_hash: self.destination_hash,
                    interface_id,
                    interface_owner,
                    next_hop: None,
                    remaining_hops: 0,
                    initiator: false,
                },
                proof: TransportMessage::OutboundAttached {
                    request: OutboundRequest {
                        raw: Bytes::from(proof_raw),
                        destination_hash: link_id,
                    },
                    interface_id,
                },
                proof_len: proof_data.len(),
            },
        );

        tracing::info!(
            link_id = hex::encode(link_id),
            dest = hex::encode(self.destination_hash),
            request_hops = hops,
            "link request handled — ECDH handshake complete, link registered, proof sent"
        );
    }

    #[cfg(test)]
    fn handle_inbound_packet(&mut self, raw: &[u8], interface_id: u64) {
        self.handle_inbound_packet_with_metrics(raw, interface_id, None, Default::default());
    }

    fn handle_inbound_packet_with_metrics(
        &mut self,
        raw: &[u8],
        interface_id: u64,
        interface_owner: Option<rns_transport::messages::InterfaceOwnerId>,
        metrics: rns_transport::link_messages::PacketMetrics,
    ) {
        let (header, data_offset) = match rns_wire::header::PacketHeader::unpack(raw) {
            Ok(h) => h,
            Err(e) => {
                tracing::warn!(error = %e, raw_len = raw.len(), "link_manager: packet header parse failed");
                return;
            }
        };

        let data = if raw.len() > data_offset {
            &raw[data_offset..]
        } else {
            &[]
        };

        // For link packets `destination_hash` is the link_id; otherwise it's
        // a destination-level packet for app decryption (opportunistic LXMF).
        let link_id = header.destination_hash;

        if !self.active_links.contains_key(&link_id) {
            let processed = self.dispatch_destination_packet(raw, interface_id);
            if let Some(ref tx) = self.inbound_raw_tx {
                let _ = tx.try_send(raw.to_vec());
            }
            tracing::debug!(
                dest = hex::encode(link_id),
                data_len = data.len(),
                processed,
                "link_manager: non-link packet forwarded to application (raw)"
            );
            return;
        }

        let Some((attached_interface, expected_owner)) = self
            .active_links
            .get(&link_id)
            .map(|active| (active._interface_id, active.interface_owner))
        else {
            return;
        };
        if interface_id != attached_interface || interface_owner != expected_owner {
            tracing::warn!(
                link_id = %hex::encode(link_id),
                interface_id,
                attached_interface,
                "link packet ignored on unexpected interface"
            );
            return;
        }
        if let Some(active) = self.active_links.get_mut(&link_id) {
            if header.context != rns_wire::context::PacketContext::Keepalive {
                active.link.record_inbound_data();
            }
            active.link.update_phy_stats(
                metrics.rssi.map(f64::from),
                metrics.snr.map(f64::from),
                metrics.q.map(f64::from),
            );
        }

        tracing::info!(
            link_id = hex::encode(link_id),
            context = ?header.context,
            data_len = data.len(),
            "inbound link packet"
        );

        if header.flags.packet_type == rns_wire::flags::PacketType::Proof
            && matches!(
                header.context,
                rns_wire::context::PacketContext::None
                    | rns_wire::context::PacketContext::LinkProof
            )
        {
            self.handle_link_packet_proof(link_id, data);
            return;
        }

        // Only the existing Resource proof owner accepts PROOF here. Unknown
        // packet types cannot enter DATA control or application handlers.
        if header.flags.packet_type != rns_wire::flags::PacketType::Data
            && !(header.flags.packet_type == rns_wire::flags::PacketType::Proof
                && header.context == rns_wire::context::PacketContext::ResourcePrf)
        {
            return;
        }

        let mut completed_request_resource = None;

        match header.context {
            rns_wire::context::PacketContext::Lrrtt => {
                let mut teardown_malformed_rtt = false;
                if let Some(active) = self.active_links.get_mut(&link_id) {
                    active.link.record_rx(data.len());
                    if active.link.state == LinkState::Handshake {
                        match active.link.receive_rtt_packet(data) {
                            Ok(()) => {
                                // +1 mirrors Python's increment-on-receive
                                // (Transport.py) before Link.py reads
                                // packet.hops; the delivered raw is unadjusted.
                                active.link.expected_hops = Some(header.hops.saturating_add(1));
                                tracing::info!(
                                    link_id = hex::encode(link_id),
                                    rtt_ms = active.link.rtt.map(|r| r.as_millis()).unwrap_or(0),
                                    "link activated via LRRTT"
                                );

                                if let Some(ref cb) = active.link.link_established_callback {
                                    cb(&active.link);
                                }
                                if let Some(ref dest) = self.destination {
                                    dest.on_link_established(link_id);
                                }
                                if let Some(ref tx) = self.link_established_tx {
                                    let _ = tx.try_send(link_id);
                                }
                            }
                            Err(rns_link::handshake::HandshakeError::MalformedRtt) => {
                                // Link.py tears the link down.
                                tracing::warn!(
                                    link_id = hex::encode(link_id),
                                    "malformed LRRTT, tearing down link"
                                );
                                teardown_malformed_rtt = true;
                            }
                            Err(e) => {
                                tracing::warn!(
                                    link_id = hex::encode(link_id),
                                    error = %e,
                                    "LRRTT processing failed"
                                );
                            }
                        }
                    }
                }
                if teardown_malformed_rtt {
                    let _ = self.close_active_link(link_id, CloseReason::DestinationClosed, true);
                }
            }
            rns_wire::context::PacketContext::LinkIdentify => {
                let mut identified = None;
                if let Some(active) = self.active_links.get_mut(&link_id) {
                    active.link.record_rx(data.len());
                    // First-identity-wins (1.3.9): capture prior state so a repeat
                    // identification is treated as a no-op rather than re-tracking
                    // the peer and re-firing identity side effects.
                    let was_identified = active.link.identified;
                    match active.link.handle_identification(data) {
                        Ok(_) if was_identified => {
                            tracing::debug!(
                                link_id = hex::encode(link_id),
                                "ignoring repeat link identification (first-identity-wins)"
                            );
                        }
                        Ok(remote_pub) => {
                            identified = Some(remote_pub);
                        }
                        Err(e) => {
                            tracing::warn!(
                                link_id = hex::encode(link_id),
                                error = %e,
                                "link identification failed"
                            );
                        }
                    }
                }
                if let Some(remote_pub) = identified {
                    self.check_identity_blackhole(link_id, remote_pub);
                }
            }
            rns_wire::context::PacketContext::Keepalive => {
                if let Some(active) = self.active_links.get_mut(&link_id) {
                    // Keepalives are NOT encrypted (Packet.py).
                    let request = data.first() == Some(&rns_link::constants::KEEPALIVE_REQUEST);
                    // Link.py's initiator drops a request unseen: it is no sign of the peer.
                    if request && active.link.is_initiator {
                        tracing::trace!(
                            link_id = hex::encode(link_id),
                            "ignoring keepalive request on initiator side"
                        );
                        return;
                    }
                    active.link.record_inbound();
                    active.link.record_rx(data.len());

                    if request {
                        if active.link.should_respond_to_keepalive() {
                            let resp_header = rns_wire::header::PacketHeader {
                                flags: rns_wire::flags::PacketFlags {
                                    header_type: rns_wire::flags::HeaderType::Header1,
                                    context_flag: false,
                                    transport_type: rns_wire::flags::TransportType::Broadcast,
                                    destination_type: rns_wire::flags::DestinationType::Link,
                                    packet_type: rns_wire::flags::PacketType::Data,
                                },
                                hops: 0,
                                transport_id: None,
                                destination_hash: link_id,
                                context: rns_wire::context::PacketContext::Keepalive,
                            };
                            let mut resp_raw = resp_header.pack();
                            resp_raw.push(rns_link::constants::KEEPALIVE_RESPONSE);
                            active.link.record_tx_keepalive(1);
                            let _ = self.transport_tx.try_send(Self::endpoint_send_message(
                                &mut self.pending_endpoint_sends,
                                link_id,
                                active.link.role(),
                                Bytes::from(resp_raw),
                            ));
                        } else {
                            tracing::trace!(
                                link_id = hex::encode(link_id),
                                "recent outbound traffic suppresses redundant keepalive response"
                            );
                        }
                    }
                }
            }
            rns_wire::context::PacketContext::LinkClose => {
                let verified = self.active_links.get_mut(&link_id).is_some_and(|active| {
                    active.link.record_rx(data.len());
                    active.link.receive_teardown(data)
                });
                if verified {
                    tracing::info!(link_id = hex::encode(link_id), "link torn down by remote");
                    self.close_active_link(link_id, CloseReason::DestinationClosed, false);
                }
            }
            rns_wire::context::PacketContext::Channel => {
                let identity_backend = self.identity.clone();
                if let Some(active) = self.active_links.get_mut(&link_id) {
                    active.link.record_inbound();
                    active.link.record_rx(data.len());

                    if !matches!(active.link.state, LinkState::Active | LinkState::Stale) {
                        tracing::debug!(
                            link_id = hex::encode(link_id),
                            state = ?active.link.state,
                            "channel data received before active link"
                        );
                        return;
                    }

                    if active.channel.is_none() && !self.channel_message_types.is_empty() {
                        let _ =
                            Self::ensure_link_channel(active, link_id, &self.channel_message_types);
                    }

                    if active.channel.is_none() {
                        tracing::debug!(
                            link_id = hex::encode(link_id),
                            "channel data received before the application opened a channel"
                        );
                        return;
                    }

                    // Python runs callbacks inline after the proof; withhold the
                    // proof while the delivery queue cannot take every released
                    // message, so the sender retransmits instead of losing it.
                    if let (Some(tx), Some(channel)) =
                        (self.channel_message_tx.as_ref(), active.channel.as_ref())
                        && !tx.is_closed()
                    {
                        let releasable = channel
                            .deliverable_types(data)
                            .into_iter()
                            .filter(|msg_type| *msg_type < SYSTEM_MESSAGE_TYPE_MIN)
                            .count();
                        if tx.capacity() < releasable.min(tx.max_capacity()) {
                            tracing::debug!(
                                link_id = hex::encode(link_id),
                                releasable,
                                "channel packet withheld until the delivery queue drains"
                            );
                            return;
                        }
                    }

                    let pkt_hash = rns_wire::hash::packet_hash(raw, header.flags.header_type);
                    let proof_retained = Self::prove_received_link_packet(
                        active,
                        &pkt_hash,
                        identity_backend.as_ref(),
                    )
                    .ok()
                    .is_some_and(|proof_data| {
                        if Self::send_link_packet_proof(
                            &self.transport_tx,
                            &mut self.pending_link_control,
                            &mut self.pending_endpoint_sends,
                            &link_id,
                            active.link.role(),
                            &proof_data,
                            rns_wire::context::PacketContext::None,
                        ) {
                            // Proofs to a link count into txbytes (Link.py, Packet.py).
                            active.link.record_tx(proof_data.len());
                            tracing::debug!(
                                link_id = hex::encode(link_id),
                                proof_len = proof_data.len(),
                                "delivery proof queued for channel packet"
                            );
                            true
                        } else {
                            tracing::error!(
                                link_id = hex::encode(link_id),
                                proof_len = proof_data.len(),
                                "channel delivery proof could not be retained"
                            );
                            false
                        }
                    });
                    if !proof_retained {
                        tracing::warn!(
                            link_id = hex::encode(link_id),
                            "channel packet withheld because its delivery proof was not retained"
                        );
                        return;
                    }

                    if let Some(ref mut channel) = active.channel {
                        match channel.receive_data_unhandled(data) {
                            Ok(messages) => {
                                if let Some(ref tx) = self.channel_message_tx {
                                    for (msg_type, payload) in messages {
                                        if msg_type >= SYSTEM_MESSAGE_TYPE_MIN {
                                            continue;
                                        }
                                        let _ = tx.try_send(LinkChannelMessage {
                                            link_id,
                                            msg_type,
                                            payload,
                                        });
                                    }
                                }
                            }
                            Err(e) => {
                                tracing::warn!(
                                    link_id = hex::encode(link_id),
                                    error = %e,
                                    "channel data processing failed"
                                );
                            }
                        }
                    }
                }
            }
            rns_wire::context::PacketContext::ResourceAdv => {
                // A successfully-decrypted but unparseable advertisement means the
                // peer is misbehaving, so tear the link down (1.3.9's dispatch-
                // exception teardown). Decrypt failures stay a silent drop, and the
                // Rust-specific segment-metadata guards below stay a silent reject so
                // a peer cannot kill an established link by racing bad split metadata.
                let mut teardown_link = false;
                if let Some(active) = self.active_links.get_mut(&link_id) {
                    active.link.record_inbound();
                    active.link.record_rx(data.len());

                    if let Ok(plaintext) = active.link.decrypt(data) {
                        'adv: {
                            let adv = match ResourceAdvertisement::unpack(&plaintext) {
                                Ok(adv) => adv,
                                Err(e) => {
                                    tracing::warn!(
                                        link_id = hex::encode(link_id),
                                        error = %e,
                                        "tearing down link: unparseable resource advertisement"
                                    );
                                    teardown_link = true;
                                    break 'adv;
                                }
                            };

                            let is_split = adv.flags.split || adv.total_segments > 1;
                            let resource_id = if is_split {
                                adv.original_hash
                            } else {
                                adv.resource_hash
                            };
                            let lifecycle_key = (link_id, resource_id);
                            let is_request = adv.flags.is_request && adv.request_id.is_some();
                            let is_response = adv.flags.is_response && adv.request_id.is_some();
                            let ordinary_resource = !is_request && !is_response;

                            // A responder has no pending requests, so a response
                            // Resource never matches one and is ignored silently.
                            if is_response && !is_request {
                                tracing::debug!(
                                    link_id = hex::encode(link_id),
                                    resource = hex::encode(&adv.resource_hash[..8]),
                                    "ignoring response Resource with no pending request"
                                );
                                break 'adv;
                            }

                            // Structural and logical continuity checks run before
                            // application admission. Once an application accepts a
                            // first segment, every later removal is paired with one
                            // terminal accounting event.
                            if adv.total_segments == 0
                                || adv.segment_index == 0
                                || adv.segment_index > adv.total_segments
                            {
                                Self::reject_inbound_advertisement(
                                    &self.transport_tx,
                                    &mut self.pending_link_control,
                                    &mut self.pending_endpoint_sends,
                                    active,
                                    &mut self.active_inbound_lifecycles,
                                    &mut self.pending_inbound_request_resources,
                                    &self.resource_events,
                                    &self.accounting_event_tx,
                                    link_id,
                                    resource_id,
                                    adv.resource_hash,
                                    format!(
                                        "segment metadata is out of range ({}/{})",
                                        adv.segment_index, adv.total_segments
                                    ),
                                );
                                break 'adv;
                            }

                            if let Some(old_resource_id) = active
                                .inbound_resources
                                .contains_key(&adv.resource_hash)
                                .then(|| {
                                    Self::inbound_resource_identity(active, &adv.resource_hash).0
                                })
                            {
                                if old_resource_id == resource_id
                                    && self
                                        .active_inbound_lifecycles
                                        .get(&lifecycle_key)
                                        .is_some_and(|lifecycle| {
                                            lifecycle.current_segment == Some(adv.resource_hash)
                                        })
                                {
                                    tracing::debug!(
                                        link_id = hex::encode(link_id),
                                        resource = hex::encode(&resource_id[..8]),
                                        "ignoring duplicate active Resource advertisement"
                                    );
                                    break 'adv;
                                }
                                Self::reject_inbound_advertisement(
                                    &self.transport_tx,
                                    &mut self.pending_link_control,
                                    &mut self.pending_endpoint_sends,
                                    active,
                                    &mut self.active_inbound_lifecycles,
                                    &mut self.pending_inbound_request_resources,
                                    &self.resource_events,
                                    &self.accounting_event_tx,
                                    link_id,
                                    old_resource_id,
                                    adv.resource_hash,
                                    "resource hash conflicts with an active transfer".into(),
                                );
                                break 'adv;
                            }

                            let existing_lifecycle =
                                self.active_inbound_lifecycles.get(&lifecycle_key).cloned();
                            if let Some(lifecycle) = existing_lifecycle.as_ref() {
                                let coordinator = active.inbound_split_resources.get(&resource_id);
                                let expected_segment = coordinator
                                    .map(|coordinator| coordinator.assembled_count() + 1);
                                let continuity_valid = lifecycle.total_segments
                                    == adv.total_segments
                                    && lifecycle.data_size == adv.data_size
                                    && lifecycle.current_segment.is_none()
                                    && lifecycle.is_request == is_request
                                    && lifecycle.is_response == is_response
                                    && lifecycle.request_id == adv.request_id
                                    && expected_segment == Some(adv.segment_index);
                                if !continuity_valid {
                                    Self::reject_inbound_advertisement(
                                        &self.transport_tx,
                                        &mut self.pending_link_control,
                                        &mut self.pending_endpoint_sends,
                                        active,
                                        &mut self.active_inbound_lifecycles,
                                        &mut self.pending_inbound_request_resources,
                                        &self.resource_events,
                                        &self.accounting_event_tx,
                                        link_id,
                                        resource_id,
                                        adv.resource_hash,
                                        "split-resource sequence does not match the active transfer"
                                            .into(),
                                    );
                                    break 'adv;
                                }
                            } else if is_split && adv.segment_index != 1 {
                                Self::reject_inbound_advertisement(
                                    &self.transport_tx,
                                    &mut self.pending_link_control,
                                    &mut self.pending_endpoint_sends,
                                    active,
                                    &mut self.active_inbound_lifecycles,
                                    &mut self.pending_inbound_request_resources,
                                    &self.resource_events,
                                    &self.accounting_event_tx,
                                    link_id,
                                    resource_id,
                                    adv.resource_hash,
                                    "split-resource transfer must begin with segment 1".into(),
                                );
                                break 'adv;
                            }

                            // Request-resources are accepted only when this destination
                            // has a request handler. Follow-up segments cannot change the
                            // first segment's request/response identity.
                            if is_request
                                && self.request_handler.is_none()
                                && self.request_handler_ex.is_none()
                                && self.destination_request_handlers.is_empty()
                            {
                                if existing_lifecycle.is_some() {
                                    Self::reject_inbound_advertisement(
                                        &self.transport_tx,
                                        &mut self.pending_link_control,
                                        &mut self.pending_endpoint_sends,
                                        active,
                                        &mut self.active_inbound_lifecycles,
                                        &mut self.pending_inbound_request_resources,
                                        &self.resource_events,
                                        &self.accounting_event_tx,
                                        link_id,
                                        resource_id,
                                        adv.resource_hash,
                                        "request handlers were removed during the transfer".into(),
                                    );
                                } else {
                                    tracing::debug!(
                                        link_id = hex::encode(link_id),
                                        "ignoring inbound request-resource: no request handlers registered"
                                    );
                                }
                                break 'adv;
                            }

                            if is_request
                                && self
                                    .max_request_size
                                    .is_some_and(|limit| adv.data_size > limit)
                            {
                                Self::reject_inbound_advertisement(
                                    &self.transport_tx,
                                    &mut self.pending_link_control,
                                    &mut self.pending_endpoint_sends,
                                    active,
                                    &mut self.active_inbound_lifecycles,
                                    &mut self.pending_inbound_request_resources,
                                    &self.resource_events,
                                    &self.accounting_event_tx,
                                    link_id,
                                    resource_id,
                                    adv.resource_hash,
                                    format!(
                                        "rejected request with excessive size {}",
                                        adv.data_size
                                    ),
                                );
                                break 'adv;
                            }

                            // Preserve AcceptNone as a cheap first-offer drop: it
                            // invokes no application code and allocates no Resource
                            // state. A strategy change during a split concludes the
                            // already-admitted logical transfer.
                            if ordinary_resource
                                && self.resource_strategy == ResourceStrategy::AcceptNone
                            {
                                if existing_lifecycle.is_some() {
                                    Self::reject_inbound_advertisement(
                                        &self.transport_tx,
                                        &mut self.pending_link_control,
                                        &mut self.pending_endpoint_sends,
                                        active,
                                        &mut self.active_inbound_lifecycles,
                                        &mut self.pending_inbound_request_resources,
                                        &self.resource_events,
                                        &self.accounting_event_tx,
                                        link_id,
                                        resource_id,
                                        adv.resource_hash,
                                        "application no longer accepts inbound Resources".into(),
                                    );
                                } else {
                                    tracing::debug!(
                                        link_id = hex::encode(link_id),
                                        resource = hex::encode(&adv.resource_hash[..8]),
                                        "ignoring inbound Resource advertisement by policy"
                                    );
                                }
                                break 'adv;
                            }

                            // An ordinary Resource the application takes as a
                            // file is not bound by the in-memory limit; a
                            // follow-up segment keeps the first one's form.
                            let spooled = if existing_lifecycle.is_some() {
                                active.inbound_spools.contains_key(&resource_id)
                            } else {
                                ordinary_resource
                                    && self
                                        .resource_files
                                        .as_ref()
                                        .is_some_and(|files| adv.data_size >= files.min_size)
                            };
                            let above_memory_limit = self
                                .inbound_reassembly_limit
                                .is_some_and(|limit| adv.data_size > limit);
                            if above_memory_limit && !spooled {
                                let cancel_sent = Self::send_resource_action(
                                    &self.transport_tx,
                                    &mut self.pending_link_control,
                                    &mut self.pending_endpoint_sends,
                                    active,
                                    &link_id,
                                    TransferAction::SendCancel(
                                        rns_protocol::resource::CancelType::Rcl,
                                        adv.resource_hash,
                                    ),
                                );
                                Self::conclude_inbound_failure(
                                    active,
                                    &mut self.active_inbound_lifecycles,
                                    &mut self.pending_inbound_request_resources,
                                    &self.resource_events,
                                    &self.accounting_event_tx,
                                    link_id,
                                    resource_id,
                                    LinkResourceConclusion::Rejected,
                                );
                                tracing::debug!(
                                    link_id = hex::encode(link_id),
                                    resource = hex::encode(&adv.resource_hash[..8]),
                                    size = adv.data_size,
                                    cancel_sent,
                                    "rejected Resource above the inbound reassembly limit"
                                );
                                break 'adv;
                            }

                            let map_hashes = adv.get_map_hashes();
                            let mut transfer_flags = adv.flags;
                            transfer_flags.is_request = is_request;
                            transfer_flags.is_response = is_response;
                            if adv.total_segments > 1 && adv.segment_index > 1 {
                                transfer_flags.has_metadata = false;
                            }
                            let rtt = active
                                .link
                                .rtt
                                .unwrap_or(std::time::Duration::from_millis(500));
                            let mut rh = [0u8; rns_protocol::resource::RANDOM_HASH_SIZE];
                            let copy_len = adv.random_hash.len().min(rh.len());
                            rh[..copy_len].copy_from_slice(&adv.random_hash[..copy_len]);
                            let previous = self.last_inbound_resource.get(&link_id).copied();
                            let mut transfer = match InboundTransfer::from_advertisement_with_link(
                                adv.num_parts,
                                adv.transfer_size,
                                adv.data_size,
                                rh,
                                adv.resource_hash,
                                transfer_flags,
                                map_hashes,
                                rns_protocol::resource::InboundLinkFacts {
                                    rtt,
                                    establishment_cost: active.link.establishment_cost,
                                    previous_window: previous.map(|(window, _)| window),
                                    previous_eifr: previous.and_then(|(_, eifr)| eifr),
                                },
                            ) {
                                Ok(mut transfer) => {
                                    transfer.resource.sdu = active.link.resource_sdu();
                                    transfer
                                }
                                Err(error) => {
                                    Self::reject_inbound_advertisement(
                                        &self.transport_tx,
                                        &mut self.pending_link_control,
                                        &mut self.pending_endpoint_sends,
                                        active,
                                        &mut self.active_inbound_lifecycles,
                                        &mut self.pending_inbound_request_resources,
                                        &self.resource_events,
                                        &self.accounting_event_tx,
                                        link_id,
                                        resource_id,
                                        adv.resource_hash,
                                        error.to_string(),
                                    );
                                    break 'adv;
                                }
                            };

                            // Python's AcceptApp policy is consulted for every
                            // ordinary segment advertisement. A rejected follow-up
                            // concludes the already-started logical transfer.
                            if ordinary_resource {
                                match self.resource_strategy {
                                    ResourceStrategy::AcceptAll => {}
                                    ResourceStrategy::AcceptNone => unreachable!(
                                        "AcceptNone ordinary Resources exit before validation"
                                    ),
                                    ResourceStrategy::AcceptApp => {
                                        let accepted = self
                                            .resource_accept_handler
                                            .as_ref()
                                            .is_some_and(|handler| match std::panic::catch_unwind(
                                                std::panic::AssertUnwindSafe(|| {
                                                    handler(link_id, &adv)
                                                }),
                                            ) {
                                                Ok(accepted) => accepted,
                                                Err(_) => {
                                                    tracing::error!(
                                                        link_id = hex::encode(link_id),
                                                        resource =
                                                            hex::encode(&adv.resource_hash[..8]),
                                                        "Resource acceptance callback panicked"
                                                    );
                                                    false
                                                }
                                            });
                                        if !accepted {
                                            let sent = Self::send_resource_action(
                                                &self.transport_tx,
                                                &mut self.pending_link_control,
                                                &mut self.pending_endpoint_sends,
                                                active,
                                                &link_id,
                                                TransferAction::SendCancel(
                                                    rns_protocol::resource::CancelType::Rcl,
                                                    adv.resource_hash,
                                                ),
                                            );
                                            tracing::debug!(
                                                link_id = hex::encode(link_id),
                                                resource = hex::encode(&adv.resource_hash[..8]),
                                                cancel_sent = sent,
                                                "inbound Resource advertisement rejected by application"
                                            );
                                            if existing_lifecycle.is_some() {
                                                Self::conclude_inbound_failure(
                                                    active,
                                                    &mut self.active_inbound_lifecycles,
                                                    &mut self.pending_inbound_request_resources,
                                                    &self.resource_events,
                                                    &self.accounting_event_tx,
                                                    link_id,
                                                    resource_id,
                                                    LinkResourceConclusion::Rejected,
                                                );
                                            }
                                            break 'adv;
                                        }
                                    }
                                }
                            }

                            let lifecycle_started = if existing_lifecycle.is_none() {
                                self.active_inbound_lifecycles.insert(
                                    lifecycle_key,
                                    InboundResourceLifecycle {
                                        data_size: adv.data_size,
                                        total_segments: adv.total_segments,
                                        current_segment: None,
                                        is_request,
                                        is_response,
                                        request_id: adv.request_id.clone(),
                                        inter_segment_deadline: None,
                                    },
                                );
                                if is_request {
                                    self.pending_inbound_request_resources.insert(lifecycle_key);
                                }
                                Self::emit_resource_event(
                                    &self.resource_events,
                                    &self.accounting_event_tx,
                                    LinkResourceEvent::Started {
                                        link_id,
                                        resource_id,
                                        direction: LinkResourceDirection::Inbound,
                                        data_size: adv.data_size,
                                        total_segments: adv.total_segments,
                                    },
                                );
                                true
                            } else {
                                false
                            };

                            let action = transfer.request_next();
                            if !Self::send_resource_action(
                                &self.transport_tx,
                                &mut self.pending_link_control,
                                &mut self.pending_endpoint_sends,
                                active,
                                &link_id,
                                action,
                            ) {
                                Self::conclude_inbound_failure(
                                    active,
                                    &mut self.active_inbound_lifecycles,
                                    &mut self.pending_inbound_request_resources,
                                    &self.resource_events,
                                    &self.accounting_event_tx,
                                    link_id,
                                    resource_id,
                                    LinkResourceConclusion::Failed(
                                        "could not request initial Resource parts".into(),
                                    ),
                                );
                                break 'adv;
                            }

                            // Routing is published only after structural validation,
                            // admission and the initial part request have succeeded.
                            if spooled && let Some(files) = self.resource_files.as_ref() {
                                active.inbound_spools.entry(resource_id).or_insert_with(|| {
                                    ResourceSpool::new(&files.dir, &resource_id)
                                });
                            }
                            if is_split {
                                active
                                    .inbound_split_resources
                                    .entry(adv.original_hash)
                                    .or_insert_with(|| {
                                        MultiSegmentInbound::new(
                                            adv.total_segments,
                                            adv.original_hash,
                                        )
                                    });
                                active.segment_routing.insert(
                                    adv.resource_hash,
                                    SegmentRoute {
                                        original_hash: adv.original_hash,
                                        segment_index: adv.segment_index,
                                    },
                                );
                            }

                            active.link.track_incoming_resource(adv.resource_hash);
                            active.inbound_resources.insert(adv.resource_hash, transfer);
                            if let Some(lifecycle) =
                                self.active_inbound_lifecycles.get_mut(&lifecycle_key)
                            {
                                lifecycle.current_segment = Some(adv.resource_hash);
                                lifecycle.inter_segment_deadline = None;
                            }
                            tracing::info!(
                                link_id = hex::encode(link_id),
                                resource = hex::encode(&adv.resource_hash[..8]),
                                parts = adv.num_parts,
                                lifecycle_started,
                                "inbound resource accepted — initial request sent"
                            );
                        }
                    }
                }
                if teardown_link {
                    let _ = self.close_active_link(link_id, CloseReason::DestinationClosed, true);
                }
            }
            rns_wire::context::PacketContext::Resource => {
                // Python encrypts payload ONCE before chunking (Resource.py);
                // chunks ride raw. Decrypt happens in InboundTransfer::complete.
                let mut teardown_corrupt = false;
                if let Some(active) = self.active_links.get_mut(&link_id) {
                    active.link.record_inbound();
                    active.link.record_rx(data.len());

                    'resource_part: {
                        let plaintext = data.to_vec();
                        let mut resource_action_to_send = None;
                        let mut completed_rh = None;
                        let mut progressed_rh = None;
                        for (rh, transfer) in &mut active.inbound_resources {
                            let progress_before = transfer.progress();
                            let action = transfer.receive_part(plaintext.clone());
                            tracing::trace!(
                                link_id = hex::encode(link_id),
                                resource = hex::encode(&rh[..8]),
                                action = ?action,
                                is_complete = transfer.resource.is_complete(),
                                total_parts = transfer.resource.total_parts,
                                received = transfer.resource.consecutive_completed,
                                "resource part received — action"
                            );
                            match action {
                                TransferAction::SendHmu(_) | TransferAction::SendRequest(_) => {
                                    resource_action_to_send = Some(action);
                                }
                                TransferAction::Complete => {
                                    completed_rh = Some(*rh);
                                }
                                _ => {}
                            }
                            if completed_rh.is_none() && transfer.resource.is_complete() {
                                completed_rh = Some(*rh);
                            }
                            if transfer.progress() > progress_before {
                                progressed_rh = Some(*rh);
                            }
                            if resource_action_to_send.is_some() || completed_rh.is_some() {
                                break;
                            }
                        }

                        if let Some(resource_hash) = progressed_rh {
                            Self::emit_inbound_resource_progress(
                                &self.resource_events,
                                &self.accounting_event_tx,
                                active,
                                link_id,
                                resource_hash,
                            );
                        }

                        if let Some(action) = resource_action_to_send
                            && !Self::send_resource_action(
                                &self.transport_tx,
                                &mut self.pending_link_control,
                                &mut self.pending_endpoint_sends,
                                active,
                                &link_id,
                                action,
                            )
                        {
                            tracing::error!(
                                link_id = hex::encode(link_id),
                                "Resource flow-control packet could not be retained"
                            );
                        }

                        if let Some(rh) = completed_rh {
                            // Reverses pre-chunk encryption (Resource.py).
                            let decrypt_fn = |data: &[u8]| -> Result<
                                Vec<u8>,
                                rns_protocol::resource::ResourceError,
                            > {
                                active.link.decrypt(data).map_err(|_| {
                                    rns_protocol::resource::ResourceError::DecryptFailed
                                })
                            };

                            let completion = active
                                .inbound_resources
                                .get_mut(&rh)
                                .map(|transfer| transfer.complete(Some(&decrypt_fn)));
                            if let Some(transfer) = active.inbound_resources.get(&rh) {
                                Self::inbound_resource_concluded(
                                    &mut self.last_inbound_resource,
                                    &mut active.link,
                                    link_id,
                                    transfer,
                                );
                            }
                            let resource_id = Self::inbound_resource_identity(active, &rh).0;
                            match completion {
                                Some(Ok((assembled_data, proof))) => {
                                    let spooled_bytes = active
                                        .inbound_spools
                                        .get(&resource_id)
                                        .map(|spool| spool.len());
                                    let received_before = match spooled_bytes {
                                        Some(bytes) => usize::try_from(bytes).unwrap_or(usize::MAX),
                                        None => active
                                            .segment_routing
                                            .get(&rh)
                                            .and_then(|route| {
                                                active
                                                    .inbound_split_resources
                                                    .get(&route.original_hash)
                                            })
                                            .map_or(0, |coordinator| coordinator.data_size),
                                    };
                                    // A spooled transfer is bounded by its
                                    // advertised size alone.
                                    let memory_limit = match spooled_bytes {
                                        Some(_) => usize::MAX,
                                        None => self.inbound_reassembly_limit.unwrap_or(usize::MAX),
                                    };
                                    let size_bound = self
                                        .active_inbound_lifecycles
                                        .get(&(link_id, resource_id))
                                        .map_or(usize::MAX, |lifecycle| lifecycle.data_size)
                                        .min(memory_limit);
                                    let overflow = received_before
                                        .saturating_add(assembled_data.len())
                                        > size_bound;
                                    if overflow {
                                        let cancel_sent = Self::send_resource_action(
                                            &self.transport_tx,
                                            &mut self.pending_link_control,
                                            &mut self.pending_endpoint_sends,
                                            active,
                                            &link_id,
                                            TransferAction::SendCancel(
                                                rns_protocol::resource::CancelType::Rcl,
                                                rh,
                                            ),
                                        );
                                        Self::conclude_inbound_failure(
                                            active,
                                            &mut self.active_inbound_lifecycles,
                                            &mut self.pending_inbound_request_resources,
                                            &self.resource_events,
                                            &self.accounting_event_tx,
                                            link_id,
                                            resource_id,
                                            LinkResourceConclusion::Failed(
                                                "received more data than advertised".into(),
                                            ),
                                        );
                                        tracing::warn!(
                                            link_id = hex::encode(link_id),
                                            resource = hex::encode(&resource_id[..8]),
                                            cancel_sent,
                                            "split Resource exceeded its size bound"
                                        );
                                        break 'resource_part;
                                    }
                                    // Resource.assemble writes the segment before
                                    // Resource.prove: a failed write sends neither a
                                    // proof nor a cancel, and the Link stays up.
                                    let assembled_data =
                                        match active.inbound_spools.get_mut(&resource_id) {
                                            Some(spool) => {
                                                if let Err(error) = spool.append(&assembled_data) {
                                                    Self::conclude_inbound_failure(
                                                        active,
                                                        &mut self.active_inbound_lifecycles,
                                                        &mut self.pending_inbound_request_resources,
                                                        &self.resource_events,
                                                        &self.accounting_event_tx,
                                                        link_id,
                                                        resource_id,
                                                        LinkResourceConclusion::Failed(format!(
                                                            "could not write Resource data: {error}"
                                                        )),
                                                    );
                                                    tracing::error!(
                                                        link_id = hex::encode(link_id),
                                                        resource = hex::encode(&resource_id[..8]),
                                                        %error,
                                                        "could not write received Resource data"
                                                    );
                                                    break 'resource_part;
                                                }
                                                Vec::new()
                                            }
                                            None => assembled_data,
                                        };
                                    // PROOF+RESOURCE_PRF = plaintext, PacketType::Proof
                                    // (Packet.py). Each split segment still needs its
                                    // own proof or the sender retries.
                                    if !Self::send_resource_action(
                                        &self.transport_tx,
                                        &mut self.pending_link_control,
                                        &mut self.pending_endpoint_sends,
                                        active,
                                        &link_id,
                                        TransferAction::SendProof(proof),
                                    ) {
                                        Self::conclude_inbound_failure(
                                            active,
                                            &mut self.active_inbound_lifecycles,
                                            &mut self.pending_inbound_request_resources,
                                            &self.resource_events,
                                            &self.accounting_event_tx,
                                            link_id,
                                            resource_id,
                                            LinkResourceConclusion::Failed(
                                                "could not send Resource proof".into(),
                                            ),
                                        );
                                        break 'resource_part;
                                    }

                                    // Split resources route to a coordinator keyed by
                                    // `original_hash`; completion fires only on full reassembly.
                                    if let Some(route) = active.segment_routing.get(&rh).copied() {
                                        let seg_meta = active
                                            .inbound_resources
                                            .get(&rh)
                                            .and_then(|t| t.resource.metadata.clone());
                                        let split_outcome = active
                                            .inbound_split_resources
                                            .get_mut(&route.original_hash)
                                            .ok_or_else(|| {
                                                "split-resource coordinator is missing".to_string()
                                            })
                                            .and_then(|coordinator| {
                                                coordinator
                                                    .set_segment_data(
                                                        route.segment_index,
                                                        assembled_data,
                                                    )
                                                    .map_err(|error| error.to_string())?;
                                                if let Some(metadata) = seg_meta {
                                                    coordinator.set_metadata(metadata);
                                                }
                                                if coordinator.is_complete() {
                                                    let total_segments = coordinator.total_segments;
                                                    coordinator
                                                        .take_reassembled()
                                                        .map(|blob| {
                                                            Some((
                                                                blob,
                                                                coordinator.metadata.take(),
                                                                total_segments,
                                                            ))
                                                        })
                                                        .map_err(|error| error.to_string())
                                                } else {
                                                    Ok(None)
                                                }
                                            });

                                        match split_outcome {
                                            Ok(Some((blob, metadata, total_segments))) => {
                                                let spool = active
                                                    .inbound_spools
                                                    .remove(&route.original_hash);
                                                Self::drop_inbound_logical(
                                                    active,
                                                    &route.original_hash,
                                                );
                                                if let Some(lifecycle) =
                                                    Self::claim_inbound_terminal(
                                                        &mut self.active_inbound_lifecycles,
                                                        &mut self.pending_inbound_request_resources,
                                                        link_id,
                                                        route.original_hash,
                                                    )
                                                {
                                                    if lifecycle.is_request {
                                                        completed_request_resource = Some(blob);
                                                    } else if let Some(spool) = spool {
                                                        let (path, size) = spool.finish();
                                                        Self::emit_resource_file(
                                                            &self.resource_files,
                                                            ResourceFileCompletion {
                                                                link_id,
                                                                resource_hash: route.original_hash,
                                                                last_segment_hash: rh,
                                                                path,
                                                                size,
                                                                metadata,
                                                            },
                                                        );
                                                    } else {
                                                        Self::emit_resource_completion(
                                                            &self.resource_completion_tx,
                                                            &self.resource_completed_tx,
                                                            &self.accounting_event_tx,
                                                            ResourceCompletion {
                                                                link_id,
                                                                resource_hash: route.original_hash,
                                                                last_segment_hash: rh,
                                                                data: blob,
                                                                metadata,
                                                            },
                                                        );
                                                    }
                                                    Self::emit_resource_event(
                                                        &self.resource_events,
                                                        &self.accounting_event_tx,
                                                        LinkResourceEvent::Concluded {
                                                            link_id,
                                                            resource_id: route.original_hash,
                                                            direction:
                                                                LinkResourceDirection::Inbound,
                                                            conclusion:
                                                                LinkResourceConclusion::Complete,
                                                        },
                                                    );
                                                }
                                                tracing::info!(
                                                    link_id = hex::encode(link_id),
                                                    original =
                                                        hex::encode(&route.original_hash[..8]),
                                                    total_segments,
                                                    "split-resource reassembly complete"
                                                );
                                            }
                                            Ok(None) => {
                                                active.link.untrack_resource(&rh);
                                                active.inbound_resources.remove(&rh);
                                                active.segment_routing.remove(&rh);
                                                let wait = Self::inbound_split_wait_timeout(active);
                                                if let Some(lifecycle) = self
                                                    .active_inbound_lifecycles
                                                    .get_mut(&(link_id, route.original_hash))
                                                {
                                                    lifecycle.current_segment = None;
                                                    lifecycle.inter_segment_deadline =
                                                        Some(std::time::Instant::now() + wait);
                                                }
                                                tracing::debug!(
                                                    link_id = hex::encode(link_id),
                                                    original =
                                                        hex::encode(&route.original_hash[..8]),
                                                    segment = route.segment_index,
                                                    "split-resource segment received — awaiting more"
                                                );
                                            }
                                            Err(error) => {
                                                Self::conclude_inbound_failure(
                                                    active,
                                                    &mut self.active_inbound_lifecycles,
                                                    &mut self.pending_inbound_request_resources,
                                                    &self.resource_events,
                                                    &self.accounting_event_tx,
                                                    link_id,
                                                    route.original_hash,
                                                    LinkResourceConclusion::Failed(error.clone()),
                                                );
                                                tracing::warn!(
                                                    link_id = hex::encode(link_id),
                                                    original = hex::encode(
                                                        &route.original_hash[..8]
                                                    ),
                                                    %error,
                                                    "split-resource completion failed"
                                                );
                                            }
                                        }
                                    } else {
                                        // Single-segment path: rncp channel keeps metadata +
                                        // resource hash; the legacy LXMF channel drops both.
                                        let metadata = active.inbound_resources.get(&rh).and_then(
                                            |transfer| transfer.resource.metadata.clone(),
                                        );
                                        let spool = active.inbound_spools.remove(&rh);
                                        Self::drop_inbound_logical(active, &rh);
                                        if let Some(lifecycle) = Self::claim_inbound_terminal(
                                            &mut self.active_inbound_lifecycles,
                                            &mut self.pending_inbound_request_resources,
                                            link_id,
                                            rh,
                                        ) {
                                            if lifecycle.is_request {
                                                completed_request_resource = Some(assembled_data);
                                            } else if let Some(spool) = spool {
                                                let (path, size) = spool.finish();
                                                Self::emit_resource_file(
                                                    &self.resource_files,
                                                    ResourceFileCompletion {
                                                        link_id,
                                                        resource_hash: rh,
                                                        last_segment_hash: rh,
                                                        path,
                                                        size,
                                                        metadata,
                                                    },
                                                );
                                            } else {
                                                Self::emit_resource_completion(
                                                    &self.resource_completion_tx,
                                                    &self.resource_completed_tx,
                                                    &self.accounting_event_tx,
                                                    ResourceCompletion {
                                                        link_id,
                                                        resource_hash: rh,
                                                        last_segment_hash: rh,
                                                        data: assembled_data,
                                                        metadata,
                                                    },
                                                );
                                            }
                                            Self::emit_resource_event(
                                                &self.resource_events,
                                                &self.accounting_event_tx,
                                                LinkResourceEvent::Concluded {
                                                    link_id,
                                                    resource_id: rh,
                                                    direction: LinkResourceDirection::Inbound,
                                                    conclusion: LinkResourceConclusion::Complete,
                                                },
                                            );
                                        }
                                    }
                                }
                                Some(Err(error)) => {
                                    // Only a decompression overflow is rejected and tears
                                    // the Link down; a corrupt assembly sends nothing
                                    // (Resource.py).
                                    if matches!(
                                        error,
                                        rns_protocol::resource::ResourceError::DecompressedTooLarge
                                    ) {
                                        let _ = Self::send_resource_action(
                                            &self.transport_tx,
                                            &mut self.pending_link_control,
                                            &mut self.pending_endpoint_sends,
                                            active,
                                            &link_id,
                                            TransferAction::SendCancel(
                                                rns_protocol::resource::CancelType::Rcl,
                                                rh,
                                            ),
                                        );
                                        teardown_corrupt = true;
                                    }
                                    Self::conclude_inbound_failure(
                                        active,
                                        &mut self.active_inbound_lifecycles,
                                        &mut self.pending_inbound_request_resources,
                                        &self.resource_events,
                                        &self.accounting_event_tx,
                                        link_id,
                                        resource_id,
                                        LinkResourceConclusion::Failed(error.to_string()),
                                    );
                                    tracing::warn!(
                                        link_id = hex::encode(link_id),
                                        resource = hex::encode(&resource_id[..8]),
                                        error = ?error,
                                        "inbound Resource completion failed"
                                    );
                                }
                                None => {}
                            }
                        }
                    }
                }
                if teardown_corrupt
                    && let Some(role) = self.active_links.get(&link_id).map(|a| a.link.role())
                {
                    let reason = match role {
                        LinkRole::Initiator => CloseReason::InitiatorClosed,
                        LinkRole::Responder => CloseReason::DestinationClosed,
                    };
                    self.close_active_link(link_id, reason, true);
                }
            }
            rns_wire::context::PacketContext::ResourceReq => {
                // Receiver's HMU for outbound transfer (Link.py).
                if let Some(active) = self.active_links.get_mut(&link_id) {
                    active.link.record_inbound();
                    active.link.record_rx(data.len());
                    if let Ok(plaintext) = active.link.decrypt(data)
                        && plaintext.len() > 32
                    {
                        // Exhaustion flag shifts the resource hash by MAPHASH_LEN.
                        let resource_hash_start =
                            if plaintext[0] == rns_protocol::resource::HASHMAP_IS_EXHAUSTED {
                                1 + rns_protocol::resource::MAPHASH_LEN
                            } else {
                                1
                            };
                        if plaintext.len() >= resource_hash_start + 32 {
                            let mut rh = [0u8; 32];
                            rh.copy_from_slice(
                                &plaintext[resource_hash_start..resource_hash_start + 32],
                            );
                            let packet_hash =
                                rns_wire::hash::packet_hash(raw, header.flags.header_type);
                            let (actions, progressed) = active
                                .outbound_resources
                                .get_mut(&rh)
                                .map(|transfer| {
                                    let before = transfer.progress();
                                    let actions =
                                        transfer.handle_request_packet(packet_hash, &plaintext);
                                    (actions, transfer.progress() > before)
                                })
                                .unwrap_or_default();
                            for action in actions {
                                if let TransferAction::SendPart(idx, _) = &action {
                                    tracing::trace!(
                                        link_id = hex::encode(link_id),
                                        part = idx,
                                        "sent resource part (request response)"
                                    );
                                }
                                if !Self::send_resource_action(
                                    &self.transport_tx,
                                    &mut self.pending_link_control,
                                    &mut self.pending_endpoint_sends,
                                    active,
                                    &link_id,
                                    action,
                                ) {
                                    tracing::error!(
                                        link_id = hex::encode(link_id),
                                        resource = hex::encode(&rh[..8]),
                                        "Resource response packet could not be retained"
                                    );
                                    break;
                                }
                            }
                            if progressed {
                                Self::emit_outbound_resource_progress(
                                    &self.resource_events,
                                    &self.accounting_event_tx,
                                    active,
                                    link_id,
                                    rh,
                                );
                            }
                        }
                    }
                }
            }
            rns_wire::context::PacketContext::ResourceIcl => {
                // Sender-initiated cancel of an inbound transfer (Link.py).
                if let Some(active) = self.active_links.get_mut(&link_id) {
                    active.link.record_inbound();
                    active.link.record_rx(data.len());
                    if let Ok(plaintext) = active.link.decrypt(data)
                        && plaintext.len() >= 32
                    {
                        let mut rh = [0u8; 32];
                        rh.copy_from_slice(&plaintext[..32]);
                        let resource_id = active
                            .inbound_resources
                            .contains_key(&rh)
                            .then(|| Self::inbound_resource_identity(active, &rh).0)
                            .or_else(|| {
                                self.active_inbound_lifecycles
                                    .contains_key(&(link_id, rh))
                                    .then_some(rh)
                            });
                        if let Some(resource_id) = resource_id {
                            // Link.py runs Resource.cancel(), which answers with RCL.
                            if let Some(action) =
                                active.inbound_resources.get_mut(&rh).map(|t| t.cancel())
                                && active.link.state == LinkState::Active
                            {
                                Self::send_resource_action(
                                    &self.transport_tx,
                                    &mut self.pending_link_control,
                                    &mut self.pending_endpoint_sends,
                                    active,
                                    &link_id,
                                    action,
                                );
                            }
                            tracing::debug!(
                                link_id = hex::encode(link_id),
                                "RESOURCE_ICL — inbound transfer cancelled"
                            );
                            Self::conclude_inbound_failure(
                                active,
                                &mut self.active_inbound_lifecycles,
                                &mut self.pending_inbound_request_resources,
                                &self.resource_events,
                                &self.accounting_event_tx,
                                link_id,
                                resource_id,
                                LinkResourceConclusion::Cancelled,
                            );
                        }
                    }
                }
            }
            rns_wire::context::PacketContext::ResourceRcl => {
                // Receiver-initiated reject of an outbound transfer (Link.py).
                if let Some(active) = self.active_links.get_mut(&link_id) {
                    active.link.record_inbound();
                    active.link.record_rx(data.len());
                    if let Ok(plaintext) = active.link.decrypt(data)
                        && plaintext.len() >= 32
                    {
                        let mut rh = [0u8; 32];
                        rh.copy_from_slice(&plaintext[..32]);
                        let resource_id = active
                            .outbound_resources
                            .get(&rh)
                            .map(Self::outbound_resource_identity)
                            .map(|identity| identity.0);
                        if let Some(resource_id) = resource_id {
                            if let Some(transfer) = active.outbound_resources.get_mut(&rh) {
                                transfer.resource.handle_cancel();
                            }
                            active.outbound_resources.remove(&rh);
                            active.outbound_split_queues.remove(&resource_id);
                            active.link.untrack_resource(&rh);
                            tracing::debug!(
                                link_id = hex::encode(link_id),
                                "RESOURCE_RCL — outbound transfer rejected"
                            );
                            Self::emit_resource_event(
                                &self.resource_events,
                                &self.accounting_event_tx,
                                LinkResourceEvent::Concluded {
                                    link_id,
                                    resource_id,
                                    direction: LinkResourceDirection::Outbound,
                                    conclusion: LinkResourceConclusion::Rejected,
                                },
                            );
                        }
                    }
                }
            }
            rns_wire::context::PacketContext::ResourceHmu => {
                if let Some(active) = self.active_links.get_mut(&link_id) {
                    active.link.record_inbound();
                    active.link.record_rx(data.len());
                    if let Ok(plaintext) = active.link.decrypt(data)
                        && let Ok((rh, segment, hashmap)) =
                            rns_protocol::resource::parse_hashmap_update(&plaintext)
                        && let Some(transfer) = active.inbound_resources.get_mut(&rh)
                    {
                        let action = transfer.hashmap_update(segment, &hashmap);
                        let cancelled = matches!(
                            action,
                            TransferAction::SendCancel(rns_protocol::resource::CancelType::Rcl, _)
                        );
                        // A solicited HMU may either request the next parts or
                        // cancel the transfer (RESOURCE_RCL) on an empty/invalid
                        // update (1.3.9).
                        let _ = Self::send_resource_action(
                            &self.transport_tx,
                            &mut self.pending_link_control,
                            &mut self.pending_endpoint_sends,
                            active,
                            &link_id,
                            action,
                        );
                        if cancelled {
                            let resource_id = Self::inbound_resource_identity(active, &rh).0;
                            Self::conclude_inbound_failure(
                                active,
                                &mut self.active_inbound_lifecycles,
                                &mut self.pending_inbound_request_resources,
                                &self.resource_events,
                                &self.accounting_event_tx,
                                link_id,
                                resource_id,
                                LinkResourceConclusion::Failed(
                                    "sender returned an invalid Resource hashmap update".into(),
                                ),
                            );
                        }
                    }
                }
            }
            rns_wire::context::PacketContext::ResourcePrf => {
                if let Some(active) = self.active_links.get_mut(&link_id) {
                    active.link.record_inbound();
                    // RESOURCE_PRF proofs route through Link.receive (Transport.py).
                    active.link.record_rx(data.len());
                    if data.len() >= 64 {
                        let mut rh = [0u8; 32];
                        rh.copy_from_slice(&data[..32]);
                        let queue_key = active
                            .outbound_resources
                            .get(&rh)
                            .and_then(|transfer| transfer.resource.original_hash);
                        let complete = active
                            .outbound_resources
                            .get_mut(&rh)
                            .is_some_and(|transfer| transfer.handle_proof(data));
                        if complete {
                            if let Some(transfer) = active.outbound_resources.remove(&rh) {
                                self.resource_events.segment_proved(
                                    link_id,
                                    queue_key.unwrap_or(rh),
                                    rh,
                                    transfer.resource.total_size,
                                );
                            }
                            let mut started_next_segment = false;
                            let mut next_segment_failed = false;
                            let completed_resource_hash = queue_key.unwrap_or(rh);
                            if let Some(key) = queue_key {
                                let step = match active.outbound_split_queues.get_mut(&key) {
                                    Some(queue) => queue.next(),
                                    None => NextSegment::Done,
                                };
                                let mut failure = None;
                                match step {
                                    NextSegment::Start {
                                        transfer,
                                        prepare,
                                        exhausted,
                                    } => {
                                        if exhausted {
                                            active.outbound_split_queues.remove(&key);
                                        }
                                        started_next_segment = Self::start_outbound_transfer(
                                            &self.transport_tx,
                                            &mut self.pending_link_control,
                                            &mut self.pending_endpoint_sends,
                                            active,
                                            &link_id,
                                            *transfer,
                                        )
                                        .is_some();
                                        if !started_next_segment {
                                            failure = Some(
                                                "could not retain next Resource segment advertisement"
                                                    .to_string(),
                                            );
                                        } else if let Some(source) = prepare {
                                            match Self::spawn_next_segment(
                                                &self.deferred_request_notify,
                                                &active.link,
                                                source,
                                            ) {
                                                Some(output) => {
                                                    self.segment_jobs.push(SegmentJob {
                                                        link_id,
                                                        kind: SegmentJobKind::Next {
                                                            resource_id: key,
                                                        },
                                                        output,
                                                    })
                                                }
                                                None => {
                                                    if let Some(OutboundSplitQueue::Source(
                                                        streamed,
                                                    )) =
                                                        active.outbound_split_queues.get_mut(&key)
                                                    {
                                                        streamed.failed = Some(
                                                            "link keys are unavailable".into(),
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    // The next segment is still being read; it starts when ready.
                                    NextSegment::Pending => started_next_segment = true,
                                    NextSegment::Done => {}
                                    NextSegment::Failed(reason) => {
                                        failure = Some(format!(
                                            "next Resource segment could not be prepared: {reason}"
                                        ));
                                    }
                                }
                                if let Some(reason) = failure {
                                    next_segment_failed = true;
                                    active.outbound_split_queues.remove(&key);
                                    Self::emit_resource_event(
                                        &self.resource_events,
                                        &self.accounting_event_tx,
                                        LinkResourceEvent::Concluded {
                                            link_id,
                                            resource_id: completed_resource_hash,
                                            direction: LinkResourceDirection::Outbound,
                                            conclusion: LinkResourceConclusion::Failed(reason),
                                        },
                                    );
                                }
                            }
                            if !started_next_segment && !next_segment_failed {
                                Self::stage_legacy_terminal_notification(
                                    &self.link_packet_proof_tx,
                                    &self.outbound_resource_proof_tx,
                                    &self.link_closed_tx,
                                    &mut self.pending_legacy_terminal_events,
                                    LegacyTerminalNotification::ResourceProof(LinkResourceProof {
                                        link_id,
                                        resource_hash: completed_resource_hash,
                                    }),
                                );
                                Self::emit_resource_event(
                                    &self.resource_events,
                                    &self.accounting_event_tx,
                                    LinkResourceEvent::Concluded {
                                        link_id,
                                        resource_id: completed_resource_hash,
                                        direction: LinkResourceDirection::Outbound,
                                        conclusion: LinkResourceConclusion::Complete,
                                    },
                                );
                            }
                        }
                    }
                }
            }
            rns_wire::context::PacketContext::Request => {
                let max_request_size = self.max_request_size;
                let parsed = self.active_links.get_mut(&link_id).and_then(|active| {
                    active.link.record_inbound();
                    active.link.record_rx(data.len());
                    let plaintext = active.link.decrypt(data).ok()?;
                    if max_request_size.is_some_and(|limit| plaintext.len() > limit) {
                        tracing::debug!(
                            link_id = hex::encode(link_id),
                            size = plaintext.len(),
                            "ignored request with excessive size"
                        );
                        return None;
                    }
                    Link::parse_request_value(&plaintext).ok()
                });

                if let Some(request) = parsed {
                    // Packet-sized requests use the truncated RNS packet hash.
                    // Resource-sized requests use the packed-request hash.
                    let request_id =
                        rns_wire::hash::truncated_packet_hash(raw, header.flags.header_type);
                    self.handle_parsed_request(
                        link_id,
                        request_id,
                        request.path_hash,
                        request.requested_at,
                        request.data,
                    );
                }
            }
            rns_wire::context::PacketContext::Response => {
                if let Some(active) = self.active_links.get_mut(&link_id) {
                    active.link.record_inbound();
                    active.link.record_rx(data.len());

                    if let Ok((request_id, response_data)) = active.link.handle_response(data) {
                        tracing::debug!(
                            link_id = hex::encode(link_id),
                            request_id = hex::encode(request_id),
                            response_len = response_data.len(),
                            "link response received — delivering to caller"
                        );

                        if let Some(ref tx) = self.response_tx {
                            let _ = tx.try_send(LinkResponse {
                                link_id,
                                request_id,
                                data: response_data,
                            });
                        }
                    }
                }
            }
            rns_wire::context::PacketContext::None
                if header.flags.packet_type == rns_wire::flags::PacketType::Data =>
            {
                self.handle_ordinary_link_packet(link_id, raw, &header, data);
            }
            _ => {}
        }

        if let Some(payload) = completed_request_resource {
            match Link::parse_request_value(&payload) {
                Ok(request) => {
                    self.handle_parsed_request(
                        link_id,
                        request.request_id,
                        request.path_hash,
                        request.requested_at,
                        request.data,
                    );
                }
                Err(error) => {
                    tracing::warn!(
                        link_id = hex::encode(link_id),
                        error = %error,
                        "completed request Resource could not be parsed"
                    );
                }
            }
        }
    }

    fn on_tick(&mut self) {
        let mut to_remove = Vec::new();
        let mut channel_timed_out = Vec::new();

        for (link_id, active) in &mut self.active_links {
            if let Some(channel) = active.channel.as_mut() {
                channel.update_rtt(active.link.rtt_secs());
            }
            let timed_out_channel_sequences = active
                .channel
                .as_ref()
                .map(LinkChannel::timed_out_sequences)
                .unwrap_or_default();
            for sequence in timed_out_channel_sequences {
                let resend =
                    active
                        .channel
                        .as_mut()
                        .and_then(|channel| match channel.timeout(sequence) {
                            Ok(resend) => resend,
                            Err(ChannelError::MaxRetriesExceeded) => {
                                tracing::warn!(
                                    link_id = hex::encode(link_id),
                                    sequence,
                                    "channel packet exceeded max retries"
                                );
                                channel_timed_out.push(*link_id);
                                None
                            }
                            Err(error) => {
                                tracing::warn!(
                                    link_id = hex::encode(link_id),
                                    sequence,
                                    error = %error,
                                    "channel packet retry failed"
                                );
                                None
                            }
                        });
                let Some(data) = resend else {
                    continue;
                };

                let packet_hash = Self::resend_channel_data(
                    &self.transport_tx,
                    &mut self.pending_endpoint_sends,
                    link_id,
                    active.link.role(),
                    sequence,
                    &data,
                );
                if let Some(channel) = active.channel.as_mut() {
                    channel.track_outbound_packet_hash(packet_hash, sequence);
                }
                active.link.record_tx(data.len());
            }

            let inbound_watchdog_actions: Vec<([u8; 32], TransferAction)> = active
                .inbound_resources
                .iter_mut()
                .filter_map(|(resource_hash, transfer)| {
                    let action = transfer.check_timeout();
                    if matches!(action, TransferAction::None) {
                        None
                    } else {
                        Some((*resource_hash, action))
                    }
                })
                .collect();
            for (resource_hash, action) in inbound_watchdog_actions {
                if !active.inbound_resources.contains_key(&resource_hash) {
                    continue;
                }
                let action = match action {
                    TransferAction::SendCancel(cancel_type, hash) => {
                        // Resource.cancel(): RCL only while the Link is active (Resource.py).
                        if active.link.state == LinkState::Active {
                            Self::send_resource_action(
                                &self.transport_tx,
                                &mut self.pending_link_control,
                                &mut self.pending_endpoint_sends,
                                active,
                                link_id,
                                TransferAction::SendCancel(cancel_type, hash),
                            );
                        }
                        // Removed before resource_concluded, so no carryover (Resource.py).
                        TransferAction::Failed("resource transfer timed out".to_string())
                    }
                    action => action,
                };
                match action {
                    TransferAction::Failed(reason) => {
                        let resource_id = Self::inbound_resource_identity(active, &resource_hash).0;
                        Self::conclude_inbound_failure(
                            active,
                            &mut self.active_inbound_lifecycles,
                            &mut self.pending_inbound_request_resources,
                            &self.resource_events,
                            &self.accounting_event_tx,
                            *link_id,
                            resource_id,
                            LinkResourceConclusion::Failed(reason.clone()),
                        );
                        tracing::warn!(
                            link_id = hex::encode(link_id),
                            resource = hex::encode(&resource_hash[..8]),
                            %reason,
                            "inbound resource watchdog exhausted"
                        );
                    }
                    retry => {
                        if Self::send_resource_action(
                            &self.transport_tx,
                            &mut self.pending_link_control,
                            &mut self.pending_endpoint_sends,
                            active,
                            link_id,
                            retry,
                        ) {
                            tracing::debug!(
                                link_id = hex::encode(link_id),
                                resource = hex::encode(&resource_hash[..8]),
                                "inbound resource watchdog requested retry"
                            );
                        }
                    }
                }
            }

            let now = std::time::Instant::now();
            let expired_split_resources: Vec<[u8; 32]> = self
                .active_inbound_lifecycles
                .iter()
                .filter_map(|((candidate_link_id, resource_id), lifecycle)| {
                    (*candidate_link_id == *link_id
                        && lifecycle
                            .inter_segment_deadline
                            .is_some_and(|deadline| now >= deadline))
                    .then_some(*resource_id)
                })
                .collect();
            for resource_id in expired_split_resources {
                Self::conclude_inbound_failure(
                    active,
                    &mut self.active_inbound_lifecycles,
                    &mut self.pending_inbound_request_resources,
                    &self.resource_events,
                    &self.accounting_event_tx,
                    *link_id,
                    resource_id,
                    LinkResourceConclusion::Failed(
                        "timed out waiting for the next Resource segment".into(),
                    ),
                );
                tracing::warn!(
                    link_id = hex::encode(link_id),
                    resource = hex::encode(&resource_id[..8]),
                    "split-resource inter-segment deadline expired"
                );
            }

            let outbound_watchdog_actions: Vec<([u8; 32], TransferAction)> = active
                .outbound_resources
                .iter_mut()
                .filter_map(|(resource_hash, transfer)| {
                    let action = transfer.check_timeout();
                    if matches!(action, TransferAction::None) {
                        None
                    } else {
                        Some((*resource_hash, action))
                    }
                })
                .collect();
            for (resource_hash, action) in outbound_watchdog_actions {
                let action = match action {
                    TransferAction::SendCancel(cancel_type, hash) => {
                        // Resource.cancel(): ICL only while the Link is active (Resource.py).
                        if active.link.state == LinkState::Active {
                            Self::send_resource_action(
                                &self.transport_tx,
                                &mut self.pending_link_control,
                                &mut self.pending_endpoint_sends,
                                active,
                                link_id,
                                TransferAction::SendCancel(cancel_type, hash),
                            );
                        }
                        TransferAction::Failed(
                            active
                                .outbound_resources
                                .get(&resource_hash)
                                .and_then(|transfer| transfer.failure_reason())
                                .unwrap_or("resource transfer failed")
                                .to_string(),
                        )
                    }
                    action => action,
                };
                match action {
                    TransferAction::Failed(reason) => {
                        if let Some(transfer) = active.outbound_resources.remove(&resource_hash) {
                            let resource_id = Self::outbound_resource_identity(&transfer).0;
                            active.outbound_split_queues.remove(&resource_id);
                            active.link.untrack_resource(&resource_hash);
                            Self::emit_resource_event(
                                &self.resource_events,
                                &self.accounting_event_tx,
                                LinkResourceEvent::Concluded {
                                    link_id: *link_id,
                                    resource_id,
                                    direction: LinkResourceDirection::Outbound,
                                    conclusion: LinkResourceConclusion::Failed(reason.clone()),
                                },
                            );
                        }
                        tracing::warn!(
                            link_id = hex::encode(link_id),
                            resource = hex::encode(&resource_hash[..8]),
                            %reason,
                            "outbound resource watchdog exhausted"
                        );
                    }
                    retry => {
                        if Self::send_resource_action(
                            &self.transport_tx,
                            &mut self.pending_link_control,
                            &mut self.pending_endpoint_sends,
                            active,
                            link_id,
                            retry,
                        ) {
                            tracing::debug!(
                                link_id = hex::encode(link_id),
                                resource = hex::encode(&resource_hash[..8]),
                                "outbound resource advertisement retried"
                            );
                        }
                    }
                }
            }

            let was_active = active.link.state == LinkState::Active;
            let action = active.link.tick();
            if was_active && active.link.state == LinkState::Stale {
                tracing::debug!(link_id = hex::encode(link_id), "link transitioned to stale");
            }
            match action {
                LinkAction::SendKeepalive => {
                    Self::send_keepalive_packet(
                        &self.transport_tx,
                        &mut self.pending_endpoint_sends,
                        link_id,
                        active.link.role(),
                    );
                    active.link.record_tx_keepalive(1);
                }
                LinkAction::TransitionedToStale => {
                    Self::send_keepalive_packet(
                        &self.transport_tx,
                        &mut self.pending_endpoint_sends,
                        link_id,
                        active.link.role(),
                    );
                    active.link.record_tx_keepalive(1);
                }
                LinkAction::SendTeardownAndClose(ref teardown_data) => {
                    let endpoint_closing = if !teardown_data.is_empty() {
                        let td_header = rns_wire::header::PacketHeader {
                            flags: rns_wire::flags::PacketFlags {
                                header_type: rns_wire::flags::HeaderType::Header1,
                                context_flag: false,
                                transport_type: rns_wire::flags::TransportType::Broadcast,
                                destination_type: rns_wire::flags::DestinationType::Link,
                                packet_type: rns_wire::flags::PacketType::Data,
                            },
                            hops: 0,
                            transport_id: None,
                            destination_hash: *link_id,
                            context: rns_wire::context::PacketContext::LinkClose,
                        };
                        let mut td_raw = td_header.pack();
                        td_raw.extend_from_slice(teardown_data);
                        Self::stage_link_control(
                            &self.transport_tx,
                            &mut self.pending_link_control,
                            Self::endpoint_send_and_unbind_message(
                                &mut self.pending_endpoint_sends,
                                *link_id,
                                active.link.role(),
                                Bytes::from(td_raw),
                            ),
                        )
                    } else {
                        false
                    };
                    to_remove.push((*link_id, endpoint_closing));
                    tracing::info!(
                        link_id = hex::encode(link_id),
                        "link stale timeout, teardown sent"
                    );
                }
                LinkAction::Closed(_) => {
                    to_remove.push((*link_id, false));
                }
                LinkAction::None => {}
            }
        }

        for (link_id, endpoint_closing) in to_remove {
            if self.close_active_link_inner(link_id, CloseReason::Timeout, false, endpoint_closing)
            {
                tracing::debug!(link_id = hex::encode(link_id), "link removed by tick");
            }
        }
        // Channel.py _packet_timeout -> outlet.timed_out() -> link.teardown().
        channel_timed_out.dedup();
        for link_id in channel_timed_out {
            let Some(role) = self.active_links.get(&link_id).map(|a| a.link.role()) else {
                continue;
            };
            let reason = match role {
                LinkRole::Initiator => CloseReason::InitiatorClosed,
                LinkRole::Responder => CloseReason::DestinationClosed,
            };
            self.close_active_link(link_id, reason, true);
        }

        if let Some(timeout) = self.data_inactivity_timeout {
            let idle: Vec<([u8; 16], LinkRole)> = self
                .active_links
                .iter()
                .filter(|(_, active)| {
                    matches!(active.link.state, LinkState::Active | LinkState::Stale)
                        && active.link.no_data_for() > timeout
                })
                .map(|(link_id, active)| (*link_id, active.link.role()))
                .collect();
            for (link_id, role) in idle {
                // Link.teardown records the reason from the local role (Link.py).
                let reason = match role {
                    LinkRole::Initiator => CloseReason::InitiatorClosed,
                    LinkRole::Responder => CloseReason::DestinationClosed,
                };
                if self.close_active_link(link_id, reason, true) {
                    tracing::debug!(link_id = hex::encode(link_id), "inactive link torn down");
                }
            }
        }
    }

    fn close_active_link(
        &mut self,
        link_id: [u8; 16],
        reason: CloseReason,
        send_teardown: bool,
    ) -> bool {
        self.close_active_link_inner(link_id, reason, send_teardown, false)
    }

    fn close_active_link_inner(
        &mut self,
        link_id: [u8; 16],
        reason: CloseReason,
        send_teardown: bool,
        mut endpoint_closing: bool,
    ) -> bool {
        let Some(mut active) = self.active_links.remove(&link_id) else {
            return false;
        };
        self.pending_identity_checks.remove(&link_id);
        if let Some(epoch) = self.inbound_packet_epochs.remove(&link_id) {
            epoch
                .alive
                .store(false, std::sync::atomic::Ordering::Release);
        }
        self.rejecting_packet_links.remove(&link_id);
        for pending in &mut self.pending_inbound_packets {
            if pending.link_id == link_id {
                pending.finish(LinkPacketReceiptOutcome::Closed);
            }
        }
        self.pending_inbound_packets
            .retain(|pending| pending.link_id != link_id);
        self.pending_deferred_requests.retain_mut(|pending| {
            if pending.link_id == link_id {
                pending.response.close(DeferredResponseOutcome::Closed);
                false
            } else {
                true
            }
        });
        self.deferred_resource_leases
            .retain(|pending| pending.link_id != link_id);
        self.active_endpoint_generations.remove(&link_id);
        self.last_inbound_resource.remove(&link_id);
        self.endpoint_dispatch_tokens.remove(&link_id);
        self.pending_packet_dispatches
            .retain(|pending| pending.receipt.link_id != link_id);
        let ownership = self.owned_endpoint_bindings.remove(&link_id);
        if let Some(ownership) = ownership {
            self.install_endpoint_tombstone(ownership, EndpointCleanupKind::Explicit);
        }
        // Python removes responder Links from the owning Destination when they
        // close. Keep the Rust Destination's live-link bookkeeping in sync.
        if let Some(destination) = self.destination.as_mut() {
            destination.remove_link(&link_id);
        }
        let inbound_resource_ids =
            Self::active_inbound_logical_ids(&self.active_inbound_lifecycles, link_id);
        let mut outbound_resource_ids: HashSet<[u8; 32]> = active
            .outbound_resources
            .values()
            .map(Self::outbound_resource_identity)
            .map(|identity| identity.0)
            .collect();
        if let Some(queue) = self.queued_outbound_resources.remove(&link_id) {
            outbound_resource_ids.extend(queue.into_iter().map(|queued| queued.resource_id));
        }

        if send_teardown && ownership.is_some() {
            if let Some(teardown_data) = active.link.teardown(reason) {
                if let Some(tombstone) = self.endpoint_tombstones.get_mut(&link_id) {
                    tombstone.kind = EndpointCleanupKind::Atomic { accepted: false };
                }
                endpoint_closing = Self::send_link_close_packet(
                    &self.transport_tx,
                    &mut self.pending_link_control,
                    &mut self.pending_endpoint_sends,
                    &link_id,
                    active.link.role(),
                    &teardown_data,
                );
            }
        } else {
            active.link.mark_closed(reason);
        }

        self.backchannel_links.retain(|_, lid| *lid != link_id);
        if !endpoint_closing && let Some(ownership) = ownership {
            if let Some(tombstone) = self.endpoint_tombstones.get_mut(&link_id) {
                tombstone.kind = EndpointCleanupKind::Explicit;
            }
            Self::stage_endpoint_cleanup(
                &self.transport_tx,
                &mut self.pending_link_control,
                &mut self.pending_endpoint_cleanups,
                ownership,
                true,
            );
        }
        if let Ok(mut ids) = self.link_identities.lock() {
            ids.remove(&link_id);
        }
        if let Some(ref tx) = self.accounting_event_tx
            && tx
                .send(LinkManagerAccountingEvent::LinkClosed { link_id })
                .is_err()
        {
            tracing::debug!("Link accounting event receiver is closed");
        }
        Self::stage_legacy_terminal_notification(
            &self.link_packet_proof_tx,
            &self.outbound_resource_proof_tx,
            &self.link_closed_tx,
            &mut self.pending_legacy_terminal_events,
            LegacyTerminalNotification::LinkClosed(link_id),
        );
        let failure = format!("link closed: {reason:?}");
        for resource_id in inbound_resource_ids {
            Self::conclude_inbound_failure(
                &mut active,
                &mut self.active_inbound_lifecycles,
                &mut self.pending_inbound_request_resources,
                &self.resource_events,
                &self.accounting_event_tx,
                link_id,
                resource_id,
                LinkResourceConclusion::Failed(failure.clone()),
            );
        }
        for resource_id in outbound_resource_ids {
            Self::emit_resource_event(
                &self.resource_events,
                &self.accounting_event_tx,
                LinkResourceEvent::Concluded {
                    link_id,
                    resource_id,
                    direction: LinkResourceDirection::Outbound,
                    conclusion: LinkResourceConclusion::Failed(failure.clone()),
                },
            );
        }
        self.resource_events.link_closed(link_id, &failure);

        // User callbacks run only after the lossless accounting boundary has
        // claimed every Resource, so a callback panic cannot orphan capacity.
        if let Some(ref cb) = active.link.link_closed_callback {
            let callback_result =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cb(&active.link)));
            if callback_result.is_err() {
                tracing::error!(
                    link_id = hex::encode(link_id),
                    "link-closed callback panicked"
                );
            }
        }

        true
    }

    fn close_all_active_links(&mut self, reason: CloseReason) {
        let link_ids: Vec<[u8; 16]> = self.active_links.keys().copied().collect();
        for link_id in link_ids {
            self.close_active_link(link_id, reason, false);
        }
    }

    async fn drain_shutdown_link_ownership(&mut self) {
        self.close_all_active_links(CloseReason::DestinationClosed);
        loop {
            self.flush_pending_link_control();
            self.poll_link_endpoints();
            self.flush_pending_link_control();

            if self.pending_endpoint_binds.is_empty()
                && self.pending_endpoint_sends.is_empty()
                && self.pending_endpoint_cleanups.is_empty()
                && self.pending_link_control.is_empty()
                && self.endpoint_tombstones.is_empty()
            {
                return;
            }
            if self.transport_tx.is_closed() {
                tracing::warn!(
                    pending_binds = self.pending_endpoint_binds.len(),
                    pending_sends = self.pending_endpoint_sends.len(),
                    pending_cleanups = self.pending_endpoint_cleanups.len(),
                    pending_control = self.pending_link_control.len(),
                    tombstones = self.endpoint_tombstones.len(),
                    "transport closed before Link endpoint shutdown ownership could drain"
                );
                self.pending_endpoint_binds.clear();
                self.pending_endpoint_sends.clear();
                self.pending_endpoint_cleanups.clear();
                self.pending_link_control.clear();
                self.endpoint_tombstones.clear();
                self.owned_endpoint_bindings.clear();
                self.active_endpoint_generations.clear();
                return;
            }

            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    }

    fn send_link_close_packet(
        transport_tx: &mpsc::Sender<TransportMessage>,
        pending_link_control: &mut VecDeque<TransportMessage>,
        pending_endpoint_sends: &mut Vec<crate::link_endpoint::PendingLinkEndpointSend>,
        link_id: &[u8; 16],
        role: LinkRole,
        teardown_data: &[u8],
    ) -> bool {
        let td_header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: *link_id,
            context: rns_wire::context::PacketContext::LinkClose,
        };
        let mut td_raw = td_header.pack();
        td_raw.extend_from_slice(teardown_data);
        Self::stage_link_control(
            transport_tx,
            pending_link_control,
            Self::endpoint_send_and_unbind_message(
                pending_endpoint_sends,
                *link_id,
                role,
                Bytes::from(td_raw),
            ),
        )
    }

    fn send_keepalive_packet(
        transport_tx: &mpsc::Sender<TransportMessage>,
        pending_endpoint_sends: &mut Vec<crate::link_endpoint::PendingLinkEndpointSend>,
        link_id: &[u8; 16],
        role: LinkRole,
    ) {
        let ka_header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: *link_id,
            context: rns_wire::context::PacketContext::Keepalive,
        };
        let mut ka_raw = ka_header.pack();
        ka_raw.push(rns_link::constants::KEEPALIVE_REQUEST);
        let _ = transport_tx.try_send(Self::endpoint_send_message(
            pending_endpoint_sends,
            *link_id,
            role,
            Bytes::from(ka_raw),
        ));
    }

    fn send_resource_action(
        transport_tx: &mpsc::Sender<TransportMessage>,
        pending_link_control: &mut VecDeque<TransportMessage>,
        pending_endpoint_sends: &mut Vec<crate::link_endpoint::PendingLinkEndpointSend>,
        active: &mut ActiveLink,
        link_id: &[u8; 16],
        action: TransferAction,
    ) -> bool {
        let (context, payload, encrypted, packet_type) = match action {
            TransferAction::SendAdvertisement(payload) => (
                rns_wire::context::PacketContext::ResourceAdv,
                payload,
                true,
                rns_wire::flags::PacketType::Data,
            ),
            TransferAction::SendPart(_, payload) => (
                rns_wire::context::PacketContext::Resource,
                payload,
                false,
                rns_wire::flags::PacketType::Data,
            ),
            TransferAction::SendProof(payload) => (
                rns_wire::context::PacketContext::ResourcePrf,
                payload,
                false,
                rns_wire::flags::PacketType::Proof,
            ),
            TransferAction::SendHmu(payload) => (
                rns_wire::context::PacketContext::ResourceHmu,
                payload,
                true,
                rns_wire::flags::PacketType::Data,
            ),
            TransferAction::SendRequest(payload) => (
                rns_wire::context::PacketContext::ResourceReq,
                payload,
                true,
                rns_wire::flags::PacketType::Data,
            ),
            TransferAction::SendCancel(cancel_type, resource_hash) => {
                let context = match cancel_type {
                    rns_protocol::resource::CancelType::Icl => {
                        rns_wire::context::PacketContext::ResourceIcl
                    }
                    rns_protocol::resource::CancelType::Rcl => {
                        rns_wire::context::PacketContext::ResourceRcl
                    }
                };
                (
                    context,
                    resource_hash.to_vec(),
                    true,
                    rns_wire::flags::PacketType::Data,
                )
            }
            TransferAction::QueryProofCache(proof_data) => {
                return Self::stage_link_control(
                    transport_tx,
                    pending_link_control,
                    TransportMessage::CacheRequest {
                        packet_hash: rns_protocol::resource::resource_proof_packet_hash(
                            link_id,
                            &proof_data,
                        ),
                        destination_hash: *link_id,
                    },
                );
            }
            TransferAction::None | TransferAction::Complete | TransferAction::Failed(_) => {
                return false;
            }
        };
        if let Err(error) = rns_protocol::resource_control::check_control_frame(
            context,
            payload.len(),
            encrypted,
            rns_wire::constants::HEADER_MINSIZE,
            active.link.mtu as usize,
        ) {
            tracing::warn!(?error, "Resource control emission refused");
            return false;
        }
        let body = if encrypted {
            let Ok(body) = active.link.encrypt(&payload) else {
                return false;
            };
            body
        } else {
            payload
        };

        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type,
            },
            hops: 0,
            transport_id: None,
            destination_hash: *link_id,
            context,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&body);
        let body_len = body.len();
        let retained = Self::stage_link_control(
            transport_tx,
            pending_link_control,
            Self::active_endpoint_send_message(
                pending_endpoint_sends,
                active,
                *link_id,
                Bytes::from(raw),
            ),
        );
        if retained {
            active.link.record_tx(body_len);
        }
        retained
    }

    fn emit_resource_event(
        resource_events: &ResourceEvents,
        accounting_event_tx: &Option<mpsc::UnboundedSender<LinkManagerAccountingEvent>>,
        event: LinkResourceEvent,
    ) {
        if !matches!(&event, LinkResourceEvent::Progress { .. })
            && let Some(tx) = accounting_event_tx
            && tx
                .send(LinkManagerAccountingEvent::ResourceEvent(event.clone()))
                .is_err()
        {
            tracing::debug!("Link accounting event receiver is closed");
        }
        resource_events.observe(&event);
        if let Some(tx) = &resource_events.tx {
            let _ = tx.try_send(event);
        }
    }

    fn emit_resource_completion(
        resource_completion_tx: &Option<mpsc::Sender<ResourceCompletion>>,
        resource_completed_tx: &Option<mpsc::Sender<(Vec<u8>, [u8; 16])>>,
        accounting_event_tx: &Option<mpsc::UnboundedSender<LinkManagerAccountingEvent>>,
        completion: ResourceCompletion,
    ) {
        let mut remaining = usize::from(accounting_event_tx.is_some())
            + usize::from(resource_completion_tx.is_some())
            + usize::from(resource_completed_tx.is_some());
        if remaining == 0 {
            return;
        }

        let mut completion = Some(completion);
        if let Some(tx) = accounting_event_tx {
            remaining -= 1;
            let accounting_completion = if remaining == 0 {
                completion.take().expect("completion is still owned")
            } else {
                completion
                    .as_ref()
                    .expect("completion is still owned")
                    .clone()
            };
            if tx
                .send(LinkManagerAccountingEvent::ResourceCompletion(
                    accounting_completion,
                ))
                .is_err()
            {
                tracing::debug!("Link accounting event receiver is closed");
            }
        }

        if let Some(tx) = resource_completion_tx {
            remaining -= 1;
            let rich_completion = if remaining == 0 {
                completion.take().expect("completion is still owned")
            } else {
                completion
                    .as_ref()
                    .expect("completion is still owned")
                    .clone()
            };
            let _ = tx.try_send(rich_completion);
        }

        if let Some(tx) = resource_completed_tx {
            remaining -= 1;
            let completion = completion.take().expect("completion is still owned");
            let _ = tx.try_send((completion.data, completion.link_id));
        }
        debug_assert_eq!(remaining, 0);
    }

    fn inbound_resource_identity(
        active: &ActiveLink,
        resource_hash: &[u8; 32],
    ) -> ([u8; 32], usize, usize) {
        active
            .segment_routing
            .get(resource_hash)
            .map(|route| {
                let total_segments = active
                    .inbound_split_resources
                    .get(&route.original_hash)
                    .map(|coordinator| coordinator.total_segments)
                    .unwrap_or(1);
                (route.original_hash, route.segment_index, total_segments)
            })
            .unwrap_or((*resource_hash, 1, 1))
    }

    fn outbound_resource_identity(transfer: &OutboundTransfer) -> ([u8; 32], usize, usize) {
        (
            transfer
                .resource
                .original_hash
                .unwrap_or(transfer.resource.resource_hash),
            transfer.resource.segment_index,
            transfer.resource.total_segments,
        )
    }

    fn emit_inbound_resource_progress(
        resource_events: &ResourceEvents,
        accounting_event_tx: &Option<mpsc::UnboundedSender<LinkManagerAccountingEvent>>,
        active: &ActiveLink,
        link_id: [u8; 16],
        resource_hash: [u8; 32],
    ) {
        let Some(transfer) = active.inbound_resources.get(&resource_hash) else {
            return;
        };
        let (resource_id, segment_index, total_segments) =
            Self::inbound_resource_identity(active, &resource_hash);
        let total = transfer.resource.data_size;
        let progress = ((segment_index.saturating_sub(1) as f64 + transfer.progress())
            / total_segments.max(1) as f64)
            .clamp(0.0, 1.0);
        Self::emit_resource_event(
            resource_events,
            accounting_event_tx,
            LinkResourceEvent::Progress {
                link_id,
                resource_id,
                direction: LinkResourceDirection::Inbound,
                transferred: (progress * total as f64).floor() as usize,
                total,
            },
        );
    }

    fn emit_outbound_resource_progress(
        resource_events: &ResourceEvents,
        accounting_event_tx: &Option<mpsc::UnboundedSender<LinkManagerAccountingEvent>>,
        active: &ActiveLink,
        link_id: [u8; 16],
        resource_hash: [u8; 32],
    ) {
        let Some(transfer) = active.outbound_resources.get(&resource_hash) else {
            return;
        };
        let (resource_id, segment_index, total_segments) =
            Self::outbound_resource_identity(transfer);
        let total = transfer.resource.advertisement_data_size;
        let progress = ((segment_index.saturating_sub(1) as f64 + transfer.progress())
            / total_segments.max(1) as f64)
            .clamp(0.0, 1.0);
        Self::emit_resource_event(
            resource_events,
            accounting_event_tx,
            LinkResourceEvent::Progress {
                link_id,
                resource_id,
                direction: LinkResourceDirection::Outbound,
                transferred: (progress * total as f64).floor() as usize,
                total,
            },
        );
    }

    fn drop_inbound_logical(active: &mut ActiveLink, resource_id: &[u8; 32]) {
        let segment_hashes: Vec<[u8; 32]> = active
            .inbound_resources
            .keys()
            .filter_map(|segment_hash| {
                let logical_id = Self::inbound_resource_identity(active, segment_hash).0;
                (logical_id == *resource_id).then_some(*segment_hash)
            })
            .collect();
        for segment_hash in segment_hashes {
            active.inbound_resources.remove(&segment_hash);
            active.link.untrack_resource(&segment_hash);
        }
        active.inbound_split_resources.remove(resource_id);
        active
            .segment_routing
            .retain(|_, route| route.original_hash != *resource_id);
        // An unfinished spool removes its partial file here.
        active.inbound_spools.remove(resource_id);
    }

    /// Hand a completed spool to the application. Without a receiver the file
    /// is removed: nobody else could.
    fn emit_resource_file(
        resource_files: &Option<ResourceFiles>,
        completion: ResourceFileCompletion,
    ) {
        let undelivered = match resource_files {
            Some(files) => files
                .tx
                .try_send(completion)
                .err()
                .map(|error| match error {
                    mpsc::error::TrySendError::Full(completion)
                    | mpsc::error::TrySendError::Closed(completion) => completion,
                }),
            None => Some(completion),
        };
        if let Some(completion) = undelivered {
            tracing::warn!(
                link_id = hex::encode(completion.link_id),
                resource = hex::encode(&completion.resource_hash[..8]),
                "received Resource file has no receiver; removing it"
            );
            let _ = std::fs::remove_file(&completion.path);
        }
    }

    fn claim_inbound_terminal(
        active_inbound_lifecycles: &mut HashMap<([u8; 16], [u8; 32]), InboundResourceLifecycle>,
        pending_inbound_request_resources: &mut HashSet<([u8; 16], [u8; 32])>,
        link_id: [u8; 16],
        resource_id: [u8; 32],
    ) -> Option<InboundResourceLifecycle> {
        pending_inbound_request_resources.remove(&(link_id, resource_id));
        active_inbound_lifecycles.remove(&(link_id, resource_id))
    }

    /// Python `Link.resource_concluded` for an incoming resource: keep its
    /// window and EIFR for the next one and refresh `expected_rate`
    /// (Link.py).
    fn inbound_resource_concluded(
        last_inbound_resource: &mut HashMap<[u8; 16], (usize, Option<f64>)>,
        link: &mut Link,
        link_id: [u8; 16],
        transfer: &InboundTransfer,
    ) {
        last_inbound_resource.insert(link_id, (transfer.resource.window.window, transfer.eifr));
        link.resource_concluded(
            transfer.resource.total_size,
            transfer.started_at.elapsed().as_secs_f64(),
            true,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn conclude_inbound_failure(
        active: &mut ActiveLink,
        active_inbound_lifecycles: &mut HashMap<([u8; 16], [u8; 32]), InboundResourceLifecycle>,
        pending_inbound_request_resources: &mut HashSet<([u8; 16], [u8; 32])>,
        resource_events: &ResourceEvents,
        accounting_event_tx: &Option<mpsc::UnboundedSender<LinkManagerAccountingEvent>>,
        link_id: [u8; 16],
        resource_id: [u8; 32],
        conclusion: LinkResourceConclusion,
    ) -> bool {
        Self::drop_inbound_logical(active, &resource_id);
        if Self::claim_inbound_terminal(
            active_inbound_lifecycles,
            pending_inbound_request_resources,
            link_id,
            resource_id,
        )
        .is_none()
        {
            return false;
        }
        Self::emit_resource_event(
            resource_events,
            accounting_event_tx,
            LinkResourceEvent::Concluded {
                link_id,
                resource_id,
                direction: LinkResourceDirection::Inbound,
                conclusion,
            },
        );
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn reject_inbound_advertisement(
        transport_tx: &mpsc::Sender<TransportMessage>,
        pending_link_control: &mut VecDeque<TransportMessage>,
        pending_endpoint_sends: &mut Vec<crate::link_endpoint::PendingLinkEndpointSend>,
        active: &mut ActiveLink,
        active_inbound_lifecycles: &mut HashMap<([u8; 16], [u8; 32]), InboundResourceLifecycle>,
        pending_inbound_request_resources: &mut HashSet<([u8; 16], [u8; 32])>,
        resource_events: &ResourceEvents,
        accounting_event_tx: &Option<mpsc::UnboundedSender<LinkManagerAccountingEvent>>,
        link_id: [u8; 16],
        resource_id: [u8; 32],
        segment_hash: [u8; 32],
        reason: String,
    ) {
        let owned = active_inbound_lifecycles.contains_key(&(link_id, resource_id));
        let cancel_sent = owned
            && Self::send_resource_action(
                transport_tx,
                pending_link_control,
                pending_endpoint_sends,
                active,
                &link_id,
                TransferAction::SendCancel(rns_protocol::resource::CancelType::Rcl, segment_hash),
            );
        let concluded = Self::conclude_inbound_failure(
            active,
            active_inbound_lifecycles,
            pending_inbound_request_resources,
            resource_events,
            accounting_event_tx,
            link_id,
            resource_id,
            LinkResourceConclusion::Failed(reason.clone()),
        );
        tracing::warn!(
            link_id = hex::encode(link_id),
            resource = hex::encode(&resource_id[..8]),
            cancel_sent,
            concluded,
            %reason,
            "inbound Resource advertisement rejected"
        );
    }

    fn inbound_split_wait_timeout(active: &ActiveLink) -> std::time::Duration {
        let rtt = active
            .link
            .rtt
            .unwrap_or(std::time::Duration::from_millis(500))
            .as_secs_f64();
        let advertisement_attempt = rtt * rns_link::constants::TRAFFIC_TIMEOUT_FACTOR
            + rns_protocol::resource::PROCESSING_GRACE;
        let retry_horizon = advertisement_attempt
            * (rns_protocol::resource::MAX_ADV_RETRIES + 1) as f64
            + rns_protocol::resource::SENDER_GRACE_TIME;
        std::time::Duration::from_secs_f64(retry_horizon.max(30.0))
    }

    fn active_inbound_logical_ids(
        active_inbound_lifecycles: &HashMap<([u8; 16], [u8; 32]), InboundResourceLifecycle>,
        link_id: [u8; 16],
    ) -> Vec<[u8; 32]> {
        active_inbound_lifecycles
            .keys()
            .filter_map(|(candidate_link_id, resource_id)| {
                (*candidate_link_id == link_id).then_some(*resource_id)
            })
            .collect()
    }

    fn send_link_packet_proof(
        transport_tx: &mpsc::Sender<TransportMessage>,
        pending_link_control: &mut VecDeque<TransportMessage>,
        pending_endpoint_sends: &mut Vec<crate::link_endpoint::PendingLinkEndpointSend>,
        link_id: &[u8; 16],
        role: LinkRole,
        proof_data: &[u8],
        context: rns_wire::context::PacketContext,
    ) -> bool {
        let proof_header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Proof,
            },
            hops: 0,
            transport_id: None,
            destination_hash: *link_id,
            context,
        };
        let mut proof_raw = proof_header.pack();
        proof_raw.extend_from_slice(proof_data);
        Self::stage_link_control(
            transport_tx,
            pending_link_control,
            Self::endpoint_send_message(
                pending_endpoint_sends,
                *link_id,
                role,
                Bytes::from(proof_raw),
            ),
        )
    }

    fn prove_received_link_packet(
        active: &ActiveLink,
        packet_hash: &[u8; 32],
        identity_backend: Option<&Identity>,
    ) -> Result<Vec<u8>, PacketProofError> {
        match active.link.prove_packet_with_local_signer(packet_hash) {
            Ok(proof) => Ok(proof),
            Err(PacketProofError::SignerUnavailable)
                if active.link.role() == LinkRole::Responder =>
            {
                let identity = identity_backend.ok_or(PacketProofError::SignerUnavailable)?;
                active
                    .link
                    .prove_responder_packet_with(packet_hash, |hash| identity.sign(hash))
            }
            Err(error) => Err(error),
        }
    }

    fn resend_channel_data(
        transport_tx: &mpsc::Sender<TransportMessage>,
        pending_endpoint_sends: &mut Vec<crate::link_endpoint::PendingLinkEndpointSend>,
        link_id: &[u8; 16],
        role: LinkRole,
        sequence: u16,
        data: &[u8],
    ) -> [u8; 32] {
        let channel_header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: *link_id,
            context: rns_wire::context::PacketContext::Channel,
        };
        let mut raw = channel_header.pack();
        raw.extend_from_slice(data);
        let packet_hash = rns_wire::hash::packet_hash(&raw, channel_header.flags.header_type);
        let _ = transport_tx.try_send(Self::endpoint_send_message(
            pending_endpoint_sends,
            *link_id,
            role,
            Bytes::from(raw),
        ));
        tracing::debug!(
            link_id = hex::encode(link_id),
            sequence,
            packet_hash = hex::encode(&packet_hash[..8]),
            "channel packet retransmitted"
        );
        packet_hash
    }

    fn ensure_link_channel<'a>(
        active: &'a mut ActiveLink,
        link_id: [u8; 16],
        message_types: &[u16],
    ) -> Option<&'a mut LinkChannel> {
        if active.channel.is_none() {
            let rtt = active.link.rtt_secs();
            let mdu = active.link.mdu;
            let keys = active.link.session_keys()?;
            let mut channel = LinkChannel::new_encrypted_with_mdu(link_id, rtt, mdu, keys);
            for msg_type in message_types {
                channel.register_message_type(*msg_type).ok()?;
            }
            active.channel = Some(channel);
            active.link.mark_channel_created();
        }
        active.channel.as_mut()
    }

    fn handle_link_packet_proof(&mut self, link_id: [u8; 16], proof_data: &[u8]) {
        let Some(active) = self.active_links.get_mut(&link_id) else {
            return;
        };

        active.link.record_inbound();
        if proof_data.len() < 96 {
            tracing::warn!(
                link_id = hex::encode(link_id),
                proof_len = proof_data.len(),
                "short link packet proof ignored"
            );
            return;
        }

        let mut packet_hash = [0u8; 32];
        packet_hash.copy_from_slice(&proof_data[..32]);
        if active
            .link
            .validate_peer_packet_proof(&packet_hash, proof_data)
            .is_err()
        {
            tracing::warn!(
                link_id = hex::encode(link_id),
                packet_hash = hex::encode(&packet_hash[..8]),
                "invalid link packet proof ignored"
            );
            return;
        }

        let rtt = active.link.rtt_secs();
        let mut matched_channel_sequence = false;
        if let Some(channel) = active.channel.as_mut()
            && let Some(sequence) = channel.delivered_by_packet_hash(&packet_hash, rtt)
        {
            matched_channel_sequence = true;
            active.link.keepalive.record_proof();
            tracing::debug!(
                link_id = hex::encode(link_id),
                sequence,
                packet_hash = hex::encode(&packet_hash[..8]),
                "channel packet delivery proof accepted"
            );
        }
        if !matched_channel_sequence {
            self.packet_receipts
                .remove(&packet_hash, std::time::Instant::now());
            let proof = LinkPacketProof {
                link_id,
                packet_hash,
            };
            if let Some(tx) = &self.accounting_event_tx
                && tx
                    .send(LinkManagerAccountingEvent::LinkPacketProof(proof.clone()))
                    .is_err()
            {
                tracing::debug!("Link accounting event receiver is closed");
            }
            Self::stage_legacy_terminal_notification(
                &self.link_packet_proof_tx,
                &self.outbound_resource_proof_tx,
                &self.link_closed_tx,
                &mut self.pending_legacy_terminal_events,
                LegacyTerminalNotification::PacketProof(proof),
            );
        }
    }

    fn handle_parsed_request(
        &mut self,
        link_id: [u8; 16],
        request_id: [u8; 16],
        path_hash: [u8; 16],
        requested_at: f64,
        value: rmpv::Value,
    ) {
        let data = rns_link::link::value_bytes_view(&value).unwrap_or_default();
        let request_ready = self.active_links.get(&link_id).is_some_and(|active| {
            active.link.state == LinkState::Active
                || (!active.link.is_initiator && active.link.state == LinkState::Handshake)
        });
        if !request_ready {
            tracing::debug!(
                link_id = hex::encode(link_id),
                request_id = hex::encode(request_id),
                "link request ignored outside an established responder session"
            );
            return;
        }

        let remote_identity = self
            .active_links
            .get(&link_id)
            .and_then(|active| active.link.remote_identity())
            .and_then(|public_key| Identity::from_public_key(public_key).ok());

        let mut response_auto_compress = AutoCompress::Off;
        let outcome = if let Some(registered) = self.destination_request_handlers.get(&path_hash) {
            let allowed = match registered.allow {
                AllowPolicy::AllowNone => false,
                AllowPolicy::AllowAll => true,
                AllowPolicy::AllowList => remote_identity.as_ref().is_some_and(|identity| {
                    registered
                        .allowed_list
                        .iter()
                        .any(|allowed| allowed == &identity.hash)
                }),
            };

            if allowed {
                response_auto_compress = registered.auto_compress;
                let request = DestinationRequest {
                    path: registered.path.clone(),
                    data,
                    value,
                    request_id,
                    link_id,
                    remote_identity,
                    requested_at,
                };
                match &registered.handler {
                    RegisteredHandler::Immediate(handler) => {
                        run_request_handler(link_id, request_id, || handler(request))
                    }
                    RegisteredHandler::Deferred { admission, handler } => {
                        let Some(generation) =
                            self.active_endpoint_generations.get(&link_id).copied()
                        else {
                            return;
                        };
                        let Some(authority) = self.endpoint_dispatch_tokens.get(&link_id).cloned()
                        else {
                            return;
                        };
                        if let Some(active) = self.active_links.get_mut(&link_id) {
                            active.endpoint_authority = Some(authority);
                        }
                        let owner = self
                            .active_links
                            .get(&link_id)
                            .and_then(|a| a.interface_owner);
                        match crate::deferred_request::reserve(
                            request.data.capacity(),
                            admission,
                            self.deferred_request_notify.clone(),
                        ) {
                            Ok((responder, response)) => {
                                self.pending_deferred_requests.push(PendingDeferredRequest {
                                    link_id,
                                    request_id,
                                    path_hash,
                                    generation,
                                    owner,
                                    auto_compress: response_auto_compress,
                                    response,
                                });
                                // A panicking handler drops its responder, which closes the request.
                                let _ = run_request_handler(link_id, request_id, || {
                                    handler(request, responder);
                                    RequestOutcome::Drop
                                });
                                return;
                            }
                            Err(refusal) => {
                                tracing::debug!(
                                    link_id = hex::encode(link_id),
                                    request_id = hex::encode(request_id),
                                    path = %registered.path,
                                    ?refusal,
                                    "deferred request refused by admission"
                                );
                                // A refusal reply is small and owns no budget.
                                match admission.refusal_reply(refusal) {
                                    Some(reply) => RequestOutcome::ReplyBytes(reply.to_vec()),
                                    None => return,
                                }
                            }
                        }
                    }
                }
            } else {
                tracing::debug!(
                    link_id = hex::encode(link_id),
                    request_id = hex::encode(request_id),
                    path = %registered.path,
                    "link request denied by destination handler policy"
                );
                RequestOutcome::Drop
            }
        } else if let Some(ref handler) = self.request_handler_ex {
            run_request_handler(link_id, request_id, || {
                handler(link_id, path_hash, data.clone())
            })
        } else if let Some(ref handler) = self.request_handler {
            run_request_handler(link_id, request_id, || {
                match handler(link_id, path_hash, data) {
                    Some(response) => RequestOutcome::ReplyValue(response),
                    None => RequestOutcome::Drop,
                }
            })
        } else {
            RequestOutcome::Drop
        };

        self.complete_request_response(
            link_id,
            request_id,
            path_hash,
            response_auto_compress,
            outcome,
            None,
        );
    }

    fn complete_request_response(
        &mut self,
        link_id: [u8; 16],
        request_id: [u8; 16],
        path_hash: [u8; 16],
        response_auto_compress: AutoCompress,
        outcome: RequestOutcome,
        lease: Option<Arc<crate::deferred_request::RequestLease>>,
    ) -> bool {
        let mut sent = false;
        let (response, fetch_spec) = match outcome {
            RequestOutcome::ReplyBytes(bytes) => (
                Some(
                    Link::pack_response_value(&request_id, &rmpv::Value::Binary(bytes))
                        .map_err(|_| ReplyError::Pack),
                ),
                None,
            ),
            // Link.handle_request sends nothing for a handler that returns None.
            RequestOutcome::ReplyValue(value) if value == [NIL] => (None, None),
            RequestOutcome::ReplyValue(value) => (Some(pack_reply(&request_id, &value)), None),
            RequestOutcome::ReplyFile { source, metadata } => {
                return self.start_file_response(
                    link_id,
                    request_id,
                    source,
                    metadata,
                    response_auto_compress,
                    lease,
                );
            }
            RequestOutcome::ReplyWithResource {
                ack,
                source,
                metadata,
                auto_compress,
            } => (
                Some(pack_reply(&request_id, &ack)),
                Some((source, metadata, auto_compress)),
            ),
            RequestOutcome::Drop => (None, None),
        };

        if let Some(packed) = response {
            match packed {
                Ok(packed_response) => {
                    let mdu = self
                        .active_links
                        .get(&link_id)
                        .map(|active| active.link.mdu)
                        .unwrap_or_default();
                    if packed_response.len() <= mdu {
                        if let Some(active) = self.active_links.get_mut(&link_id)
                            && let Ok(encrypted) = active.link.encrypt(&packed_response)
                        {
                            let response_header = rns_wire::header::PacketHeader {
                                flags: rns_wire::flags::PacketFlags {
                                    header_type: rns_wire::flags::HeaderType::Header1,
                                    context_flag: false,
                                    transport_type: rns_wire::flags::TransportType::Broadcast,
                                    destination_type: rns_wire::flags::DestinationType::Link,
                                    packet_type: rns_wire::flags::PacketType::Data,
                                },
                                hops: 0,
                                transport_id: None,
                                destination_hash: link_id,
                                context: rns_wire::context::PacketContext::Response,
                            };
                            let mut raw = response_header.pack();
                            raw.extend_from_slice(&encrypted);
                            active.link.record_tx(encrypted.len());
                            sent = Self::stage_link_control(
                                &self.transport_tx,
                                &mut self.pending_link_control,
                                Self::active_endpoint_send_message(
                                    &mut self.pending_endpoint_sends,
                                    active,
                                    link_id,
                                    Bytes::from(raw),
                                ),
                            );
                            tracing::debug!(
                                link_id = hex::encode(link_id),
                                request_id = hex::encode(request_id),
                                response_len = packed_response.len(),
                                "link request handled — response sent"
                            );
                        }
                    } else if let Some(resource_id) = {
                        let auto_compress =
                            response_auto_compress.applies_to(packed_response.len());
                        self.start_response_resource(
                            &link_id,
                            packed_response,
                            None,
                            request_id,
                            auto_compress,
                        )
                    } {
                        sent = true;
                        if let Some(lease) = &lease {
                            self.deferred_resource_leases.push(DeferredResourceLease {
                                link_id,
                                resource_id,
                                _lease: lease.clone(),
                            });
                        }
                        tracing::debug!(
                            link_id = hex::encode(link_id),
                            request_id = hex::encode(request_id),
                            "link request handled — response sent as Resource"
                        );
                    } else {
                        tracing::warn!(
                            link_id = hex::encode(link_id),
                            request_id = hex::encode(request_id),
                            "link request Resource response could not be started"
                        );
                    }
                }
                Err(error) => {
                    tracing::warn!(
                        link_id = hex::encode(link_id),
                        request_id = hex::encode(request_id),
                        error = %error,
                        "link request response not sent"
                    );
                }
            }
        } else {
            tracing::debug!(
                link_id = hex::encode(link_id),
                request_id = hex::encode(request_id),
                path = hex::encode(path_hash),
                "link request received — no handler response"
            );
        }

        if let Some((source, metadata, auto_compress)) = fetch_spec {
            let options = ResourceOptions {
                auto_compress,
                metadata,
                ..ResourceOptions::default()
            };
            sent &= self.start_streamed_resource(link_id, request_id, lease, move || {
                PreparedResourceSource::prepare(source, options)
            });
        }
        sent
    }

    /// Link.handle_request file response: the file is the only response,
    /// sent as one Resource carrying the request id and metadata. Hashing
    /// and reading the source run on the blocking pool, one segment ahead.
    fn start_file_response(
        &mut self,
        link_id: [u8; 16],
        request_id: [u8; 16],
        source: Box<dyn ResourceSource>,
        metadata: Option<Vec<u8>>,
        auto_compress: AutoCompress,
        lease: Option<Arc<crate::deferred_request::RequestLease>>,
    ) -> bool {
        self.start_streamed_resource(link_id, request_id, lease, move || {
            PreparedResourceSource::prepare_response(source, request_id, metadata, auto_compress)
        })
    }

    /// Prepare a source and its first segment on the blocking pool, then start
    /// it; later segments are prepared one ahead of the transfer.
    fn start_streamed_resource(
        &mut self,
        link_id: [u8; 16],
        request_id: [u8; 16],
        lease: Option<Arc<crate::deferred_request::RequestLease>>,
        prepare: impl FnOnce() -> Result<PreparedResourceSource, ResourceSourceError> + Send + 'static,
    ) -> bool {
        let Some(active) = self.active_links.get(&link_id) else {
            return false;
        };
        if !request_resource_state_ready(&active.link) {
            return false;
        }
        let Some(keys) = active.link.session_keys() else {
            return false;
        };
        let rtt = active
            .link
            .rtt
            .unwrap_or(std::time::Duration::from_millis(500));
        let link_sdu = active.link.resource_sdu();
        let output = spawn_segment_job(&self.deferred_request_notify, move || {
            SegmentJobOutput::First(prepare().map_err(|error| error.to_string()).and_then(
                |mut prepared| {
                    let first = prepare_next_segment(&mut prepared, &keys, rtt, link_sdu)?;
                    Ok((Box::new(prepared), first))
                },
            ))
        });
        self.segment_jobs.push(SegmentJob {
            link_id,
            kind: SegmentJobKind::First { request_id, lease },
            output,
        });
        true
    }

    fn spawn_next_segment(
        notify: &Arc<tokio::sync::Notify>,
        link: &Link,
        mut source: Box<PreparedResourceSource>,
    ) -> Option<oneshot::Receiver<SegmentJobOutput>> {
        let keys = link.session_keys()?;
        let rtt = link.rtt.unwrap_or(std::time::Duration::from_millis(500));
        let link_sdu = link.resource_sdu();
        Some(spawn_segment_job(notify, move || {
            let result = prepare_next_segment(&mut source, &keys, rtt, link_sdu);
            SegmentJobOutput::Next(source, result)
        }))
    }

    fn poll_segment_jobs(&mut self) -> bool {
        let mut progressed = false;
        for job in std::mem::take(&mut self.segment_jobs) {
            let SegmentJob {
                link_id,
                kind,
                mut output,
            } = job;
            let result = match output.try_recv() {
                Ok(result) => result,
                Err(oneshot::error::TryRecvError::Empty) => {
                    self.segment_jobs.push(SegmentJob {
                        link_id,
                        kind,
                        output,
                    });
                    continue;
                }
                Err(oneshot::error::TryRecvError::Closed) => {
                    progressed = true;
                    continue;
                }
            };
            progressed = true;
            match (kind, result) {
                (
                    SegmentJobKind::First { request_id, lease },
                    SegmentJobOutput::First(prepared),
                ) => self.start_prepared_file_response(link_id, request_id, lease, prepared),
                (SegmentJobKind::Next { resource_id }, SegmentJobOutput::Next(source, segment)) => {
                    self.next_segment_prepared(link_id, resource_id, source, segment)
                }
                _ => {}
            }
        }
        progressed
    }

    fn start_prepared_file_response(
        &mut self,
        link_id: [u8; 16],
        request_id: [u8; 16],
        lease: Option<Arc<crate::deferred_request::RequestLease>>,
        prepared: Result<(Box<PreparedResourceSource>, PreparedResourceSegment), String>,
    ) {
        let warn = |error: &str| {
            tracing::warn!(
                link_id = hex::encode(link_id),
                request_id = hex::encode(request_id),
                error,
                "link request Resource could not be started"
            );
        };
        let (source, first) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => return warn(&error),
        };
        let Some(active) = self.active_links.get_mut(&link_id) else {
            return;
        };
        if !request_resource_state_ready(&active.link) {
            return warn("link is not active");
        }
        let resource_key = first.logical_hash;
        let total_segments = first.total_segments;
        let data_size = first.data_size;
        let rest = (!source.is_exhausted()).then(|| {
            OutboundSplitQueue::Source(Box::new(StreamedSegments {
                source: Some(source),
                ..StreamedSegments::default()
            }))
        });
        if self
            .admit_outbound_resource(&link_id, resource_key, first.transfer, rest)
            .is_none()
        {
            return warn("could not retain the Resource advertisement");
        }
        Self::emit_resource_event(
            &self.resource_events,
            &self.accounting_event_tx,
            LinkResourceEvent::Started {
                link_id,
                resource_id: resource_key,
                direction: LinkResourceDirection::Outbound,
                data_size,
                total_segments,
            },
        );
        if let Some(lease) = lease {
            self.deferred_resource_leases.push(DeferredResourceLease {
                link_id,
                resource_id: resource_key,
                _lease: lease,
            });
        }
    }

    /// A streamed segment is ready: keep it until the current one is proved,
    /// or start it now if that proof already arrived.
    fn next_segment_prepared(
        &mut self,
        link_id: [u8; 16],
        resource_id: [u8; 32],
        source: Box<PreparedResourceSource>,
        segment: Result<PreparedResourceSegment, String>,
    ) {
        let Some(active) = self.active_links.get_mut(&link_id) else {
            return;
        };
        let Some(OutboundSplitQueue::Source(streamed)) =
            active.outbound_split_queues.get_mut(&resource_id)
        else {
            return;
        };
        let proved = streamed.proved;
        let mut failure = None;
        match segment {
            Err(reason) if proved => {
                failure = Some(format!(
                    "next Resource segment could not be prepared: {reason}"
                ));
            }
            Err(reason) => streamed.failed = Some(reason),
            Ok(segment) if !proved => {
                streamed.ready = Some(Box::new(segment.transfer));
                streamed.source = Some(source);
            }
            Ok(segment) => {
                streamed.proved = false;
                let more = !source.is_exhausted();
                if !more {
                    active.outbound_split_queues.remove(&resource_id);
                }
                if Self::start_outbound_transfer(
                    &self.transport_tx,
                    &mut self.pending_link_control,
                    &mut self.pending_endpoint_sends,
                    active,
                    &link_id,
                    segment.transfer,
                )
                .is_none()
                {
                    failure =
                        Some("could not retain next Resource segment advertisement".to_string());
                } else if more {
                    match Self::spawn_next_segment(
                        &self.deferred_request_notify,
                        &active.link,
                        source,
                    ) {
                        Some(output) => self.segment_jobs.push(SegmentJob {
                            link_id,
                            kind: SegmentJobKind::Next { resource_id },
                            output,
                        }),
                        None => {
                            if let Some(OutboundSplitQueue::Source(streamed)) =
                                active.outbound_split_queues.get_mut(&resource_id)
                            {
                                streamed.failed = Some("link keys are unavailable".into());
                            }
                        }
                    }
                }
            }
        }
        if let Some(reason) = failure {
            active.outbound_split_queues.remove(&resource_id);
            Self::emit_resource_event(
                &self.resource_events,
                &self.accounting_event_tx,
                LinkResourceEvent::Concluded {
                    link_id,
                    resource_id,
                    direction: LinkResourceDirection::Outbound,
                    conclusion: LinkResourceConclusion::Failed(reason),
                },
            );
        }
    }

    fn poll_deferred_requests(&mut self) -> bool {
        let segments_progressed = self.poll_segment_jobs();
        self.deferred_resource_leases.retain(|pending| {
            self.queued_outbound_resources
                .get(&pending.link_id)
                .is_some_and(|queue| {
                    queue
                        .iter()
                        .any(|queued| queued.resource_id == pending.resource_id)
                })
                || self
                    .active_links
                    .get(&pending.link_id)
                    .is_some_and(|active| {
                        active
                            .outbound_split_queues
                            .contains_key(&pending.resource_id)
                            || active.outbound_resources.values().any(|transfer| {
                                Self::outbound_resource_identity(transfer).0 == pending.resource_id
                            })
                    })
        });
        let mut progressed = false;
        let mut waiting = Vec::new();
        for mut pending in std::mem::take(&mut self.pending_deferred_requests) {
            let current = self.active_endpoint_generations.get(&pending.link_id)
                == Some(&pending.generation)
                && self
                    .active_links
                    .get(&pending.link_id)
                    .is_some_and(|active| active.interface_owner == pending.owner);
            if !current {
                pending.response.close(DeferredResponseOutcome::Closed);
                progressed = true;
                continue;
            }
            if std::time::Instant::now() >= pending.response.deadline() {
                pending.response.close(DeferredResponseOutcome::Expired);
                progressed = true;
                continue;
            }
            match pending.response.try_recv() {
                Ok(resolution) => {
                    let dropped = match &resolution.outcome {
                        RequestOutcome::Drop => true,
                        RequestOutcome::ReplyValue(value) => value == &[NIL],
                        _ => false,
                    };
                    let sent = self.complete_request_response(
                        pending.link_id,
                        pending.request_id,
                        pending.path_hash,
                        pending.auto_compress,
                        resolution.outcome,
                        Some(pending.response.lease()),
                    );
                    let _ = resolution.reply.send(if dropped {
                        DeferredResponseOutcome::Dropped
                    } else if sent {
                        DeferredResponseOutcome::Sent
                    } else {
                        DeferredResponseOutcome::Unavailable
                    });
                    progressed = true;
                }
                Err(oneshot::error::TryRecvError::Empty) => waiting.push(pending),
                Err(oneshot::error::TryRecvError::Closed) => {
                    progressed = true;
                }
            }
        }
        self.pending_deferred_requests = waiting;
        progressed || segments_progressed
    }

    /// Install a synchronous fallback `(link_id, path_hash, data)` handler.
    /// Per-path handlers and `set_request_handler_ex` take precedence. This
    /// fallback must check authorization itself; `None` sends no response.
    /// `Some` must hold exactly one encoded MessagePack value, sent as
    /// [`RequestOutcome::ReplyValue`].
    pub fn set_request_handler<F>(&mut self, handler: F)
    where
        F: Fn([u8; 16], [u8; 16], Vec<u8>) -> Option<Vec<u8>> + Send + 'static,
    {
        self.request_handler = Some(Box::new(handler));
    }

    /// Synchronous fallback handler `(link_id, path_hash, data)` that can
    /// schedule a follow-up Resource. A registered per-path handler takes
    /// precedence; otherwise this overrides [`Self::set_request_handler`].
    /// The fallback must perform its own authorization and return promptly.
    pub fn set_request_handler_ex<F>(&mut self, handler: F)
    where
        F: Fn([u8; 16], [u8; 16], Vec<u8>) -> RequestOutcome + Send + 'static,
    {
        self.request_handler_ex = Some(Box::new(handler));
    }

    /// Register or replace a synchronous handler keyed by the truncated hash
    /// of `path`. Returns false for an empty path. A matching per-path handler
    /// takes precedence over both fallback handlers, even when it denies access.
    ///
    /// `AllowAll` permits unidentified peers; `AllowList` requires a verified
    /// identity in `allowed_list` (missing means empty); `AllowNone` denies all.
    /// `auto_compress` applies to response Resources. The callback runs on the
    /// manager task and must return promptly.
    pub fn register_request_handler<F>(
        &mut self,
        path: &str,
        allow: AllowPolicy,
        allowed_list: Option<Vec<[u8; 16]>>,
        auto_compress: impl Into<AutoCompress>,
        handler: F,
    ) -> bool
    where
        F: Fn(DestinationRequest) -> RequestOutcome + Send + 'static,
    {
        self.register_request_handler_boxed(
            path,
            allow,
            allowed_list.unwrap_or_default(),
            auto_compress.into(),
            Box::new(handler),
        )
    }

    fn register_request_handler_boxed(
        &mut self,
        path: &str,
        allow: AllowPolicy,
        allowed_list: Vec<[u8; 16]>,
        auto_compress: AutoCompress,
        handler: DestinationRequestHandler,
    ) -> bool {
        if path.is_empty() {
            return false;
        }

        if let Some(destination) = self.destination.as_mut() {
            destination.register_request_handler(
                path,
                allow,
                Some(allowed_list.clone()),
                auto_compress.is_enabled(),
            );
        }

        self.destination_request_handlers.insert(
            truncated_hash(path.as_bytes()),
            RegisteredRequestHandler {
                path: path.to_string(),
                allow,
                allowed_list,
                auto_compress,
                handler: RegisteredHandler::Immediate(handler),
            },
        );
        true
    }

    /// Register a handler that can hand its responder to an application worker.
    /// The manager checks the request policy and reserves capacity before calling
    /// it, but does not spawn the worker. Return promptly and retain the responder
    /// in the worker until completion; the token reports its effective byte limit.
    ///
    /// Registration fails without exact endpoint dispatch, for an empty path, or
    /// for a zero or greater-than-64-MiB response limit. At most four process-wide jobs or
    /// Resources share 256 MiB of conservative reservations. This is an admission
    /// budget, not a limit on arbitrary worker allocations or side effects.
    /// A refused request is dropped with no response; see
    /// [`Self::register_deferred_request_handler_with`] to declare accounting
    /// and refusal replies.
    pub fn register_deferred_request_handler<F>(
        &mut self,
        path: &str,
        allow: AllowPolicy,
        allowed_list: Option<Vec<[u8; 16]>>,
        auto_compress: impl Into<AutoCompress>,
        response_byte_limit: usize,
        handler: F,
    ) -> bool
    where
        F: Fn(DestinationRequest, DeferredRequestResponder) + Send + 'static,
    {
        self.register_deferred_request_handler_with(
            path,
            allow,
            allowed_list,
            auto_compress,
            DeferredAdmission::new(response_byte_limit),
            handler,
        )
    }

    /// [`Self::register_deferred_request_handler`] with declared admission
    /// accounting and optional refusal replies. Registration also fails for a
    /// zero copy count or a refusal reply over 256 bytes.
    pub fn register_deferred_request_handler_with<F>(
        &mut self,
        path: &str,
        allow: AllowPolicy,
        allowed_list: Option<Vec<[u8; 16]>>,
        auto_compress: impl Into<AutoCompress>,
        admission: DeferredAdmission,
        handler: F,
    ) -> bool
    where
        F: Fn(DestinationRequest, DeferredRequestResponder) + Send + 'static,
    {
        if self.endpoint_dispatch.is_none() || path.is_empty() || !admission.is_valid() {
            return false;
        }
        let allowed_list = allowed_list.unwrap_or_default();
        let auto_compress = auto_compress.into();
        if let Some(destination) = self.destination.as_mut() {
            destination.register_request_handler(
                path,
                allow,
                Some(allowed_list.clone()),
                auto_compress.is_enabled(),
            );
        }
        self.destination_request_handlers.insert(
            truncated_hash(path.as_bytes()),
            RegisteredRequestHandler {
                path: path.to_string(),
                allow,
                allowed_list,
                auto_compress,
                handler: RegisteredHandler::Deferred {
                    admission,
                    handler: Box::new(handler),
                },
            },
        );
        true
    }

    /// Destination.set_max_request_size: REQUEST packets larger than `limit`
    /// are ignored and larger request Resources are rejected. `None` accepts
    /// any size.
    pub fn set_max_request_size(&mut self, limit: Option<usize>) {
        self.max_request_size = limit;
    }

    /// Bound the advertised total size of inbound Resources this manager
    /// reassembles in memory. A larger advertisement is refused with a cancel
    /// before admission, unless it is an ordinary Resource that
    /// [`Self::set_resource_file_channel`] takes as a file. Defaults to
    /// [`DEFAULT_INBOUND_REASSEMBLY_LIMIT`]; `None` reassembles any size in
    /// memory.
    pub fn set_inbound_reassembly_limit(&mut self, limit: Option<usize>) {
        self.inbound_reassembly_limit = limit;
    }

    /// Receive ordinary inbound Resources that advertise `min_size` bytes or
    /// more as files in `dir`, with no total size limit, as upstream assembles
    /// every Resource under `Reticulum.resourcepath` (Resource.py). Smaller
    /// ones, and request Resources, are still reassembled in memory. Each
    /// verified segment is appended before its proof is sent, so one segment
    /// at a time is held in memory. The file is private to the user and named
    /// by the Resource hash and a random suffix. A file that cannot be
    /// written, or a transfer that fails, is cancelled or times out, leaves
    /// nothing behind. A completion that the bounded channel cannot take is
    /// dropped and its file removed.
    pub fn set_resource_file_channel(
        &mut self,
        dir: impl Into<PathBuf>,
        min_size: usize,
        tx: mpsc::Sender<ResourceFileCompletion>,
    ) {
        self.resource_files = Some(ResourceFiles {
            dir: dir.into(),
            min_size,
            tx,
        });
    }

    /// Remove the request handler registered for `path`.
    pub fn deregister_request_handler(&mut self, path: &str) -> bool {
        if let Some(destination) = self.destination.as_mut() {
            destination.deregister_request_handler(path);
        }
        self.destination_request_handlers
            .remove(&truncated_hash(path.as_bytes()))
            .is_some()
    }

    /// Override ordinary announce requests with a synchronous callback.
    /// Path responses and `AnnounceWith` still use the owned Destination.
    pub fn set_announce_handler<F>(&mut self, handler: F)
    where
        F: FnMut() + Send + 'static,
    {
        self.announce_handler = Some(Box::new(handler));
    }

    /// Install a best-effort channel for packet-sized responses. A full or
    /// closed receiver loses notifications; response Resources use Resource
    /// completion handling instead.
    pub fn set_response_channel(&mut self, tx: mpsc::Sender<LinkResponse>) {
        self.response_tx = Some(tx);
    }

    /// Install the legacy bounded best-effort completion channel.
    pub fn set_resource_completed_channel(&mut self, tx: mpsc::Sender<(Vec<u8>, [u8; 16])>) {
        self.resource_completed_tx = Some(tx);
    }

    /// Install the rich bounded best-effort completion channel.
    pub fn set_resource_completion_channel(&mut self, tx: mpsc::Sender<ResourceCompletion>) {
        self.resource_completion_tx = Some(tx);
    }

    /// Set the ordinary inbound Resource policy for current and future Links.
    /// Request and response Resources bypass this policy. The default is
    /// [`ResourceStrategy::AcceptAll`]; it does not require peer identification.
    /// Use `AcceptApp` with a decision hook for application admission.
    pub fn set_resource_strategy(&mut self, strategy: ResourceStrategy) {
        self.resource_strategy = strategy;
        for active in self.active_links.values_mut() {
            active.link.set_resource_strategy(strategy);
        }
    }

    /// Install the synchronous decision hook `(link_id, advertisement)` for
    /// each ordinary Resource segment under [`ResourceStrategy::AcceptApp`].
    /// Set that strategy separately. True accepts; a missing hook or caught
    /// panic rejects. Request and response Resources bypass this hook.
    pub fn set_resource_accept_handler<F>(&mut self, handler: F)
    where
        F: Fn([u8; 16], &ResourceAdvertisement) -> bool + Send + 'static,
    {
        self.resource_accept_handler = Some(Box::new(handler));
    }

    pub fn clear_resource_accept_handler(&mut self) {
        self.resource_accept_handler = None;
    }

    /// Install a best-effort active-Link notification channel. A full or
    /// closed receiver loses the event.
    pub fn set_link_established_channel(&mut self, tx: mpsc::Sender<[u8; 16]>) {
        self.link_established_tx = Some(tx);
    }

    /// Install a best-effort `(link_id, identity_hash)` notification channel
    /// for the first verified LinkIdentify. Full or closed channels lose the
    /// event. This notification neither requires prior identification for
    /// Resources nor waits for the application's receiver to act.
    pub fn set_link_identified_channel(&mut self, tx: mpsc::Sender<([u8; 16], [u8; 16])>) {
        self.link_identified_tx = Some(tx);
    }

    /// Install a synchronous `(link_id, identity_hash)` check after successful
    /// LinkIdentify; false closes that Link. This does not require identification
    /// before ordinary packets or Resources. Configure their admission policies
    /// separately; an identity notification can precede closure of a rejected peer.
    pub fn set_link_identity_gate<F>(&mut self, gate: F)
    where
        F: Fn([u8; 16], [u8; 16]) -> bool + Send + 'static,
    {
        self.link_identity_gate = Some(Box::new(gate));
    }

    /// Legacy stream for ProveNone/ProveAll callers. Application-controlled
    /// receipts require `set_inbound_link_packet_channel` instead.
    pub fn set_link_packet_channel(
        &mut self,
        tx: mpsc::UnboundedSender<(Vec<u8>, [u8; 16])>,
    ) -> Result<(), LinkPacketConfigurationError> {
        if self.ordinary_packet_proof_strategy() == ProofStrategy::ProveApp {
            return Err(LinkPacketConfigurationError::LegacyChannel);
        }
        self.link_packet_tx = Some(tx);
        Ok(())
    }

    /// Install the bounded typed ordinary-packet receiver. In `ProveApp` mode,
    /// each packet carries an application-controlled receipt; call `accept` only after
    /// the application's acceptance boundary. Installation fails if a legacy
    /// packet channel is already present.
    /// Install exact dispatch and this channel before selecting `ProveApp`.
    pub fn set_inbound_link_packet_channel(
        &mut self,
        tx: mpsc::Sender<InboundLinkPacket>,
    ) -> Result<(), LinkPacketConfigurationError> {
        if self.link_packet_tx.is_some() {
            return Err(LinkPacketConfigurationError::LegacyChannel);
        }
        self.inbound_link_packet_tx = Some(tx);
        Ok(())
    }

    /// Select the proof policy for ordinary Link packets, separately from
    /// Resource or Channel policy. `ProveApp` requires exact endpoint dispatch,
    /// a typed receiver and no legacy packet channel. Without an explicit
    /// override, the owned Destination's policy applies, or `ProveNone`.
    pub fn set_ordinary_packet_proof_strategy(
        &mut self,
        strategy: ProofStrategy,
    ) -> Result<(), LinkPacketConfigurationError> {
        if strategy == ProofStrategy::ProveApp {
            if self.endpoint_dispatch.is_none() {
                return Err(LinkPacketConfigurationError::ExactDispatchRequired);
            }
            if self.link_packet_tx.is_some() {
                return Err(LinkPacketConfigurationError::LegacyChannel);
            }
            if self.inbound_link_packet_tx.is_none() {
                return Err(LinkPacketConfigurationError::TypedChannelRequired);
            }
        }
        self.ordinary_packet_strategy = Some(strategy);
        Ok(())
    }

    pub fn ordinary_packet_proof_strategy(&self) -> ProofStrategy {
        self.ordinary_packet_strategy.unwrap_or_else(|| {
            self.destination
                .as_ref()
                .map(|d| d.proof_strategy)
                .unwrap_or(ProofStrategy::ProveNone)
        })
    }

    /// Aggregate count of newly dropped packets at application receipt limits.
    pub fn ordinary_packet_overload_count(&self) -> u64 {
        self.inbound_packet_overloads
    }

    /// Receive verified ordinary packet proofs, excluding proofs consumed by
    /// the Channel. Full-channel events share the retained legacy terminal
    /// queue with Resource proofs and Link closure; closed receivers discard
    /// notifications. Proofs do not attest to remote application processing.
    pub fn set_link_packet_proof_channel(&mut self, tx: mpsc::Sender<LinkPacketProof>) {
        self.link_packet_proof_tx = Some(tx);
    }

    /// Receive a proof notification after all segments of an outbound Resource
    /// are proved. Full channels use the retained legacy terminal queue;
    /// shutdown need not drain it. Proof does not establish remote persistence.
    pub fn set_outbound_resource_proof_channel(&mut self, tx: mpsc::Sender<LinkResourceProof>) {
        self.outbound_resource_proof_tx = Some(tx);
    }

    /// Install an unbounded receiver for validated non-Link delivery proofs.
    /// Drain it to avoid memory growth. Queue admission does not establish
    /// application consumption; legacy transport broadcast can lose events
    /// before they reach this manager.
    pub fn set_destination_delivery_proof_channel(
        &mut self,
        tx: mpsc::UnboundedSender<DestinationDeliveryProof>,
    ) {
        self.destination_delivery_proof_tx = Some(tx);
    }

    /// Install the bounded best-effort Resource lifecycle channel.
    pub fn set_resource_event_channel(&mut self, tx: mpsc::Sender<LinkResourceEvent>) {
        self.resource_events.tx = Some(tx);
    }

    /// Install the ordered unbounded accounting stream described by
    /// [`LinkManagerAccountingEvent`]. Drain it for the manager's lifetime to
    /// avoid memory growth. Compatibility notifications remain independent.
    /// Resource wait observations emit at most one changed window per active
    /// Resource per tick; progress is not sent here.
    pub fn set_accounting_event_channel(
        &mut self,
        tx: mpsc::UnboundedSender<LinkManagerAccountingEvent>,
    ) {
        self.accounting_event_tx = Some(tx);
        self.outbound_resource_waits.clear();
    }

    /// Receive decoded Channel messages through a bounded queue. A Channel
    /// packet whose messages the queue cannot take is left unproved, so the
    /// peer retransmits it once the receiver drains.
    pub fn set_channel_message_channel(&mut self, tx: mpsc::Sender<LinkChannelMessage>) {
        self.channel_message_tx = Some(tx);
    }

    /// Register a user Channel message type for current and future Links.
    ///
    /// Responder applications should call this before [`Self::run`] or
    /// [`Self::run_with_commands`]. Once at least one type is registered, the
    /// first valid inbound Channel packet may create the per-Link channel.
    pub fn register_channel_message_type(&mut self, msg_type: u16) -> Result<(), ChannelError> {
        if msg_type >= SYSTEM_MESSAGE_TYPE_MIN {
            return Err(ChannelError::InvalidMessageType(msg_type));
        }

        if !self.channel_message_types.contains(&msg_type) {
            self.channel_message_types.push(msg_type);
        }
        for active in self.active_links.values_mut() {
            if let Some(channel) = active.channel.as_mut() {
                channel.register_message_type(msg_type)?;
            }
        }
        Ok(())
    }

    /// Install the bounded Link-close channel. While the manager is running,
    /// full-channel notifications are retained and retried in order alongside
    /// legacy proof notifications; a stalled receiver can delay that queue.
    /// Closed receivers discard their notifications. Shutdown does not promise
    /// to drain this application queue.
    pub fn set_link_closed_channel(&mut self, tx: mpsc::Sender<[u8; 16]>) {
        self.link_closed_tx = Some(tx);
    }

    /// Install a best-effort raw non-Link packet channel. Parsed packets are
    /// copied here after destination dispatch, even if decryption or application
    /// handling failed. They are not necessarily encrypted or valid app data;
    /// a full or closed channel loses the copy.
    pub fn set_inbound_raw_channel(&mut self, tx: mpsc::Sender<Vec<u8>>) {
        self.inbound_raw_tx = Some(tx);
    }

    pub fn active_link_count(&self) -> usize {
        self.active_links.len()
    }

    pub fn get_link(&self, link_id: &[u8; 16]) -> Option<&Link> {
        self.active_links.get(link_id).map(|a| &a.link)
    }

    pub fn get_link_mut(&mut self, link_id: &[u8; 16]) -> Option<&mut Link> {
        self.active_links.get_mut(link_id).map(|a| &mut a.link)
    }

    /// Return the immutable interface selected when this established Link was
    /// accepted. Established-Link callers must never infer or re-route this
    /// attachment from current path state.
    pub fn link_interface(&self, link_id: &[u8; 16]) -> Option<InterfaceId> {
        self.active_links
            .get(link_id)
            .map(|active| active._interface_id)
    }

    /// Stage an initiator identity proof through this Link's typed endpoint.
    /// The returned receipt records local queue admission, not transmission or
    /// remote authorization. Responder Links reject this operation because
    /// LINKIDENTIFY reveals the initiator to the responder.
    pub fn send_link_identify(
        &mut self,
        link_id: &[u8; 16],
    ) -> Result<LinkPacketSendReceipt, LinkSendError> {
        let identity = self
            .identity
            .as_ref()
            .ok_or(LinkSendError::IdentityUnavailable)?
            .clone();
        let active = self
            .active_links
            .get(link_id)
            .ok_or(LinkSendError::LinkNotFound)?;
        if !matches!(active.link.state, LinkState::Active | LinkState::Stale) {
            return Err(LinkSendError::LinkNotActive);
        }
        let public_key = identity.get_public_key();
        let encrypted = active
            .link
            .identify_with_fallible(&public_key, |message| identity.sign(message))
            .map_err(|_| LinkSendError::IdentificationUnavailable)?;
        let transport_tx = self.transport_tx.clone();
        let permit = transport_tx
            .try_reserve()
            .map_err(|_| LinkSendError::TransportUnavailable)?;
        let raw = Self::build_link_data_packet(
            *link_id,
            rns_wire::context::PacketContext::LinkIdentify,
            &encrypted,
        );
        let packet_hash = rns_wire::hash::packet_hash(&raw, rns_wire::flags::HeaderType::Header1);
        let active = self
            .active_links
            .get_mut(link_id)
            .ok_or(LinkSendError::LinkNotFound)?;
        active.link.record_tx(encrypted.len());
        permit.send(Self::active_endpoint_send_message(
            &mut self.pending_endpoint_sends,
            active,
            *link_id,
            Bytes::from(raw),
        ));
        Ok(LinkPacketSendReceipt {
            link_id: *link_id,
            packet_hash,
        })
    }

    /// Remove the requested Link locally and start endpoint cleanup, optionally
    /// staging LINKCLOSE. True means local ownership was removed; it does not
    /// wait for teardown delivery or completion of asynchronous cleanup.
    pub fn close_link(
        &mut self,
        link_id: [u8; 16],
        reason: CloseReason,
        send_teardown: bool,
    ) -> bool {
        self.close_active_link(link_id, reason, send_teardown)
    }

    pub fn get_channel(&mut self, link_id: &[u8; 16]) -> Option<&mut LinkChannel> {
        let active = self.active_links.get_mut(link_id)?;
        Self::ensure_link_channel(active, *link_id, &self.channel_message_types)
    }

    /// Open the Link's Channel and accept Buffer stream frames on it, as
    /// Python `RawChannelReader` does; returns the Channel MDU.
    pub fn open_stream_channel(&mut self, link_id: &[u8; 16]) -> Result<usize, ChannelSendError> {
        let active = self
            .active_links
            .get_mut(link_id)
            .ok_or(ChannelSendError::LinkNotFound)?;
        let channel = Self::ensure_link_channel(active, *link_id, &self.channel_message_types)
            .ok_or(ChannelSendError::NoSessionKeys)?;
        channel.register_system_type(SMT_STREAM_DATA);
        Ok(channel.mdu())
    }

    /// Append a handler to the Link Channel's callback chain. Messages a
    /// handler consumes are not forwarded to the Channel message queue.
    pub fn add_channel_message_handler(
        &mut self,
        link_id: &[u8; 16],
        handler: MessageCallback,
    ) -> Result<HandlerId, ChannelSendError> {
        let active = self
            .active_links
            .get_mut(link_id)
            .ok_or(ChannelSendError::LinkNotFound)?;
        let channel = Self::ensure_link_channel(active, *link_id, &self.channel_message_types)
            .ok_or(ChannelSendError::NoSessionKeys)?;
        Ok(channel.add_message_handler(handler))
    }

    pub fn remove_channel_message_handler(&mut self, link_id: &[u8; 16], id: HandlerId) -> bool {
        self.active_links
            .get_mut(link_id)
            .and_then(|active| active.channel.as_mut())
            .is_some_and(|channel| channel.remove_message_handler(id))
    }

    /// Prepare and enqueue a Channel message. Success records local transport
    /// command admission, not driver dispatch or peer delivery. Continue driving
    /// the manager so the Channel can process proofs and retransmissions.
    pub fn send_channel_message(
        &mut self,
        link_id: &[u8; 16],
        msg: &dyn MessageBase,
    ) -> Result<ChannelSendReceipt, ChannelSendError> {
        let active = self
            .active_links
            .get(link_id)
            .ok_or(ChannelSendError::LinkNotFound)?;
        // Channel.py LinkChannelOutlet.send transmits only on an ACTIVE link.
        if active.link.state != LinkState::Active {
            return Err(ChannelSendError::LinkNotActive);
        }

        let transport_tx = self.transport_tx.clone();
        let permit = transport_tx.try_reserve().map_err(|error| match error {
            mpsc::error::TrySendError::Full(()) => ChannelSendError::TransportUnavailable,
            mpsc::error::TrySendError::Closed(()) => ChannelSendError::TransportClosed,
        })?;

        let active = self
            .active_links
            .get_mut(link_id)
            .ok_or(ChannelSendError::LinkNotFound)?;
        let prepared = Self::ensure_link_channel(active, *link_id, &self.channel_message_types)
            .ok_or(ChannelSendError::NoSessionKeys)?
            .prepare_send_tracked(msg)?;

        let channel_header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: *link_id,
            context: rns_wire::context::PacketContext::Channel,
        };
        let mut raw = channel_header.pack();
        raw.extend_from_slice(&prepared.data);

        let packet_hash = rns_wire::hash::packet_hash(&raw, channel_header.flags.header_type);
        if let Some(channel) = active.channel.as_mut() {
            channel.track_outbound_packet_hash(packet_hash, prepared.sequence);
        }
        active.link.record_tx(prepared.data.len());

        permit.send(Self::active_endpoint_send_message(
            &mut self.pending_endpoint_sends,
            active,
            *link_id,
            Bytes::from(raw),
        ));

        Ok(ChannelSendReceipt {
            link_id: *link_id,
            sequence: prepared.sequence,
            packet_hash,
        })
    }

    /// Encrypt and enqueue an ordinary packet. The returned receipt records
    /// local command admission, not peer delivery. Keep payloads within the Link
    /// MDU (or use `send_link_payload`); endpoint rejection can occur later.
    /// Ordinary packets are not automatically retransmitted.
    pub fn send_link_packet(
        &mut self,
        link_id: &[u8; 16],
        payload: &[u8],
    ) -> Result<LinkPacketSendReceipt, LinkSendError> {
        let active = self
            .active_links
            .get(link_id)
            .ok_or(LinkSendError::LinkNotFound)?;
        // Python refuses outbound only on CLOSED links (Packet.py); Stale
        // links stay sendable so peers can probe and recover them.
        if !matches!(active.link.state, LinkState::Active | LinkState::Stale) {
            return Err(LinkSendError::LinkNotActive);
        }

        let encrypted = active
            .link
            .encrypt(payload)
            .map_err(|_| LinkSendError::NoSessionKeys)?;
        let transport_tx = self.transport_tx.clone();
        let permit = if self.endpoint_dispatch_tokens.contains_key(link_id) {
            None
        } else {
            Some(
                transport_tx
                    .try_reserve()
                    .map_err(|_| LinkSendError::TransportUnavailable)?,
            )
        };

        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: *link_id,
            context: rns_wire::context::PacketContext::None,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&encrypted);
        let packet_hash = rns_wire::hash::packet_hash(&raw, header.flags.header_type);

        let active = self
            .active_links
            .get_mut(link_id)
            .ok_or(LinkSendError::LinkNotFound)?;
        let receipt = LinkPacketSendReceipt {
            link_id: *link_id,
            packet_hash,
        };
        let started_at = std::time::Instant::now();
        let mut cancellation = None;
        let timeout = if let Some(token) = self.endpoint_dispatch_tokens.get(link_id) {
            let timeout = LINK_ENDPOINT_ADMISSION_TIMEOUT_MAX;
            let (result_rx, cancel) = token
                .try_send_cancellable(
                    OutboundRequest {
                        raw: Bytes::from(raw),
                        destination_hash: *link_id,
                    },
                    started_at + timeout,
                )
                .map_err(|_| LinkSendError::TransportUnavailable)?;
            cancellation = Some(cancel.clone());
            self.pending_packet_dispatches.push(PendingPacketDispatch {
                receipt: receipt.clone(),
                receipted: true,
                admission: None,
                generation: self.active_endpoint_generations.get(link_id).copied(),
                started_at,
                cancellation: cancel,
                result_rx,
            });
            timeout
        } else {
            let (message, mut pending) = crate::link_endpoint::send_message(
                *link_id,
                Self::endpoint_role(active.link.role()),
                Bytes::from(raw),
            );
            pending.packet_proof_hash = Some(packet_hash);
            self.pending_endpoint_sends.push(pending);
            permit.unwrap().send(message);
            std::time::Duration::from_secs(10)
        };
        active.link.record_tx(encrypted.len());
        if let Some(tx) = &self.accounting_event_tx {
            let _ = tx.send(LinkManagerAccountingEvent::OutboundPacketWait {
                receipt: receipt.clone(),
                started_at,
                // Bound local command admission separately from the ordinary
                // packet proof clock, which starts on endpoint acceptance.
                timeout,
                awaiting_admission: true,
                cancellation,
            });
        }
        Ok(receipt)
    }

    /// Send Link data without a delivery receipt (Python's
    /// `create_receipt=False`): no proof is awaited or accounted. The returned
    /// receiver answers with the endpoint's admission once transport has
    /// handled the packet; a full Link FIFO answers `Dropped` and keeps the
    /// Link.
    pub fn send_link_packet_without_receipt(
        &mut self,
        link_id: &[u8; 16],
        payload: &[u8],
    ) -> Result<
        oneshot::Receiver<Result<crate::link_session::PacketAdmission, LinkSendError>>,
        LinkSendError,
    > {
        let (reply, admission) = oneshot::channel();
        self.stage_link_packet_without_receipt(link_id, payload, Some(reply))
            .map_err(|(error, _)| error)?;
        Ok(admission)
    }

    fn stage_link_packet_without_receipt(
        &mut self,
        link_id: &[u8; 16],
        payload: &[u8],
        reply: Option<AdmissionReply>,
    ) -> Result<(), (LinkSendError, Option<AdmissionReply>)> {
        let Some(active) = self.active_links.get(link_id) else {
            return Err((LinkSendError::LinkNotFound, reply));
        };
        if !matches!(active.link.state, LinkState::Active | LinkState::Stale) {
            return Err((LinkSendError::LinkNotActive, reply));
        }
        let role = Self::endpoint_role(active.link.role());
        let Ok(encrypted) = active.link.encrypt(payload) else {
            return Err((LinkSendError::NoSessionKeys, reply));
        };
        let raw = Self::build_link_data_packet(
            *link_id,
            rns_wire::context::PacketContext::None,
            &encrypted,
        );
        if let Some(token) = self.endpoint_dispatch_tokens.get(link_id) {
            let packet_hash =
                rns_wire::hash::packet_hash(&raw, rns_wire::flags::HeaderType::Header1);
            let started_at = std::time::Instant::now();
            let Ok((result_rx, cancellation)) = token.try_send_cancellable(
                OutboundRequest {
                    raw: Bytes::from(raw),
                    destination_hash: *link_id,
                },
                started_at + LINK_ENDPOINT_ADMISSION_TIMEOUT_MAX,
            ) else {
                return Err((LinkSendError::TransportUnavailable, reply));
            };
            self.pending_packet_dispatches.push(PendingPacketDispatch {
                receipt: LinkPacketSendReceipt {
                    link_id: *link_id,
                    packet_hash,
                },
                receipted: false,
                admission: reply,
                generation: self.active_endpoint_generations.get(link_id).copied(),
                started_at,
                cancellation,
                result_rx,
            });
        } else {
            let Ok(permit) = self.transport_tx.try_reserve() else {
                return Err((LinkSendError::TransportUnavailable, reply));
            };
            let (message, mut pending) =
                crate::link_endpoint::send_message(*link_id, role, Bytes::from(raw));
            pending.admission = reply;
            self.pending_endpoint_sends.push(pending);
            permit.send(message);
        }
        if let Some(active) = self.active_links.get_mut(link_id) {
            active.link.record_tx(encrypted.len());
        }
        Ok(())
    }

    fn cancel_unadmitted_packet(&mut self, receipt: &LinkPacketSendReceipt) {
        for pending in &self.pending_packet_dispatches {
            if pending.receipt.link_id == receipt.link_id
                && pending.receipt.packet_hash == receipt.packet_hash
            {
                pending.cancellation.cancel();
            }
        }
    }

    fn publish_link_payload_receipt(
        &mut self,
        tx: oneshot::Sender<Result<LinkPayloadSendReceipt, LinkSendError>>,
        result: Result<LinkPayloadSendReceipt, LinkSendError>,
    ) {
        if let Err(Ok(receipt)) = tx.send(result) {
            match receipt {
                LinkPayloadSendReceipt::Packet(receipt) => self.cancel_unadmitted_packet(&receipt),
                LinkPayloadSendReceipt::Resource(receipt) => {
                    self.cancel_link_resource(
                        &receipt.link_id,
                        &receipt.resource_hash,
                        LinkResourceDirection::Outbound,
                    );
                }
            }
        }
    }

    /// Send realtime Link data on the bound interface, without entering the
    /// per-Link control retry queue or falling back to destination routing.
    /// Inspect the returned [`LinkEndpointSendResult`]: `Ok` can contain a drop,
    /// invalid-packet or terminated-endpoint result. `Sent` is local driver
    /// admission, not peer delivery. There is no whole-call timeout here.
    pub async fn send_link_packet_best_effort(
        &mut self,
        link_id: &[u8; 16],
        payload: &[u8],
    ) -> Result<(LinkPacketSendReceipt, LinkEndpointSendResult), LinkSendError> {
        let active = self
            .active_links
            .get(link_id)
            .ok_or(LinkSendError::LinkNotFound)?;
        if !matches!(active.link.state, LinkState::Active | LinkState::Stale) {
            return Err(LinkSendError::LinkNotActive);
        }
        let role = Self::endpoint_role(active.link.role());
        let encrypted = active
            .link
            .encrypt(payload)
            .map_err(|_| LinkSendError::NoSessionKeys)?;
        let raw = Self::build_link_data_packet(
            *link_id,
            rns_wire::context::PacketContext::None,
            &encrypted,
        );
        let packet_hash = rns_wire::hash::packet_hash(&raw, rns_wire::flags::HeaderType::Header1);
        let result = crate::link_endpoint::send_best_effort(
            &self.transport_tx,
            *link_id,
            role,
            Bytes::from(raw),
        )
        .await
        .map_err(|_| LinkSendError::TransportUnavailable)?;

        match result {
            LinkEndpointSendResult::Sent => {
                if let Some(active) = self.active_links.get_mut(link_id) {
                    active.link.record_tx(encrypted.len());
                }
            }
            LinkEndpointSendResult::NotBound
            | LinkEndpointSendResult::RoleMismatch
            | LinkEndpointSendResult::Terminated(_) => {
                self.close_active_link(*link_id, CloseReason::DestinationClosed, false);
            }
            LinkEndpointSendResult::DroppedBackpressure
            | LinkEndpointSendResult::InvalidPacket
            | LinkEndpointSendResult::Queued { .. } => {}
        }

        Ok((
            LinkPacketSendReceipt {
                link_id: *link_id,
                packet_hash,
            },
            result,
        ))
    }

    /// Prepare and start a Resource, returning its logical hash after local
    /// advertisement staging. Observe lifecycle/proof notifications for the
    /// terminal result; successful return alone does not establish delivery.
    pub fn send_link_resource(
        &mut self,
        link_id: &[u8; 16],
        payload: Vec<u8>,
        auto_compress: bool,
    ) -> Result<LinkResourceSendReceipt, LinkSendError> {
        let active = self
            .active_links
            .get(link_id)
            .ok_or(LinkSendError::LinkNotFound)?;
        if !matches!(active.link.state, LinkState::Active | LinkState::Stale) {
            return Err(LinkSendError::LinkNotActive);
        }
        if active.link.session_keys().is_none() {
            return Err(LinkSendError::NoSessionKeys);
        }

        let resource_hash = self
            .start_resource_transfer(link_id, payload, auto_compress)
            .ok_or(LinkSendError::ResourceStartFailed)?;

        Ok(LinkResourceSendReceipt {
            link_id: *link_id,
            resource_hash,
        })
    }

    fn send_tracked_link_resource(
        &mut self,
        link_id: &[u8; 16],
        payload: Vec<u8>,
        options: ResourceOptions,
        progress: watch::Sender<f64>,
        conclusion: oneshot::Sender<Result<LinkSessionResourceReceipt, LinkSessionResourceError>>,
    ) -> Result<LinkResourceSendReceipt, LinkSendError> {
        let active = self
            .active_links
            .get(link_id)
            .ok_or(LinkSendError::LinkNotFound)?;
        if !matches!(active.link.state, LinkState::Active | LinkState::Stale) {
            return Err(LinkSendError::LinkNotActive);
        }
        if active.link.session_keys().is_none() {
            return Err(LinkSendError::NoSessionKeys);
        }
        let data_size = payload.len();
        let (resource_hash, total_segments) = self
            .start_resource_transfer_inner(
                link_id,
                ResourceTransferStart {
                    data: payload,
                    metadata: options.metadata,
                    auto_compress: options.auto_compress,
                    app_flag: options.app_flag,
                    request_id: None,
                    is_response: false,
                    allow_handshake: false,
                },
            )
            .ok_or(LinkSendError::ResourceStartFailed)?;
        self.resource_events.track(
            *link_id,
            resource_hash,
            TrackedOutboundResource {
                data_size,
                total_segments,
                transfer_size: 0,
                last_segment_hash: resource_hash,
                progress,
                conclusion,
            },
        );
        Ok(LinkResourceSendReceipt {
            link_id: *link_id,
            resource_hash,
        })
    }

    /// Send a packet when the payload fits the Link MDU, otherwise a Resource.
    /// Both receipt variants identify locally admitted work; delivery is observed
    /// separately through proof and Resource lifecycle notifications.
    pub fn send_link_payload(
        &mut self,
        link_id: &[u8; 16],
        payload: Vec<u8>,
        auto_compress: bool,
    ) -> Result<LinkPayloadSendReceipt, LinkSendError> {
        let active = self
            .active_links
            .get(link_id)
            .ok_or(LinkSendError::LinkNotFound)?;
        if !matches!(active.link.state, LinkState::Active | LinkState::Stale) {
            return Err(LinkSendError::LinkNotActive);
        }

        if payload.len() <= active.link.mdu {
            self.send_link_packet(link_id, &payload)
                .map(LinkPayloadSendReceipt::Packet)
        } else {
            self.send_link_resource(link_id, payload, auto_compress)
                .map(LinkPayloadSendReceipt::Resource)
        }
    }

    /// Cancel using a logical Resource id or an active segment hash. True
    /// means a local transfer was removed; it does not acknowledge peer
    /// cancellation. Sending the cancel control packet can fail independently.
    pub fn cancel_link_resource(
        &mut self,
        link_id: &[u8; 16],
        resource_id: &[u8; 32],
        direction: LinkResourceDirection,
    ) -> bool {
        let Some(active) = self.active_links.get_mut(link_id) else {
            return false;
        };

        let cancelled_id = match direction {
            LinkResourceDirection::Outbound => {
                let segment_hash =
                    active
                        .outbound_resources
                        .iter()
                        .find_map(|(segment_hash, transfer)| {
                            let (logical_id, _, _) = Self::outbound_resource_identity(transfer);
                            (logical_id == *resource_id || *segment_hash == *resource_id)
                                .then_some(*segment_hash)
                        });
                let Some(segment_hash) = segment_hash else {
                    let Some(queue) = self.queued_outbound_resources.get_mut(link_id) else {
                        return false;
                    };
                    let Some(position) = queue
                        .iter()
                        .position(|queued| queued.resource_id == *resource_id)
                    else {
                        return false;
                    };
                    queue.remove(position);
                    Self::emit_resource_event(
                        &self.resource_events,
                        &self.accounting_event_tx,
                        LinkResourceEvent::Concluded {
                            link_id: *link_id,
                            resource_id: *resource_id,
                            direction,
                            conclusion: LinkResourceConclusion::Cancelled,
                        },
                    );
                    return true;
                };
                let logical_id = active
                    .outbound_resources
                    .get(&segment_hash)
                    .map(Self::outbound_resource_identity)
                    .map(|identity| identity.0)
                    .unwrap_or(segment_hash);
                let _ = Self::send_resource_action(
                    &self.transport_tx,
                    &mut self.pending_link_control,
                    &mut self.pending_endpoint_sends,
                    active,
                    link_id,
                    TransferAction::SendCancel(
                        rns_protocol::resource::CancelType::Icl,
                        segment_hash,
                    ),
                );
                if let Some(mut transfer) = active.outbound_resources.remove(&segment_hash) {
                    transfer.handle_cancel();
                }
                active.outbound_split_queues.remove(&logical_id);
                active.link.untrack_resource(&segment_hash);
                logical_id
            }
            LinkResourceDirection::Inbound => {
                let segment_hash = active.inbound_resources.keys().find_map(|segment_hash| {
                    let (logical_id, _, _) = Self::inbound_resource_identity(active, segment_hash);
                    (logical_id == *resource_id || *segment_hash == *resource_id)
                        .then_some(*segment_hash)
                });
                let logical_id = segment_hash
                    .map(|segment_hash| Self::inbound_resource_identity(active, &segment_hash).0)
                    .or_else(|| {
                        self.active_inbound_lifecycles
                            .contains_key(&(*link_id, *resource_id))
                            .then_some(*resource_id)
                    });
                let Some(logical_id) = logical_id else {
                    return false;
                };
                if let Some(segment_hash) = segment_hash {
                    let _ = Self::send_resource_action(
                        &self.transport_tx,
                        &mut self.pending_link_control,
                        &mut self.pending_endpoint_sends,
                        active,
                        link_id,
                        TransferAction::SendCancel(
                            rns_protocol::resource::CancelType::Rcl,
                            segment_hash,
                        ),
                    );
                }
                Self::conclude_inbound_failure(
                    active,
                    &mut self.active_inbound_lifecycles,
                    &mut self.pending_inbound_request_resources,
                    &self.resource_events,
                    &self.accounting_event_tx,
                    *link_id,
                    logical_id,
                    LinkResourceConclusion::Cancelled,
                );
                logical_id
            }
        };

        if direction == LinkResourceDirection::Outbound {
            Self::emit_resource_event(
                &self.resource_events,
                &self.accounting_event_tx,
                LinkResourceEvent::Concluded {
                    link_id: *link_id,
                    resource_id: cancelled_id,
                    direction,
                    conclusion: LinkResourceConclusion::Cancelled,
                },
            );
        }
        true
    }

    pub fn process_destination_packet(&self, raw: &[u8], identity: &Identity) -> Option<Vec<u8>> {
        let dest = self.destination.as_ref()?;
        let (header, data_offset) = rns_wire::header::PacketHeader::unpack(raw).ok()?;
        if header.destination_hash != dest.hash
            || header.flags.destination_type as u8 != dest.dest_type as u8
        {
            return None;
        }
        let data = &raw[data_offset..];
        let packet_type = header.flags.packet_type as u8;

        let receive = |keys: Option<&[[u8; 32]]>| {
            dest.receive_packet_with_ratchets(packet_type, data, raw, identity, keys)
                .ok()
                .flatten()
        };
        {
            let ratchets = self
                .destination_ratchets
                .read()
                .unwrap_or_else(|e| e.into_inner());
            match ratchets.as_ref() {
                Some(ring) if !ring.is_empty() => {
                    if let Some(plaintext) = receive(Some(ring.private_keys())) {
                        return Some(plaintext);
                    }
                }
                ring => return receive(ring.map(PersistentRatchetRing::private_keys)),
            }
        }

        // Destination.py: another writer may have rotated the ring file.
        let mut ratchets = self
            .destination_ratchets
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let ring = ratchets.as_mut()?;
        tracing::error!(
            destination = hex::encode(dest.hash),
            "decryption with ratchets failed, reloading ratchets from storage and retrying"
        );
        let reloaded = ring.reload(identity).or_else(|error| {
            tracing::error!(%error, "first ratchet reload attempt failed, retrying in 500ms");
            std::thread::sleep(std::time::Duration::from_millis(500));
            ring.reload(identity)
        });
        if let Err(error) = reloaded {
            // Destination.py: an unreadable ring file disables ratchets.
            tracing::error!(
                path = %ring.path().display(),
                %error,
                "the ratchet file could not be loaded; remove it to have it recreated, then announce"
            );
            *ratchets = None;
            return None;
        }
        let plaintext = receive(Some(ring.private_keys()));
        if plaintext.is_some() {
            tracing::info!("decryption succeeded after ratchet reload");
        }
        plaintext
    }

    fn dispatch_destination_packet(&self, raw: &[u8], interface_id: u64) -> bool {
        let Some(identity) = self.identity.as_ref() else {
            return false;
        };
        let Some(_plaintext) = self.process_destination_packet(raw, identity) else {
            return false;
        };
        let Some(destination) = self.destination.as_ref() else {
            return false;
        };
        let Ok((header, _)) = rns_wire::header::PacketHeader::unpack(raw) else {
            return false;
        };

        if header.flags.packet_type != rns_wire::flags::PacketType::Data
            || !destination.should_prove(raw)
        {
            return true;
        }

        let (packet_hash, proof_destination) =
            rns_wire::hash::packet_hash_pair(raw, header.flags.header_type);
        let proof = match destination.prove(&packet_hash, identity, self.use_implicit_proof) {
            Ok(proof) => proof,
            Err(e) => {
                tracing::warn!(
                    destination = %hex::encode(destination.hash),
                    error = %e,
                    "failed to prove destination packet"
                );
                return true;
            }
        };

        let proof_header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Single,
                packet_type: rns_wire::flags::PacketType::Proof,
            },
            hops: 0,
            transport_id: None,
            destination_hash: proof_destination,
            context: rns_wire::context::PacketContext::None,
        };
        let mut proof_raw = proof_header.pack();
        proof_raw.extend_from_slice(&proof);
        let request = OutboundRequest {
            raw: Bytes::from(proof_raw),
            destination_hash: proof_destination,
        };
        if let Err(e) = self
            .transport_tx
            .try_send(TransportMessage::OutboundAttached {
                request,
                interface_id,
            })
        {
            tracing::warn!(
                destination = %hex::encode(destination.hash),
                err = %e,
                "failed to queue destination packet proof"
            );
        }
        true
    }

    /// Prepare all Resource segments in memory and stage the first
    /// advertisement. Receiver requests drive part transmission. Returns the
    /// logical Resource hash after local start, not a delivery proof. Preparation
    /// is synchronous; use bounded payloads to avoid stalling the manager.
    pub fn start_resource_transfer(
        &mut self,
        link_id: &[u8; 16],
        data: Vec<u8>,
        auto_compress: bool,
    ) -> Option<[u8; 32]> {
        self.start_resource_transfer_with_metadata(link_id, data, None, auto_compress)
    }

    /// As [`Self::start_resource_transfer`], with opaque metadata bytes.
    /// For rncp fetch, supply its expected MessagePack metadata map; this
    /// method does not validate the application encoding.
    pub fn start_resource_transfer_with_metadata(
        &mut self,
        link_id: &[u8; 16],
        data: Vec<u8>,
        metadata: Option<Vec<u8>>,
        auto_compress: bool,
    ) -> Option<[u8; 32]> {
        self.start_resource_transfer_inner(
            link_id,
            ResourceTransferStart {
                data,
                metadata,
                auto_compress,
                app_flag: false,
                request_id: None,
                is_response: false,
                allow_handshake: false,
            },
        )
        .map(|(resource_id, _)| resource_id)
    }

    fn start_response_resource(
        &mut self,
        link_id: &[u8; 16],
        data: Vec<u8>,
        metadata: Option<Vec<u8>>,
        request_id: [u8; 16],
        auto_compress: bool,
    ) -> Option<[u8; 32]> {
        self.start_resource_transfer_inner(
            link_id,
            ResourceTransferStart {
                data,
                metadata,
                auto_compress,
                app_flag: false,
                request_id: Some(request_id.to_vec()),
                is_response: true,
                allow_handshake: false,
            },
        )
        .map(|(resource_id, _)| resource_id)
    }

    /// Returns the logical Resource hash and its segment count.
    fn start_resource_transfer_inner(
        &mut self,
        link_id: &[u8; 16],
        request: ResourceTransferStart,
    ) -> Option<([u8; 32], usize)> {
        let ResourceTransferStart {
            data,
            metadata,
            auto_compress,
            app_flag,
            request_id,
            is_response,
            allow_handshake,
        } = request;
        let data_size = data.len();
        let active = self.active_links.get_mut(link_id)?;
        let state_allows_transfer =
            matches!(active.link.state, LinkState::Active | LinkState::Stale)
                || (allow_handshake && active.link.state == LinkState::Handshake);
        if !state_allows_transfer {
            return None;
        }

        let rtt = active
            .link
            .rtt
            .unwrap_or(std::time::Duration::from_millis(500));
        // Pre-encrypt before chunking so each part is raw ciphertext under MTU
        // (matches Python Resource over a link).
        let session_keys = active.link.session_keys()?;
        let encrypt_fn = |plaintext: &[u8]| -> Vec<u8> {
            rns_link::encryption::link_encrypt(&session_keys, plaintext)
                .unwrap_or_else(|_| plaintext.to_vec())
        };
        if let Err(error) = rns_protocol::resource_control::preflight_outbound(
            data.len(),
            metadata.as_ref().map(Vec::len),
            request_id.as_deref(),
            is_response,
            true,
            active.link.mtu as usize,
        ) {
            tracing::warn!(?error, "Resource control preflight refused transfer");
            return None;
        }
        let metadata_wire_size = metadata.as_ref().map(|m| 3 + m.len()).unwrap_or(0);
        let link_sdu = Some(active.link.resource_sdu());
        let resources = if metadata_wire_size + data.len() <= MAX_EFFICIENT_SIZE {
            let mut resource = rns_protocol::resource::OutboundResource::with_options(
                data,
                auto_compress,
                metadata,
                link_sdu,
                Some(&encrypt_fn),
            )
            .ok()?;
            resource.flags.is_response = is_response;
            resource.request_id = request_id.clone();
            vec![resource]
        } else {
            MultiSegmentOutbound::with_options(
                data,
                auto_compress,
                metadata,
                request_id.clone(),
                is_response,
                Some(&encrypt_fn),
                link_sdu,
            )
            .ok()?
            .segments
        };
        let mut resources = resources;
        for resource in &mut resources {
            resource.flags.app_flag = app_flag;
        }

        let resource_key = resources
            .first()
            .map(|r| r.original_hash.unwrap_or(r.resource_hash))?;
        let total_segments = resources.len();

        let mut transfers: VecDeque<OutboundTransfer> = resources
            .into_iter()
            .map(|resource| OutboundTransfer::from_prebuilt(resource, rtt))
            .collect();
        let first = transfers.pop_front()?;
        let rest = (!transfers.is_empty()).then_some(OutboundSplitQueue::Prebuilt(transfers));
        self.admit_outbound_resource(link_id, resource_key, first, rest)?;
        Self::emit_resource_event(
            &self.resource_events,
            &self.accounting_event_tx,
            LinkResourceEvent::Started {
                link_id: *link_id,
                resource_id: resource_key,
                direction: LinkResourceDirection::Outbound,
                data_size,
                total_segments,
            },
        );

        Some((resource_key, total_segments))
    }

    fn outbound_busy(active: &ActiveLink) -> bool {
        !active.outbound_resources.is_empty() || !active.outbound_split_queues.is_empty()
    }

    /// Advertise now if the link carries no outgoing Resource, else queue it.
    fn admit_outbound_resource(
        &mut self,
        link_id: &[u8; 16],
        resource_id: [u8; 32],
        first: OutboundTransfer,
        rest: Option<OutboundSplitQueue>,
    ) -> Option<()> {
        let active = self.active_links.get_mut(link_id)?;
        let queued = self
            .queued_outbound_resources
            .get(link_id)
            .is_some_and(|queue| !queue.is_empty());
        if Self::outbound_busy(active) || queued {
            let queue = self.queued_outbound_resources.entry(*link_id).or_default();
            if queue.len() >= MAX_QUEUED_OUTBOUND_RESOURCES {
                tracing::warn!(
                    link_id = hex::encode(link_id),
                    "outbound Resource queue is full"
                );
                return None;
            }
            queue.push_back(QueuedOutboundResource {
                resource_id,
                first,
                rest,
            });
            return Some(());
        }
        Self::start_outbound_transfer(
            &self.transport_tx,
            &mut self.pending_link_control,
            &mut self.pending_endpoint_sends,
            active,
            link_id,
            first,
        )?;
        if let Some(rest) = rest {
            Self::install_split_queue(
                &mut self.segment_jobs,
                &self.deferred_request_notify,
                active,
                *link_id,
                resource_id,
                rest,
            );
        }
        Some(())
    }

    /// Hold a split Resource's remaining segments; a streamed source starts
    /// preparing its next segment only once the Resource is advertised.
    fn install_split_queue(
        segment_jobs: &mut Vec<SegmentJob>,
        notify: &Arc<tokio::sync::Notify>,
        active: &mut ActiveLink,
        link_id: [u8; 16],
        resource_id: [u8; 32],
        mut rest: OutboundSplitQueue,
    ) {
        if let OutboundSplitQueue::Source(streamed) = &mut rest
            && streamed.ready.is_none()
            && let Some(source) = streamed.source.take()
        {
            match Self::spawn_next_segment(notify, &active.link, source) {
                Some(output) => segment_jobs.push(SegmentJob {
                    link_id,
                    kind: SegmentJobKind::Next { resource_id },
                    output,
                }),
                None => streamed.failed = Some("link keys are unavailable".into()),
            }
        }
        active.outbound_split_queues.insert(resource_id, rest);
    }

    fn activate_queued_outbound_resources(&mut self) {
        if self.queued_outbound_resources.is_empty() {
            return;
        }
        let link_ids: Vec<[u8; 16]> = self.queued_outbound_resources.keys().copied().collect();
        for link_id in link_ids {
            let Some(active) = self.active_links.get_mut(&link_id) else {
                self.queued_outbound_resources.remove(&link_id);
                continue;
            };
            while !Self::outbound_busy(active) {
                let Some(next) = self
                    .queued_outbound_resources
                    .get_mut(&link_id)
                    .and_then(VecDeque::pop_front)
                else {
                    break;
                };
                if Self::start_outbound_transfer(
                    &self.transport_tx,
                    &mut self.pending_link_control,
                    &mut self.pending_endpoint_sends,
                    active,
                    &link_id,
                    next.first,
                )
                .is_some()
                {
                    if let Some(rest) = next.rest {
                        Self::install_split_queue(
                            &mut self.segment_jobs,
                            &self.deferred_request_notify,
                            active,
                            link_id,
                            next.resource_id,
                            rest,
                        );
                    }
                } else {
                    Self::emit_resource_event(
                        &self.resource_events,
                        &self.accounting_event_tx,
                        LinkResourceEvent::Concluded {
                            link_id,
                            resource_id: next.resource_id,
                            direction: LinkResourceDirection::Outbound,
                            conclusion: LinkResourceConclusion::Failed(
                                "could not advertise queued Resource".into(),
                            ),
                        },
                    );
                }
            }
            if self
                .queued_outbound_resources
                .get(&link_id)
                .is_some_and(VecDeque::is_empty)
            {
                self.queued_outbound_resources.remove(&link_id);
            }
        }
    }

    fn start_outbound_transfer(
        transport_tx: &mpsc::Sender<TransportMessage>,
        pending_link_control: &mut VecDeque<TransportMessage>,
        pending_endpoint_sends: &mut Vec<crate::link_endpoint::PendingLinkEndpointSend>,
        active: &mut ActiveLink,
        link_id: &[u8; 16],
        mut transfer: OutboundTransfer,
    ) -> Option<[u8; 32]> {
        transfer.advertisement_mdu = active.link.mdu;
        let action = transfer.tick();
        let adv_data = match action {
            TransferAction::SendAdvertisement(adv) => adv,
            _ => return None,
        };

        let resource_hash = transfer.resource.resource_hash;
        rns_protocol::resource_control::check_control_frame(
            rns_wire::context::PacketContext::ResourceAdv,
            adv_data.len(),
            true,
            rns_wire::constants::HEADER_MINSIZE,
            active.link.mtu as usize,
        )
        .ok()?;
        let encrypted = active.link.encrypt(&adv_data).ok()?;
        let adv_header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: *link_id,
            context: rns_wire::context::PacketContext::ResourceAdv,
        };
        let mut raw = adv_header.pack();
        raw.extend_from_slice(&encrypted);
        let encrypted_len = encrypted.len();
        if !Self::stage_link_control(
            transport_tx,
            pending_link_control,
            Self::active_endpoint_send_message(
                pending_endpoint_sends,
                active,
                *link_id,
                Bytes::from(raw),
            ),
        ) {
            return None;
        }
        active.link.record_tx(encrypted_len);

        active.outbound_resources.insert(resource_hash, transfer);
        tracing::debug!(
            link_id = hex::encode(link_id),
            resource = hex::encode(&resource_hash[..8]),
            "outbound resource transfer started"
        );
        Some(resource_hash)
    }

    /// Legacy pull completion for an unsplit inbound Resource. Returns data
    /// and proof bytes without transmitting the proof, and supplies no decryptor.
    ///
    /// The actor normally completes Resources with the Link decryptor on their
    /// final part. Use that path for encrypted or split transfers and consume
    /// the completion/accounting channel; this helper cannot replace it.
    #[deprecated(note = "Resources complete automatically; consume the accounting stream instead")]
    pub fn complete_resource(
        &mut self,
        link_id: &[u8; 16],
        resource_hash: &[u8; 32],
    ) -> Option<(Vec<u8>, Vec<u8>)> {
        let active = self.active_links.get_mut(link_id)?;
        if active.segment_routing.contains_key(resource_hash) {
            tracing::warn!(
                link_id = hex::encode(link_id),
                resource = hex::encode(&resource_hash[..8]),
                "legacy pull completion does not support split Resources"
            );
            return None;
        }
        let completion = active
            .inbound_resources
            .get_mut(resource_hash)
            .map(|transfer| transfer.complete(None))?;
        match completion {
            Ok((data, proof)) => {
                let metadata = active
                    .inbound_resources
                    .get(resource_hash)
                    .and_then(|transfer| transfer.resource.metadata.clone());
                Self::drop_inbound_logical(active, resource_hash);
                if let Some(lifecycle) = Self::claim_inbound_terminal(
                    &mut self.active_inbound_lifecycles,
                    &mut self.pending_inbound_request_resources,
                    *link_id,
                    *resource_hash,
                ) {
                    if !lifecycle.is_request {
                        Self::emit_resource_completion(
                            &self.resource_completion_tx,
                            &self.resource_completed_tx,
                            &self.accounting_event_tx,
                            ResourceCompletion {
                                link_id: *link_id,
                                resource_hash: *resource_hash,
                                last_segment_hash: *resource_hash,
                                data: data.clone(),
                                metadata,
                            },
                        );
                    }
                    Self::emit_resource_event(
                        &self.resource_events,
                        &self.accounting_event_tx,
                        LinkResourceEvent::Concluded {
                            link_id: *link_id,
                            resource_id: *resource_hash,
                            direction: LinkResourceDirection::Inbound,
                            conclusion: LinkResourceConclusion::Complete,
                        },
                    );
                }
                Some((data, proof))
            }
            Err(error) => {
                Self::conclude_inbound_failure(
                    active,
                    &mut self.active_inbound_lifecycles,
                    &mut self.pending_inbound_request_resources,
                    &self.resource_events,
                    &self.accounting_event_tx,
                    *link_id,
                    *resource_hash,
                    LinkResourceConclusion::Failed(error.to_string()),
                );
                None
            }
        }
    }
}

fn clone_identity(identity: &Identity) -> Option<Identity> {
    // Clone preserves a hardware backend (shared Arc) — there is no extractable
    // private key to copy; software identities clone their key material.
    if identity.has_private_key() || identity.has_backend() {
        Some(identity.clone())
    } else {
        None
    }
}

fn identity_ed25519_public_key(identity: &Identity) -> [u8; 32] {
    let public_key = identity.get_public_key();
    let mut ed25519_pub = [0u8; 32];
    ed25519_pub.copy_from_slice(&public_key[32..64]);
    ed25519_pub
}

fn unix_now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

/// Try to register a destination and return its bounded 256-event receiver.
/// This helper does not await transport acknowledgment. If command admission
/// fails it logs the error and still returns a receiver, which then closes;
/// use [`crate::reticulum::ReticulumHandle::register_destination`] for awaited
/// command admission and an owned destination lifecycle. That API also does
/// not wait for actor acknowledgment.
pub fn register_destination(
    transport_tx: &mpsc::Sender<TransportMessage>,
    dest_hash: [u8; 16],
    app_name: &str,
) -> mpsc::Receiver<DestinationEvent> {
    let (tx, rx) = mpsc::channel(256);
    if let Err(e) = transport_tx.try_send(TransportMessage::RegisterDestination {
        hash: dest_hash,
        app_name: app_name.to_string(),
        delivery_tx: Some(tx),
    }) {
        tracing::warn!(dest = hex::encode(dest_hash), err = %e,
            "failed to register destination with transport; packets will not be delivered");
    }
    rx
}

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

    use super::*;

    /// A request stamped at the default link cost, as 1.6.2 initiators send and
    /// responders require (`ALWAYS_STAMP_LRS`, `LR_STAMPS_ENFORCED`).
    fn stamped_initiator(dest_hash: [u8; 16], hops: u8) -> (Link, Vec<u8>) {
        let policy = rns_link::stamp::LinkStampPolicy::default();
        let cost = policy.request_cost(None).expect("default policy stamps");
        let keys = rns_link::stamp::generate_stamped_ephemeral_keys(
            &dest_hash,
            cost,
            &policy.control(cost),
        )
        .expect("stamped keys");
        Link::new_initiator_with_keys(dest_hash, hops, keys, rns_wire::constants::MTU as u32)
    }
    use rns_identity::identity::LocalKeyBackend;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    /// Returns once the actor has handled everything already in its mailbox.
    async fn actor_settled(tx: &mpsc::Sender<TransportMessage>) {
        let (response_tx, response_rx) = oneshot::channel();
        tx.send(TransportMessage::Rpc {
            query: TransportQuery::GetLinkCount,
            response_tx,
        })
        .await
        .unwrap();
        response_rx.await.unwrap();
    }

    const TEST_CHANNEL_MSG_TYPE: u16 = 0x1234;

    /// Keep legacy packet-shape assertions focused on their protocol payload
    /// while acknowledging the endpoint ownership commands now surrounding
    /// them. Dedicated endpoint tests below assert the typed commands directly.
    fn next_transport_message(
        rx: &mut mpsc::Receiver<TransportMessage>,
    ) -> Result<TransportMessage, mpsc::error::TryRecvError> {
        loop {
            match rx.try_recv()? {
                TransportMessage::BindLinkEndpoint {
                    lifecycle_tx,
                    result_tx,
                    ..
                } => {
                    let _ = result_tx.send(LinkEndpointBindResult::Bound);
                    // Model the actor retaining endpoint lifecycle ownership.
                    std::mem::forget(lifecycle_tx);
                }
                TransportMessage::SendLinkEndpoint {
                    request, result_tx, ..
                }
                | TransportMessage::SendLinkEndpointAndUnbind {
                    request, result_tx, ..
                }
                | TransportMessage::SendLinkEndpointExact {
                    request, result_tx, ..
                } => {
                    let _ = result_tx.send(LinkEndpointSendResult::Sent);
                    return Ok(TransportMessage::Outbound(request));
                }
                TransportMessage::UnbindLinkEndpoint { result_tx, .. } => {
                    let _ =
                        result_tx.send(rns_transport::messages::LinkEndpointUnbindResult::Unbound);
                }
                message => return Ok(message),
            }
        }
    }

    #[test]
    fn validated_destination_delivery_proof_reaches_application_channel() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (transport_tx, _transport_rx) = mpsc::channel(1);
        let (_event_tx, event_rx) = mpsc::channel(1);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0xA0; 16], None);
        let (proof_tx, mut proof_rx) = mpsc::unbounded_channel();
        manager.set_destination_delivery_proof_channel(proof_tx);

        let rtt = std::time::Duration::from_millis(275);
        manager.handle_event(DestinationEvent::DeliveryProof {
            msg_id: "a1b2c3".to_string(),
            rtt: Some(rtt),
        });

        let proof = proof_rx.try_recv().expect("proof must be forwarded");
        assert_eq!(proof.msg_id, "a1b2c3");
        assert_eq!(proof.rtt, Some(rtt));
    }

    #[test]
    fn channel_message_registration_is_bounded_to_user_types_and_idempotent() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (transport_tx, _transport_rx) = mpsc::channel(1);
        let (_event_tx, event_rx) = mpsc::channel(1);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0xA1; 16], None);

        manager.register_channel_message_type(0xAC05).unwrap();
        manager.register_channel_message_type(0xAC05).unwrap();
        assert_eq!(manager.channel_message_types, vec![0xAC05]);
        assert!(matches!(
            manager.register_channel_message_type(SYSTEM_MESSAGE_TYPE_MIN),
            Err(ChannelError::InvalidMessageType(SYSTEM_MESSAGE_TYPE_MIN))
        ));
    }

    struct TestSigningBackend {
        signing_key: Ed25519PrivateKey,
        available: Arc<AtomicBool>,
    }

    impl LocalKeyBackend for TestSigningBackend {
        fn sign_ed25519(&self, message: &[u8]) -> Option<[u8; 64]> {
            self.available
                .load(Ordering::SeqCst)
                .then(|| self.signing_key.sign(message))
        }

        fn ecdh(&self, _peer_pub: &[u8; 32]) -> Option<[u8; 32]> {
            None
        }
    }

    struct TestChannelNoop;

    impl rns_protocol::channel_message::MessageBase for TestChannelNoop {
        fn msg_type(&self) -> u16 {
            TEST_CHANNEL_MSG_TYPE
        }

        fn pack(&self) -> Vec<u8> {
            Vec::new()
        }

        fn unpack(
            &mut self,
            _raw: &[u8],
        ) -> Result<(), rns_protocol::channel_message::ChannelMessageError> {
            Ok(())
        }
    }

    fn link_request_raw(dest_hash: [u8; 16], request_data: &[u8]) -> Vec<u8> {
        let flags = rns_wire::flags::PacketFlags {
            header_type: rns_wire::flags::HeaderType::Header1,
            context_flag: false,
            transport_type: rns_wire::flags::TransportType::Broadcast,
            destination_type: rns_wire::flags::DestinationType::Single,
            packet_type: rns_wire::flags::PacketType::LinkRequest,
        };
        let header = rns_wire::header::PacketHeader {
            flags,
            hops: 0,
            transport_id: None,
            destination_hash: dest_hash,
            context: rns_wire::context::PacketContext::None,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(request_data);
        raw
    }

    fn controlled_backend_identity(
        available: bool,
    ) -> (Identity, [u8; 32], [u8; 32], Arc<AtomicBool>) {
        let software = Identity::new();
        let public_key = software.get_public_key();
        let identity_ed25519_pub = identity_ed25519_public_key(&software);
        let signing_seed = software.get_signing_key().unwrap().to_bytes();
        let availability = Arc::new(AtomicBool::new(available));
        let backend: Arc<dyn LocalKeyBackend> = Arc::new(TestSigningBackend {
            signing_key: Ed25519PrivateKey::from_bytes(&signing_seed),
            available: availability.clone(),
        });
        let backend_identity = Identity::from_backend(&public_key, backend).unwrap();
        (
            backend_identity,
            identity_ed25519_pub,
            signing_seed,
            availability,
        )
    }

    fn backend_identity(available: bool) -> (Identity, [u8; 32], [u8; 32]) {
        let (identity, identity_ed25519_pub, signing_seed, _availability) =
            controlled_backend_identity(available);
        (identity, identity_ed25519_pub, signing_seed)
    }

    #[test]
    fn test_link_manager_creation() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (tx, _rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let lm = LinkManager::new(tx, event_rx, [0xAA; 16], None);
        assert_eq!(lm.active_link_count(), 0);
        assert_eq!(lm.resource_strategy, ResourceStrategy::AcceptAll);
    }

    #[test]
    fn responder_suppresses_redundant_keepalive_after_recent_outbound() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let destination_hash = [0xA1; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();
        let (mut initiator, request_data) = Link::new_initiator(destination_hash, 1);
        let (mut responder, proof_data) =
            Link::new_responder(&request_data, &identity_key, destination_hash, 1).unwrap();
        let rtt_data = initiator
            .validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
            .unwrap();
        responder.receive_rtt_packet(&rtt_data).unwrap();
        responder.record_tx(1);
        let link_id = responder.link_id;

        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager =
            LinkManager::new(transport_tx, event_rx, destination_hash, Some(identity_key));
        manager.active_links.insert(
            link_id,
            ActiveLink {
                link: responder,
                _interface_id: 7,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::Keepalive,
        };
        let mut request = header.pack();
        request.push(rns_link::constants::KEEPALIVE_REQUEST);

        manager.handle_inbound_packet(&request, 7);
        assert!(
            next_transport_message(&mut transport_rx).is_err(),
            "recent responder traffic must suppress a duplicate keepalive response"
        );

        let active = manager.active_links.get_mut(&link_id).unwrap();
        active.link.keepalive.last_outbound =
            Some(ago_or_skip!(active.link.keepalive.keepalive_interval));
        manager.handle_inbound_packet(&request, 7);
        assert!(matches!(
            next_transport_message(&mut transport_rx).unwrap(),
            TransportMessage::Outbound(OutboundRequest { raw, destination_hash })
                if destination_hash == link_id
                    && raw.last() == Some(&rns_link::constants::KEEPALIVE_RESPONSE)
        ));
    }

    #[tokio::test]
    async fn test_register_destination_channel() {
        let _stamps = crate::destination_stamper::test_settings::shared().await;
        let (actor, tx) = rns_transport::actor::TransportActor::new();
        tokio::spawn(actor.run());

        let dest_hash = [0xAA; 16];
        let _rx = register_destination(&tx, dest_hash, "test.app");

        tokio::time::sleep(std::time::Duration::from_millis(10)).await;

        let _ = tx.send(TransportMessage::Shutdown).await;
    }

    #[test]
    fn test_link_manager_handles_link_closed() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (tx, mut rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut lm = LinkManager::new(tx, event_rx, [0xCC; 16], None);
        let (closed_tx, mut closed_rx) = mpsc::channel(1);
        lm.set_link_closed_channel(closed_tx);

        let identity_key = Ed25519PrivateKey::generate();
        let dest_hash = [0xCC; 16];
        let (link, _proof) = rns_link::link::Link::new_initiator(dest_hash, 1);
        let link_id = link.link_id;

        lm.active_links.insert(
            link_id,
            ActiveLink {
                link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );
        own_test_endpoint(&mut lm, link_id);
        assert_eq!(lm.active_link_count(), 1);

        lm.handle_event(DestinationEvent::LinkClosed { link_id });
        assert_eq!(lm.active_link_count(), 0);
        assert_eq!(closed_rx.try_recv().unwrap(), link_id);
        let TransportMessage::UnbindLinkEndpoint { result_tx, .. } = rx.try_recv().unwrap() else {
            panic!("link manager must release its endpoint before deregistration");
        };
        let _ = result_tx.send(LinkEndpointUnbindResult::Unbound);
        assert!(lm.poll_link_endpoints());
        assert!(matches!(
            next_transport_message(&mut rx).unwrap(),
            TransportMessage::DeregisterDestination { hash } if hash == link_id
        ));

        let _ = identity_key;
    }

    /// Link.py's initiator drops an inbound keepalive request before it counts
    /// as inbound; only a response is evidence of the peer.
    #[test]
    fn initiator_keepalive_request_is_no_sign_of_the_peer() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let dest_hash = [0xD3; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();
        let (mut initiator, request_data) = Link::new_initiator(dest_hash, 1);
        let (_responder, proof_data) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();
        initiator
            .validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
            .unwrap();
        let link_id = initiator.link_id;

        let (transport_tx, mut transport_rx) = mpsc::channel(64);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut lm = LinkManager::new(transport_tx, event_rx, dest_hash, None);
        lm.active_links
            .insert(link_id, active_link_entry_at(initiator, 1));
        own_test_endpoint(&mut lm, link_id);

        let keepalive = |body: u8| {
            let mut raw = rns_wire::header::PacketHeader {
                flags: rns_wire::flags::PacketFlags {
                    header_type: rns_wire::flags::HeaderType::Header1,
                    context_flag: false,
                    transport_type: rns_wire::flags::TransportType::Broadcast,
                    destination_type: rns_wire::flags::DestinationType::Link,
                    packet_type: rns_wire::flags::PacketType::Data,
                },
                hops: 0,
                transport_id: None,
                destination_hash: link_id,
                context: rns_wire::context::PacketContext::Keepalive,
            }
            .pack();
            raw.push(body);
            raw
        };
        let silent = std::time::Duration::from_secs(60);
        let link = &mut lm.active_links.get_mut(&link_id).unwrap().link;
        link.keepalive.last_inbound = ago_or_skip!(silent);
        let rx_before = link.rx_count;

        lm.handle_inbound_packet(&keepalive(rns_link::constants::KEEPALIVE_REQUEST), 1);
        let link = &lm.active_links[&link_id].link;
        assert!(
            link.keepalive.since_inbound() >= silent,
            "a request refreshed the initiator"
        );
        assert_eq!(link.rx_count, rx_before);
        while let Ok(message) = transport_rx.try_recv() {
            assert!(
                !matches!(message, TransportMessage::SendLinkEndpoint { .. }),
                "the initiator answered a keepalive request"
            );
        }

        lm.handle_inbound_packet(&keepalive(rns_link::constants::KEEPALIVE_RESPONSE), 1);
        assert!(lm.active_links[&link_id].link.keepalive.since_inbound() < silent);
    }

    #[test]
    fn data_inactivity_timeout_tears_down_idle_links_and_ignores_keepalives() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let dest_hash = [0xD2; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();
        let (mut initiator, request_data) = Link::new_initiator(dest_hash, 1);
        let (mut responder, proof_data) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();
        let rtt_data = initiator
            .validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
            .unwrap();
        responder.receive_rtt_packet(&rtt_data).unwrap();
        let link_id = responder.link_id;

        let (transport_tx, mut transport_rx) = mpsc::channel(64);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut lm = LinkManager::new(transport_tx, event_rx, dest_hash, Some(identity_key));
        let (closed_tx, mut closed_rx) = mpsc::channel(1);
        lm.set_link_closed_channel(closed_tx);
        lm.set_data_inactivity_timeout(Some(std::time::Duration::from_secs(180)));
        lm.active_links
            .insert(link_id, active_link_entry_at(responder, 1));
        own_test_endpoint(&mut lm, link_id);

        let packet = |context, body: &[u8]| {
            let mut raw = rns_wire::header::PacketHeader {
                flags: rns_wire::flags::PacketFlags {
                    header_type: rns_wire::flags::HeaderType::Header1,
                    context_flag: false,
                    transport_type: rns_wire::flags::TransportType::Broadcast,
                    destination_type: rns_wire::flags::DestinationType::Link,
                    packet_type: rns_wire::flags::PacketType::Data,
                },
                hops: 0,
                transport_id: None,
                destination_hash: link_id,
                context,
            }
            .pack();
            raw.extend_from_slice(body);
            raw
        };
        let idle = std::time::Duration::from_secs(181);

        // A keepalive does not refresh the data clock (Link.py).
        lm.active_links
            .get_mut(&link_id)
            .unwrap()
            .link
            .keepalive
            .last_data = ago_or_skip!(idle);
        lm.handle_inbound_packet(
            &packet(
                rns_wire::context::PacketContext::Keepalive,
                &[rns_link::constants::KEEPALIVE_REQUEST],
            ),
            1,
        );
        assert!(lm.active_links[&link_id].link.no_data_for() >= idle);

        // Any other inbound packet does, and keeps the link.
        let data = initiator.encrypt(b"payload").unwrap();
        lm.handle_inbound_packet(&packet(rns_wire::context::PacketContext::None, &data), 1);
        assert!(lm.active_links[&link_id].link.no_data_for() < idle);
        lm.on_tick();
        assert_eq!(lm.active_link_count(), 1);

        lm.active_links
            .get_mut(&link_id)
            .unwrap()
            .link
            .keepalive
            .last_data = ago_or_skip!(idle);
        lm.on_tick();
        assert_eq!(lm.active_link_count(), 0);
        assert_eq!(closed_rx.try_recv().unwrap(), link_id);
        let mut sent_close = false;
        while let Ok(message) = transport_rx.try_recv() {
            let raw = match message {
                TransportMessage::Outbound(request) => request.raw,
                TransportMessage::SendLinkEndpointAndUnbind { request, .. } => request.raw,
                _ => continue,
            };
            let (header, _) = rns_wire::header::PacketHeader::unpack(&raw).unwrap();
            sent_close |= header.context == rns_wire::context::PacketContext::LinkClose;
        }
        assert!(sent_close, "an idle link is torn down with LINKCLOSE");
    }

    #[test]
    fn remote_link_close_runs_full_cleanup() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        let dest_hash = [0xD0; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();
        let (mut initiator, request_data) = Link::new_initiator(dest_hash, 1);
        let (mut responder, proof_data) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();
        let rtt_data = initiator
            .validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
            .unwrap();
        responder.receive_rtt_packet(&rtt_data).unwrap();
        let link_id = responder.link_id;

        let callback_fired = Arc::new(AtomicBool::new(false));
        let callback_fired_clone = Arc::clone(&callback_fired);
        responder.set_link_closed_callback(move |link| {
            assert_eq!(link.state, LinkState::Closed);
            callback_fired_clone.store(true, Ordering::SeqCst);
        });

        let close_body = initiator.teardown(CloseReason::InitiatorClosed).unwrap();
        let close_header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::LinkClose,
        };
        let mut close_raw = close_header.pack();
        close_raw.extend_from_slice(&close_body);

        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut lm = LinkManager::new(transport_tx, event_rx, dest_hash, None);
        let (closed_tx, mut closed_rx) = mpsc::channel(1);
        lm.set_link_closed_channel(closed_tx);
        lm.backchannel_links.insert([0xAB; 16], link_id);
        lm.link_identities
            .lock()
            .unwrap()
            .insert(link_id, [0xAB; 16]);
        lm.active_links.insert(
            link_id,
            ActiveLink {
                link: responder,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );
        own_test_endpoint(&mut lm, link_id);

        lm.handle_inbound_packet(&close_raw, 2);
        assert_eq!(
            lm.active_link_count(),
            1,
            "link traffic from another interface must be ignored"
        );
        assert!(closed_rx.try_recv().is_err());
        assert!(next_transport_message(&mut transport_rx).is_err());

        lm.handle_inbound_packet(&close_raw, 1);

        assert_eq!(lm.active_link_count(), 0);
        assert!(callback_fired.load(Ordering::SeqCst));
        assert_eq!(closed_rx.try_recv().unwrap(), link_id);
        assert!(lm.backchannel_links.is_empty());
        assert!(lm.link_identities.lock().unwrap().get(&link_id).is_none());
        let TransportMessage::UnbindLinkEndpoint { result_tx, .. } =
            transport_rx.try_recv().unwrap()
        else {
            panic!("verified remote close must unbind before deregistration");
        };
        let _ = result_tx.send(LinkEndpointUnbindResult::Unbound);
        assert!(lm.poll_link_endpoints());
        assert!(matches!(
            next_transport_message(&mut transport_rx).unwrap(),
            TransportMessage::DeregisterDestination { hash } if hash == link_id
        ));
    }

    #[test]
    fn try_step_processes_queued_destination_event_without_consuming_manager() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (tx, _rx) = mpsc::channel(16);
        let (event_tx, event_rx) = mpsc::channel(16);
        let mut lm = LinkManager::new(tx, event_rx, [0xCE; 16], None);

        let dest_hash = [0xCE; 16];
        let (link, _proof) = rns_link::link::Link::new_initiator(dest_hash, 1);
        let link_id = link.link_id;
        lm.active_links.insert(
            link_id,
            ActiveLink {
                link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        event_tx
            .try_send(DestinationEvent::LinkClosed { link_id })
            .unwrap();

        assert!(lm.try_step());
        assert_eq!(lm.active_link_count(), 0);
        assert!(!lm.try_step());
    }

    #[test]
    fn test_link_request_without_identity_rejected() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (tx, _rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut lm = LinkManager::new(tx, event_rx, [0xDD; 16], None);

        let flags = rns_wire::flags::PacketFlags {
            header_type: rns_wire::flags::HeaderType::Header1,
            context_flag: false,
            transport_type: rns_wire::flags::TransportType::Broadcast,
            destination_type: rns_wire::flags::DestinationType::Single,
            packet_type: rns_wire::flags::PacketType::LinkRequest,
        };
        let header = rns_wire::header::PacketHeader {
            flags,
            hops: 0,
            transport_id: None,
            destination_hash: [0xDD; 16],
            context: rns_wire::context::PacketContext::None,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&[0xAA; 67]);

        lm.handle_link_request(&raw, 1);

        assert_eq!(lm.active_link_count(), 0);
    }

    #[test]
    fn backend_identity_accepts_link_request_without_raw_signing_key() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (tx, mut rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let (identity, identity_ed25519_pub, _signing_seed) = backend_identity(true);
        let mut lm = LinkManager::with_destination(tx, event_rx, &identity, "test.hw", None);

        let dest_hash = lm.destination_hash;
        let (mut initiator, request_data) = stamped_initiator(dest_hash, 1);
        let raw = link_request_raw(dest_hash, &request_data);

        lm.handle_link_request(&raw, 1);

        assert_eq!(lm.active_link_count(), 1);
        let TransportMessage::BindLinkEndpoint {
            result_tx,
            lifecycle_tx,
            ..
        } = rx.try_recv().expect("Link bind should be queued")
        else {
            panic!("expected endpoint bind before Link registration");
        };
        let _ = result_tx.send(LinkEndpointBindResult::Bound);
        std::mem::forget(lifecycle_tx);
        assert!(lm.poll_link_endpoints());
        let registration =
            next_transport_message(&mut rx).expect("Link registration should be queued");
        assert!(matches!(
            registration,
            TransportMessage::RegisterLink {
                link_id,
                interface_id: 1,
                initiator: false,
                ..
            } if link_id == initiator.link_id
        ));
        let outbound = next_transport_message(&mut rx).expect("link proof should be queued");
        let TransportMessage::OutboundAttached {
            request,
            interface_id,
        } = outbound
        else {
            panic!("expected attached outbound link proof");
        };
        assert_eq!(interface_id, 1);
        let (proof_header, proof_offset) =
            rns_wire::header::PacketHeader::unpack(&request.raw).unwrap();
        assert_eq!(
            proof_header.context,
            rns_wire::context::PacketContext::Lrproof
        );
        let identity_pub =
            rns_crypto::ed25519::Ed25519PublicKey::from_bytes(&identity_ed25519_pub).unwrap();
        let rtt = initiator
            .validate_proof(
                &request.raw[proof_offset..],
                &identity_pub,
                &identity_ed25519_pub,
            )
            .expect("backend-signed proof validates");
        assert!(!rtt.is_empty());
    }

    #[test]
    fn accepted_inbound_link_is_removed_from_owned_destination_on_close() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (transport_tx, _transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let identity = Identity::new();
        let mut manager = LinkManager::with_destination(
            transport_tx,
            event_rx,
            &identity,
            "test.link-lifecycle",
            identity.get_signing_key(),
        );
        let destination_hash = manager.destination_hash;
        let (initiator, request_data) = stamped_initiator(destination_hash, 1);

        manager.handle_link_request(&link_request_raw(destination_hash, &request_data), 1);

        assert_eq!(manager.active_link_count(), 1);
        assert_eq!(manager.destination().unwrap().link_count(), 1);

        manager.handle_event(DestinationEvent::LinkClosed {
            link_id: initiator.link_id,
        });

        assert_eq!(manager.active_link_count(), 0);
        assert_eq!(manager.destination().unwrap().link_count(), 0);
    }

    #[test]
    fn a_request_below_the_link_cost_is_refused_and_counted() {
        let _stamps = crate::destination_stamper::test_settings::blocking_exclusive(
            rns_transport::stamps::StampPolicy::default(),
            None,
        );
        let destination_hash = [0xD5; 16];
        let (transport_tx, _transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager = LinkManager::new(
            transport_tx,
            event_rx,
            destination_hash,
            Some(Ed25519PrivateKey::generate()),
        );
        let request_data = std::iter::repeat_with(|| {
            Link::new_initiator_with_keys(
                destination_hash,
                1,
                rns_link::handshake::EphemeralKeys::generate(),
                rns_wire::constants::MTU as u32,
            )
            .1
        })
        .find(|request| {
            !rns_link::stamp::link_request_stamp_valid(&destination_hash, request, 12.5)
        })
        .unwrap();
        let before = crate::stamp_events::link_requests_refused_low_stamp();

        manager.handle_link_request(&link_request_raw(destination_hash, &request_data), 1);

        assert_eq!(manager.active_link_count(), 0);
        assert!(crate::stamp_events::link_requests_refused_low_stamp() > before);
    }

    #[test]
    fn responder_phy_stats_retain_handshake_sample_and_follow_tracking_gate() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let destination_hash = [0xD4; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let (transport_tx, _transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager =
            LinkManager::new(transport_tx, event_rx, destination_hash, Some(identity_key));
        let (initiator, request_data) = stamped_initiator(destination_hash, 1);
        let link_id = initiator.link_id;

        manager.handle_link_request_with_metrics(
            &link_request_raw(destination_hash, &request_data),
            7,
            None,
            rns_transport::link_messages::PacketMetrics {
                rssi: Some(-91.0),
                snr: Some(4.0),
                q: Some(0.5),
            },
        );

        let link = manager.get_link_mut(&link_id).expect("responder Link");
        assert_eq!(link.get_rssi(), None);
        link.track_phy_stats(true);
        assert_eq!(link.get_rssi(), Some(-91.0));
        assert_eq!(link.get_snr(), Some(4.0));
        assert_eq!(link.get_q(), Some(0.5));

        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::Keepalive,
        };
        let mut raw = header.pack();
        raw.push(rns_link::constants::KEEPALIVE_RESPONSE);
        manager.handle_inbound_packet_with_metrics(
            &raw,
            7,
            None,
            rns_transport::link_messages::PacketMetrics {
                rssi: Some(-73.0),
                snr: Some(9.0),
                q: Some(1.0),
            },
        );

        let link = manager.get_link(&link_id).expect("responder Link retained");
        assert_eq!(link.get_rssi(), Some(-73.0));
        assert_eq!(link.get_snr(), Some(9.0));
        assert_eq!(link.get_q(), Some(1.0));
    }

    #[test]
    fn backend_identity_link_request_fails_closed_when_signer_unavailable() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (tx, mut rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let (identity, _identity_ed25519_pub, _signing_seed) = backend_identity(false);
        let mut lm = LinkManager::with_destination(tx, event_rx, &identity, "test.hw", None);

        let dest_hash = lm.destination_hash;
        let (_initiator, request_data) = Link::new_initiator(dest_hash, 1);
        let raw = link_request_raw(dest_hash, &request_data);

        lm.handle_link_request(&raw, 1);

        assert_eq!(lm.active_link_count(), 0);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn test_with_destination_constructor() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (tx, _rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);

        let identity = Identity::new();
        let signing_key = identity.get_signing_key().unwrap();

        let lm =
            LinkManager::with_destination(tx, event_rx, &identity, "test.app", Some(signing_key));

        assert!(lm.destination.is_some());
        assert_eq!(lm.active_link_count(), 0);
    }

    fn destination_data_packet(
        identity: &Identity,
        app_name: &str,
        destination_hash: [u8; 16],
        plaintext: &[u8],
    ) -> Vec<u8> {
        let destination =
            Destination::new(Some(identity), Direction::Out, DestType::Single, app_name).unwrap();
        let ciphertext = destination.encrypt(plaintext, identity, None).unwrap();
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
            destination_hash,
            context: rns_wire::context::PacketContext::None,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&ciphertext);
        raw
    }

    #[test]
    fn live_destination_dispatch_runs_callback_and_preserves_raw_delivery() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let identity = Identity::new();
        let mut manager = LinkManager::with_destination(
            transport_tx,
            event_rx,
            &identity,
            "test.dispatch",
            identity.get_signing_key(),
        );
        let observed = Arc::new(Mutex::new(None));
        let callback_observed = Arc::clone(&observed);
        manager
            .destination_mut()
            .unwrap()
            .set_packet_callback(Box::new(move |plaintext, raw| {
                *callback_observed.lock().unwrap() = Some((plaintext.to_vec(), raw.to_vec()));
            }));
        let (raw_tx, mut raw_rx) = mpsc::channel(1);
        manager.set_inbound_raw_channel(raw_tx);
        let plaintext = b"live destination dispatch";
        let raw = destination_data_packet(
            &identity,
            "test.dispatch",
            manager.destination_hash,
            plaintext,
        );

        manager.handle_inbound_packet(&raw, 23);

        assert_eq!(
            *observed.lock().unwrap(),
            Some((plaintext.to_vec(), raw.clone()))
        );
        assert_eq!(raw_rx.try_recv().unwrap(), raw);
        assert!(
            next_transport_message(&mut transport_rx).is_err(),
            "ProveNone must not emit a delivery proof"
        );
    }

    #[test]
    fn live_destination_dispatch_honors_proof_strategy_and_format() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        use rns_identity::destination::ProofStrategy;

        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let identity = Identity::new();
        let public_identity = Identity::from_public_key(&identity.get_public_key()).unwrap();
        let mut manager = LinkManager::with_destination(
            transport_tx,
            event_rx,
            &identity,
            "test.prove",
            identity.get_signing_key(),
        );
        manager
            .destination_mut()
            .unwrap()
            .set_proof_strategy(ProofStrategy::ProveAll);
        manager.set_use_implicit_proof(false);
        let raw = destination_data_packet(
            &identity,
            "test.prove",
            manager.destination_hash,
            b"prove me",
        );
        let (expected_hash, expected_destination) =
            rns_wire::hash::packet_hash_pair(&raw, rns_wire::flags::HeaderType::Header1);

        manager.handle_inbound_packet(&raw, 41);

        let TransportMessage::OutboundAttached {
            request,
            interface_id,
        } = next_transport_message(&mut transport_rx).unwrap()
        else {
            panic!("expected attached destination proof");
        };
        assert_eq!(interface_id, 41);
        assert_eq!(request.destination_hash, expected_destination);
        let (header, data_offset) = rns_wire::header::PacketHeader::unpack(&request.raw).unwrap();
        assert_eq!(header.flags.packet_type, rns_wire::flags::PacketType::Proof);
        assert_eq!(header.destination_hash, expected_destination);
        let proof = &request.raw[data_offset..];
        assert_eq!(proof.len(), 96);
        assert_eq!(&proof[..32], expected_hash.as_slice());
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&proof[32..]);
        assert!(public_identity.verify(&expected_hash, &signature));
    }

    #[test]
    fn path_response_announce_request_sends_attached_path_response() {
        let _stamps = crate::destination_stamper::test_settings::blocking_unstamped();
        let (tx, mut rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);

        let identity = Identity::new();
        let signing_key = identity.get_signing_key().unwrap();
        let mut lm =
            LinkManager::with_destination(tx, event_rx, &identity, "test.app", Some(signing_key));

        let tag = vec![0xA5; 16];
        lm.handle_event(DestinationEvent::AnnounceRequested(AnnounceRequest {
            app_name: "test.app".to_string(),
            path_response: true,
            tag: Some(tag.clone()),
            attached_interface: Some(7),
        }));

        let first = rx
            .try_recv()
            .expect("path response announce should be queued");
        let TransportMessage::OutboundAttached {
            request,
            interface_id,
        } = first
        else {
            panic!("expected attached outbound path response");
        };
        assert_eq!(interface_id, 7);
        let first_raw = request.raw.clone();
        let (header, _offset) = rns_wire::header::PacketHeader::unpack(&request.raw).unwrap();
        assert_eq!(header.destination_hash, lm.destination_hash);
        assert_eq!(
            header.context,
            rns_wire::context::PacketContext::PathResponse
        );
        assert_eq!(
            header.flags.header_type,
            rns_wire::flags::HeaderType::Header1
        );

        lm.handle_event(DestinationEvent::AnnounceRequested(AnnounceRequest {
            app_name: "test.app".to_string(),
            path_response: true,
            tag: Some(tag),
            attached_interface: Some(7),
        }));

        let second = rx
            .try_recv()
            .expect("cached path response announce should be queued");
        let TransportMessage::OutboundAttached {
            request: second_request,
            interface_id: second_interface_id,
        } = second
        else {
            panic!("expected attached outbound path response");
        };
        assert_eq!(second_interface_id, 7);
        assert_eq!(
            second_request.raw, first_raw,
            "same path-response tag should reuse cached announce bytes"
        );
    }

    #[test]
    fn path_response_announce_retries_after_transport_ingress_saturation() {
        let _stamps = crate::destination_stamper::test_settings::blocking_unstamped();
        let (tx, mut rx) = mpsc::channel(1);
        tx.try_send(TransportMessage::DeregisterDestination { hash: [0x44; 16] })
            .unwrap();
        let (_event_tx, event_rx) = mpsc::channel(1);
        let identity = Identity::new();
        let mut manager = LinkManager::with_destination(
            tx,
            event_rx,
            &identity,
            "test.path-retry",
            identity.get_signing_key(),
        );

        manager.handle_event(DestinationEvent::AnnounceRequested(AnnounceRequest {
            app_name: "test.path-retry".to_string(),
            path_response: true,
            tag: Some(vec![0xC7; 16]),
            attached_interface: Some(17),
        }));

        assert_eq!(manager.pending_destination_announces.len(), 1);
        assert!(matches!(
            rx.try_recv(),
            Ok(TransportMessage::DeregisterDestination { .. })
        ));

        manager.tick();

        assert!(manager.pending_destination_announces.is_empty());
        let TransportMessage::OutboundAttached {
            request,
            interface_id,
        } = rx
            .try_recv()
            .expect("staged path response should be retried")
        else {
            panic!("expected attached outbound path response");
        };
        assert_eq!(interface_id, 17);
        let (header, _) = rns_wire::header::PacketHeader::unpack(&request.raw).unwrap();
        assert_eq!(
            header.context,
            rns_wire::context::PacketContext::PathResponse
        );
    }

    #[test]
    fn path_response_announces_carry_default_app_data() {
        let _stamps = crate::destination_stamper::test_settings::blocking_unstamped();
        let (tx, mut rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);

        let identity = Identity::new();
        let signing_key = identity.get_signing_key().unwrap();
        let mut lm =
            LinkManager::with_destination(tx, event_rx, &identity, "test.app", Some(signing_key));

        let app_data = b"\xa3dprotocrrcav\x01chubhTest Hub".to_vec();
        assert!(lm.handle_command(LinkManagerCommand::SetDefaultAppData {
            app_data: Some(app_data.clone()),
            result_tx: None,
        }));

        lm.handle_event(DestinationEvent::AnnounceRequested(AnnounceRequest {
            app_name: "test.app".to_string(),
            path_response: true,
            tag: Some(vec![0xB6; 16]),
            attached_interface: Some(9),
        }));
        let TransportMessage::OutboundAttached { request, .. } =
            rx.try_recv().expect("path response announce queued")
        else {
            panic!("expected attached outbound path response");
        };
        assert!(
            request.raw.ends_with(&app_data),
            "path response announce must fall back to the default app data"
        );

        assert!(lm.handle_command(LinkManagerCommand::SetDefaultAppData {
            app_data: None,
            result_tx: None,
        }));
        lm.handle_event(DestinationEvent::AnnounceRequested(AnnounceRequest {
            app_name: "test.app".to_string(),
            path_response: true,
            tag: Some(vec![0xB7; 16]),
            attached_interface: Some(9),
        }));
        let TransportMessage::OutboundAttached {
            request: cleared, ..
        } = rx.try_recv().expect("cleared announce queued")
        else {
            panic!("expected attached outbound path response");
        };
        assert!(
            !cleared
                .raw
                .windows(app_data.len())
                .any(|window| window == app_data),
            "cleared default app data must not appear in later announces"
        );
    }

    #[test]
    fn destination_commands_announce_and_change_link_acceptance() {
        let _stamps = crate::destination_stamper::test_settings::blocking_unstamped();
        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let identity = Identity::new();
        let mut manager = LinkManager::with_destination(
            transport_tx,
            event_rx,
            &identity,
            "test.commands",
            identity.get_signing_key(),
        );

        let (accept_tx, accept_rx) = oneshot::channel();
        assert!(manager.handle_command(LinkManagerCommand::SetAcceptsLinks {
            accepts: false,
            result_tx: Some(accept_tx),
        }));
        assert!(matches!(accept_rx.blocking_recv(), Ok(Ok(()))));
        assert!(
            !manager.destination().unwrap().accepts_links(),
            "the live manager must consult the updated destination gate"
        );

        let ratchet = [0xA5; 32];
        let (announce_tx, announce_rx) = oneshot::channel();
        assert!(manager.handle_command(LinkManagerCommand::AnnounceWith {
            options: DestinationAnnounceOptions {
                app_data: Some(b"command app data".to_vec()),
                ratchet: Some(ratchet),
                ..DestinationAnnounceOptions::default()
            },
            result_tx: Some(announce_tx),
        }));
        assert!(matches!(announce_rx.blocking_recv(), Ok(Ok(()))));

        let TransportMessage::Outbound(request) =
            next_transport_message(&mut transport_rx).unwrap()
        else {
            panic!("expected destination announce");
        };
        let (header, data_offset) = rns_wire::header::PacketHeader::unpack(&request.raw).unwrap();
        assert_eq!(header.destination_hash, manager.destination_hash);
        assert_eq!(
            header.flags.packet_type,
            rns_wire::flags::PacketType::Announce
        );
        assert!(header.flags.context_flag);
        let announce =
            rns_identity::announce::AnnounceData::unpack(&request.raw[data_offset..], true)
                .unwrap();
        assert_eq!(announce.ratchet, Some(ratchet));
        assert_eq!(
            announce.app_data.as_deref(),
            Some(b"command app data".as_slice())
        );
    }

    fn timebase_manager() -> (LinkManager, mpsc::Receiver<TransportMessage>) {
        let (transport_tx, transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let identity = Identity::new();
        let manager = LinkManager::with_destination(
            transport_tx,
            event_rx,
            &identity,
            "test.timebase",
            identity.get_signing_key(),
        );
        (manager, transport_rx)
    }

    fn sent_announces(rx: &mut mpsc::Receiver<TransportMessage>) -> usize {
        std::iter::from_fn(|| rx.try_recv().ok())
            .filter(|message| matches!(message, TransportMessage::Outbound(_)))
            .count()
    }

    /// Destination.announce (1.6.2): an announce asked for in its predecessor's
    /// second waits 2.5 s, one more while it waits is dropped.
    #[test]
    fn a_same_second_announce_waits_once_and_another_is_dropped() {
        let _stamps = crate::destination_stamper::test_settings::blocking_unstamped();
        let (mut manager, mut rx) = timebase_manager();
        assert!(manager.handle_command(LinkManagerCommand::Announce));
        assert_eq!(sent_announces(&mut rx), 1);

        manager.announce_timebase = unix_now() as u64 + 60;
        assert!(manager.handle_command(LinkManagerCommand::Announce));
        assert!(manager.handle_command(LinkManagerCommand::Announce));
        assert_eq!(sent_announces(&mut rx), 0);
        let (due, _) = manager.deferred_announce.as_ref().expect("one waits");
        assert!(*due > std::time::Instant::now() + std::time::Duration::from_secs(2));

        manager.release_deferred_announce();
        assert_eq!(sent_announces(&mut rx), 0, "not before its wait is over");
        manager.announce_timebase = 0;
        manager.deferred_announce.as_mut().unwrap().0 = std::time::Instant::now();
        manager.release_deferred_announce();
        assert_eq!(sent_announces(&mut rx), 1);
        assert!(manager.deferred_announce.is_none());
    }

    #[test]
    fn a_deferred_announce_still_in_its_predecessors_second_is_dropped() {
        let _stamps = crate::destination_stamper::test_settings::blocking_unstamped();
        let (mut manager, mut rx) = timebase_manager();
        manager.announce_timebase = unix_now() as u64 + 60;
        assert!(manager.handle_command(LinkManagerCommand::Announce));
        manager.deferred_announce.as_mut().unwrap().0 = std::time::Instant::now();
        manager.release_deferred_announce();
        assert_eq!(sent_announces(&mut rx), 0);
        assert!(
            manager.deferred_announce.is_none(),
            "dropped, not deferred again"
        );
    }

    #[test]
    fn path_responses_are_never_deferred_and_still_set_the_timebase() {
        let _stamps = crate::destination_stamper::test_settings::blocking_unstamped();
        let (mut manager, mut rx) = timebase_manager();
        manager.announce_timebase = unix_now() as u64 + 60;
        assert!(manager.handle_command(LinkManagerCommand::AnnounceWith {
            options: DestinationAnnounceOptions {
                path_response: true,
                ..DestinationAnnounceOptions::default()
            },
            result_tx: None,
        }));
        assert_eq!(sent_announces(&mut rx), 1);
        assert_eq!(manager.announce_timebase, unix_now() as u64);
        assert!(manager.deferred_announce.is_none());
    }

    #[test]
    fn default_announce_command_uses_owned_destination() {
        let _stamps = crate::destination_stamper::test_settings::blocking_unstamped();
        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let identity = Identity::new();
        let mut manager = LinkManager::with_destination(
            transport_tx,
            event_rx,
            &identity,
            "test.default.announce",
            identity.get_signing_key(),
        );

        assert!(manager.handle_command(LinkManagerCommand::Announce));
        assert!(matches!(
            next_transport_message(&mut transport_rx),
            Ok(TransportMessage::Outbound(_))
        ));
    }

    #[test]
    fn link_established_channel_fires_when_responder_activates() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let dest_hash = [0x35; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();
        let (mut initiator, request_data) = Link::new_initiator(dest_hash, 1);
        let (responder, proof_data) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();
        let rtt_data = initiator
            .validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
            .unwrap();
        let link_id = responder.link_id;

        let (transport_tx, _transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut lm = LinkManager::new(transport_tx, event_rx, dest_hash, None);
        let (established_tx, mut established_rx) = mpsc::channel(1);
        lm.set_link_established_channel(established_tx);
        lm.active_links.insert(
            link_id,
            ActiveLink {
                link: responder,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::Lrrtt,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&rtt_data);

        lm.handle_inbound_packet(&raw, 1);

        assert_eq!(established_rx.try_recv().unwrap(), link_id);
        assert_eq!(lm.get_link(&link_id).unwrap().state, LinkState::Active);
    }

    /// Destination side learns expected_hops from the LRRTT packet at
    /// activation (Link.py); +1 mirrors Python's increment-on-receive.
    /// The initiator keeps its construction-time value (Link.py).
    #[test]
    fn lrrtt_activation_sets_expected_hops_on_destination_side() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let dest_hash = [0x37; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();
        let (mut initiator, request_data) = Link::new_initiator(dest_hash, 2);
        let (responder, proof_data) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 2).unwrap();
        let rtt_data = initiator
            .validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
            .unwrap();
        let link_id = responder.link_id;
        assert_eq!(responder.expected_hops, None);

        let (transport_tx, _transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut lm = LinkManager::new(transport_tx, event_rx, dest_hash, None);
        lm.active_links.insert(
            link_id,
            ActiveLink {
                link: responder,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 3,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::Lrrtt,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&rtt_data);

        lm.handle_inbound_packet(&raw, 1);

        let link = lm.get_link(&link_id).unwrap();
        assert_eq!(link.state, LinkState::Active);
        assert_eq!(link.expected_hops, Some(4));
        assert_eq!(initiator.expected_hops, Some(2));
    }

    /// Any initiator holds the Link keys and can report any msgpack number as
    /// its RTT. Such values used to panic the whole LinkManager task.
    #[test]
    fn hostile_lrrtt_rtt_activates_responder_without_panicking() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        for peer_rtt in [
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NAN,
            -1.0,
            1e300,
            1e19,
        ] {
            let dest_hash = [0x38; 16];
            let identity_key = Ed25519PrivateKey::generate();
            let identity_pub = identity_key.public_key();
            let (mut initiator, request_data) = Link::new_initiator(dest_hash, 1);
            let (responder, proof_data) =
                Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();
            initiator
                .validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
                .unwrap();
            let link_id = responder.link_id;

            let (transport_tx, _transport_rx) = mpsc::channel(16);
            let (_event_tx, event_rx) = mpsc::channel(16);
            let mut lm = LinkManager::new(transport_tx, event_rx, dest_hash, None);
            lm.active_links.insert(
                link_id,
                ActiveLink {
                    link: responder,
                    _interface_id: 1,
                    interface_owner: None,
                    endpoint_authority: None,
                    channel: None,
                    inbound_resources: HashMap::new(),
                    outbound_resources: HashMap::new(),
                    outbound_split_queues: HashMap::new(),
                    inbound_split_resources: HashMap::new(),
                    segment_routing: HashMap::new(),
                    inbound_spools: HashMap::new(),
                    packet_delivery: None,
                },
            );

            let mut rtt_payload = Vec::new();
            rmpv::encode::write_value(&mut rtt_payload, &rmpv::Value::F64(peer_rtt)).unwrap();
            let header = rns_wire::header::PacketHeader {
                flags: rns_wire::flags::PacketFlags {
                    header_type: rns_wire::flags::HeaderType::Header1,
                    context_flag: false,
                    transport_type: rns_wire::flags::TransportType::Broadcast,
                    destination_type: rns_wire::flags::DestinationType::Link,
                    packet_type: rns_wire::flags::PacketType::Data,
                },
                hops: 0,
                transport_id: None,
                destination_hash: link_id,
                context: rns_wire::context::PacketContext::Lrrtt,
            };
            let mut raw = header.pack();
            raw.extend_from_slice(&initiator.encrypt(&rtt_payload).unwrap());

            lm.handle_inbound_packet(&raw, 1);
            let active = &lm.active_links[&link_id];
            assert_eq!(active.link.state, LinkState::Active, "{peer_rtt}");
            let rtt = active.link.rtt.unwrap();
            assert!(LinkManager::inbound_split_wait_timeout(active) >= rtt);

            lm.on_tick();
            assert!(lm.active_links.contains_key(&link_id), "{peer_rtt}");
        }
    }

    #[test]
    fn late_resource_control_failure_concludes_once_without_closing_sibling_link_work() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (_peer, link) = handshaken_link_pair();
        let id = link.link_id;
        let (transport, mut outgoing) = mpsc::channel(64);
        let (_events, receiver) = mpsc::channel(8);
        let mut manager = LinkManager::new(transport, receiver, [9; 16], None);
        manager
            .active_links
            .insert(id, active_link_entry_at(link, 1));
        let (accounting, mut receipts) = mpsc::unbounded_channel();
        manager.set_accounting_event_channel(accounting);
        let failed = manager
            .start_resource_transfer(&id, b"late-invalid-advertisement".to_vec(), false)
            .unwrap();
        let sibling = manager
            .start_resource_transfer(&id, b"unaffected-sibling".to_vec(), false)
            .unwrap();
        while receipts.try_recv().is_ok() {}
        while next_transport_message(&mut outgoing).is_ok() {}
        let active = manager.active_links.get_mut(&id).unwrap();
        let transfer = active.outbound_resources.get_mut(&failed).unwrap();
        transfer.resource.request_id = Some(vec![0; 500]);
        transfer.started_at = ago_or_skip!(std::time::Duration::from_secs(60));
        active
            .outbound_split_queues
            .insert(failed, OutboundSplitQueue::Prebuilt(VecDeque::new()));
        manager.on_tick();
        let active = &manager.active_links[&id];
        assert_eq!(active.link.state, LinkState::Active);
        assert!(!active.outbound_resources.contains_key(&failed));
        assert!(!active.outbound_split_queues.contains_key(&failed));
        assert!(
            manager.queued_outbound_resources[&id]
                .iter()
                .any(|queued| queued.resource_id == sibling)
        );
        assert!(
            matches!(receipts.try_recv().unwrap(), LinkManagerAccountingEvent::ResourceEvent(LinkResourceEvent::Concluded {resource_id, conclusion:LinkResourceConclusion::Failed(_), ..}) if resource_id == failed)
        );
        assert!(receipts.try_recv().is_err());
        manager.on_tick();
        assert!(receipts.try_recv().is_err());
        assert!(
            next_transport_message(&mut outgoing).is_err(),
            "oversized advertisement must never be emitted"
        );
        manager.activate_queued_outbound_resources();
        assert!(
            manager.active_links[&id]
                .outbound_resources
                .contains_key(&sibling)
        );
        assert!(next_transport_message(&mut outgoing).is_ok());
    }

    #[test]
    fn request_resource_transfer_can_start_before_responder_lrrtt_activation() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let dest_hash = [0x36; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let (_initiator, request_data) = Link::new_initiator(dest_hash, 1);
        let (responder, _proof_data) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();
        let link_id = responder.link_id;
        assert_eq!(responder.state, LinkState::Handshake);

        let (transport_tx, mut transport_rx) = mpsc::channel(64);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut lm = LinkManager::new(transport_tx, event_rx, dest_hash, None);

        lm.active_links.insert(
            link_id,
            ActiveLink {
                link: responder,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        assert!(
            lm.start_resource_transfer(&link_id, b"direct".to_vec(), false)
                .is_none(),
            "ordinary callers still require an active link"
        );

        let resource_hash = lm
            .start_resource_transfer_inner(
                &link_id,
                ResourceTransferStart {
                    data: b"fetch-response".to_vec(),
                    metadata: None,
                    auto_compress: false,
                    app_flag: false,
                    request_id: None,
                    is_response: false,
                    allow_handshake: true,
                },
            )
            .map(|(resource_id, _)| resource_id)
            .expect("request-triggered resource can start during handshake");

        let outbound = next_transport_message(&mut transport_rx).expect("resource adv queued");
        let TransportMessage::Outbound(request) = outbound else {
            panic!("expected outbound resource advertisement");
        };
        let (header, _) = rns_wire::header::PacketHeader::unpack(&request.raw).unwrap();
        assert_eq!(header.destination_hash, link_id);
        assert_eq!(
            header.context,
            rns_wire::context::PacketContext::ResourceAdv
        );

        assert!(
            lm.active_links
                .get(&link_id)
                .unwrap()
                .outbound_resources
                .contains_key(&resource_hash)
        );
    }

    #[test]
    fn responder_accepts_packet_request_before_lrrtt_activation() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let dest_hash = [0x37; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();
        let (mut initiator, request_data) = Link::new_initiator(dest_hash, 1);
        let (responder, proof_data) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();
        let link_id = responder.link_id;

        let _rtt_data = initiator
            .validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
            .expect("initiator accepts responder proof");
        assert_eq!(initiator.state, LinkState::Active);
        assert_eq!(responder.state, LinkState::Handshake);
        assert!(!responder.is_initiator);

        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager = LinkManager::new(transport_tx, event_rx, dest_hash, None);
        manager.active_links.insert(
            link_id,
            ActiveLink {
                link: responder,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        let calls = Arc::new(AtomicUsize::new(0));
        let handler_calls = Arc::clone(&calls);
        assert!(manager.register_request_handler(
            "fetch",
            AllowPolicy::AllowAll,
            None,
            false,
            move |_| {
                handler_calls.fetch_add(1, Ordering::SeqCst);
                RequestOutcome::ReplyBytes(b"ready".to_vec())
            },
        ));

        let (encrypted_request, _) = initiator
            .request_value(
                "fetch",
                &rmpv::Value::Binary(b"file.bin".to_vec()),
                std::time::Duration::from_secs(5),
            )
            .unwrap();
        let request_header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::Request,
        };
        let mut raw = request_header.pack();
        raw.extend_from_slice(&encrypted_request);
        let packet_request_id =
            rns_wire::hash::truncated_packet_hash(&raw, request_header.flags.header_type);

        manager.handle_inbound_packet(&raw, 1);

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            manager.active_links.get(&link_id).unwrap().link.state,
            LinkState::Handshake,
            "request handling must not synthesize the missing LRRTT"
        );

        let TransportMessage::Outbound(response) =
            next_transport_message(&mut transport_rx).expect("early request response")
        else {
            panic!("expected inline response");
        };
        let (response_header, response_offset) =
            rns_wire::header::PacketHeader::unpack(&response.raw).unwrap();
        assert_eq!(
            response_header.context,
            rns_wire::context::PacketContext::Response
        );
        let (response_id, response_data) = initiator
            .handle_response(&response.raw[response_offset..])
            .unwrap();
        assert_eq!(response_id, packet_request_id);
        assert_eq!(response_data, b"ready");
    }

    #[test]
    fn test_destination_link_acceptance_gating() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (tx, _transport_rx) = mpsc::channel(64);
        let (_event_tx, event_rx) = mpsc::channel(16);

        let identity = Identity::new();
        let signing_key = identity.get_signing_key().unwrap();

        let mut lm =
            LinkManager::with_destination(tx, event_rx, &identity, "test.gate", Some(signing_key));

        if let Some(ref mut dest) = lm.destination {
            dest.set_accepts_links(false);
        }

        let dest_hash = lm.destination_hash;
        let (_initiator, request_data) = Link::new_initiator(dest_hash, 1);
        let flags = rns_wire::flags::PacketFlags {
            header_type: rns_wire::flags::HeaderType::Header1,
            context_flag: false,
            transport_type: rns_wire::flags::TransportType::Broadcast,
            destination_type: rns_wire::flags::DestinationType::Single,
            packet_type: rns_wire::flags::PacketType::LinkRequest,
        };
        let header = rns_wire::header::PacketHeader {
            flags,
            hops: 0,
            transport_id: None,
            destination_hash: dest_hash,
            context: rns_wire::context::PacketContext::None,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&request_data);

        lm.handle_link_request(&raw, 1);

        assert_eq!(lm.active_link_count(), 0);
    }

    /// Drives a full handshake; returns both ends `Active` with matching keys.
    fn handshaken_link_pair_with_identity() -> (Link, Link, Ed25519PrivateKey) {
        let dest_hash = [0x77u8; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();

        let (mut initiator, request_data) = Link::new_initiator(dest_hash, 1);
        let (mut responder, proof_data) =
            rns_link::link::Link::new_responder(&request_data, &identity_key, dest_hash, 1)
                .expect("responder");
        let rtt_data = initiator
            .validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
            .expect("validate proof");
        responder
            .receive_rtt_packet(&rtt_data)
            .expect("receive rtt");
        assert_eq!(initiator.state, LinkState::Active);
        assert_eq!(responder.state, LinkState::Active);
        (initiator, responder, identity_key)
    }

    /// Drives a full handshake; returns both ends `Active` with matching keys.
    fn handshaken_link_pair() -> (Link, Link) {
        let (initiator, responder, _identity_key) = handshaken_link_pair_with_identity();
        (initiator, responder)
    }

    #[test]
    fn streamed_split_queue_reports_a_source_that_fails_mid_transfer() {
        use std::io::{Cursor, Read, Seek, SeekFrom};

        struct FailingSource {
            inner: Cursor<Vec<u8>>,
            budget: usize,
        }
        impl Read for FailingSource {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let read = self.inner.read(buf)?;
                if read > self.budget {
                    return Err(std::io::Error::other("source went away"));
                }
                self.budget -= read;
                Ok(read)
            }
        }
        impl Seek for FailingSource {
            fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
                self.inner.seek(pos)
            }
        }

        let size = rns_protocol::resource::MAX_EFFICIENT_SIZE + 1024;
        // Enough for the hashing pass and the first segment only.
        let source = FailingSource {
            inner: Cursor::new(vec![0x5A; size]),
            budget: size + rns_protocol::resource::MAX_EFFICIENT_SIZE,
        };
        let (link, _) = handshaken_link_pair();
        let keys = link.session_keys().unwrap();
        let mut prepared =
            PreparedResourceSource::prepare_response(source, [3; 16], None, AutoCompress::Off)
                .unwrap();
        let first = prepared
            .next_segment(
                &keys,
                std::time::Duration::from_millis(100),
                rns_protocol::resource::SDU,
            )
            .unwrap()
            .unwrap();
        assert_eq!(first.total_segments, 2);
        assert!(!prepared.is_exhausted());

        let Err(reason) = prepare_next_segment(
            &mut prepared,
            &keys,
            std::time::Duration::from_millis(100),
            rns_protocol::resource::SDU,
        ) else {
            panic!("a failed read must not produce a segment");
        };
        let mut queue = OutboundSplitQueue::Source(Box::new(StreamedSegments {
            failed: Some(reason),
            ..StreamedSegments::default()
        }));
        let NextSegment::Failed(error) = queue.next() else {
            panic!("a failed read must not end the transfer as complete");
        };
        assert!(error.contains("source went away"), "{error}");
    }

    fn active_link_entry_at(link: Link, interface_id: InterfaceId) -> ActiveLink {
        ActiveLink {
            link,
            _interface_id: interface_id,
            interface_owner: None,
            endpoint_authority: None,
            channel: None,
            inbound_resources: HashMap::new(),
            outbound_resources: HashMap::new(),
            outbound_split_queues: HashMap::new(),
            inbound_split_resources: HashMap::new(),
            segment_routing: HashMap::new(),
            inbound_spools: HashMap::new(),
            packet_delivery: None,
        }
    }

    fn own_test_endpoint(manager: &mut LinkManager, link_id: [u8; 16]) {
        let active = manager.active_links.get(&link_id).unwrap();
        let generation = manager.next_endpoint_generation;
        manager.next_endpoint_generation = manager.next_endpoint_generation.wrapping_add(1).max(1);
        manager
            .active_endpoint_generations
            .insert(link_id, generation);
        manager.owned_endpoint_bindings.insert(
            link_id,
            ResponderEndpointOwnership {
                binding: LinkEndpointBinding {
                    link_id,
                    interface_owner: active.interface_owner,
                    interface_id: active._interface_id,
                    role: LinkManager::endpoint_role(active.link.role()),
                },
                generation,
            },
        );
    }

    #[test]
    fn responder_binds_request_interface_before_registering_and_proving_link() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let identity = Identity::new();
        let destination_hash =
            Destination::hash_from_name_and_identity("endpoint.binding", Some(&identity.hash));
        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager = LinkManager::with_destination(
            transport_tx,
            event_rx,
            &identity,
            "endpoint.binding",
            identity.get_signing_key(),
        );
        assert_eq!(manager.destination_hash, destination_hash);

        let (initiator, request_data) = stamped_initiator(destination_hash, 1);
        let raw = link_request_raw(destination_hash, &request_data);
        manager.handle_link_request(&raw, 73);

        let TransportMessage::BindLinkEndpoint {
            binding,
            lifecycle_tx,
            result_tx,
        } = transport_rx.try_recv().expect("endpoint bind")
        else {
            panic!("binding must precede responder registration");
        };
        assert_eq!(binding.link_id, initiator.link_id);
        assert_eq!(binding.interface_id, 73);
        assert_eq!(binding.role, LinkEndpointRole::Responder);
        let _ = result_tx.send(LinkEndpointBindResult::Bound);
        std::mem::forget(lifecycle_tx);
        assert!(manager.poll_link_endpoints());

        assert!(matches!(
            transport_rx.try_recv(),
            Ok(TransportMessage::RegisterLink {
                link_id,
                interface_id: 73,
                initiator: false,
                ..
            }) if link_id == initiator.link_id
        ));
        assert!(matches!(
            transport_rx.try_recv(),
            Ok(TransportMessage::OutboundAttached {
                interface_id: 73,
                ..
            })
        ));
        assert_eq!(manager.link_interface(&initiator.link_id), Some(73));
    }

    #[test]
    fn link_interface_command_answers_an_inbound_links_interface() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let identity = Identity::new();
        let destination_hash =
            Destination::hash_from_name_and_identity("endpoint.binding", Some(&identity.hash));
        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager = LinkManager::with_destination(
            transport_tx,
            event_rx,
            &identity,
            "endpoint.binding",
            identity.get_signing_key(),
        );
        let (initiator, request_data) = stamped_initiator(destination_hash, 1);
        manager.handle_link_request(&link_request_raw(destination_hash, &request_data), 41);
        let Ok(TransportMessage::BindLinkEndpoint {
            lifecycle_tx,
            result_tx,
            ..
        }) = transport_rx.try_recv()
        else {
            panic!("responder must bind its endpoint first");
        };
        let _ = result_tx.send(LinkEndpointBindResult::Bound);
        std::mem::forget(lifecycle_tx);
        assert!(manager.poll_link_endpoints());

        let ask = |manager: &mut LinkManager, link_id: [u8; 16]| {
            let (result_tx, mut result_rx) = oneshot::channel();
            assert!(
                manager.handle_command(LinkManagerCommand::LinkInterface { link_id, result_tx })
            );
            result_rx.try_recv().expect("answered at once")
        };
        assert_eq!(ask(&mut manager, initiator.link_id), Some(41));
        assert_eq!(ask(&mut manager, [0x5a; 16]), None);
    }

    #[test]
    fn responder_counts_lrproof_as_link_outbound() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        // Link.py prove() sends LRPROOF as Link traffic, so a keepalive before
        // LRRTT finds recent outbound and the 360 s default interval: no echo.
        let identity = Identity::new();
        let destination_hash =
            Destination::hash_from_name_and_identity("endpoint.binding", Some(&identity.hash));
        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager = LinkManager::with_destination(
            transport_tx,
            event_rx,
            &identity,
            "endpoint.binding",
            identity.get_signing_key(),
        );
        let (initiator, request_data) = stamped_initiator(destination_hash, 1);
        let link_id = initiator.link_id;
        manager.handle_link_request(&link_request_raw(destination_hash, &request_data), 73);
        let Ok(TransportMessage::BindLinkEndpoint {
            lifecycle_tx,
            result_tx,
            ..
        }) = transport_rx.try_recv()
        else {
            panic!("responder must bind its endpoint first");
        };
        let _ = result_tx.send(LinkEndpointBindResult::Bound);
        std::mem::forget(lifecycle_tx);
        assert!(manager.poll_link_endpoints());
        assert!(matches!(
            transport_rx.try_recv(),
            Ok(TransportMessage::RegisterLink { .. })
        ));
        let Ok(TransportMessage::OutboundAttached { request, .. }) = transport_rx.try_recv() else {
            panic!("LRPROOF must follow registration");
        };
        let (_, offset) = rns_wire::header::PacketHeader::unpack(&request.raw).unwrap();
        let proof_len = (request.raw.len() - offset) as u64;

        let link = &manager.active_links.get(&link_id).unwrap().link;
        assert_eq!(link.state, LinkState::Handshake);
        let (tx_bytes, _, tx_count, _) = link.traffic_stats();
        assert_eq!((tx_bytes, tx_count), (proof_len, 1));

        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::Keepalive,
        };
        let mut keepalive = header.pack();
        keepalive.push(rns_link::constants::KEEPALIVE_REQUEST);
        manager.handle_inbound_packet(&keepalive, 73);
        assert!(
            next_transport_message(&mut transport_rx).is_err(),
            "a handshake responder must not echo within the default keepalive interval"
        );

        let active = manager.active_links.get_mut(&link_id).unwrap();
        active.link.keepalive.last_outbound =
            Some(ago_or_skip!(active.link.keepalive.keepalive_interval));
        manager.handle_inbound_packet(&keepalive, 73);
        assert!(matches!(
            next_transport_message(&mut transport_rx).unwrap(),
            TransportMessage::Outbound(OutboundRequest { raw, destination_hash })
                if destination_hash == link_id
                    && raw.last() == Some(&rns_link::constants::KEEPALIVE_RESPONSE)
        ));
    }

    #[test]
    fn responder_bind_failure_closes_unbound_link_owner() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let identity = Identity::new();
        let destination_hash =
            Destination::hash_from_name_and_identity("endpoint.bind-failure", Some(&identity.hash));
        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager = LinkManager::with_destination(
            transport_tx,
            event_rx,
            &identity,
            "endpoint.bind-failure",
            identity.get_signing_key(),
        );
        let (initiator, request_data) = stamped_initiator(destination_hash, 1);
        manager.handle_link_request(&link_request_raw(destination_hash, &request_data), 99);

        let TransportMessage::BindLinkEndpoint {
            lifecycle_tx,
            result_tx,
            ..
        } = transport_rx.try_recv().expect("endpoint bind")
        else {
            panic!("first responder command must bind the endpoint");
        };
        let _ = result_tx.send(LinkEndpointBindResult::InterfaceUnavailable);
        std::mem::forget(lifecycle_tx);
        assert!(manager.poll_link_endpoints());
        assert_eq!(manager.active_link_count(), 0);
        assert_eq!(manager.link_interface(&initiator.link_id), None);
    }

    #[test]
    fn terminal_lifecycle_between_bind_polls_cancels_exact_candidate() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let identity = Identity::new();
        let destination_hash = Destination::hash_from_name_and_identity(
            "endpoint.bind-terminal-race",
            Some(&identity.hash),
        );
        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager = LinkManager::with_destination(
            transport_tx,
            event_rx,
            &identity,
            "endpoint.bind-terminal-race",
            identity.get_signing_key(),
        );
        let (initiator, request_data) = stamped_initiator(destination_hash, 1);
        let link_id = initiator.link_id;
        manager.handle_link_request(&link_request_raw(destination_hash, &request_data), 41);

        let TransportMessage::BindLinkEndpoint {
            binding,
            result_tx,
            lifecycle_tx: _,
        } = transport_rx.try_recv().expect("endpoint bind")
        else {
            panic!("first responder command must bind the endpoint");
        };
        assert_eq!(binding.link_id, link_id);
        assert_eq!(binding.interface_id, 41);
        assert!(
            !manager.poll_link_endpoints(),
            "first bind poll must be empty"
        );

        for wrong_binding in [
            LinkEndpointBinding {
                interface_id: 42,
                ..binding
            },
            LinkEndpointBinding {
                role: LinkEndpointRole::Initiator,
                ..binding
            },
        ] {
            manager
                .endpoint_lifecycle_tx
                .send(LinkEndpointLifecycleEvent {
                    binding: wrong_binding,
                    reason: rns_transport::messages::LinkEndpointTerminalReason::Unbound,
                    dropped_packets: 0,
                })
                .unwrap();
        }
        assert!(manager.drain_endpoint_lifecycle());
        assert_eq!(manager.active_link_count(), 1);
        assert!(manager.pending_endpoint_binds.contains_key(&link_id));

        // The actor resolves Bind, then immediately terminates the exact
        // endpoint. Force the lifecycle consumer to win the cross-channel
        // race before the next Bind-result poll.
        let _ = result_tx.send(LinkEndpointBindResult::Bound);
        manager
            .endpoint_lifecycle_tx
            .send(LinkEndpointLifecycleEvent {
                binding,
                reason: rns_transport::messages::LinkEndpointTerminalReason::InterfaceRemoved,
                dropped_packets: 0,
            })
            .unwrap();
        assert!(manager.drain_endpoint_lifecycle());
        assert_eq!(manager.active_link_count(), 0);
        assert!(manager.pending_endpoint_binds.contains_key(&link_id));
        assert!(transport_rx.try_recv().is_err());

        assert!(manager.poll_link_endpoints());
        assert!(manager.pending_endpoint_binds.is_empty());
        assert!(!manager.owned_endpoint_bindings.contains_key(&link_id));
        let TransportMessage::UnbindLinkEndpoint {
            link_id: cleanup_link_id,
            role,
            result_tx,
        } = transport_rx
            .try_recv()
            .expect("late Bound must release the terminal endpoint")
        else {
            panic!("terminal pending Bind must not publish RegisterLink or LRPROOF");
        };
        assert_eq!(cleanup_link_id, link_id);
        assert_eq!(role, LinkEndpointRole::Responder);
        assert!(transport_rx.try_recv().is_err());

        let _ = result_tx.send(LinkEndpointUnbindResult::NotBound);
        assert!(manager.poll_link_endpoints());
        let TransportMessage::Rpc { response_tx, .. } = transport_rx
            .try_recv()
            .expect("terminal candidate cleanup barrier")
        else {
            panic!("unpublished terminal candidate must finish with an actor barrier");
        };
        assert!(transport_rx.try_recv().is_err());
        let _ = response_tx.send(rns_transport::messages::TransportQueryResponse::BoolResult(
            false,
        ));
        assert!(manager.poll_link_endpoints());
        assert!(!manager.endpoint_tombstones.contains_key(&link_id));
    }

    #[test]
    fn responder_bind_conflict_publishes_no_handshake_or_foreign_cleanup() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        for result in [
            LinkEndpointBindResult::AlreadyBound,
            LinkEndpointBindResult::Conflict {
                interface_id: 17,
                role: LinkEndpointRole::Responder,
            },
        ] {
            let identity = Identity::new();
            let destination_hash = Destination::hash_from_name_and_identity(
                "endpoint.bind-conflict",
                Some(&identity.hash),
            );
            let (transport_tx, mut transport_rx) = mpsc::channel(16);
            let (_event_tx, event_rx) = mpsc::channel(16);
            let mut manager = LinkManager::with_destination(
                transport_tx,
                event_rx,
                &identity,
                "endpoint.bind-conflict",
                identity.get_signing_key(),
            );
            let (initiator, request_data) = stamped_initiator(destination_hash, 1);
            manager.handle_link_request(&link_request_raw(destination_hash, &request_data), 17);

            let TransportMessage::BindLinkEndpoint {
                lifecycle_tx,
                result_tx,
                ..
            } = transport_rx.try_recv().expect("endpoint bind")
            else {
                panic!("first command must be the isolated bind attempt");
            };
            let _ = result_tx.send(result);
            drop(lifecycle_tx);
            assert!(manager.poll_link_endpoints());

            assert_eq!(manager.active_link_count(), 0);
            assert!(
                !manager
                    .owned_endpoint_bindings
                    .contains_key(&initiator.link_id)
            );
            assert!(manager.pending_link_control.is_empty());
            assert!(manager.pending_endpoint_cleanups.is_empty());
            assert!(
                transport_rx.try_recv().is_err(),
                "conflict must emit no RegisterLink, LRPROOF, unbind, or deregistration"
            );
        }
    }

    #[tokio::test]
    async fn responder_conflict_leaves_preexisting_transport_endpoint_usable() {
        let _stamps = crate::destination_stamper::test_settings::shared().await;
        let (actor, transport_tx) = rns_transport::actor::TransportActor::new();
        let actor_task = tokio::spawn(actor.run());
        let (interface_tx, mut interface_rx) = mpsc::channel(8);
        let entry = rns_transport::messages::InterfaceEntry::new(
            "existing-link-owner".into(),
            rns_transport::constants::InterfaceMode::Gateway,
            rns_transport::constants::InterfaceDirection::bidirectional(),
            115_200,
            500,
            interface_tx,
        );
        let interface_owner = entry.owner.id();
        transport_tx
            .send(TransportMessage::RegisterInterface { id: 17, entry })
            .await
            .unwrap();

        let identity = Identity::new();
        let destination_hash = Destination::hash_from_name_and_identity(
            "endpoint.actor-conflict",
            Some(&identity.hash),
        );
        let (initiator, request_data) = Link::new_initiator(destination_hash, 1);
        let link_id = initiator.link_id;
        let (existing_lifecycle_tx, mut existing_lifecycle_rx) = mpsc::unbounded_channel();
        let (bind_result_tx, bind_result_rx) = oneshot::channel();
        transport_tx
            .send(TransportMessage::BindLinkEndpoint {
                binding: LinkEndpointBinding {
                    link_id,
                    interface_owner: Some(interface_owner),
                    interface_id: 17,
                    role: LinkEndpointRole::Responder,
                },
                lifecycle_tx: existing_lifecycle_tx,
                result_tx: bind_result_tx,
            })
            .await
            .unwrap();
        assert_eq!(bind_result_rx.await.unwrap(), LinkEndpointBindResult::Bound);

        let (_event_tx, event_rx) = mpsc::channel(8);
        let mut manager = LinkManager::with_destination(
            transport_tx.clone(),
            event_rx,
            &identity,
            "endpoint.actor-conflict",
            identity.get_signing_key(),
        );
        manager.handle_link_request_with_metrics(
            &link_request_raw(destination_hash, &request_data),
            17,
            Some(interface_owner),
            Default::default(),
        );
        for _ in 0..100 {
            manager.poll_link_endpoints();
            if manager.pending_endpoint_binds.is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(manager.pending_endpoint_binds.is_empty());
        assert_eq!(manager.active_link_count(), 0);
        assert!(
            interface_rx.try_recv().is_err(),
            "conflicting manager must not publish LRPROOF"
        );
        assert!(matches!(
            existing_lifecycle_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));

        let raw = Bytes::from(LinkManager::build_link_data_packet(
            link_id,
            rns_wire::context::PacketContext::None,
            b"still owned",
        ));
        let (send_result_tx, send_result_rx) = oneshot::channel();
        transport_tx
            .send(TransportMessage::SendLinkEndpoint {
                link_id,
                role: LinkEndpointRole::Responder,
                request: OutboundRequest {
                    raw: raw.clone(),
                    destination_hash: link_id,
                },
                result_tx: send_result_tx,
            })
            .await
            .unwrap();
        assert!(matches!(
            send_result_rx.await.unwrap(),
            LinkEndpointSendResult::Sent | LinkEndpointSendResult::Queued { .. }
        ));
        assert_eq!(interface_rx.recv().await, Some(raw));
        assert!(matches!(
            existing_lifecycle_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));

        let (unbind_result_tx, unbind_result_rx) = oneshot::channel();
        transport_tx
            .send(TransportMessage::UnbindLinkEndpoint {
                link_id,
                role: LinkEndpointRole::Responder,
                result_tx: unbind_result_tx,
            })
            .await
            .unwrap();
        assert_eq!(
            unbind_result_rx.await.unwrap(),
            LinkEndpointUnbindResult::Unbound
        );
        let _ = transport_tx.send(TransportMessage::Shutdown).await;
        actor_task.await.unwrap();
    }

    #[test]
    fn late_bound_result_releases_only_the_unpublished_endpoint() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let identity = Identity::new();
        let destination_hash =
            Destination::hash_from_name_and_identity("endpoint.late-bound", Some(&identity.hash));
        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager = LinkManager::with_destination(
            transport_tx,
            event_rx,
            &identity,
            "endpoint.late-bound",
            identity.get_signing_key(),
        );
        let (initiator, request_data) = stamped_initiator(destination_hash, 1);
        manager.handle_link_request(&link_request_raw(destination_hash, &request_data), 23);

        let TransportMessage::BindLinkEndpoint {
            lifecycle_tx,
            result_tx,
            ..
        } = transport_rx.try_recv().expect("endpoint bind")
        else {
            panic!("expected isolated endpoint bind");
        };
        assert!(manager.close_active_link(
            initiator.link_id,
            CloseReason::DestinationClosed,
            false
        ));
        assert!(transport_rx.try_recv().is_err());

        let _ = result_tx.send(LinkEndpointBindResult::Bound);
        std::mem::forget(lifecycle_tx);
        assert!(manager.poll_link_endpoints());
        let TransportMessage::UnbindLinkEndpoint {
            link_id,
            role,
            result_tx,
        } = transport_rx.try_recv().expect("late ownership cleanup")
        else {
            panic!("late Bound must transfer into exact cleanup");
        };
        assert_eq!(link_id, initiator.link_id);
        assert_eq!(role, LinkEndpointRole::Responder);
        manager
            .endpoint_lifecycle_tx
            .send(LinkEndpointLifecycleEvent {
                binding: LinkEndpointBinding {
                    link_id,
                    interface_owner: None,
                    interface_id: 23,
                    role,
                },
                reason: rns_transport::messages::LinkEndpointTerminalReason::Unbound,
                dropped_packets: 0,
            })
            .unwrap();
        let _ = result_tx.send(LinkEndpointUnbindResult::Unbound);
        assert!(manager.poll_link_endpoints());
        let TransportMessage::Rpc { response_tx, .. } =
            transport_rx.try_recv().expect("cleanup ordering barrier")
        else {
            panic!("unpublished endpoint cleanup must end with an actor barrier");
        };
        let _ = response_tx.send(rns_transport::messages::TransportQueryResponse::BoolResult(
            false,
        ));
        assert!(manager.poll_link_endpoints());
        assert!(!manager.endpoint_tombstones.contains_key(&initiator.link_id));
        assert!(
            transport_rx.try_recv().is_err(),
            "unpublished candidate must not deregister a different local Link role"
        );
    }

    #[test]
    fn responder_rejects_wrong_interface_before_link_delivery() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (initiator, responder) = handshaken_link_pair();
        let link_id = responder.link_id;
        let (transport_tx, mut transport_rx) = mpsc::channel(8);
        let (_event_tx, event_rx) = mpsc::channel(8);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0x77; 16], None);
        let (packet_tx, mut packet_rx) = mpsc::unbounded_channel();
        manager.set_link_packet_channel(packet_tx).unwrap();
        manager
            .active_links
            .insert(link_id, active_link_entry_at(responder, 7));

        let encrypted = initiator.encrypt(b"wrong interface").unwrap();
        let raw = LinkManager::build_link_data_packet(
            link_id,
            rns_wire::context::PacketContext::None,
            &encrypted,
        );
        manager.handle_inbound_packet(&raw, 8);

        assert!(packet_rx.try_recv().is_err());
        assert!(transport_rx.try_recv().is_err());
        assert_eq!(manager.active_link_count(), 1);
        assert_eq!(manager.link_interface(&link_id), Some(7));
    }

    #[test]
    fn responder_endpoint_terminal_closes_only_exact_link_owner() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (_initiator, responder) = handshaken_link_pair();
        let link_id = responder.link_id;
        let (transport_tx, _transport_rx) = mpsc::channel(8);
        let (_event_tx, event_rx) = mpsc::channel(8);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0x77; 16], None);
        manager
            .active_links
            .insert(link_id, active_link_entry_at(responder, 9));
        own_test_endpoint(&mut manager, link_id);

        manager.handle_endpoint_terminal(LinkEndpointLifecycleEvent {
            binding: LinkEndpointBinding {
                link_id,
                interface_owner: None,
                interface_id: 9,
                role: LinkEndpointRole::Responder,
            },
            reason: rns_transport::messages::LinkEndpointTerminalReason::InterfaceRemoved,
            dropped_packets: 2,
        });

        assert_eq!(manager.active_link_count(), 0);
        assert_eq!(manager.link_interface(&link_id), None);
    }

    #[test]
    fn stale_generation_lifecycle_cannot_close_current_active_state() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (_initiator, responder) = handshaken_link_pair();
        let link_id = responder.link_id;
        let (transport_tx, _transport_rx) = mpsc::channel(8);
        let (_event_tx, event_rx) = mpsc::channel(8);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0x77; 16], None);
        manager
            .active_links
            .insert(link_id, active_link_entry_at(responder, 9));
        own_test_endpoint(&mut manager, link_id);
        let stale_binding = manager.owned_endpoint_bindings[&link_id].binding;
        manager.active_endpoint_generations.insert(
            link_id,
            manager.owned_endpoint_bindings[&link_id].generation + 1,
        );

        manager.handle_endpoint_terminal(LinkEndpointLifecycleEvent {
            binding: stale_binding,
            reason: rns_transport::messages::LinkEndpointTerminalReason::Unbound,
            dropped_packets: 0,
        });

        assert_eq!(manager.active_link_count(), 1);
        assert_eq!(manager.link_interface(&link_id), Some(9));
    }

    #[test]
    fn responder_staged_send_rejection_closes_exact_link_owner() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (_initiator, responder) = handshaken_link_pair();
        let link_id = responder.link_id;
        let (transport_tx, mut transport_rx) = mpsc::channel(8);
        let (_event_tx, event_rx) = mpsc::channel(8);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0x77; 16], None);
        manager
            .active_links
            .insert(link_id, active_link_entry_at(responder, 10));
        own_test_endpoint(&mut manager, link_id);

        manager
            .send_link_packet(&link_id, b"must fail closed")
            .unwrap();
        let TransportMessage::SendLinkEndpoint {
            role, result_tx, ..
        } = transport_rx.try_recv().expect("typed endpoint send")
        else {
            panic!("established traffic must use the typed endpoint");
        };
        assert_eq!(role, LinkEndpointRole::Responder);
        let _ = result_tx.send(LinkEndpointSendResult::NotBound);

        assert!(manager.poll_link_endpoints());
        assert_eq!(manager.active_link_count(), 0);
        assert!(manager.pending_endpoint_sends.is_empty());
        let TransportMessage::UnbindLinkEndpoint { result_tx, .. } =
            transport_rx.try_recv().unwrap()
        else {
            panic!("send rejection must release the exact endpoint first");
        };
        let _ = result_tx.send(LinkEndpointUnbindResult::Unbound);
        assert!(manager.poll_link_endpoints());
        assert!(matches!(
            next_transport_message(&mut transport_rx),
            Ok(TransportMessage::DeregisterDestination { hash }) if hash == link_id
        ));
    }

    #[test]
    fn responder_send_dropped_by_a_full_link_fifo_keeps_the_link() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (_initiator, responder) = handshaken_link_pair();
        let link_id = responder.link_id;
        let (transport_tx, mut transport_rx) = mpsc::channel(8);
        let (_event_tx, event_rx) = mpsc::channel(8);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0x77; 16], None);
        manager
            .active_links
            .insert(link_id, active_link_entry_at(responder, 10));
        own_test_endpoint(&mut manager, link_id);

        for result in [
            LinkEndpointSendResult::DroppedBackpressure,
            LinkEndpointSendResult::Sent,
        ] {
            manager.send_link_packet(&link_id, b"datagram").unwrap();
            let TransportMessage::SendLinkEndpoint { result_tx, .. } =
                transport_rx.try_recv().expect("typed endpoint send")
            else {
                panic!("established traffic must use the typed endpoint");
            };
            let _ = result_tx.send(result);
            manager.poll_link_endpoints();
            assert_eq!(
                manager.active_link_count(),
                1,
                "{result:?} must keep the Link"
            );
            assert!(manager.pending_endpoint_sends.is_empty());
            assert!(
                transport_rx.try_recv().is_err(),
                "{result:?} must not release the endpoint"
            );
        }
    }

    #[test]
    fn responder_packet_without_receipt_reports_admission_and_accounts_nothing() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        use crate::link_session::PacketAdmission;
        let (_initiator, responder) = handshaken_link_pair();
        let link_id = responder.link_id;
        let (transport_tx, mut transport_rx) = mpsc::channel(8);
        let (_event_tx, event_rx) = mpsc::channel(8);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0x77; 16], None);
        let (accounting_tx, mut accounting_rx) = mpsc::unbounded_channel();
        manager.set_accounting_event_channel(accounting_tx);
        manager
            .active_links
            .insert(link_id, active_link_entry_at(responder, 10));
        own_test_endpoint(&mut manager, link_id);

        for (answer, expected) in [
            (LinkEndpointSendResult::Sent, PacketAdmission::Sent),
            (
                LinkEndpointSendResult::Queued { depth: 2 },
                PacketAdmission::Queued { depth: 2 },
            ),
            (
                LinkEndpointSendResult::DroppedBackpressure,
                PacketAdmission::Dropped,
            ),
        ] {
            let mut admission = manager
                .send_link_packet_without_receipt(&link_id, b"datagram")
                .unwrap();
            let TransportMessage::SendLinkEndpoint { result_tx, .. } =
                transport_rx.try_recv().expect("typed endpoint send")
            else {
                panic!("established traffic must use the typed endpoint");
            };
            let _ = result_tx.send(answer);
            manager.poll_link_endpoints();
            assert_eq!(admission.try_recv().unwrap().unwrap(), expected);
            assert_eq!(manager.active_link_count(), 1);
        }
        assert!(
            accounting_rx.try_recv().is_err(),
            "no receipt, no proof wait"
        );

        // The command the bridge server sends answers the same way.
        let (reply, mut admission) = oneshot::channel();
        assert!(
            manager.handle_command(LinkManagerCommand::SendLinkPacketWithoutReceipt {
                link_id,
                payload: b"datagram".to_vec(),
                result_tx: Some(reply),
            })
        );
        let TransportMessage::SendLinkEndpoint { result_tx, .. } = transport_rx.try_recv().unwrap()
        else {
            panic!("typed endpoint send");
        };
        let _ = result_tx.send(LinkEndpointSendResult::Sent);
        manager.poll_link_endpoints();
        assert_eq!(
            admission.try_recv().unwrap().unwrap(),
            PacketAdmission::Sent
        );
        let (reply, mut refused) = oneshot::channel();
        manager.handle_command(LinkManagerCommand::SendLinkPacketWithoutReceipt {
            link_id: [0xEE; 16],
            payload: b"datagram".to_vec(),
            result_tx: Some(reply),
        });
        assert!(matches!(
            refused.try_recv().unwrap(),
            Err(LinkSendError::LinkNotFound)
        ));

        // A terminated endpoint still ends the Link, as for any send.
        let mut admission = manager
            .send_link_packet_without_receipt(&link_id, b"datagram")
            .unwrap();
        let TransportMessage::SendLinkEndpoint { result_tx, .. } = transport_rx.try_recv().unwrap()
        else {
            panic!("typed endpoint send");
        };
        let _ = result_tx.send(LinkEndpointSendResult::NotBound);
        manager.poll_link_endpoints();
        assert!(matches!(
            admission.try_recv().unwrap(),
            Err(LinkSendError::TransportUnavailable)
        ));
        assert_eq!(manager.active_link_count(), 0);
    }

    #[tokio::test]
    async fn dispatched_packet_without_receipt_reports_sent_and_accounts_nothing() {
        let _stamps = crate::destination_stamper::test_settings::shared().await;
        use crate::link_session::PacketAdmission;
        use rns_transport::actor::TransportActor;
        use rns_transport::constants::{InterfaceDirection, InterfaceMode};
        use rns_transport::messages::{InterfaceEntry, TimerTick};
        use std::time::Duration;

        let (_initiator, mut responder) = handshaken_link_pair();
        responder.rtt = Some(Duration::from_millis(1));
        let link_id = responder.link_id;
        let (actor, transport_tx) = TransportActor::new();
        let (driver_tx, mut driver_rx) = mpsc::channel(1);
        driver_tx.try_send(Bytes::from_static(b"occupied")).unwrap();
        let entry = InterfaceEntry::new(
            "bounded runtime test driver".to_string(),
            InterfaceMode::Full,
            InterfaceDirection::bidirectional(),
            3_515,
            500,
            driver_tx,
        );
        let interface_owner = entry.owner.id();
        transport_tx
            .try_send(TransportMessage::RegisterInterface { id: 7, entry })
            .unwrap();
        let dispatch = actor.link_endpoint_dispatch_handle();
        let actor_task = tokio::spawn(actor.run());
        actor_settled(&transport_tx).await;
        let (_, event_rx) = mpsc::channel(16);
        let mut manager = LinkManager::new(transport_tx.clone(), event_rx, [0xCA; 16], None);
        manager.set_link_endpoint_dispatch_handle(dispatch.clone());
        let mut active = active_link_entry_at(responder, 7);
        active.interface_owner = Some(interface_owner);
        manager.active_links.insert(link_id, active);
        own_test_endpoint(&mut manager, link_id);
        let token = dispatch
            .try_bind(
                manager.owned_endpoint_bindings[&link_id].binding,
                manager.endpoint_lifecycle_tx.clone(),
            )
            .unwrap()
            .await
            .unwrap()
            .unwrap();
        manager.endpoint_dispatch_tokens.insert(link_id, token);
        let (accounting_tx, mut accounting_rx) = mpsc::unbounded_channel();
        manager.set_accounting_event_channel(accounting_tx);

        let mut admission = manager
            .send_link_packet_without_receipt(&link_id, b"datagram")
            .unwrap();
        actor_settled(&transport_tx).await;
        manager.poll_link_endpoints();
        assert!(
            admission.try_recv().is_err(),
            "waits in the FIFO behind the busy driver"
        );

        assert_eq!(driver_rx.recv().await.unwrap(), b"occupied"[..]);
        transport_tx
            .send(TransportMessage::Tick(TimerTick))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), driver_rx.recv())
            .await
            .unwrap()
            .unwrap();
        actor_settled(&transport_tx).await;
        manager.poll_link_endpoints();
        assert_eq!(
            admission.try_recv().unwrap().unwrap(),
            PacketAdmission::Sent
        );
        assert!(
            accounting_rx.try_recv().is_err(),
            "no receipt, no proof wait"
        );
        assert_eq!(manager.active_link_count(), 1);
        actor_task.abort();
    }

    #[tokio::test]
    async fn responder_best_effort_media_uses_typed_endpoint_and_reports_drop() {
        let _stamps = crate::destination_stamper::test_settings::shared().await;
        let (_initiator, responder) = handshaken_link_pair();
        let link_id = responder.link_id;
        let (transport_tx, mut transport_rx) = mpsc::channel(8);
        let (_event_tx, event_rx) = mpsc::channel(8);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0x77; 16], None);
        manager
            .active_links
            .insert(link_id, active_link_entry_at(responder, 11));

        let send = tokio::spawn(async move {
            manager
                .send_link_packet_best_effort(&link_id, b"realtime")
                .await
        });
        let TransportMessage::SendLinkEndpointBestEffort {
            role,
            request,
            result_tx,
            ..
        } = transport_rx
            .recv()
            .await
            .expect("best-effort endpoint packet")
        else {
            panic!("media must not use generic routing");
        };
        assert_eq!(role, LinkEndpointRole::Responder);
        assert_eq!(request.destination_hash, link_id);
        let _ = result_tx.send(LinkEndpointSendResult::DroppedBackpressure);

        let (_receipt, outcome) = send.await.unwrap().unwrap();
        assert_eq!(outcome, LinkEndpointSendResult::DroppedBackpressure);
    }

    #[test]
    fn responder_close_is_atomic_and_does_not_preempt_teardown_cleanup() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (_initiator, responder) = handshaken_link_pair();
        let link_id = responder.link_id;
        let (transport_tx, mut transport_rx) = mpsc::channel(8);
        let (_event_tx, event_rx) = mpsc::channel(8);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0x77; 16], None);
        manager
            .active_links
            .insert(link_id, active_link_entry_at(responder, 12));
        own_test_endpoint(&mut manager, link_id);

        assert!(manager.close_link(link_id, CloseReason::DestinationClosed, true));
        let TransportMessage::SendLinkEndpointAndUnbind {
            link_id: closed,
            role,
            result_tx,
            ..
        } = transport_rx.try_recv().expect("atomic endpoint close")
        else {
            panic!("LINKCLOSE and unbind must be one ordered transport operation");
        };
        assert_eq!(closed, link_id);
        assert_eq!(role, LinkEndpointRole::Responder);
        assert!(
            transport_rx.try_recv().is_err(),
            "atomic close owns unbind and destination cleanup after FIFO drain"
        );

        let _ = result_tx.send(LinkEndpointSendResult::Queued { depth: 1 });
        assert!(manager.poll_link_endpoints());
        assert!(manager.pending_endpoint_sends.is_empty());
        assert!(transport_rx.try_recv().is_err());
    }

    #[test]
    fn rejected_atomic_close_falls_back_to_explicit_cleanup() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (_initiator, responder) = handshaken_link_pair();
        let link_id = responder.link_id;
        let (transport_tx, mut transport_rx) = mpsc::channel(8);
        let (_event_tx, event_rx) = mpsc::channel(8);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0x77; 16], None);
        manager
            .active_links
            .insert(link_id, active_link_entry_at(responder, 12));
        own_test_endpoint(&mut manager, link_id);

        assert!(manager.close_link(link_id, CloseReason::DestinationClosed, true));
        let TransportMessage::SendLinkEndpointAndUnbind { result_tx, .. } =
            transport_rx.try_recv().expect("atomic endpoint close")
        else {
            panic!("LINKCLOSE and unbind must be one ordered transport operation");
        };
        let _ = result_tx.send(LinkEndpointSendResult::NotBound);
        assert!(manager.poll_link_endpoints());
        assert!(manager.pending_endpoint_sends.is_empty());
        let TransportMessage::UnbindLinkEndpoint { result_tx, .. } =
            transport_rx.try_recv().unwrap()
        else {
            panic!("rejected atomic close must fall back to explicit unbind");
        };
        let _ = result_tx.send(LinkEndpointUnbindResult::NotBound);
        assert!(manager.poll_link_endpoints());
        assert!(matches!(
            next_transport_message(&mut transport_rx),
            Ok(TransportMessage::DeregisterDestination { hash }) if hash == link_id
        ));
    }

    #[tokio::test]
    async fn shutdown_drains_owned_endpoint_cleanup_after_ingress_backpressure() {
        let _stamps = crate::destination_stamper::test_settings::shared().await;
        let (_initiator, responder) = handshaken_link_pair();
        let link_id = responder.link_id;
        let (transport_tx, mut transport_rx) = mpsc::channel(1);
        transport_tx.send(TransportMessage::Shutdown).await.unwrap();
        let (_event_tx, event_rx) = mpsc::channel(1);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0x77; 16], None);
        manager
            .active_links
            .insert(link_id, active_link_entry_at(responder, 12));
        own_test_endpoint(&mut manager, link_id);
        let old_ownership = manager.owned_endpoint_bindings[&link_id];
        let lifecycle_tx = manager.endpoint_lifecycle_tx.clone();

        let shutdown = tokio::spawn(async move {
            manager.drain_shutdown_link_ownership().await;
        });
        assert!(matches!(
            transport_rx.recv().await,
            Some(TransportMessage::Shutdown)
        ));
        let Some(TransportMessage::UnbindLinkEndpoint {
            link_id: unbound,
            role,
            result_tx,
        }) = transport_rx.recv().await
        else {
            panic!("shutdown must retain the endpoint unbind while ingress is full");
        };
        assert_eq!(unbound, link_id);
        assert_eq!(role, LinkEndpointRole::Responder);
        assert!(!shutdown.is_finished());
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(10), transport_rx.recv())
                .await
                .is_err(),
            "shutdown must await unbind ownership before deregistering"
        );
        lifecycle_tx
            .send(LinkEndpointLifecycleEvent {
                binding: old_ownership.binding,
                reason: rns_transport::messages::LinkEndpointTerminalReason::Unbound,
                dropped_packets: 0,
            })
            .unwrap();
        let _ = result_tx.send(LinkEndpointUnbindResult::Unbound);
        assert!(matches!(
            transport_rx.recv().await,
            Some(TransportMessage::DeregisterDestination { hash }) if hash == link_id
        ));
        let Some(TransportMessage::Rpc { response_tx, .. }) = transport_rx.recv().await else {
            panic!("shutdown cleanup must await an actor ordering barrier");
        };
        let _ = response_tx.send(rns_transport::messages::TransportQueryResponse::BoolResult(
            false,
        ));
        shutdown.await.unwrap();
    }

    #[test]
    fn same_id_local_replay_waits_for_old_cleanup_generation_barrier() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let destination_hash = [0xD7; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_public = identity_key.public_key();
        let (mut initiator, request_data) = stamped_initiator(destination_hash, 1);
        let (mut responder, proof) =
            Link::new_responder(&request_data, &identity_key, destination_hash, 1).unwrap();
        let rtt = initiator
            .validate_proof(&proof, &identity_public, &identity_public.to_bytes())
            .unwrap();
        responder.receive_rtt_packet(&rtt).unwrap();
        let link_id = responder.link_id;
        // Transport's private in-process responder sentinel.
        let interface_id = InterfaceId::MAX - 1;
        let replay = link_request_raw(destination_hash, &request_data);

        let (transport_tx, mut transport_rx) = mpsc::channel(1);
        transport_tx.try_send(TransportMessage::Shutdown).unwrap();
        let (_event_tx, event_rx) = mpsc::channel(1);
        let mut manager =
            LinkManager::new(transport_tx, event_rx, destination_hash, Some(identity_key));
        manager
            .active_links
            .insert(link_id, active_link_entry_at(responder, interface_id));
        own_test_endpoint(&mut manager, link_id);
        let old_ownership = manager.owned_endpoint_bindings[&link_id];

        assert!(manager.close_active_link(link_id, CloseReason::DestinationClosed, false));
        manager.handle_link_request(&replay, interface_id);
        assert_eq!(manager.active_link_count(), 0);
        assert!(manager.pending_endpoint_binds.is_empty());
        assert!(manager.endpoint_tombstones.contains_key(&link_id));

        assert!(matches!(
            transport_rx.try_recv(),
            Ok(TransportMessage::Shutdown)
        ));
        manager.flush_pending_link_control();
        let TransportMessage::UnbindLinkEndpoint { result_tx, .. } = transport_rx
            .try_recv()
            .expect("retained old-generation unbind")
        else {
            panic!("expected exact old-generation endpoint cleanup");
        };
        let _ = result_tx.send(LinkEndpointUnbindResult::Unbound);
        assert!(manager.poll_link_endpoints());
        assert!(matches!(
            transport_rx.try_recv(),
            Ok(TransportMessage::DeregisterDestination { hash }) if hash == link_id
        ));
        manager.flush_pending_link_control();
        let TransportMessage::Rpc { response_tx, .. } = transport_rx
            .try_recv()
            .expect("old-generation cleanup barrier")
        else {
            panic!("cleanup must end with an actor ordering barrier");
        };

        // The stale lifecycle is causally before the actor's barrier response.
        manager
            .endpoint_lifecycle_tx
            .send(LinkEndpointLifecycleEvent {
                binding: old_ownership.binding,
                reason: rns_transport::messages::LinkEndpointTerminalReason::Unbound,
                dropped_packets: 0,
            })
            .unwrap();
        let _ = response_tx.send(rns_transport::messages::TransportQueryResponse::BoolResult(
            false,
        ));
        assert!(manager.poll_link_endpoints());
        assert!(!manager.endpoint_tombstones.contains_key(&link_id));

        manager.handle_link_request(&replay, interface_id);
        let TransportMessage::BindLinkEndpoint {
            result_tx,
            lifecycle_tx,
            ..
        } = transport_rx.try_recv().expect("new-generation bind")
        else {
            panic!("replay may bind only after old cleanup barrier");
        };
        let _ = result_tx.send(LinkEndpointBindResult::Bound);
        std::mem::forget(lifecycle_tx);
        assert!(manager.poll_link_endpoints());
        assert_eq!(manager.active_link_count(), 1);
        assert_ne!(
            manager.owned_endpoint_bindings[&link_id].generation,
            old_ownership.generation
        );
    }

    #[test]
    fn barrier_ack_waits_for_a_following_lifecycle_drain_before_replay() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let destination_hash = [0xD9; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_public = identity_key.public_key();
        let (mut initiator, request_data) = stamped_initiator(destination_hash, 1);
        let (mut responder, proof) =
            Link::new_responder(&request_data, &identity_key, destination_hash, 1).unwrap();
        let rtt = initiator
            .validate_proof(&proof, &identity_public, &identity_public.to_bytes())
            .unwrap();
        responder.receive_rtt_packet(&rtt).unwrap();
        let link_id = responder.link_id;
        let interface_id = InterfaceId::MAX - 1;
        let replay = link_request_raw(destination_hash, &request_data);

        let (transport_tx, mut transport_rx) = mpsc::channel(8);
        let (_event_tx, event_rx) = mpsc::channel(8);
        let mut manager =
            LinkManager::new(transport_tx, event_rx, destination_hash, Some(identity_key));
        manager
            .active_links
            .insert(link_id, active_link_entry_at(responder, interface_id));
        own_test_endpoint(&mut manager, link_id);
        let old_ownership = manager.owned_endpoint_bindings[&link_id];

        assert!(manager.close_active_link(link_id, CloseReason::DestinationClosed, false));
        let TransportMessage::UnbindLinkEndpoint { result_tx, .. } =
            transport_rx.try_recv().expect("old-generation unbind")
        else {
            panic!("expected exact old-generation endpoint cleanup");
        };
        let _ = result_tx.send(LinkEndpointUnbindResult::Unbound);
        assert!(manager.poll_link_endpoints());
        assert!(matches!(
            transport_rx.try_recv(),
            Ok(TransportMessage::DeregisterDestination { hash }) if hash == link_id
        ));
        let TransportMessage::Rpc { response_tx, .. } = transport_rx
            .try_recv()
            .expect("old-generation cleanup barrier")
        else {
            panic!("cleanup must end with an actor ordering barrier");
        };

        // Deterministically reproduce the cross-channel interleaving: the
        // lifecycle drain observes empty, then the actor's causally ordered
        // lifecycle and barrier acknowledgement both become ready.
        assert!(!manager.drain_endpoint_lifecycle());
        manager
            .endpoint_lifecycle_tx
            .send(LinkEndpointLifecycleEvent {
                binding: old_ownership.binding,
                reason: rns_transport::messages::LinkEndpointTerminalReason::Unbound,
                dropped_packets: 0,
            })
            .unwrap();
        let _ = response_tx.send(rns_transport::messages::TransportQueryResponse::BoolResult(
            false,
        ));

        assert!(manager.poll_endpoint_finalizations());
        assert!(manager.endpoint_tombstones[&link_id].barrier_acknowledged);
        manager.handle_link_request(&replay, interface_id);
        assert!(manager.pending_endpoint_binds.is_empty());
        assert!(transport_rx.try_recv().is_err());

        assert!(manager.drain_endpoint_lifecycle());
        assert!(manager.endpoint_tombstones[&link_id].lifecycle_seen);
        assert!(manager.retire_endpoint_tombstones());
        assert!(!manager.endpoint_tombstones.contains_key(&link_id));

        manager.handle_link_request(&replay, interface_id);
        assert!(matches!(
            transport_rx.try_recv(),
            Ok(TransportMessage::BindLinkEndpoint { binding, .. })
                if binding.link_id == link_id && binding.interface_id == interface_id
        ));
    }

    #[test]
    fn tombstones_retire_when_the_transport_is_gone() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (_initiator, responder) = handshaken_link_pair();
        let link_id = responder.link_id;
        let (transport_tx, mut transport_rx) = mpsc::channel(8);
        let (_event_tx, event_rx) = mpsc::channel(8);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0x77; 16], None);
        manager
            .active_links
            .insert(link_id, active_link_entry_at(responder, 10));
        own_test_endpoint(&mut manager, link_id);

        // An accepted atomic close waits for a lifecycle event and a barrier.
        assert!(manager.close_active_link(link_id, CloseReason::DestinationClosed, true));
        let TransportMessage::SendLinkEndpointAndUnbind { result_tx, .. } =
            transport_rx.try_recv().expect("atomic Link close")
        else {
            panic!("expected atomic final send");
        };
        let _ = result_tx.send(LinkEndpointSendResult::Queued { depth: 1 });
        manager.poll_link_endpoints();
        assert!(manager.endpoint_tombstones.contains_key(&link_id));

        // The transport goes away before either arrives.
        drop(transport_rx);
        assert!(manager.poll_link_endpoints());
        assert!(manager.endpoint_tombstones.is_empty());
    }

    #[test]
    fn atomic_close_tombstones_same_id_until_exact_lifecycle_and_barrier() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let destination_hash = [0xD8; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_public = identity_key.public_key();
        let (mut initiator, request_data) = stamped_initiator(destination_hash, 1);
        let (mut responder, proof) =
            Link::new_responder(&request_data, &identity_key, destination_hash, 1).unwrap();
        let rtt = initiator
            .validate_proof(&proof, &identity_public, &identity_public.to_bytes())
            .unwrap();
        responder.receive_rtt_packet(&rtt).unwrap();
        let link_id = responder.link_id;
        let replay = link_request_raw(destination_hash, &request_data);
        let interface_id = 44;

        let (transport_tx, mut transport_rx) = mpsc::channel(8);
        let (_event_tx, event_rx) = mpsc::channel(8);
        let mut manager =
            LinkManager::new(transport_tx, event_rx, destination_hash, Some(identity_key));
        manager
            .active_links
            .insert(link_id, active_link_entry_at(responder, interface_id));
        own_test_endpoint(&mut manager, link_id);
        let old_ownership = manager.owned_endpoint_bindings[&link_id];

        assert!(manager.close_active_link(link_id, CloseReason::DestinationClosed, true));
        let TransportMessage::SendLinkEndpointAndUnbind { result_tx, .. } =
            transport_rx.try_recv().expect("atomic Link close")
        else {
            panic!("expected atomic final send");
        };
        let _ = result_tx.send(LinkEndpointSendResult::Queued { depth: 1 });
        assert!(manager.poll_link_endpoints());
        manager.handle_link_request(&replay, interface_id);
        assert_eq!(manager.active_link_count(), 0);
        assert!(manager.pending_endpoint_binds.is_empty());

        manager.handle_endpoint_terminal(LinkEndpointLifecycleEvent {
            binding: old_ownership.binding,
            reason: rns_transport::messages::LinkEndpointTerminalReason::Unbound,
            dropped_packets: 0,
        });
        let TransportMessage::Rpc { response_tx, .. } =
            transport_rx.try_recv().expect("atomic cleanup barrier")
        else {
            panic!("atomic lifecycle must be ordered through an actor barrier");
        };
        let _ = response_tx.send(rns_transport::messages::TransportQueryResponse::BoolResult(
            false,
        ));
        assert!(manager.poll_link_endpoints());
        assert!(!manager.endpoint_tombstones.contains_key(&link_id));

        manager.handle_link_request(&replay, interface_id);
        assert!(matches!(
            transport_rx.try_recv(),
            Ok(TransportMessage::BindLinkEndpoint { binding, .. })
                if binding.link_id == link_id && binding.interface_id == interface_id
        ));
    }

    fn resource_advertisement_packet(sender_link: &Link, advertisement: &[u8]) -> Vec<u8> {
        let encrypted = sender_link
            .encrypt(advertisement)
            .expect("encrypt Resource advertisement");
        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: sender_link.link_id,
            context: rns_wire::context::PacketContext::ResourceAdv,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&encrypted);
        raw
    }

    fn resource_data_packet(sender_link: &Link, part: &[u8]) -> Vec<u8> {
        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: sender_link.link_id,
            context: rns_wire::context::PacketContext::Resource,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(part);
        raw
    }

    #[tokio::test]
    async fn refused_deferred_request_answers_with_the_declared_reply() {
        let _stamps = crate::destination_stamper::test_settings::shared().await;
        let (mut sender, receiver) = handshaken_link_pair();
        let link_id = receiver.link_id;
        let (actor, actor_tx) = rns_transport::actor::TransportActor::new();
        let (driver_tx, _driver_rx) = mpsc::channel(16);
        let entry = rns_transport::messages::InterfaceEntry::new(
            "deferred refusal test".into(),
            rns_transport::constants::InterfaceMode::Full,
            rns_transport::constants::InterfaceDirection::bidirectional(),
            1_000_000,
            500,
            driver_tx,
        );
        let entry_owner = entry.owner.clone();
        actor_tx
            .try_send(TransportMessage::RegisterInterface { id: 1, entry })
            .unwrap();
        let interface_owner = Some(entry_owner.id());
        let dispatch = actor.link_endpoint_dispatch_handle();
        let _actor_task = tokio::spawn(actor.run());
        actor_settled(&actor_tx).await;
        let (transport_tx, mut transport_rx) = mpsc::channel(32);
        let (_event_tx, event_rx) = mpsc::channel(8);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0x92; 16], None);
        manager.active_links.insert(
            link_id,
            ActiveLink {
                link: receiver,
                _interface_id: 1,
                interface_owner,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );
        manager.set_link_endpoint_dispatch_handle(dispatch.clone());
        own_test_endpoint(&mut manager, link_id);
        let authority = dispatch
            .try_bind(
                manager.owned_endpoint_bindings[&link_id].binding,
                manager.endpoint_lifecycle_tx.clone(),
            )
            .unwrap()
            .await
            .unwrap()
            .unwrap();
        manager.endpoint_dispatch_tokens.insert(link_id, authority);
        manager.active_endpoint_generations.insert(link_id, 7);
        let called = Arc::new(AtomicBool::new(false));
        let handler_called = called.clone();
        // Default accounting charges sixteen copies of the request, so a 17 MiB
        // request can never fit the 256 MiB budget.
        assert!(
            manager.register_deferred_request_handler_with(
                "/push",
                AllowPolicy::AllowAll,
                None,
                false,
                DeferredAdmission::new(4096)
                    .busy_reply(b"\xffbusy".to_vec())
                    .too_large_reply(b"\xfftoo large".to_vec()),
                move |_, _| handler_called.store(true, Ordering::SeqCst),
            )
        );
        let path = truncated_hash(b"/push");
        manager.handle_parsed_request(
            link_id,
            [1; 16],
            path,
            0.0,
            rmpv::Value::Binary(vec![0u8; 17 * 1024 * 1024]),
        );
        assert!(!called.load(Ordering::SeqCst));
        assert!(manager.pending_deferred_requests.is_empty());
        let TransportMessage::Outbound(packet) = next_transport_message(&mut transport_rx).unwrap()
        else {
            panic!("refusal response packet")
        };
        let (_, offset) = rns_wire::header::PacketHeader::unpack(&packet.raw).unwrap();
        let (request, response) = sender.handle_response(&packet.raw[offset..]).unwrap();
        assert_eq!(request, [1; 16]);
        assert_eq!(response, b"\xfftoo large");
    }

    #[tokio::test]
    async fn deferred_requests_keep_owner_and_resource_reservations() {
        let _stamps = crate::destination_stamper::test_settings::shared().await;
        let (mut sender, receiver) = handshaken_link_pair();
        let link_id = receiver.link_id;
        let (actor, actor_tx) = rns_transport::actor::TransportActor::new();
        let (driver_tx, _driver_rx) = mpsc::channel(16);
        let entry = rns_transport::messages::InterfaceEntry::new(
            "deferred test".into(),
            rns_transport::constants::InterfaceMode::Full,
            rns_transport::constants::InterfaceDirection::bidirectional(),
            1_000_000,
            500,
            driver_tx,
        );
        let entry_owner = entry.owner.clone();
        actor_tx
            .try_send(TransportMessage::RegisterInterface { id: 1, entry })
            .unwrap();
        let interface_owner = Some(entry_owner.id());
        let dispatch = actor.link_endpoint_dispatch_handle();
        let actor_task = tokio::spawn(actor.run());
        actor_settled(&actor_tx).await;
        let (transport_tx, mut transport_rx) = mpsc::channel(32);
        let (_event_tx, event_rx) = mpsc::channel(8);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0x91; 16], None);
        manager.active_links.insert(
            link_id,
            ActiveLink {
                link: receiver,
                _interface_id: 1,
                interface_owner,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );
        manager.set_link_endpoint_dispatch_handle(dispatch.clone());
        own_test_endpoint(&mut manager, link_id);
        let authority = dispatch
            .try_bind(
                manager.owned_endpoint_bindings[&link_id].binding,
                manager.endpoint_lifecycle_tx.clone(),
            )
            .unwrap()
            .await
            .unwrap()
            .unwrap();
        manager.endpoint_dispatch_tokens.insert(link_id, authority);
        manager.active_endpoint_generations.insert(link_id, 7);
        let jobs = Arc::new(Mutex::new(Vec::new()));
        let captured = jobs.clone();
        assert!(manager.register_deferred_request_handler(
            "/get",
            AllowPolicy::AllowAll,
            None,
            false,
            4096,
            move |request, responder| {
                assert_eq!(request.data, b"request");
                captured.lock().unwrap().push(responder);
            }
        ));
        let path = truncated_hash(b"/get");
        manager.handle_parsed_request(
            link_id,
            [1; 16],
            path,
            0.0,
            rmpv::Value::Binary(b"request".to_vec()),
        );
        assert_eq!(manager.pending_deferred_requests.len(), 1);
        assert!(transport_rx.try_recv().is_err());
        // The worker may remain blocked while an unrelated synchronous handler
        // still progresses through the same manager.
        manager.set_request_handler(|_, _, _| Some(b"\xa4live".to_vec()));
        manager.handle_parsed_request(link_id, [2; 16], [9; 16], 0.0, rmpv::Value::Nil);
        assert!(next_transport_message(&mut transport_rx).is_ok());
        let worker = jobs.lock().unwrap().pop().unwrap();
        let mut ack = worker
            .respond(RequestOutcome::ReplyBytes(b"done".to_vec()))
            .unwrap();
        assert!(manager.try_step());
        assert_eq!(ack.try_recv().unwrap(), DeferredResponseOutcome::Sent);
        let TransportMessage::Outbound(packet) = next_transport_message(&mut transport_rx).unwrap()
        else {
            panic!("response packet")
        };
        let (_, offset) = rns_wire::header::PacketHeader::unpack(&packet.raw).unwrap();
        let (request, response) = sender.handle_response(&packet.raw[offset..]).unwrap();
        assert_eq!(request, [1; 16]);
        assert_eq!(response, b"done");

        // A reused Link ID with a new generation cannot consume an old result.
        manager.handle_parsed_request(
            link_id,
            [3; 16],
            path,
            0.0,
            rmpv::Value::Binary(b"request".to_vec()),
        );
        let worker = jobs.lock().unwrap().pop().unwrap();
        let mut ack = worker
            .respond(RequestOutcome::ReplyBytes(b"stale".to_vec()))
            .unwrap();
        manager.active_endpoint_generations.insert(link_id, 8);
        manager.poll_deferred_requests();
        assert_eq!(ack.try_recv().unwrap(), DeferredResponseOutcome::Closed);
        assert!(transport_rx.try_recv().is_err());

        // A response beyond packet MDU owns its credit until the Resource is
        // terminal, even though the worker and completion receiver are gone.
        manager.handle_parsed_request(
            link_id,
            [4; 16],
            path,
            0.0,
            rmpv::Value::Binary(b"request".to_vec()),
        );
        let worker = jobs.lock().unwrap().pop().unwrap();
        let mut ack = worker
            .respond(RequestOutcome::ReplyBytes(vec![0x37; 3000]))
            .unwrap();
        manager.poll_deferred_requests();
        assert_eq!(ack.try_recv().unwrap(), DeferredResponseOutcome::Sent);
        assert_eq!(manager.deferred_resource_leases.len(), 1);
        assert_eq!(manager.active_links[&link_id].outbound_resources.len(), 1);
        manager.poll_deferred_requests();
        assert_eq!(manager.deferred_resource_leases.len(), 1);
        manager
            .active_links
            .get_mut(&link_id)
            .unwrap()
            .outbound_resources
            .clear();
        manager.poll_deferred_requests();
        assert!(manager.deferred_resource_leases.is_empty());

        manager.handle_parsed_request(
            link_id,
            [5; 16],
            path,
            0.0,
            rmpv::Value::Binary(b"request".to_vec()),
        );
        let worker = jobs.lock().unwrap().pop().unwrap();
        drop(manager);
        assert!(worker.is_cancelled());
        assert_eq!(
            worker.respond(RequestOutcome::Drop).unwrap_err(),
            DeferredResponseError::Closed
        );
        actor_tx.send(TransportMessage::Shutdown).await.unwrap();
        actor_task.await.unwrap();
    }

    #[test]
    fn identify_before_rtt_is_tracked_for_link_requests() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        // A Python initiator can send LINKIDENTIFY ahead of its RTT packet; the
        // identity must still reach the request handlers that follow it.
        let dest_hash = [0x78u8; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();
        let (mut initiator, request_data) = Link::new_initiator(dest_hash, 1);
        let (responder, proof_data) =
            rns_link::link::Link::new_responder(&request_data, &identity_key, dest_hash, 1)
                .expect("responder");
        let rtt_data = initiator
            .validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
            .expect("validate proof");
        let link_id = responder.link_id;
        let client = Identity::new();
        let identify = initiator
            .identify(&client.get_public_key(), &client.get_signing_key().unwrap())
            .unwrap();

        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager = LinkManager::new(transport_tx, event_rx, dest_hash, None);
        manager.active_links.insert(
            link_id,
            ActiveLink {
                link: responder,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );
        own_test_endpoint(&mut manager, link_id);
        let link_packet = |context, body: &[u8]| {
            let mut raw = rns_wire::header::PacketHeader {
                flags: rns_wire::flags::PacketFlags {
                    header_type: rns_wire::flags::HeaderType::Header1,
                    context_flag: false,
                    transport_type: rns_wire::flags::TransportType::Broadcast,
                    destination_type: rns_wire::flags::DestinationType::Link,
                    packet_type: rns_wire::flags::PacketType::Data,
                },
                hops: 0,
                transport_id: None,
                destination_hash: link_id,
                context,
            }
            .pack();
            raw.extend_from_slice(body);
            raw
        };

        manager.handle_inbound_packet(
            &link_packet(rns_wire::context::PacketContext::LinkIdentify, &identify),
            1,
        );
        let Ok(TransportMessage::Rpc {
            query: TransportQuery::IsBlackholed { hash },
            response_tx,
        }) = transport_rx.try_recv()
        else {
            panic!("identification must ask transport about the blackhole");
        };
        assert_eq!(hash, client.hash);
        response_tx
            .send(rns_transport::messages::TransportQueryResponse::BoolResult(
                false,
            ))
            .unwrap();
        assert!(manager.poll_identity_checks());
        assert_eq!(
            manager.link_identities.lock().unwrap().get(&link_id),
            Some(&client.hash)
        );
        manager.handle_inbound_packet(
            &link_packet(rns_wire::context::PacketContext::Lrrtt, &rtt_data),
            1,
        );
        assert_eq!(manager.active_links[&link_id].link.state, LinkState::Active);
        assert_eq!(
            manager.link_identities.lock().unwrap().get(&link_id),
            Some(&client.hash)
        );
    }

    #[test]
    fn destination_request_handler_receives_context_and_enforces_allowlist() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (mut sender_link, mut receiver_link) = handshaken_link_pair();
        let remote_identity = Identity::new();
        let identify = sender_link
            .identify(
                &remote_identity.get_public_key(),
                &remote_identity.get_signing_key().unwrap(),
            )
            .unwrap();
        receiver_link.handle_identification(&identify).unwrap();
        let link_id = receiver_link.link_id;

        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0xA1; 16], None);
        manager.active_links.insert(
            link_id,
            ActiveLink {
                link: receiver_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        type ObservedRequest = (String, Vec<u8>, [u8; 16], [u8; 16], [u8; 16], f64);
        let observed: Arc<Mutex<Option<ObservedRequest>>> = Arc::new(Mutex::new(None));
        let observed_handler = Arc::clone(&observed);
        assert!(manager.register_request_handler(
            "status",
            AllowPolicy::AllowList,
            Some(vec![remote_identity.hash]),
            true,
            move |request| {
                let remote_hash = request.remote_identity.as_ref().unwrap().hash;
                *observed_handler.lock().unwrap() = Some((
                    request.path,
                    request.data,
                    request.request_id,
                    request.link_id,
                    remote_hash,
                    request.requested_at,
                ));
                RequestOutcome::ReplyBytes(b"ok".to_vec())
            },
        ));

        let (encrypted_request, _) = sender_link
            .request_value(
                "status",
                &rmpv::Value::Binary(b"hello".to_vec()),
                std::time::Duration::from_secs(5),
            )
            .unwrap();
        let request_header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::Request,
        };
        let mut raw = request_header.pack();
        raw.extend_from_slice(&encrypted_request);
        let packet_request_id =
            rns_wire::hash::truncated_packet_hash(&raw, request_header.flags.header_type);
        manager.handle_inbound_packet(&raw, 1);

        let observed = observed.lock().unwrap().take().unwrap();
        assert_eq!(observed.0, "status");
        assert_eq!(observed.1, b"hello");
        assert_eq!(observed.2, packet_request_id);
        assert_eq!(observed.3, link_id);
        assert_eq!(observed.4, remote_identity.hash);
        assert!(observed.5 > 0.0);

        let TransportMessage::Outbound(response) =
            next_transport_message(&mut transport_rx).expect("inline response")
        else {
            panic!("expected inline response");
        };
        let (response_header, response_offset) =
            rns_wire::header::PacketHeader::unpack(&response.raw).unwrap();
        assert_eq!(
            response_header.context,
            rns_wire::context::PacketContext::Response
        );
        let (response_id, response_data) = sender_link
            .handle_response(&response.raw[response_offset..])
            .unwrap();
        assert_eq!(response_id, packet_request_id);
        assert_eq!(response_data, b"ok");

        let denied_calls = Arc::new(AtomicUsize::new(0));
        let denied_calls_handler = Arc::clone(&denied_calls);
        assert!(manager.register_request_handler(
            "status",
            AllowPolicy::AllowList,
            Some(vec![[0xFF; 16]]),
            false,
            move |_| {
                denied_calls_handler.fetch_add(1, Ordering::SeqCst);
                RequestOutcome::ReplyBytes(b"must not run".to_vec())
            },
        ));

        let (denied_request, _) = sender_link
            .request_value(
                "status",
                &rmpv::Value::Binary(b"denied".to_vec()),
                std::time::Duration::from_secs(5),
            )
            .unwrap();
        let mut denied_raw = request_header.pack();
        denied_raw.extend_from_slice(&denied_request);
        manager.handle_inbound_packet(&denied_raw, 1);
        assert_eq!(denied_calls.load(Ordering::SeqCst), 0);
        assert!(next_transport_message(&mut transport_rx).is_err());
        assert!(manager.deregister_request_handler("status"));
        assert!(!manager.deregister_request_handler("status"));
    }

    #[test]
    fn handler_replies_follow_upstream_and_a_panic_fails_only_its_request() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (mut sender_link, receiver_link) = handshaken_link_pair();
        let link_id = receiver_link.link_id;
        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0xA2; 16], None);
        manager
            .active_links
            .insert(link_id, active_link_entry_at(receiver_link, 1));
        let replies: [(&str, RequestOutcome); 4] = [
            ("nil", RequestOutcome::ReplyValue(vec![0xc0])),
            ("partial", RequestOutcome::ReplyValue(vec![0x92, 0x01])),
            ("trailing", RequestOutcome::ReplyValue(vec![0x01, 0x02])),
            ("value", RequestOutcome::ReplyValue(vec![0xcc, 0xf0])),
        ];
        for (path, reply) in replies {
            let reply = std::sync::Mutex::new(Some(reply));
            assert!(manager.register_request_handler(
                path,
                AllowPolicy::AllowAll,
                None,
                true,
                move |_| reply.lock().unwrap().take().unwrap_or(RequestOutcome::Drop),
            ));
        }
        assert!(manager.register_request_handler(
            "panic",
            AllowPolicy::AllowAll,
            None,
            true,
            |_| panic!("handler failure"),
        ));

        let mut request = |manager: &mut LinkManager, path: &str| {
            let (encrypted, _) = sender_link
                .request_value(path, &rmpv::Value::Nil, std::time::Duration::from_secs(5))
                .unwrap();
            let header = rns_wire::header::PacketHeader {
                flags: rns_wire::flags::PacketFlags {
                    header_type: rns_wire::flags::HeaderType::Header1,
                    context_flag: false,
                    transport_type: rns_wire::flags::TransportType::Broadcast,
                    destination_type: rns_wire::flags::DestinationType::Link,
                    packet_type: rns_wire::flags::PacketType::Data,
                },
                hops: 0,
                transport_id: None,
                destination_hash: link_id,
                context: rns_wire::context::PacketContext::Request,
            };
            let mut raw = header.pack();
            raw.extend_from_slice(&encrypted);
            manager.handle_inbound_packet(&raw, 1);
        };

        // None, and anything that is not exactly one value, send no response.
        for path in ["nil", "partial", "trailing", "panic"] {
            request(&mut manager, path);
            assert!(
                next_transport_message(&mut transport_rx).is_err(),
                "{path} must send no response"
            );
        }
        // The manager survives the panic and answers the next request.
        request(&mut manager, "value");
        let TransportMessage::Outbound(response) =
            next_transport_message(&mut transport_rx).expect("response")
        else {
            panic!("expected a response packet");
        };
        let (_, offset) = rns_wire::header::PacketHeader::unpack(&response.raw).unwrap();
        let plaintext = sender_link.decrypt(&response.raw[offset..]).unwrap();
        let (_, value) = Link::parse_response_value(&plaintext).unwrap();
        assert_eq!(value, rmpv::Value::from(240));
    }

    #[test]
    fn completed_request_resource_dispatches_handler_not_resource_callbacks() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (sender_link, receiver_link) = handshaken_link_pair();
        let link_id = receiver_link.link_id;
        let (transport_tx, mut transport_rx) = mpsc::channel(64);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0xA2; 16], None);
        let (completion_tx, mut completion_rx) = mpsc::channel(1);
        manager.set_resource_completion_channel(completion_tx);
        let (legacy_tx, mut legacy_rx) = mpsc::channel(1);
        manager.set_resource_completed_channel(legacy_tx);
        let (accounting_tx, mut accounting_rx) = mpsc::unbounded_channel();
        manager.set_accounting_event_channel(accounting_tx);
        manager.active_links.insert(
            link_id,
            ActiveLink {
                link: receiver_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        let request_data = vec![0x5A; rns_wire::constants::LINK_MDU * 2];
        let path_hash = truncated_hash(b"bulk");
        let request_value = rmpv::Value::Array(vec![
            rmpv::Value::F64(1_234.5),
            rmpv::Value::Binary(path_hash.to_vec()),
            rmpv::Value::Binary(request_data.clone()),
        ]);
        let mut packed_request = Vec::new();
        rmpv::encode::write_value(&mut packed_request, &request_value).unwrap();
        let expected_request_id = truncated_hash(&packed_request);

        type ObservedResourceRequest = ([u8; 16], Vec<u8>, f64);
        let observed: Arc<Mutex<Option<ObservedResourceRequest>>> = Arc::new(Mutex::new(None));
        let observed_handler = Arc::clone(&observed);
        assert!(manager.register_request_handler(
            "bulk",
            AllowPolicy::AllowAll,
            None,
            false,
            move |request| {
                *observed_handler.lock().unwrap() =
                    Some((request.request_id, request.data, request.requested_at));
                RequestOutcome::ReplyBytes(b"accepted".to_vec())
            },
        ));

        let mut sender = OutboundTransfer::new_encrypted(
            packed_request,
            false,
            std::time::Duration::from_millis(10),
            sender_link.session_keys().unwrap(),
        )
        .unwrap();
        sender.resource.flags.is_request = true;
        sender.resource.request_id = Some(expected_request_id.to_vec());
        let advertisement = match sender.tick() {
            TransferAction::SendAdvertisement(advertisement) => advertisement,
            other => panic!("unexpected Resource action: {other:?}"),
        };
        let resource_hash = sender.resource.resource_hash;
        manager.handle_inbound_packet(
            &resource_advertisement_packet(&sender_link, &advertisement),
            1,
        );

        assert!(
            manager
                .pending_inbound_request_resources
                .contains(&(link_id, resource_hash))
        );
        let _initial_request =
            next_transport_message(&mut transport_rx).expect("initial Resource request");

        let total_parts = sender.resource.parts.len();
        let active = manager.active_links.get_mut(&link_id).unwrap();
        let inbound = active.inbound_resources.get_mut(&resource_hash).unwrap();
        inbound.resource.window.window = total_parts;
        inbound.outstanding_parts = total_parts;

        for part in &sender.resource.parts {
            let part_header = rns_wire::header::PacketHeader {
                flags: rns_wire::flags::PacketFlags {
                    header_type: rns_wire::flags::HeaderType::Header1,
                    context_flag: false,
                    transport_type: rns_wire::flags::TransportType::Broadcast,
                    destination_type: rns_wire::flags::DestinationType::Link,
                    packet_type: rns_wire::flags::PacketType::Data,
                },
                hops: 0,
                transport_id: None,
                destination_hash: link_id,
                context: rns_wire::context::PacketContext::Resource,
            };
            let mut raw = part_header.pack();
            raw.extend_from_slice(part);
            manager.handle_inbound_packet(&raw, 1);
        }

        let observed = observed.lock().unwrap().take().unwrap();
        assert_eq!(observed.0, expected_request_id);
        assert_eq!(observed.1, request_data);
        assert_eq!(observed.2, 1_234.5);
        assert!(completion_rx.try_recv().is_err());
        assert!(legacy_rx.try_recv().is_err());
        assert!(matches!(
            accounting_rx.try_recv().unwrap(),
            LinkManagerAccountingEvent::ResourceEvent(LinkResourceEvent::Started {
                link_id: seen_link,
                resource_id: seen_resource,
                direction: LinkResourceDirection::Inbound,
                ..
            }) if seen_link == link_id && seen_resource == resource_hash
        ));
        assert!(matches!(
            accounting_rx.try_recv().unwrap(),
            LinkManagerAccountingEvent::ResourceEvent(LinkResourceEvent::Concluded {
                link_id: seen_link,
                resource_id: seen_resource,
                direction: LinkResourceDirection::Inbound,
                conclusion: LinkResourceConclusion::Complete,
            }) if seen_link == link_id && seen_resource == resource_hash
        ));
        assert!(
            accounting_rx.try_recv().is_err(),
            "request Resources must not enter the ordinary completion stream"
        );
        assert!(
            !manager
                .pending_inbound_request_resources
                .contains(&(link_id, resource_hash))
        );

        let mut saw_proof = false;
        let mut response = None;
        while let Ok(message) = next_transport_message(&mut transport_rx) {
            let TransportMessage::Outbound(request) = message else {
                continue;
            };
            let (header, offset) = rns_wire::header::PacketHeader::unpack(&request.raw).unwrap();
            match header.context {
                rns_wire::context::PacketContext::ResourcePrf => saw_proof = true,
                rns_wire::context::PacketContext::Response => {
                    response = Some(request.raw[offset..].to_vec());
                }
                _ => {}
            }
        }
        assert!(saw_proof);
        let mut sender_link = sender_link;
        let (response_id, response_data) = sender_link.handle_response(&response.unwrap()).unwrap();
        assert_eq!(response_id, expected_request_id);
        assert_eq!(response_data, b"accepted");
    }

    #[test]
    fn channel_packet_is_proved_and_dispatched() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (sender_link, receiver_link, _identity_key) = handshaken_link_pair_with_identity();
        let link_id = receiver_link.link_id;
        let receiver_rtt = receiver_link.rtt_secs();
        let receiver_keys = receiver_link.session_keys().unwrap();
        let mut sender_channel = rns_protocol::channel::LinkChannel::new_encrypted(
            link_id,
            sender_link.rtt_secs(),
            sender_link.session_keys().unwrap(),
        );
        let payload = sender_channel.prepare_send(&TestChannelNoop).unwrap();

        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::Channel,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&payload);
        let packet_hash = rns_wire::hash::packet_hash(&raw, header.flags.header_type);

        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut lm = LinkManager::new(transport_tx, event_rx, [0xBB; 16], None);
        let (channel_tx, mut channel_rx) = mpsc::channel(4);
        lm.set_channel_message_channel(channel_tx);
        let mut receiver_channel =
            rns_protocol::channel::LinkChannel::new_encrypted(link_id, receiver_rtt, receiver_keys);
        receiver_channel
            .register_message_type(TEST_CHANNEL_MSG_TYPE)
            .unwrap();
        lm.active_links.insert(
            link_id,
            ActiveLink {
                link: receiver_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: Some(receiver_channel),
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        lm.handle_inbound_packet(&raw, 1);

        let delivered = channel_rx.try_recv().expect("channel message dispatched");
        assert_eq!(delivered.link_id, link_id);
        assert_eq!(delivered.msg_type, TEST_CHANNEL_MSG_TYPE);
        assert!(delivered.payload.is_empty());

        let outbound = next_transport_message(&mut transport_rx).expect("channel proof queued");
        let TransportMessage::Outbound(request) = outbound else {
            panic!("expected outbound proof");
        };
        let (proof_header, proof_offset) =
            rns_wire::header::PacketHeader::unpack(&request.raw).unwrap();
        assert_eq!(proof_header.destination_hash, link_id);
        assert_eq!(
            proof_header.flags.packet_type,
            rns_wire::flags::PacketType::Proof
        );
        assert_eq!(proof_header.context, rns_wire::context::PacketContext::None);
        let proof_data = &request.raw[proof_offset..];
        assert_eq!(&proof_data[..32], &packet_hash);
        assert!(sender_link.validate_packet_proof(&packet_hash, proof_data));
    }

    #[test]
    fn backend_identity_signs_channel_packet_delivery_proof() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (identity, identity_ed25519_pub, signing_seed) = backend_identity(true);
        let destination_hash = [0xBC; 16];
        let signing_key = Ed25519PrivateKey::from_bytes(&signing_seed);
        let identity_pub =
            rns_crypto::ed25519::Ed25519PublicKey::from_bytes(&identity_ed25519_pub).unwrap();
        let (mut sender_link, request_data) = Link::new_initiator(destination_hash, 1);
        let (mut receiver_link, proof_data) = Link::new_responder_with(
            &request_data,
            &identity_ed25519_pub,
            destination_hash,
            1,
            |data| Some(signing_key.sign(data)),
        )
        .unwrap();
        let rtt = sender_link
            .validate_proof(&proof_data, &identity_pub, &identity_ed25519_pub)
            .unwrap();
        receiver_link.receive_rtt_packet(&rtt).unwrap();
        let link_id = receiver_link.link_id;

        let mut sender_channel = rns_protocol::channel::LinkChannel::new_encrypted(
            link_id,
            sender_link.rtt_secs(),
            sender_link.session_keys().unwrap(),
        );
        let payload = sender_channel.prepare_send(&TestChannelNoop).unwrap();
        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::Channel,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&payload);
        let packet_hash = rns_wire::hash::packet_hash(&raw, header.flags.header_type);

        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager =
            LinkManager::with_destination(transport_tx, event_rx, &identity, "test.hw", None);
        let (channel_tx, mut channel_rx) = mpsc::channel(4);
        manager.set_channel_message_channel(channel_tx);
        let mut receiver_channel = rns_protocol::channel::LinkChannel::new_encrypted(
            link_id,
            receiver_link.rtt_secs(),
            receiver_link.session_keys().unwrap(),
        );
        receiver_channel
            .register_message_type(TEST_CHANNEL_MSG_TYPE)
            .unwrap();
        manager.active_links.insert(
            link_id,
            ActiveLink {
                link: receiver_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: Some(receiver_channel),
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        manager.handle_inbound_packet(&raw, 1);

        assert_eq!(
            channel_rx.try_recv().unwrap().msg_type,
            TEST_CHANNEL_MSG_TYPE
        );
        let TransportMessage::Outbound(request) =
            next_transport_message(&mut transport_rx).unwrap()
        else {
            panic!("expected backend-signed channel proof");
        };
        let (_, proof_offset) = rns_wire::header::PacketHeader::unpack(&request.raw).unwrap();
        sender_link
            .validate_peer_packet_proof(&packet_hash, &request.raw[proof_offset..])
            .unwrap();
    }

    #[test]
    fn unavailable_backend_withholds_channel_proof_and_plaintext() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (identity, identity_ed25519_pub, signing_seed, availability) =
            controlled_backend_identity(true);
        let destination_hash = [0xBD; 16];
        let signing_key = Ed25519PrivateKey::from_bytes(&signing_seed);
        let identity_pub =
            rns_crypto::ed25519::Ed25519PublicKey::from_bytes(&identity_ed25519_pub).unwrap();
        let (mut sender_link, request_data) = Link::new_initiator(destination_hash, 1);
        let (mut receiver_link, proof_data) = Link::new_responder_with(
            &request_data,
            &identity_ed25519_pub,
            destination_hash,
            1,
            |data| Some(signing_key.sign(data)),
        )
        .unwrap();
        let rtt = sender_link
            .validate_proof(&proof_data, &identity_pub, &identity_ed25519_pub)
            .unwrap();
        receiver_link.receive_rtt_packet(&rtt).unwrap();
        let link_id = receiver_link.link_id;
        availability.store(false, Ordering::SeqCst);

        let mut sender_channel = rns_protocol::channel::LinkChannel::new_encrypted(
            link_id,
            sender_link.rtt_secs(),
            sender_link.session_keys().unwrap(),
        );
        let payload = sender_channel.prepare_send(&TestChannelNoop).unwrap();
        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::Channel,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&payload);

        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager =
            LinkManager::with_destination(transport_tx, event_rx, &identity, "test.hw", None);
        let (channel_tx, mut channel_rx) = mpsc::channel(4);
        manager.set_channel_message_channel(channel_tx);
        let mut receiver_channel = rns_protocol::channel::LinkChannel::new_encrypted(
            link_id,
            receiver_link.rtt_secs(),
            receiver_link.session_keys().unwrap(),
        );
        receiver_channel
            .register_message_type(TEST_CHANNEL_MSG_TYPE)
            .unwrap();
        manager.active_links.insert(
            link_id,
            ActiveLink {
                link: receiver_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: Some(receiver_channel),
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        manager.handle_inbound_packet(&raw, 1);

        assert!(next_transport_message(&mut transport_rx).is_err());
        assert!(channel_rx.try_recv().is_err());
    }

    #[test]
    fn channel_send_on_a_closed_transport_is_an_error_not_backpressure() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (initiator, _responder, _identity_key) = handshaken_link_pair_with_identity();
        let link_id = initiator.link_id;
        let (tx, rx) = mpsc::channel(16);
        drop(rx);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut lm = LinkManager::new(tx, event_rx, [0xA2; 16], None);
        lm.active_links.insert(
            link_id,
            ActiveLink {
                link: initiator,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );
        lm.get_channel(&link_id)
            .unwrap()
            .register_message_type(TEST_CHANNEL_MSG_TYPE)
            .unwrap();
        assert!(matches!(
            lm.send_channel_message(&link_id, &TestChannelNoop),
            Err(ChannelSendError::TransportClosed)
        ));
    }

    /// 1.3.8 stats parity (Packet.py): tx counts the link payload after
    /// the context byte — the same unit rx counts (Link.py) — so a channel
    /// echo round-trip yields matching data counters on both peers.
    #[test]
    fn channel_echo_round_trip_counts_matching_tx_rx_bytes() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        fn payload_len(raw: &[u8]) -> u64 {
            let (_, offset) = rns_wire::header::PacketHeader::unpack(raw).unwrap();
            (raw.len() - offset) as u64
        }
        fn next_outbound(rx: &mut mpsc::Receiver<TransportMessage>) -> Bytes {
            match next_transport_message(rx).expect("outbound packet queued") {
                TransportMessage::Outbound(request) => request.raw,
                _ => panic!("expected outbound packet"),
            }
        }
        fn active_link_entry(link: Link) -> ActiveLink {
            ActiveLink {
                link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            }
        }

        let (initiator, responder, _identity_key) = handshaken_link_pair_with_identity();
        let link_id = responder.link_id;

        let (tx_a, mut rx_a) = mpsc::channel(16);
        let (_event_tx_a, event_rx_a) = mpsc::channel(16);
        let mut lm_a = LinkManager::new(tx_a, event_rx_a, [0xA1; 16], None);
        lm_a.active_links
            .insert(link_id, active_link_entry(initiator));

        let (tx_b, mut rx_b) = mpsc::channel(16);
        let (_event_tx_b, event_rx_b) = mpsc::channel(16);
        let mut lm_b = LinkManager::new(tx_b, event_rx_b, [0xB1; 16], None);
        lm_b.active_links
            .insert(link_id, active_link_entry(responder));
        lm_a.get_channel(&link_id)
            .unwrap()
            .register_message_type(TEST_CHANNEL_MSG_TYPE)
            .unwrap();
        lm_b.get_channel(&link_id)
            .unwrap()
            .register_message_type(TEST_CHANNEL_MSG_TYPE)
            .unwrap();

        // A -> B channel data; B proves it back.
        lm_a.send_channel_message(&link_id, &TestChannelNoop)
            .unwrap();
        let data_ab = next_outbound(&mut rx_a);
        lm_b.handle_inbound_packet(&data_ab, 1);
        let proof_b = next_outbound(&mut rx_b);
        lm_a.handle_inbound_packet(&proof_b, 1);

        // B -> A echo; A proves it back.
        lm_b.send_channel_message(&link_id, &TestChannelNoop)
            .unwrap();
        let data_ba = next_outbound(&mut rx_b);
        lm_a.handle_inbound_packet(&data_ba, 1);
        let proof_a = next_outbound(&mut rx_a);
        lm_b.handle_inbound_packet(&proof_a, 1);

        let (a_tx, a_rx, a_txc, a_rxc) = lm_a.get_link(&link_id).unwrap().traffic_stats();
        let (b_tx, b_rx, b_txc, b_rxc) = lm_b.get_link(&link_id).unwrap().traffic_stats();

        // tx counts data + delivery proofs; proofs never route through
        // Link.receive, so rx counts data payloads only (Python parity).
        assert_eq!(a_tx, payload_len(&data_ab) + payload_len(&proof_a));
        assert_eq!(b_tx, payload_len(&data_ba) + payload_len(&proof_b));
        assert_eq!(a_rx, payload_len(&data_ba));
        assert_eq!(b_rx, payload_len(&data_ab));
        // Data components match across peers — the 1.3.8 unit consistency.
        assert_eq!(a_tx - payload_len(&proof_a), b_rx);
        assert_eq!(b_tx - payload_len(&proof_b), a_rx);
        assert_eq!((a_txc, a_rxc), (2, 1));
        assert_eq!((b_txc, b_rxc), (2, 1));
    }

    #[test]
    fn backend_identity_signs_link_packet_delivery_proof() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (identity, identity_ed25519_pub, signing_seed) = backend_identity(true);
        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut lm =
            LinkManager::with_destination(transport_tx, event_rx, &identity, "test.hw", None);

        let dest_hash = lm.destination_hash;
        let identity_pub =
            rns_crypto::ed25519::Ed25519PublicKey::from_bytes(&identity_ed25519_pub).unwrap();
        let signing_key = Ed25519PrivateKey::from_bytes(&signing_seed);
        let (mut sender_link, request_data) = Link::new_initiator(dest_hash, 1);
        let (mut receiver_link, proof_data) =
            Link::new_responder_with(&request_data, &identity_ed25519_pub, dest_hash, 1, |data| {
                Some(signing_key.sign(data))
            })
            .unwrap();
        let rtt_data = sender_link
            .validate_proof(&proof_data, &identity_pub, &identity_ed25519_pub)
            .unwrap();
        receiver_link.receive_rtt_packet(&rtt_data).unwrap();
        let link_id = receiver_link.link_id;

        let encrypted = sender_link.encrypt(b"link payload").unwrap();
        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::None,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&encrypted);
        let packet_hash = rns_wire::hash::packet_hash(&raw, header.flags.header_type);

        lm.active_links.insert(
            link_id,
            ActiveLink {
                link: receiver_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        lm.set_ordinary_packet_proof_strategy(ProofStrategy::ProveAll)
            .unwrap();
        lm.handle_inbound_packet(&raw, 1);

        let outbound = next_transport_message(&mut transport_rx)
            .expect("backend-signed delivery proof queued");
        let TransportMessage::Outbound(request) = outbound else {
            panic!("expected outbound proof");
        };
        let (proof_header, proof_offset) =
            rns_wire::header::PacketHeader::unpack(&request.raw).unwrap();
        assert_eq!(proof_header.destination_hash, link_id);
        assert_eq!(
            proof_header.flags.packet_type,
            rns_wire::flags::PacketType::Proof
        );
        assert_eq!(proof_header.context, rns_wire::context::PacketContext::None);
        let proof_data = &request.raw[proof_offset..];
        assert_eq!(&proof_data[..32], &packet_hash);
        assert!(sender_link.validate_packet_proof(&packet_hash, proof_data));
    }

    #[test]
    fn responder_handshake_data_is_proved_before_local_delivery() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let dest_hash = [0xB7; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();
        let (mut sender_link, request_data) = Link::new_initiator(dest_hash, 1);
        let (receiver_link, link_proof) =
            Link::new_responder(&request_data, &identity_key, dest_hash, 1).unwrap();
        let _rtt_data = sender_link
            .validate_proof(&link_proof, &identity_pub, &identity_pub.to_bytes())
            .unwrap();
        assert_eq!(receiver_link.state, LinkState::Handshake);
        let link_id = receiver_link.link_id;

        let encrypted = sender_link.encrypt(b"early application data").unwrap();
        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::None,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&encrypted);
        let packet_hash = rns_wire::hash::packet_hash(&raw, header.flags.header_type);

        let (transport_tx, mut transport_rx) = mpsc::channel(4);
        let (_event_tx, event_rx) = mpsc::channel(4);
        let mut manager = LinkManager::new(transport_tx, event_rx, dest_hash, Some(identity_key));
        let (packet_tx, mut packet_rx) = mpsc::unbounded_channel();
        manager.set_link_packet_channel(packet_tx).unwrap();
        manager.active_links.insert(
            link_id,
            ActiveLink {
                link: receiver_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        manager
            .set_ordinary_packet_proof_strategy(ProofStrategy::ProveAll)
            .unwrap();
        manager.handle_inbound_packet(&raw, 1);

        let TransportMessage::Outbound(proof_request) =
            next_transport_message(&mut transport_rx).expect("delivery proof queued")
        else {
            panic!("expected outbound delivery proof");
        };
        let (_, proof_offset) = rns_wire::header::PacketHeader::unpack(&proof_request.raw).unwrap();
        assert!(
            sender_link.validate_packet_proof(&packet_hash, &proof_request.raw[proof_offset..])
        );
        assert_eq!(
            packet_rx.try_recv().unwrap(),
            (b"early application data".to_vec(), link_id)
        );
        assert_eq!(
            manager.active_links[&link_id].link.state,
            LinkState::Handshake
        );
    }

    #[test]
    fn link_packet_delivery_proof_survives_full_transport_ingress() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (sender_link, receiver_link, identity_key) = handshaken_link_pair_with_identity();
        let link_id = receiver_link.link_id;
        let encrypted = sender_link
            .encrypt(b"delivered before proof staging")
            .unwrap();
        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::None,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&encrypted);
        let packet_hash = rns_wire::hash::packet_hash(&raw, header.flags.header_type);

        let (transport_tx, mut transport_rx) = mpsc::channel(1);
        transport_tx
            .try_send(TransportMessage::DeregisterDestination { hash: [0xF0; 16] })
            .unwrap();
        let (_event_tx, event_rx) = mpsc::channel(1);
        let mut lm = LinkManager::new(transport_tx, event_rx, [0xBB; 16], Some(identity_key));
        let (packet_tx, mut packet_rx) = mpsc::unbounded_channel();
        lm.set_link_packet_channel(packet_tx).unwrap();
        lm.active_links.insert(
            link_id,
            ActiveLink {
                link: receiver_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        lm.set_ordinary_packet_proof_strategy(ProofStrategy::ProveAll)
            .unwrap();
        lm.handle_inbound_packet(&raw, 1);

        let (plaintext, delivered_link) = packet_rx.try_recv().expect("link data delivered");
        assert_eq!(plaintext, b"delivered before proof staging");
        assert_eq!(delivered_link, link_id);
        assert_eq!(lm.pending_link_control.len(), 1);
        assert!(matches!(
            next_transport_message(&mut transport_rx).unwrap(),
            TransportMessage::DeregisterDestination { hash } if hash == [0xF0; 16]
        ));

        lm.flush_pending_link_control();

        let TransportMessage::Outbound(request) =
            next_transport_message(&mut transport_rx).expect("staged delivery proof flushed")
        else {
            panic!("expected outbound proof");
        };
        let (proof_header, proof_offset) =
            rns_wire::header::PacketHeader::unpack(&request.raw).unwrap();
        assert_eq!(proof_header.destination_hash, link_id);
        assert_eq!(
            proof_header.flags.packet_type,
            rns_wire::flags::PacketType::Proof
        );
        assert_eq!(proof_header.context, rns_wire::context::PacketContext::None);
        let proof_data = &request.raw[proof_offset..];
        assert_eq!(&proof_data[..32], &packet_hash);
        assert!(sender_link.validate_packet_proof(&packet_hash, proof_data));
        assert!(lm.pending_link_control.is_empty());
    }

    #[test]
    fn resource_control_staging_flushes_in_order_after_transport_saturation() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (_initiator, responder, _identity_key) = handshaken_link_pair_with_identity();
        let link_id = responder.link_id;
        let (transport_tx, mut transport_rx) = mpsc::channel(1);
        transport_tx
            .try_send(TransportMessage::DeregisterDestination { hash: [0xF1; 16] })
            .unwrap();
        let (_event_tx, event_rx) = mpsc::channel(1);
        let mut lm = LinkManager::new(transport_tx.clone(), event_rx, [0xBB; 16], None);
        let mut active = ActiveLink {
            link: responder,
            _interface_id: 1,
            interface_owner: None,
            endpoint_authority: None,
            channel: None,
            inbound_resources: HashMap::new(),
            outbound_resources: HashMap::new(),
            outbound_split_queues: HashMap::new(),
            inbound_split_resources: HashMap::new(),
            segment_routing: HashMap::new(),
            inbound_spools: HashMap::new(),
            packet_delivery: None,
        };

        assert!(LinkManager::send_resource_action(
            &transport_tx,
            &mut lm.pending_link_control,
            &mut lm.pending_endpoint_sends,
            &mut active,
            &link_id,
            TransferAction::SendRequest(vec![0x11; 33]),
        ));
        assert!(LinkManager::send_resource_action(
            &transport_tx,
            &mut lm.pending_link_control,
            &mut lm.pending_endpoint_sends,
            &mut active,
            &link_id,
            TransferAction::SendProof(vec![0x22; 64]),
        ));
        assert_eq!(lm.pending_link_control.len(), 2);
        assert!(matches!(
            next_transport_message(&mut transport_rx).unwrap(),
            TransportMessage::DeregisterDestination { hash } if hash == [0xF1; 16]
        ));

        lm.flush_pending_link_control();
        assert_eq!(lm.pending_link_control.len(), 1);
        let TransportMessage::Outbound(first) = next_transport_message(&mut transport_rx).unwrap()
        else {
            panic!("expected first Resource control");
        };
        let (first_header, _) = rns_wire::header::PacketHeader::unpack(&first.raw).unwrap();
        assert_eq!(
            first_header.context,
            rns_wire::context::PacketContext::ResourceReq
        );
        assert_eq!(
            first_header.flags.packet_type,
            rns_wire::flags::PacketType::Data
        );

        lm.flush_pending_link_control();
        assert!(lm.pending_link_control.is_empty());
        let TransportMessage::Outbound(second) = next_transport_message(&mut transport_rx).unwrap()
        else {
            panic!("expected second Resource control");
        };
        let (second_header, _) = rns_wire::header::PacketHeader::unpack(&second.raw).unwrap();
        assert_eq!(
            second_header.context,
            rns_wire::context::PacketContext::ResourcePrf
        );
        assert_eq!(
            second_header.flags.packet_type,
            rns_wire::flags::PacketType::Proof
        );
    }

    #[test]
    fn link_control_staging_is_bounded() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (transport_tx, _transport_rx) = mpsc::channel(1);
        transport_tx
            .try_send(TransportMessage::DeregisterDestination { hash: [0xF2; 16] })
            .unwrap();
        let mut pending = VecDeque::new();
        for index in 0..MAX_PENDING_LINK_CONTROL {
            let mut hash = [0xA0; 16];
            hash[0] = index as u8;
            assert!(LinkManager::stage_link_control(
                &transport_tx,
                &mut pending,
                TransportMessage::DeregisterDestination { hash },
            ));
        }
        assert_eq!(pending.len(), MAX_PENDING_LINK_CONTROL);
        assert!(!LinkManager::stage_link_control(
            &transport_tx,
            &mut pending,
            TransportMessage::DeregisterDestination { hash: [0xFF; 16] },
        ));
        assert_eq!(pending.len(), MAX_PENDING_LINK_CONTROL);
    }

    #[test]
    fn channel_packet_without_open_channel_is_dropped() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (sender_link, receiver_link, _identity_key) = handshaken_link_pair_with_identity();
        let link_id = receiver_link.link_id;
        let mut sender_channel = rns_protocol::channel::LinkChannel::new_encrypted(
            link_id,
            sender_link.rtt_secs(),
            sender_link.session_keys().unwrap(),
        );
        let payload = sender_channel.prepare_send(&TestChannelNoop).unwrap();

        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::Channel,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&payload);

        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut lm = LinkManager::new(transport_tx, event_rx, [0xBD; 16], None);
        let (channel_tx, mut channel_rx) = mpsc::channel(4);
        lm.set_channel_message_channel(channel_tx);
        lm.active_links.insert(
            link_id,
            ActiveLink {
                link: receiver_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        lm.handle_inbound_packet(&raw, 1);

        assert!(channel_rx.try_recv().is_err());
        assert!(next_transport_message(&mut transport_rx).is_err());
        assert!(lm.active_links.get(&link_id).unwrap().channel.is_none());
    }

    #[test]
    fn channel_packet_before_active_link_is_not_proved_or_dispatched() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let dest_hash = [0x78u8; 16];
        let identity_key = Ed25519PrivateKey::generate();
        let identity_pub = identity_key.public_key();
        let (mut sender_link, request_data) = Link::new_initiator(dest_hash, 1);
        let (receiver_link, proof_data) =
            rns_link::link::Link::new_responder(&request_data, &identity_key, dest_hash, 1)
                .expect("responder");
        let _rtt_data = sender_link
            .validate_proof(&proof_data, &identity_pub, &identity_pub.to_bytes())
            .expect("validate proof");
        assert_eq!(sender_link.state, LinkState::Active);
        assert_eq!(receiver_link.state, LinkState::Handshake);

        let link_id = receiver_link.link_id;
        let receiver_keys = receiver_link.session_keys().unwrap();
        let mut sender_channel = rns_protocol::channel::LinkChannel::new_encrypted(
            link_id,
            sender_link.rtt_secs(),
            sender_link.session_keys().unwrap(),
        );
        let payload = sender_channel.prepare_send(&TestChannelNoop).unwrap();

        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::Channel,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&payload);

        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut lm = LinkManager::new(transport_tx, event_rx, [0xBE; 16], None);
        let (channel_tx, mut channel_rx) = mpsc::channel(4);
        lm.set_channel_message_channel(channel_tx);
        lm.active_links.insert(
            link_id,
            ActiveLink {
                link: receiver_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: Some(rns_protocol::channel::LinkChannel::new_encrypted(
                    link_id,
                    0.0,
                    receiver_keys,
                )),
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        lm.handle_inbound_packet(&raw, 1);

        assert!(channel_rx.try_recv().is_err());
        assert!(next_transport_message(&mut transport_rx).is_err());
        assert!(
            lm.active_links
                .get(&link_id)
                .unwrap()
                .channel
                .as_ref()
                .unwrap()
                .is_ready_to_send()
        );
    }

    #[test]
    fn link_packet_proof_marks_channel_sequence_delivered() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (sender_link, receiver_link, _identity_key) = handshaken_link_pair_with_identity();
        let link_id = sender_link.link_id;

        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut lm = LinkManager::new(transport_tx, event_rx, [0xBC; 16], None);
        lm.active_links.insert(
            link_id,
            ActiveLink {
                link: sender_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        let receipt = lm
            .send_channel_message(&link_id, &TestChannelNoop)
            .expect("channel message sent");
        assert_eq!(receipt.sequence, 0);

        let outbound = next_transport_message(&mut transport_rx).expect("channel packet queued");
        let TransportMessage::Outbound(request) = outbound else {
            panic!("expected outbound channel packet");
        };
        let (sent_header, _) = rns_wire::header::PacketHeader::unpack(&request.raw).unwrap();
        assert_eq!(
            sent_header.context,
            rns_wire::context::PacketContext::Channel
        );
        assert_eq!(
            receipt.packet_hash,
            rns_wire::hash::packet_hash(&request.raw, sent_header.flags.header_type)
        );
        assert_eq!(lm.get_channel(&link_id).unwrap().outstanding_count(), 1);

        let proof_data = receiver_link
            .prove_packet_with_local_signer(&receipt.packet_hash)
            .unwrap();
        let proof_header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Proof,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::None,
        };
        let mut proof_raw = proof_header.pack();
        proof_raw.extend_from_slice(&proof_data);

        lm.handle_inbound_packet(&proof_raw, 1);

        assert_eq!(lm.get_channel(&link_id).unwrap().outstanding_count(), 0);
        assert!(lm.get_channel(&link_id).unwrap().is_ready_to_send());
    }

    #[test]
    fn send_link_packet_emits_plain_link_data_and_proof_event() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (initiator_link, responder_link, _identity_key) = handshaken_link_pair_with_identity();
        let link_id = responder_link.link_id;

        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut lm = LinkManager::new(transport_tx, event_rx, [0xC1; 16], None);
        let (proof_tx, mut proof_rx) = mpsc::channel(4);
        let (accounting_tx, mut accounting_rx) = mpsc::unbounded_channel();
        lm.set_link_packet_proof_channel(proof_tx);
        lm.set_accounting_event_channel(accounting_tx);
        lm.active_links.insert(
            link_id,
            ActiveLink {
                link: responder_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        let receipt = lm
            .send_link_packet(&link_id, b"backchannel payload")
            .expect("link packet queued");
        assert!(
            matches!(accounting_rx.try_recv(), Ok(LinkManagerAccountingEvent::OutboundPacketWait {
            receipt: observed, timeout, awaiting_admission: true, ..
        }) if observed.packet_hash == receipt.packet_hash && timeout == std::time::Duration::from_secs(10))
        );
        let outbound = next_transport_message(&mut transport_rx).expect("link packet outbound");
        lm.poll_link_endpoints();
        assert!(
            matches!(accounting_rx.try_recv(), Ok(LinkManagerAccountingEvent::OutboundPacketWait {
            receipt: observed, timeout, awaiting_admission: false, ..
        }) if observed.packet_hash == receipt.packet_hash && timeout == lm.active_links[&link_id].link.packet_proof_timeout())
        );
        let TransportMessage::Outbound(request) = outbound else {
            panic!("expected outbound link packet");
        };
        let (sent_header, sent_offset) =
            rns_wire::header::PacketHeader::unpack(&request.raw).unwrap();
        assert_eq!(sent_header.context, rns_wire::context::PacketContext::None);
        assert_eq!(sent_header.destination_hash, link_id);
        assert_eq!(
            receipt.packet_hash,
            rns_wire::hash::packet_hash(&request.raw, sent_header.flags.header_type)
        );
        assert_eq!(
            initiator_link.decrypt(&request.raw[sent_offset..]).unwrap(),
            b"backchannel payload"
        );

        let proof_data = initiator_link
            .prove_packet_with_local_signer(&receipt.packet_hash)
            .unwrap();
        let proof_header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Proof,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::None,
        };
        let mut proof_raw = proof_header.pack();
        proof_raw.extend_from_slice(&proof_data);
        lm.handle_inbound_packet(&proof_raw, 1);

        let proof = proof_rx.try_recv().expect("link packet proof event");
        assert_eq!(proof.link_id, link_id);
        assert_eq!(proof.packet_hash, receipt.packet_hash);
        assert!(matches!(
            accounting_rx.try_recv(),
            Ok(LinkManagerAccountingEvent::LinkPacketProof(proof))
                if proof.link_id == link_id && proof.packet_hash == receipt.packet_hash
        ));
    }

    #[tokio::test]
    async fn canonical_packet_accounting_waits_for_driver_and_preserves_timestamp() {
        canonical_packet_accounting_fixture(0).await;
    }

    #[tokio::test]
    async fn canonical_packet_close_cancels_queued_dispatch_before_driver() {
        canonical_packet_accounting_fixture(1).await;
    }

    #[tokio::test]
    async fn canonical_packet_explicit_cancel_preserves_healthy_link() {
        canonical_packet_accounting_fixture(2).await;
    }

    #[tokio::test]
    async fn canonical_packet_failed_receipt_publication_cancels_only_its_packet() {
        canonical_packet_accounting_fixture(3).await;
    }

    async fn canonical_packet_accounting_fixture(mode: u8) {
        use rns_transport::actor::TransportActor;
        use rns_transport::constants::{InterfaceDirection, InterfaceMode};
        use rns_transport::messages::{InterfaceEntry, TimerTick};
        use std::time::{Duration, Instant};

        let (initiator, mut responder) = handshaken_link_pair();
        responder.rtt = Some(Duration::from_millis(1));
        let link_id = responder.link_id;
        let (actor, transport_tx) = TransportActor::new();
        let (driver_tx, mut driver_rx) = mpsc::channel(1);
        driver_tx.try_send(Bytes::from_static(b"occupied")).unwrap();
        let entry = InterfaceEntry::new(
            "bounded runtime test driver".to_string(),
            InterfaceMode::Full,
            InterfaceDirection::bidirectional(),
            3_515,
            500,
            driver_tx,
        );
        let entry_owner = entry.owner.clone();
        transport_tx
            .try_send(TransportMessage::RegisterInterface { id: 7, entry })
            .unwrap();
        let interface_owner = entry_owner.id();
        let dispatch = actor.link_endpoint_dispatch_handle();
        let actor_task = tokio::spawn(actor.run());
        actor_settled(&transport_tx).await;
        let (_, event_rx) = mpsc::channel(16);
        let mut manager = LinkManager::new(transport_tx.clone(), event_rx, [0xCA; 16], None);
        manager.set_link_endpoint_dispatch_handle(dispatch.clone());
        let mut active = active_link_entry_at(responder, 7);
        active.interface_owner = Some(interface_owner);
        manager.active_links.insert(link_id, active);
        own_test_endpoint(&mut manager, link_id);
        let token = dispatch
            .try_bind(
                manager.owned_endpoint_bindings[&link_id].binding,
                manager.endpoint_lifecycle_tx.clone(),
            )
            .unwrap()
            .await
            .unwrap()
            .unwrap();
        manager.endpoint_dispatch_tokens.insert(link_id, token);
        let (accounting_tx, mut accounting_rx) = mpsc::unbounded_channel();
        manager.set_accounting_event_channel(accounting_tx);
        let (expired_reply_tx, mut expired_reply_rx) = oneshot::channel();
        expired_reply_rx.close();
        manager.handle_command(LinkManagerCommand::SendLinkPayload {
            link_id,
            payload: b"expired before command execution".to_vec(),
            auto_compress: false,
            result_tx: Some(expired_reply_tx),
        });
        assert!(manager.pending_packet_dispatches.is_empty());
        assert!(accounting_rx.try_recv().is_err());
        let receipt = manager
            .send_link_packet(&link_id, b"bounded packet")
            .unwrap();
        let cancellation = match accounting_rx.try_recv().unwrap() {
            LinkManagerAccountingEvent::OutboundPacketWait {
                receipt: observed,
                timeout,
                awaiting_admission: true,
                cancellation: Some(cancel),
                ..
            } if observed.packet_hash == receipt.packet_hash
                && timeout == Duration::from_secs(120) =>
            {
                cancel
            }
            _ => panic!("canonical initial wait must carry exact cancellation authority"),
        };
        tokio::time::sleep(Duration::from_millis(30)).await;
        manager.poll_link_endpoints();
        assert!(
            accounting_rx.try_recv().is_err(),
            "no proof clock before driver admission"
        );
        if mode == 1 {
            manager.close_active_link(link_id, CloseReason::DestinationClosed, false);
            assert!(manager.pending_packet_dispatches.is_empty());
            while accounting_rx.try_recv().is_ok() {}
        } else if mode == 2 {
            cancellation.cancel();
        } else if mode == 3 {
            let (reply_tx, mut reply_rx) = oneshot::channel();
            reply_rx.close();
            manager.publish_link_payload_receipt(
                reply_tx,
                Ok(LinkPayloadSendReceipt::Packet(receipt.clone())),
            );
        }
        assert_eq!(driver_rx.recv().await.unwrap(), b"occupied"[..]);
        transport_tx
            .send(TransportMessage::Tick(TimerTick))
            .await
            .unwrap();
        if mode != 0 {
            assert!(
                tokio::time::timeout(Duration::from_millis(50), driver_rx.recv())
                    .await
                    .is_err()
            );
            manager.poll_link_endpoints();
            if mode == 1 {
                assert!(accounting_rx.try_recv().is_err());
            } else {
                assert!(matches!(
                    accounting_rx.try_recv(),
                    Ok(LinkManagerAccountingEvent::OutboundPacketWait {
                        timeout: Duration::ZERO,
                        awaiting_admission: true,
                        cancellation: None,
                        ..
                    })
                ));
                assert!(manager.active_links[&link_id].link.is_active());
                manager
                    .send_link_packet(&link_id, b"next packet survives")
                    .unwrap();
                let raw = tokio::time::timeout(Duration::from_secs(2), driver_rx.recv())
                    .await
                    .unwrap()
                    .unwrap();
                let (_, offset) = rns_wire::header::PacketHeader::unpack(&raw).unwrap();
                assert_eq!(
                    initiator.decrypt(&raw[offset..]).unwrap(),
                    b"next packet survives"
                );
            }
        } else {
            let raw = tokio::time::timeout(Duration::from_secs(2), driver_rx.recv())
                .await
                .unwrap()
                .unwrap();
            let (_, offset) = rns_wire::header::PacketHeader::unpack(&raw).unwrap();
            assert_eq!(
                initiator.decrypt(&raw[offset..]).unwrap(),
                b"bounded packet"
            );
            let before_observation = Instant::now();
            tokio::time::sleep(Duration::from_millis(30)).await;
            manager.poll_link_endpoints();
            assert!(
                matches!(accounting_rx.try_recv(), Ok(LinkManagerAccountingEvent::OutboundPacketWait {
                receipt: observed, started_at, timeout, awaiting_admission: false, cancellation: None,
            }) if observed.packet_hash == receipt.packet_hash && started_at <= before_observation && timeout == Duration::from_millis(6))
            );
            manager.poll_link_endpoints();
            assert!(accounting_rx.try_recv().is_err());
        }
        transport_tx.send(TransportMessage::Shutdown).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), actor_task)
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn resource_wait_accounting_coalesces_and_replays_current_owner_for_new_subscriber() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (_, mut local_link, _) = handshaken_link_pair_with_identity();
        local_link.rtt = Some(std::time::Duration::from_secs(90));
        let link_id = local_link.link_id;
        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_, event_rx) = mpsc::channel(16);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0xC9; 16], None);
        let (accounting_tx, mut accounting_rx) = mpsc::unbounded_channel();
        manager.set_accounting_event_channel(accounting_tx);
        manager.active_links.insert(
            link_id,
            ActiveLink {
                link: local_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );
        let receipt = manager
            .send_link_resource(&link_id, vec![0xAF; 4096], false)
            .unwrap();
        next_transport_message(&mut transport_rx).unwrap();
        assert!(matches!(
            accounting_rx.try_recv(),
            Ok(LinkManagerAccountingEvent::ResourceEvent(
                LinkResourceEvent::Started { .. }
            ))
        ));
        manager.tick();
        let Ok(LinkManagerAccountingEvent::OutboundResourceWait {
            link_id: observed_link,
            resource_id,
            started_at,
            timeout,
        }) = accounting_rx.try_recv()
        else {
            panic!()
        };
        assert_eq!(
            (observed_link, resource_id),
            (link_id, receipt.resource_hash)
        );
        assert!(timeout > std::time::Duration::from_secs(360));
        manager.tick();
        assert!(
            accounting_rx.try_recv().is_err(),
            "tick/keepalive is not Resource progress"
        );
        let (next_tx, mut next_rx) = mpsc::unbounded_channel();
        manager.set_accounting_event_channel(next_tx);
        manager.tick();
        assert!(
            matches!(next_rx.try_recv(), Ok(LinkManagerAccountingEvent::OutboundResourceWait {
            started_at: original, timeout: original_timeout, ..
        }) if original == started_at && original_timeout == timeout)
        );
        manager
            .active_links
            .get_mut(&link_id)
            .unwrap()
            .outbound_resources
            .clear();
        manager.tick();
        assert!(manager.outbound_resource_waits.is_empty());
        assert!(next_rx.try_recv().is_err());
    }

    #[test]
    fn legacy_terminal_notifications_retry_after_local_backpressure() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (packet_tx, mut packet_rx) = mpsc::channel(1);
        let (resource_tx, mut resource_rx) = mpsc::channel(1);
        let (closed_tx, _closed_rx) = mpsc::channel(1);
        packet_tx
            .try_send(LinkPacketProof {
                link_id: [0x01; 16],
                packet_hash: [0x02; 32],
            })
            .unwrap();
        let packet_sender = Some(packet_tx);
        let resource_sender = Some(resource_tx);
        let closed_sender = Some(closed_tx);
        let mut pending = VecDeque::new();

        LinkManager::stage_legacy_terminal_notification(
            &packet_sender,
            &resource_sender,
            &closed_sender,
            &mut pending,
            LegacyTerminalNotification::PacketProof(LinkPacketProof {
                link_id: [0x03; 16],
                packet_hash: [0x04; 32],
            }),
        );
        LinkManager::stage_legacy_terminal_notification(
            &packet_sender,
            &resource_sender,
            &closed_sender,
            &mut pending,
            LegacyTerminalNotification::ResourceProof(LinkResourceProof {
                link_id: [0x05; 16],
                resource_hash: [0x06; 32],
            }),
        );
        assert_eq!(pending.len(), 2);

        let _prefill = packet_rx.try_recv().unwrap();
        let packet_is_head = matches!(&pending[0], LegacyTerminalNotification::PacketProof(_));
        assert!(packet_is_head, "packet proof remains at the ordered head");

        LinkManager::flush_legacy_terminal_notifications(
            &packet_sender,
            &resource_sender,
            &closed_sender,
            &mut pending,
        );

        assert!(matches!(
            packet_rx.try_recv(),
            Ok(LinkPacketProof { link_id, .. }) if link_id == [0x03; 16]
        ));
        assert!(matches!(
            resource_rx.try_recv(),
            Ok(LinkResourceProof { link_id, .. }) if link_id == [0x05; 16]
        ));
        assert!(pending.is_empty());
    }

    #[test]
    fn ordinary_none_and_unknown_contexts_preserve_delivery_policy() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (sender, receiver, key) = handshaken_link_pair_with_identity();
        let id = receiver.link_id;
        let (tx, mut transport) = mpsc::channel(16);
        let (_, events) = mpsc::channel(16);
        let mut manager = LinkManager::new(tx, events, [4; 16], Some(key));
        manager
            .active_links
            .insert(id, active_link_entry_at(receiver, 1));
        let (tx, mut packets) = mpsc::unbounded_channel();
        manager.set_link_packet_channel(tx).unwrap();
        let encrypted = sender.encrypt(b"ordinary").unwrap();
        for context in [
            rns_wire::context::PacketContext::Unknown(0x42),
            rns_wire::context::PacketContext::Command,
            rns_wire::context::PacketContext::CacheRequest,
        ] {
            manager.handle_inbound_packet(
                &LinkManager::build_link_data_packet(id, context, &encrypted),
                1,
            );
            assert!(packets.try_recv().is_err());
            assert!(transport.try_recv().is_err());
        }
        manager.handle_inbound_packet(
            &LinkManager::build_link_data_packet(
                id,
                rns_wire::context::PacketContext::None,
                &encrypted,
            ),
            1,
        );
        assert_eq!(packets.try_recv().unwrap().0, b"ordinary");
        assert!(transport.try_recv().is_err());
        assert!(
            manager
                .set_ordinary_packet_proof_strategy(ProofStrategy::ProveApp)
                .is_err()
        );
        assert_eq!(
            manager.ordinary_packet_proof_strategy(),
            ProofStrategy::ProveNone
        );
    }

    #[tokio::test]
    async fn delayed_responder_request_cannot_bind_reused_interface_id() {
        let _stamps = crate::destination_stamper::test_settings::shared().await;
        use rns_transport::actor::TransportActor;
        use rns_transport::constants::{InterfaceDirection, InterfaceMode};
        use rns_transport::messages::{InterfaceEntry, InterfaceOwner};
        let old_owner = InterfaceOwner::new();
        let destination = [0x72; 16];
        let key = Ed25519PrivateKey::generate();
        let (initiator, request) = stamped_initiator(destination, 1);
        let id = initiator.link_id;
        let (actor, tx) = TransportActor::new();
        let (driver_tx, mut driver_rx) = mpsc::channel(8);
        let replacement = InterfaceEntry::new(
            "replacement".into(),
            InterfaceMode::Full,
            InterfaceDirection::bidirectional(),
            1_000_000,
            500,
            driver_tx,
        );
        assert_ne!(old_owner.id(), replacement.owner.id());
        tx.try_send(TransportMessage::RegisterInterface {
            id: 7,
            entry: replacement,
        })
        .unwrap();
        let dispatch = actor.link_endpoint_dispatch_handle();
        let actor_task = tokio::spawn(actor.run());
        actor_settled(&tx).await;
        let (_events, events_rx) = mpsc::channel(8);
        let mut manager = LinkManager::new(tx.clone(), events_rx, destination, Some(key));
        manager.set_link_endpoint_dispatch_handle(dispatch);
        manager.handle_event(DestinationEvent::LinkRequest {
            raw: link_request_raw(destination, &request).into(),
            interface_id: 7,
            interface_owner: Some(old_owner.id()),
            metrics: Default::default(),
        });
        assert_eq!(
            manager.pending_endpoint_binds[&id]
                .ownership
                .binding
                .interface_owner,
            Some(old_owner.id())
        );
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while manager.active_links.contains_key(&id) {
                manager.try_step();
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("stale request must fail binding");
        assert!(
            driver_rx.try_recv().is_err(),
            "old request must not publish proof through replacement"
        );
        tx.send(TransportMessage::Shutdown).await.unwrap();
        actor_task.await.unwrap();
    }

    #[tokio::test]
    async fn ordinary_application_receipt_waits_for_exact_driver_admission() {
        ordinary_receipt_fixture(0).await;
    }
    #[tokio::test]
    async fn ordinary_invalid_stamp_sends_msgpack_before_teardown() {
        ordinary_receipt_fixture(1).await;
    }
    #[tokio::test]
    async fn ordinary_closed_generation_cannot_admit_late_proof() {
        ordinary_receipt_fixture(2).await;
    }
    #[tokio::test]
    async fn ordinary_overflow_drops_new_packet_without_closing_admitted_work() {
        ordinary_receipt_fixture(3).await;
    }
    #[tokio::test]
    async fn ordinary_application_expiry_withholds_proof() {
        ordinary_receipt_fixture(4).await;
    }
    #[tokio::test]
    async fn ordinary_recreated_owner_cannot_reuse_receipt_generation() {
        ordinary_receipt_fixture(5).await;
    }
    #[tokio::test]
    async fn ordinary_manager_drop_resolves_worker_receipt_closed() {
        ordinary_receipt_fixture(6).await;
    }
    #[tokio::test]
    async fn ordinary_storage_failure_closes_without_proof_or_stamp_error() {
        ordinary_receipt_fixture(7).await;
    }
    #[tokio::test]
    async fn ordinary_stale_storage_failure_cannot_close_replacement() {
        ordinary_receipt_fixture(8).await;
    }

    async fn ordinary_receipt_fixture(mode: u8) {
        use rns_transport::actor::TransportActor;
        use rns_transport::constants::{InterfaceDirection, InterfaceMode};
        use rns_transport::messages::{InterfaceEntry, TimerTick};
        use std::time::Duration;
        let (sender, receiver, key) = handshaken_link_pair_with_identity();
        let id = receiver.link_id;
        let (actor, tx) = TransportActor::new();
        let (driver_tx, mut driver_rx) = mpsc::channel(1);
        driver_tx.try_send(Bytes::from_static(b"occupied")).unwrap();
        let entry = InterfaceEntry::new(
            "receipt test".into(),
            InterfaceMode::Full,
            InterfaceDirection::bidirectional(),
            1000000,
            500,
            driver_tx,
        );
        let entry_owner = entry.owner.clone();
        tx.try_send(TransportMessage::RegisterInterface { id: 7, entry })
            .unwrap();
        let interface_owner = Some(entry_owner.id());
        let dispatch = actor.link_endpoint_dispatch_handle();
        let task = tokio::spawn(actor.run());
        actor_settled(&tx).await;
        let (_events_tx, events_rx) = mpsc::channel(16);
        let mut manager = LinkManager::new(tx.clone(), events_rx, [6; 16], Some(key));
        manager.set_link_endpoint_dispatch_handle(dispatch.clone());
        manager
            .active_links
            .insert(id, active_link_entry_at(receiver, 7));
        manager.active_links.get_mut(&id).unwrap().interface_owner = interface_owner;
        own_test_endpoint(&mut manager, id);
        let token = dispatch
            .try_bind(
                manager.owned_endpoint_bindings[&id].binding,
                manager.endpoint_lifecycle_tx.clone(),
            )
            .unwrap()
            .await
            .unwrap()
            .unwrap();
        manager.endpoint_dispatch_tokens.insert(id, token);
        let (packet_tx, mut packet_rx) = mpsc::channel(256);
        manager.set_inbound_link_packet_channel(packet_tx).unwrap();
        manager
            .set_ordinary_packet_proof_strategy(ProofStrategy::ProveApp)
            .unwrap();
        let raw = LinkManager::build_link_data_packet(
            id,
            rns_wire::context::PacketContext::None,
            &sender.encrypt(b"deposit").unwrap(),
        );
        let expected = rns_wire::hash::packet_hash(&raw, rns_wire::flags::HeaderType::Header1);
        if mode == 3 {
            for _ in 0..65 {
                manager.handle_inbound_packet_with_metrics(
                    &raw,
                    7,
                    interface_owner,
                    Default::default(),
                );
            }
            assert_eq!(packet_rx.len(), 64);
            assert_eq!(manager.ordinary_packet_overload_count(), 1);
            assert!(manager.active_links.contains_key(&id));
            assert_eq!(manager.pending_inbound_packets.len(), 64);
            while let Ok(event) = packet_rx.try_recv() {
                drop(event);
            }
            manager.poll_inbound_packet_receipts();
            assert!(manager.pending_inbound_packets.is_empty());
        } else {
            manager.handle_inbound_packet_with_metrics(
                &raw,
                7,
                interface_owner,
                Default::default(),
            );
            let event = packet_rx.try_recv().unwrap();
            assert_eq!(event.packet_hash(), expected);
            let (bytes, receipt) = event.into_parts();
            assert_eq!(bytes, b"deposit"[..]);
            if mode >= 7 {
                if mode == 8 {
                    let generation = manager.pending_inbound_packets[0].epoch.generation;
                    manager
                        .inbound_packet_epochs
                        .insert(id, PacketEpoch::new(generation));
                }
                let outcome = receipt.unwrap().close_without_proof();
                manager.poll_inbound_packet_receipts();
                assert_eq!(outcome.await.unwrap(), LinkPacketReceiptOutcome::Closed);
                assert_eq!(manager.active_links.contains_key(&id), mode == 8);
                assert_eq!(driver_rx.recv().await.unwrap(), b"occupied"[..]);
                tx.send(TransportMessage::Tick(TimerTick)).await.unwrap();
                if mode == 7 {
                    let wire = tokio::time::timeout(Duration::from_secs(2), driver_rx.recv())
                        .await
                        .unwrap()
                        .unwrap();
                    let (header, _) = rns_wire::header::PacketHeader::unpack(&wire).unwrap();
                    assert_eq!(header.flags.packet_type, rns_wire::flags::PacketType::Data);
                    assert_eq!(header.context, rns_wire::context::PacketContext::LinkClose);
                }
                assert!(
                    tokio::time::timeout(Duration::from_millis(50), driver_rx.recv())
                        .await
                        .is_err()
                );
                drop(bytes);
                tx.send(TransportMessage::Shutdown).await.unwrap();
                task.await.unwrap();
                return;
            }
            if mode >= 4 {
                if mode == 4 {
                    manager.pending_inbound_packets[0].deadline =
                        std::time::Instant::now() - Duration::from_secs(1);
                } else if mode == 5 {
                    let generation = manager.pending_inbound_packets[0].epoch.generation;
                    manager
                        .inbound_packet_epochs
                        .insert(id, PacketEpoch::new(generation));
                }
                let outcome = receipt.unwrap().accept();
                if mode == 6 {
                    drop(manager);
                } else {
                    manager.poll_inbound_packet_receipts();
                }
                assert_eq!(
                    outcome.await.unwrap(),
                    if mode == 4 {
                        LinkPacketReceiptOutcome::Expired
                    } else {
                        LinkPacketReceiptOutcome::Closed
                    }
                );
                assert_eq!(driver_rx.recv().await.unwrap(), b"occupied"[..]);
                assert!(driver_rx.try_recv().is_err());
                drop(bytes);
                tx.send(TransportMessage::Shutdown).await.unwrap();
                task.await.unwrap();
                return;
            }
            let mut outcome = if mode == 1 {
                receipt
                    .unwrap()
                    .reject_and_close(LinkPacketRejection::InvalidPropagationStamp)
            } else {
                receipt.unwrap().accept()
            };
            // step must wake on the one-shot decision even when ingress is idle.
            tokio::time::timeout(Duration::from_secs(1), manager.step())
                .await
                .unwrap();
            assert!(outcome.try_recv().is_err());
            if mode == 2 {
                manager.close_active_link(id, CloseReason::DestinationClosed, false);
                assert_eq!(
                    (&mut outcome).await.unwrap(),
                    LinkPacketReceiptOutcome::Closed
                );
            }
            assert_eq!(driver_rx.recv().await.unwrap(), b"occupied"[..]);
            tx.send(TransportMessage::Tick(TimerTick)).await.unwrap();
            if mode == 2 {
                assert!(
                    tokio::time::timeout(Duration::from_millis(50), driver_rx.recv())
                        .await
                        .is_err()
                );
            } else {
                let wire = tokio::time::timeout(Duration::from_secs(2), driver_rx.recv())
                    .await
                    .unwrap()
                    .unwrap();
                let (header, offset) = rns_wire::header::PacketHeader::unpack(&wire).unwrap();
                if mode == 1 {
                    assert_eq!(header.flags.packet_type, rns_wire::flags::PacketType::Data);
                    assert_eq!(sender.decrypt(&wire[offset..]).unwrap(), [0x91, 0xcc, 0xf5]);
                    assert!(manager.active_links.contains_key(&id));
                } else {
                    assert!(sender.validate_packet_proof(&expected, &wire[offset..]));
                }
                tokio::time::timeout(Duration::from_secs(1), manager.step())
                    .await
                    .unwrap();
                assert_eq!(
                    (&mut outcome).await.unwrap(),
                    LinkPacketReceiptOutcome::Sent
                );
                if mode == 1 {
                    assert!(!manager.active_links.contains_key(&id));
                    let wire = tokio::time::timeout(Duration::from_secs(2), driver_rx.recv())
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(
                        rns_wire::header::PacketHeader::unpack(&wire)
                            .unwrap()
                            .0
                            .context,
                        rns_wire::context::PacketContext::LinkClose
                    );
                }
            }
        }
        tx.send(TransportMessage::Shutdown).await.unwrap();
        task.await.unwrap();
    }

    #[test]
    fn inbound_link_data_delivery_is_independent_of_proof_capacity() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (initiator_link, responder_link, identity_key) = handshaken_link_pair_with_identity();
        let link_id = responder_link.link_id;

        let (transport_tx, _transport_rx) = mpsc::channel(8);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut lm = LinkManager::new(transport_tx, event_rx, [0xC4; 16], Some(identity_key));
        let (packet_tx, mut packet_rx) = mpsc::unbounded_channel();
        lm.set_link_packet_channel(packet_tx).unwrap();
        lm.active_links.insert(
            link_id,
            ActiveLink {
                link: responder_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::None,
        };

        // Burst beyond transport ingress plus retained Link-control capacity.
        // Application ownership remains independent of proof queue availability.
        lm.set_ordinary_packet_proof_strategy(ProofStrategy::ProveAll)
            .unwrap();
        for i in 0..300u16 {
            let mut raw = header.pack();
            raw.extend_from_slice(&initiator_link.encrypt(&i.to_be_bytes()).unwrap());
            lm.handle_inbound_packet(&raw, 1);
        }

        for i in 0..300u16 {
            let (payload, from) = packet_rx.try_recv().expect("lossless link data delivery");
            assert_eq!(from, link_id);
            assert_eq!(payload, i.to_be_bytes());
        }
        assert!(packet_rx.try_recv().is_err());
    }

    #[test]
    fn stale_links_remain_sendable_for_packets_and_resources() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (initiator_link, mut responder_link, _identity_key) =
            handshaken_link_pair_with_identity();
        let link_id = responder_link.link_id;
        responder_link.state = LinkState::Stale;

        let (transport_tx, mut transport_rx) = mpsc::channel(64);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut lm = LinkManager::new(transport_tx, event_rx, [0xC5; 16], None);
        lm.active_links.insert(
            link_id,
            ActiveLink {
                link: responder_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        let receipt = lm
            .send_link_packet(&link_id, b"stale reply")
            .expect("a stale link must still be able to answer its peer");
        assert_eq!(receipt.link_id, link_id);
        let outbound = next_transport_message(&mut transport_rx).expect("outbound packet queued");
        let TransportMessage::Outbound(request) = outbound else {
            panic!("expected outbound link packet");
        };
        let (_, offset) = rns_wire::header::PacketHeader::unpack(&request.raw).unwrap();
        assert_eq!(
            initiator_link.decrypt(&request.raw[offset..]).unwrap(),
            b"stale reply"
        );

        lm.send_link_resource(&link_id, vec![0xAB; 2048], false)
            .expect("a stale link must still start outbound resources");
    }

    #[test]
    fn send_link_resource_emits_resource_proof_event() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (_initiator_link, responder_link, _identity_key) = handshaken_link_pair_with_identity();
        let link_id = responder_link.link_id;

        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut lm = LinkManager::new(transport_tx, event_rx, [0xC2; 16], None);
        let (proof_tx, mut proof_rx) = mpsc::channel(4);
        lm.set_outbound_resource_proof_channel(proof_tx);
        let (resource_event_tx, mut resource_event_rx) = mpsc::channel(4);
        lm.set_resource_event_channel(resource_event_tx);
        lm.active_links.insert(
            link_id,
            ActiveLink {
                link: responder_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        let receipt = lm
            .send_link_resource(&link_id, b"resource payload".to_vec(), false)
            .expect("resource started");
        assert_eq!(
            resource_event_rx.try_recv().unwrap(),
            LinkResourceEvent::Started {
                link_id,
                resource_id: receipt.resource_hash,
                direction: LinkResourceDirection::Outbound,
                data_size: b"resource payload".len(),
                total_segments: 1,
            }
        );
        let outbound = next_transport_message(&mut transport_rx).expect("resource ADV outbound");
        let TransportMessage::Outbound(request) = outbound else {
            panic!("expected outbound resource ADV");
        };
        let (adv_header, _) = rns_wire::header::PacketHeader::unpack(&request.raw).unwrap();
        assert_eq!(
            adv_header.context,
            rns_wire::context::PacketContext::ResourceAdv
        );

        let proof_data = {
            let active = lm.active_links.get(&link_id).unwrap();
            let transfer = active
                .outbound_resources
                .get(&receipt.resource_hash)
                .expect("outbound resource tracked");
            let mut proof = Vec::new();
            proof.extend_from_slice(&transfer.resource.resource_hash);
            proof.extend_from_slice(&transfer.resource.expected_proof);
            proof
        };
        let proof_header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Proof,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::ResourcePrf,
        };
        let mut proof_raw = proof_header.pack();
        proof_raw.extend_from_slice(&proof_data);
        lm.handle_inbound_packet(&proof_raw, 1);

        let proof = proof_rx.try_recv().expect("resource proof event");
        assert_eq!(proof.link_id, link_id);
        assert_eq!(proof.resource_hash, receipt.resource_hash);
        assert_eq!(
            resource_event_rx.try_recv().unwrap(),
            LinkResourceEvent::Concluded {
                link_id,
                resource_id: receipt.resource_hash,
                direction: LinkResourceDirection::Outbound,
                conclusion: LinkResourceConclusion::Complete,
            }
        );
    }

    fn manager_with_responder_link(
        responder_link: Link,
    ) -> (LinkManager, mpsc::Receiver<TransportMessage>) {
        let (transport_tx, transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut lm = LinkManager::new(transport_tx, event_rx, [0xC6; 16], None);
        lm.active_links.insert(
            responder_link.link_id,
            ActiveLink {
                link: responder_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );
        (lm, transport_rx)
    }

    fn link_proof_packet(
        link_id: [u8; 16],
        context: rns_wire::context::PacketContext,
        proof: &[u8],
    ) -> Vec<u8> {
        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Proof,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(proof);
        raw
    }

    #[test]
    fn a_responder_packet_receipt_concludes_by_proof_or_timeout() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (initiator_link, responder_link, _identity_key) = handshaken_link_pair_with_identity();
        let link_id = responder_link.link_id;
        let (mut lm, _transport_rx) = manager_with_responder_link(responder_link);
        let mut send = |payload: &[u8]| {
            let (outcome, outcome_rx) = oneshot::channel();
            let (result_tx, mut result_rx) = oneshot::channel();
            lm.handle_command(LinkManagerCommand::SendLinkPacketWithReceipt {
                link_id,
                payload: payload.to_vec(),
                outcome,
                result_tx,
            });
            (result_rx.try_recv().unwrap().unwrap(), outcome_rx)
        };
        let (proved, mut proved_outcome) = send(b"proved");
        let (_unproved, mut unproved_outcome) = send(b"unproved");

        let proof = initiator_link
            .prove_packet_with_local_signer(&proved.packet_hash)
            .unwrap();
        lm.handle_inbound_packet(
            &link_proof_packet(link_id, rns_wire::context::PacketContext::None, &proof),
            1,
        );
        assert!(matches!(
            proved_outcome.try_recv(),
            Ok(PacketDeliveryOutcome::Delivered { .. })
        ));

        // Transport.jobs: the receipt check after its timeout fails it.
        assert!(unproved_outcome.try_recv().is_err());
        lm.packet_receipts
            .poll(std::time::Instant::now() + std::time::Duration::from_secs(60));
        assert_eq!(
            unproved_outcome.try_recv(),
            Ok(PacketDeliveryOutcome::TimedOut)
        );
    }

    #[test]
    fn a_responder_resource_concludes_on_its_receipt() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (initiator_link, responder_link, _identity_key) = handshaken_link_pair_with_identity();
        let link_id = responder_link.link_id;
        let (mut lm, mut transport_rx) = manager_with_responder_link(responder_link);
        let mut start = |lm: &mut LinkManager, payload: &[u8], app_flag: bool| {
            let (progress, progress_rx) = watch::channel(0.0);
            let (conclusion, conclusion_rx) = oneshot::channel();
            let (result_tx, mut result_rx) = oneshot::channel();
            lm.handle_command(LinkManagerCommand::SendLinkResourceWithReceipt {
                link_id,
                payload: payload.to_vec(),
                options: ResourceOptions {
                    app_flag,
                    ..ResourceOptions::default()
                },
                progress,
                conclusion,
                result_tx,
            });
            let receipt = result_rx.try_recv().unwrap().unwrap();
            let TransportMessage::Outbound(request) =
                next_transport_message(&mut transport_rx).expect("resource ADV outbound")
            else {
                panic!("expected outbound resource ADV");
            };
            (receipt, request, progress_rx, conclusion_rx)
        };

        let (receipt, advertisement, progress_rx, mut conclusion_rx) =
            start(&mut lm, b"deposit", true);
        let (header, offset) = rns_wire::header::PacketHeader::unpack(&advertisement.raw).unwrap();
        assert_eq!(
            header.context,
            rns_wire::context::PacketContext::ResourceAdv
        );
        let plaintext = initiator_link
            .decrypt(&advertisement.raw[offset..])
            .unwrap();
        assert!(
            ResourceAdvertisement::unpack(&plaintext)
                .unwrap()
                .flags
                .app_flag
        );
        let (proof, transfer_size) = {
            let transfer = &lm.active_links[&link_id].outbound_resources[&receipt.resource_hash];
            let mut proof = transfer.resource.resource_hash.to_vec();
            proof.extend_from_slice(&transfer.resource.expected_proof);
            (proof, transfer.resource.total_size)
        };
        lm.handle_inbound_packet(
            &link_proof_packet(
                link_id,
                rns_wire::context::PacketContext::ResourcePrf,
                &proof,
            ),
            1,
        );
        let concluded = conclusion_rx.try_recv().unwrap().unwrap();
        assert_eq!(concluded.resource_id, receipt.resource_hash);
        assert_eq!(concluded.last_segment_hash, receipt.resource_hash);
        assert_eq!(concluded.data_size, b"deposit".len());
        assert_eq!(concluded.total_segments, 1);
        assert_eq!(concluded.transfer_size, transfer_size);
        assert_eq!(*progress_rx.borrow(), 1.0);

        // A closed Link fails what it still carried.
        let (_, _, _, mut conclusion_rx) = start(&mut lm, b"stranded", false);
        lm.close_link(link_id, CloseReason::DestinationClosed, false);
        assert!(matches!(
            conclusion_rx.try_recv(),
            Ok(Err(LinkSessionResourceError::Failed(_)))
        ));
    }

    #[test]
    fn no_data_for_is_reported_for_known_links() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (_initiator_link, responder_link, _identity_key) = handshaken_link_pair_with_identity();
        let link_id = responder_link.link_id;
        let (mut lm, _transport_rx) = manager_with_responder_link(responder_link);
        let (result_tx, mut result_rx) = oneshot::channel();
        lm.handle_command(LinkManagerCommand::LinkNoDataFor { link_id, result_tx });
        assert!(result_rx.try_recv().unwrap().is_some());
        let (result_tx, mut result_rx) = oneshot::channel();
        lm.handle_command(LinkManagerCommand::LinkNoDataFor {
            link_id: [0; 16],
            result_tx,
        });
        assert_eq!(result_rx.try_recv().unwrap(), None);
    }

    #[test]
    fn outbound_resource_can_be_cancelled_through_manager_command() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (peer_link, local_link, _identity_key) = handshaken_link_pair_with_identity();
        let link_id = local_link.link_id;
        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0xC5; 16], None);
        let (resource_event_tx, mut resource_event_rx) = mpsc::channel(4);
        manager.set_resource_event_channel(resource_event_tx);
        manager.active_links.insert(
            link_id,
            ActiveLink {
                link: local_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        let receipt = manager
            .send_link_resource(&link_id, b"cancel me".to_vec(), false)
            .unwrap();
        let _advertisement = next_transport_message(&mut transport_rx).unwrap();
        let _started = resource_event_rx.try_recv().unwrap();
        let (result_tx, mut result_rx) = oneshot::channel();
        assert!(
            manager.handle_command(LinkManagerCommand::CancelLinkResource {
                link_id,
                resource_id: receipt.resource_hash,
                direction: LinkResourceDirection::Outbound,
                result_tx: Some(result_tx),
            })
        );
        assert!(result_rx.try_recv().unwrap());

        let TransportMessage::Outbound(cancellation) =
            next_transport_message(&mut transport_rx).unwrap()
        else {
            panic!("expected outbound Resource cancellation");
        };
        let (header, offset) = rns_wire::header::PacketHeader::unpack(&cancellation.raw).unwrap();
        assert_eq!(
            header.context,
            rns_wire::context::PacketContext::ResourceIcl
        );
        assert_eq!(
            peer_link.decrypt(&cancellation.raw[offset..]).unwrap(),
            receipt.resource_hash
        );
        assert_eq!(
            resource_event_rx.try_recv().unwrap(),
            LinkResourceEvent::Concluded {
                link_id,
                resource_id: receipt.resource_hash,
                direction: LinkResourceDirection::Outbound,
                conclusion: LinkResourceConclusion::Cancelled,
            }
        );
        assert!(manager.active_links[&link_id].outbound_resources.is_empty());
    }

    #[test]
    fn tick_retries_lost_resource_advertisement() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (peer_link, local_link, _identity_key) = handshaken_link_pair_with_identity();
        let link_id = local_link.link_id;
        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0xC3; 16], None);

        let mut transfer = OutboundTransfer::new(
            b"advertisement retry".to_vec(),
            false,
            std::time::Duration::from_millis(1),
        )
        .unwrap();
        assert!(matches!(
            transfer.tick(),
            TransferAction::SendAdvertisement(_)
        ));
        transfer.started_at = ago_or_skip!(std::time::Duration::from_secs(60));
        let resource_hash = transfer.resource.resource_hash;

        let mut outbound_resources = HashMap::new();
        outbound_resources.insert(resource_hash, transfer);
        manager.active_links.insert(
            link_id,
            ActiveLink {
                link: local_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources,
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        manager.tick();

        let TransportMessage::Outbound(request) =
            next_transport_message(&mut transport_rx).expect("retried advertisement")
        else {
            panic!("expected outbound advertisement");
        };
        let (header, offset) = rns_wire::header::PacketHeader::unpack(&request.raw).unwrap();
        assert_eq!(
            header.context,
            rns_wire::context::PacketContext::ResourceAdv
        );
        let plaintext = peer_link.decrypt(&request.raw[offset..]).unwrap();
        let advertisement = ResourceAdvertisement::unpack(&plaintext).unwrap();
        assert_eq!(advertisement.resource_hash, resource_hash);
        assert_eq!(
            manager.active_links[&link_id].outbound_resources[&resource_hash].retries,
            1
        );
    }

    #[test]
    fn tick_retries_stalled_inbound_resource_request() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (peer_link, local_link, _identity_key) = handshaken_link_pair_with_identity();
        let link_id = local_link.link_id;
        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0xC4; 16], None);

        let outbound =
            rns_protocol::resource::OutboundResource::new(vec![0xAB; 2000], false, None).unwrap();
        let resource_hash = outbound.resource_hash;
        let mut transfer = InboundTransfer::from_advertisement(
            outbound.num_parts(),
            outbound.total_size,
            outbound.data.len(),
            outbound.random_hash,
            resource_hash,
            outbound.flags,
            outbound.map_hashes,
            std::time::Duration::from_millis(1),
        )
        .unwrap();
        assert!(matches!(
            transfer.request_next(),
            TransferAction::SendRequest(_)
        ));
        transfer.last_activity = ago_or_skip!(std::time::Duration::from_secs(60));
        let initial_retries = transfer.retries_left;

        let mut inbound_resources = HashMap::new();
        inbound_resources.insert(resource_hash, transfer);
        let mut local_link = local_link;
        local_link.track_incoming_resource(resource_hash);
        manager.active_links.insert(
            link_id,
            ActiveLink {
                link: local_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources,
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        manager.tick();

        let TransportMessage::Outbound(request) =
            next_transport_message(&mut transport_rx).expect("retried resource request")
        else {
            panic!("expected outbound resource request");
        };
        let (header, offset) = rns_wire::header::PacketHeader::unpack(&request.raw).unwrap();
        assert_eq!(
            header.context,
            rns_wire::context::PacketContext::ResourceReq
        );
        let plaintext = peer_link.decrypt(&request.raw[offset..]).unwrap();
        assert!(
            plaintext
                .windows(resource_hash.len())
                .any(|window| window == resource_hash)
        );
        assert_eq!(
            manager.active_links[&link_id].inbound_resources[&resource_hash].retries_left,
            initial_retries - 1
        );
    }

    #[test]
    fn unmatched_valid_link_packet_proof_does_not_record_keepalive_proof() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (sender_link, receiver_link, _identity_key) = handshaken_link_pair_with_identity();
        let link_id = sender_link.link_id;

        let (transport_tx, _transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut lm = LinkManager::new(transport_tx, event_rx, [0xBF; 16], None);
        lm.active_links.insert(
            link_id,
            ActiveLink {
                link: sender_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        let packet_hash = [0x5Au8; 32];
        let proof_data = receiver_link
            .prove_packet_with_local_signer(&packet_hash)
            .expect("valid link-key proof");
        let proof_header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Proof,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::None,
        };
        let mut proof_raw = proof_header.pack();
        proof_raw.extend_from_slice(&proof_data);

        assert!(
            lm.active_links
                .get(&link_id)
                .unwrap()
                .link
                .keepalive
                .last_proof
                .is_none()
        );
        lm.handle_inbound_packet(&proof_raw, 1);
        assert!(
            lm.active_links
                .get(&link_id)
                .unwrap()
                .link
                .keepalive
                .last_proof
                .is_none()
        );
    }

    /// Receive-side split-resource reassembly: two manually-marked segments
    /// produce one `ResourceCompletion` keyed by `original_hash`. Synthesizing
    /// segments avoids the >2000 parts that `MultiSegmentOutbound` would emit;
    /// rncp_interop covers realistic sizes via the full HMU loop.
    #[tokio::test(flavor = "current_thread")]
    async fn test_split_resource_inbound_reassembles_via_coordinator() {
        let _stamps = crate::destination_stamper::test_settings::shared().await;
        use rns_protocol::resource::{OutboundResource, OutboundTransfer, TransferAction};

        let (sender_link, receiver_link) = handshaken_link_pair();
        let link_id = receiver_link.link_id;

        let (transport_tx, mut transport_rx) = mpsc::channel(4096);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut lm = LinkManager::new(transport_tx, event_rx, [0xBB; 16], None);

        let (completion_tx, mut completion_rx) = mpsc::channel(8);
        lm.set_resource_completion_channel(completion_tx);
        let (legacy_tx, mut legacy_rx) = mpsc::channel(8);
        lm.set_resource_completed_channel(legacy_tx);
        let (accounting_tx, mut accounting_rx) = mpsc::unbounded_channel();
        lm.set_accounting_event_channel(accounting_tx);

        lm.active_links.insert(
            link_id,
            ActiveLink {
                link: receiver_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        // Two 8 KiB chunks; ~20 parts each fit in the ADV's initial hashmap
        // (~70 entries) so no HMU round-trip is needed.
        let chunk_size = 8 * 1024;
        let chunk_a: Vec<u8> = (0..chunk_size).map(|i| (i % 251) as u8).collect();
        let chunk_b: Vec<u8> = (0..chunk_size).map(|i| ((i + 7) % 251) as u8).collect();
        let payload: Vec<u8> = chunk_a.iter().chain(chunk_b.iter()).copied().collect();

        // `original_hash` is just the coordinator HashMap key; per-segment
        // hashes enforce integrity.
        let original_hash: [u8; 32] = [0x5A; 32];

        let chunks = [chunk_a, chunk_b];
        let total_segments = chunks.len();

        let encrypt_fn = |d: &[u8]| sender_link.encrypt(d).expect("link encrypt");
        let rtt = std::time::Duration::from_millis(50);

        for (i, chunk) in chunks.into_iter().enumerate() {
            let mut segment =
                OutboundResource::with_options(chunk, false, None, None, Some(&encrypt_fn))
                    .expect("build segment");
            // Stamp split metadata so the ADV carries total_segments / segment_index / original_hash.
            segment.flags.split = true;
            segment.segment_index = i + 1;
            segment.total_segments = total_segments;
            segment.original_hash = Some(original_hash);
            // Every segment advertises the whole transfer's size, as upstream does.
            segment.advertisement_data_size = payload.len();

            let mut transfer = OutboundTransfer::from_prebuilt(segment, rtt);
            let action = transfer.tick();
            let adv_bytes = match action {
                TransferAction::SendAdvertisement(b) => b,
                other => panic!("expected SendAdvertisement, got {other:?}"),
            };

            let encrypted_adv = sender_link.encrypt(&adv_bytes).expect("encrypt adv");
            let adv_header = rns_wire::header::PacketHeader {
                flags: rns_wire::flags::PacketFlags {
                    header_type: rns_wire::flags::HeaderType::Header1,
                    context_flag: false,
                    transport_type: rns_wire::flags::TransportType::Broadcast,
                    destination_type: rns_wire::flags::DestinationType::Link,
                    packet_type: rns_wire::flags::PacketType::Data,
                },
                hops: 0,
                transport_id: None,
                destination_hash: link_id,
                context: rns_wire::context::PacketContext::ResourceAdv,
            };
            let mut adv_raw = adv_header.pack();
            adv_raw.extend_from_slice(&encrypted_adv);
            lm.handle_inbound_packet(&adv_raw, 1);

            // Widen the receiver's WINDOW_INITIAL=4 so the blast fits in one shot.
            let segment_rh = transfer.resource.resource_hash;
            let total_parts = transfer.resource.parts.len();
            if let Some(active) = lm.active_links.get_mut(&link_id)
                && let Some(in_transfer) = active.inbound_resources.get_mut(&segment_rh)
            {
                in_transfer.resource.window.window = total_parts;
                in_transfer.outstanding_parts = total_parts;
            }

            for part in &transfer.resource.parts {
                let part_header = rns_wire::header::PacketHeader {
                    flags: rns_wire::flags::PacketFlags {
                        header_type: rns_wire::flags::HeaderType::Header1,
                        context_flag: false,
                        transport_type: rns_wire::flags::TransportType::Broadcast,
                        destination_type: rns_wire::flags::DestinationType::Link,
                        packet_type: rns_wire::flags::PacketType::Data,
                    },
                    hops: 0,
                    transport_id: None,
                    destination_hash: link_id,
                    context: rns_wire::context::PacketContext::Resource,
                };
                let mut part_raw = part_header.pack();
                part_raw.extend_from_slice(part);
                lm.handle_inbound_packet(&part_raw, 1);
            }
        }

        // Drain the queued ResourceReq / ResourcePrf so the channel isn't pinned.
        while next_transport_message(&mut transport_rx).is_ok() {}

        let completion = completion_rx
            .try_recv()
            .expect("expected exactly one ResourceCompletion");
        assert_eq!(
            completion.resource_hash, original_hash,
            "completion must surface original_hash, not a per-segment hash"
        );
        assert_eq!(completion.link_id, link_id);
        assert_eq!(completion.data, payload, "reassembled bytes match input");
        assert!(
            completion_rx.try_recv().is_err(),
            "no per-segment completion events should fire for a split resource"
        );

        let (legacy_data, legacy_link) = legacy_rx
            .try_recv()
            .expect("legacy channel must also fire once");
        assert_eq!(legacy_link, link_id);
        assert_eq!(
            legacy_data, payload,
            "legacy callback receives reassembled blob, not per-segment chunks"
        );
        assert!(
            legacy_rx.try_recv().is_err(),
            "legacy channel must also collapse to one event per original"
        );

        assert!(matches!(
            accounting_rx.try_recv().unwrap(),
            LinkManagerAccountingEvent::ResourceEvent(LinkResourceEvent::Started {
                link_id: seen_link,
                resource_id,
                direction: LinkResourceDirection::Inbound,
                total_segments: 2,
                ..
            }) if seen_link == link_id && resource_id == original_hash
        ));
        let LinkManagerAccountingEvent::ResourceCompletion(accounting_completion) =
            accounting_rx.try_recv().unwrap()
        else {
            panic!("expected split Resource completion");
        };
        assert_eq!(accounting_completion.link_id, link_id);
        assert_eq!(accounting_completion.resource_hash, original_hash);
        assert_eq!(accounting_completion.data, payload);
        assert!(matches!(
            accounting_rx.try_recv().unwrap(),
            LinkManagerAccountingEvent::ResourceEvent(LinkResourceEvent::Concluded {
                link_id: seen_link,
                resource_id,
                direction: LinkResourceDirection::Inbound,
                conclusion: LinkResourceConclusion::Complete,
            }) if seen_link == link_id && resource_id == original_hash
        ));
        assert!(
            accounting_rx.try_recv().is_err(),
            "split Resource accounting must collapse to one logical completion"
        );

        // Coordinator + routing entries cleaned up after success.
        let active = lm.active_links.get(&link_id).unwrap();
        assert!(
            active.inbound_split_resources.is_empty(),
            "coordinator must be removed after reassembly completes"
        );
        assert!(
            active.segment_routing.is_empty(),
            "routing entries must be removed after each segment completes"
        );
        assert!(
            active.inbound_resources.is_empty(),
            "per-segment transfers must be removed after each segment completes"
        );
    }

    /// Drive a two-segment split Resource whose advertisements claim
    /// `advertised` bytes into a manager with the given reassembly limit and
    /// return the accounting events and the context of every control packet.
    fn drive_split_with_advertised_size(
        advertised: usize,
        limit: Option<usize>,
    ) -> (
        Vec<LinkManagerAccountingEvent>,
        Vec<rns_wire::context::PacketContext>,
    ) {
        use rns_protocol::resource::OutboundResource;

        let (sender_link, receiver_link) = handshaken_link_pair();
        let link_id = receiver_link.link_id;
        let (transport_tx, mut transport_rx) = mpsc::channel(4096);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut lm = LinkManager::new(transport_tx, event_rx, [0xBB; 16], None);
        lm.set_inbound_reassembly_limit(limit);
        let (accounting_tx, mut accounting_rx) = mpsc::unbounded_channel();
        lm.set_accounting_event_channel(accounting_tx);
        lm.active_links.insert(
            link_id,
            ActiveLink {
                link: receiver_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        let encrypt_fn = |d: &[u8]| sender_link.encrypt(d).expect("link encrypt");
        let mut contexts = Vec::new();
        for index in 1..=2 {
            let chunk = vec![index as u8; 8 * 1024];
            let mut segment =
                OutboundResource::with_options(chunk, false, None, None, Some(&encrypt_fn))
                    .expect("build segment");
            segment.flags.split = true;
            segment.segment_index = index;
            segment.total_segments = 2;
            segment.original_hash = Some([0x5B; 32]);
            segment.advertisement_data_size = advertised;
            let mut transfer =
                OutboundTransfer::from_prebuilt(segment, std::time::Duration::from_millis(50));
            let TransferAction::SendAdvertisement(adv) = transfer.tick() else {
                panic!("expected an advertisement");
            };
            lm.handle_inbound_packet(&resource_advertisement_packet(&sender_link, &adv), 1);
            let segment_hash = transfer.resource.resource_hash;
            let total_parts = transfer.resource.parts.len();
            if let Some(inbound) = lm
                .active_links
                .get_mut(&link_id)
                .and_then(|active| active.inbound_resources.get_mut(&segment_hash))
            {
                inbound.resource.window.window = total_parts;
                inbound.outstanding_parts = total_parts;
                for part in &transfer.resource.parts {
                    lm.handle_inbound_packet(&resource_data_packet(&sender_link, part), 1);
                }
            }
            while let Ok(message) = next_transport_message(&mut transport_rx) {
                let raw = match message {
                    TransportMessage::Outbound(request)
                    | TransportMessage::OutboundAttached { request, .. } => request.raw,
                    _ => continue,
                };
                contexts.push(
                    rns_wire::header::PacketHeader::unpack(&raw)
                        .unwrap()
                        .0
                        .context,
                );
            }
        }
        let mut events = Vec::new();
        while let Ok(event) = accounting_rx.try_recv() {
            events.push(event);
        }
        (events, contexts)
    }

    fn inbound_conclusion(
        events: &[LinkManagerAccountingEvent],
    ) -> Option<&LinkResourceConclusion> {
        events.iter().find_map(|event| match event {
            LinkManagerAccountingEvent::ResourceEvent(LinkResourceEvent::Concluded {
                conclusion,
                ..
            }) => Some(conclusion),
            _ => None,
        })
    }

    #[test]
    fn inbound_split_resource_above_reassembly_limit_is_refused() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let size = 16 * 1024;
        let (events, contexts) = drive_split_with_advertised_size(size, Some(size - 1));
        assert_eq!(
            contexts.first(),
            Some(&rns_wire::context::PacketContext::ResourceRcl),
            "the first advertisement is refused with a cancel"
        );
        assert!(
            !contexts.contains(&rns_wire::context::PacketContext::ResourceReq),
            "no part of a refused Resource is requested"
        );
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, LinkManagerAccountingEvent::ResourceCompletion(_)))
        );

        let (events, _) = drive_split_with_advertised_size(size, Some(size));
        assert!(matches!(
            inbound_conclusion(&events),
            Some(LinkResourceConclusion::Complete)
        ));
        let (events, _) = drive_split_with_advertised_size(size, None);
        assert!(matches!(
            inbound_conclusion(&events),
            Some(LinkResourceConclusion::Complete)
        ));
    }

    /// What a spooled-transfer test does once the first of two segments has
    /// been received.
    enum AfterFirstSegment {
        Continue,
        Cancel,
        CloseLink,
        DropManager,
    }

    struct SpooledSplit {
        events: Vec<LinkManagerAccountingEvent>,
        contexts: Vec<rns_wire::context::PacketContext>,
        files: mpsc::Receiver<ResourceFileCompletion>,
        link_active: bool,
    }

    /// Drive a two-segment split Resource of 16 KiB into a manager with a
    /// 1 KiB in-memory limit that takes Resources of `min_size` bytes or more
    /// as files in `dir`.
    fn drive_spooled_split(
        dir: &std::path::Path,
        min_size: usize,
        after_first: AfterFirstSegment,
    ) -> SpooledSplit {
        use rns_protocol::resource::OutboundResource;

        let (sender_link, receiver_link) = handshaken_link_pair();
        let link_id = receiver_link.link_id;
        let resource_id = [0x5B; 32];
        let (transport_tx, mut transport_rx) = mpsc::channel(4096);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut lm = LinkManager::new(transport_tx, event_rx, [0xBB; 16], None);
        lm.set_inbound_reassembly_limit(Some(1024));
        let (files_tx, files) = mpsc::channel(4);
        lm.set_resource_file_channel(dir, min_size, files_tx);
        let (accounting_tx, mut accounting_rx) = mpsc::unbounded_channel();
        lm.set_accounting_event_channel(accounting_tx);
        lm.active_links.insert(
            link_id,
            ActiveLink {
                link: receiver_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );
        let mut lm = Some(lm);

        let encrypt_fn = |d: &[u8]| sender_link.encrypt(d).expect("link encrypt");
        let mut contexts = Vec::new();
        for index in 1..=2 {
            let Some(manager) = lm.as_mut() else { break };
            let chunk = vec![index as u8; 8 * 1024];
            let mut segment =
                OutboundResource::with_options(chunk, false, None, None, Some(&encrypt_fn))
                    .expect("build segment");
            segment.flags.split = true;
            segment.segment_index = index;
            segment.total_segments = 2;
            segment.original_hash = Some(resource_id);
            segment.advertisement_data_size = 16 * 1024;
            let mut transfer =
                OutboundTransfer::from_prebuilt(segment, std::time::Duration::from_millis(50));
            let TransferAction::SendAdvertisement(adv) = transfer.tick() else {
                panic!("expected an advertisement");
            };
            manager.handle_inbound_packet(&resource_advertisement_packet(&sender_link, &adv), 1);
            let segment_hash = transfer.resource.resource_hash;
            let total_parts = transfer.resource.parts.len();
            if let Some(inbound) = manager
                .active_links
                .get_mut(&link_id)
                .and_then(|active| active.inbound_resources.get_mut(&segment_hash))
            {
                inbound.resource.window.window = total_parts;
                inbound.outstanding_parts = total_parts;
                for part in &transfer.resource.parts {
                    manager.handle_inbound_packet(&resource_data_packet(&sender_link, part), 1);
                }
            }
            if index == 1 {
                match after_first {
                    AfterFirstSegment::Continue => {}
                    AfterFirstSegment::Cancel => {
                        assert!(
                            manager.handle_command(LinkManagerCommand::CancelLinkResource {
                                link_id,
                                resource_id,
                                direction: LinkResourceDirection::Inbound,
                                result_tx: None,
                            })
                        );
                    }
                    AfterFirstSegment::CloseLink => {
                        manager.close_active_link(link_id, CloseReason::Timeout, false);
                    }
                    AfterFirstSegment::DropManager => {
                        lm = None;
                    }
                }
            }
            while let Ok(message) = next_transport_message(&mut transport_rx) {
                let raw = match message {
                    TransportMessage::Outbound(request)
                    | TransportMessage::OutboundAttached { request, .. } => request.raw,
                    _ => continue,
                };
                contexts.push(
                    rns_wire::header::PacketHeader::unpack(&raw)
                        .unwrap()
                        .0
                        .context,
                );
            }
        }
        let mut events = Vec::new();
        while let Ok(event) = accounting_rx.try_recv() {
            events.push(event);
        }
        let link_active = lm.as_ref().is_some_and(|manager| {
            manager
                .active_links
                .get(&link_id)
                .is_some_and(|active| active.link.state == LinkState::Active)
        });
        SpooledSplit {
            events,
            contexts,
            files,
            link_active,
        }
    }

    fn dir_entries(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir).unwrap().count()
    }

    #[test]
    fn inbound_resource_taken_as_a_file_is_assembled_on_disk() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let dir = tempfile::tempdir().unwrap();
        let size = 16 * 1024;
        let mut run = drive_spooled_split(dir.path(), size, AfterFirstSegment::Continue);
        assert!(
            !run.contexts
                .contains(&rns_wire::context::PacketContext::ResourceRcl),
            "a Resource taken as a file is not bound by the in-memory limit: {:?}",
            run.contexts
        );
        assert_eq!(
            run.contexts
                .iter()
                .filter(|context| **context == rns_wire::context::PacketContext::ResourcePrf)
                .count(),
            2,
            "every segment is proved"
        );
        assert!(matches!(
            inbound_conclusion(&run.events),
            Some(LinkResourceConclusion::Complete)
        ));
        assert!(
            !run.events
                .iter()
                .any(|event| matches!(event, LinkManagerAccountingEvent::ResourceCompletion(_))),
            "a spooled Resource is not also delivered as bytes"
        );
        let file = run.files.try_recv().expect("one file completion");
        assert_eq!(file.resource_hash, [0x5B; 32]);
        assert_eq!(file.size, size as u64);
        assert!(file.path.starts_with(dir.path()));
        let mut expected = vec![1u8; 8 * 1024];
        expected.extend_from_slice(&[2u8; 8 * 1024]);
        assert!(std::fs::read(&file.path).unwrap() == expected);
        assert_eq!(dir_entries(dir.path()), 1, "only the completed file exists");
        assert!(run.files.try_recv().is_err());
    }

    #[test]
    fn inbound_resource_below_the_file_size_keeps_the_memory_limit() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let dir = tempfile::tempdir().unwrap();
        let mut run = drive_spooled_split(dir.path(), 16 * 1024 + 1, AfterFirstSegment::Continue);
        assert_eq!(
            run.contexts.first(),
            Some(&rns_wire::context::PacketContext::ResourceRcl),
            "below the file size the in-memory limit still refuses it"
        );
        assert!(
            !run.events
                .iter()
                .any(|event| matches!(event, LinkManagerAccountingEvent::ResourceCompletion(_)))
        );
        assert!(run.files.try_recv().is_err());
        assert_eq!(dir_entries(dir.path()), 0);
    }

    #[test]
    fn spooled_inbound_resource_that_ends_early_leaves_no_file() {
        for (name, after_first) in [
            ("cancel", AfterFirstSegment::Cancel),
            ("link close", AfterFirstSegment::CloseLink),
            ("manager drop", AfterFirstSegment::DropManager),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let mut run = drive_spooled_split(dir.path(), 0, after_first);
            assert_eq!(
                run.contexts
                    .iter()
                    .filter(|context| **context == rns_wire::context::PacketContext::ResourcePrf)
                    .count(),
                1,
                "{name}: the first segment was written and proved"
            );
            assert!(
                run.files.try_recv().is_err(),
                "{name}: no file is delivered"
            );
            assert_eq!(
                dir_entries(dir.path()),
                0,
                "{name}: no partial file remains"
            );
        }
    }

    #[test]
    fn unwritable_resource_directory_fails_the_transfer_without_proof_or_teardown() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("absent");
        let mut run = drive_spooled_split(&missing, 0, AfterFirstSegment::Continue);
        // Resource.assemble: a failed write is CORRUPT, which sends nothing.
        assert!(
            !run.contexts
                .contains(&rns_wire::context::PacketContext::ResourcePrf),
            "an unwritten segment is not proved: {:?}",
            run.contexts
        );
        assert_eq!(
            run.contexts,
            vec![rns_wire::context::PacketContext::ResourceReq],
            "only the part request is sent"
        );
        assert!(matches!(
            inbound_conclusion(&run.events),
            Some(LinkResourceConclusion::Failed(_))
        ));
        assert!(run.link_active, "the Link stays up");
        assert!(run.files.try_recv().is_err());
        assert_eq!(dir_entries(dir.path()), 0);
    }

    #[test]
    fn completed_file_without_a_receiver_is_removed() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let dir = tempfile::tempdir().unwrap();
        let run = drive_spooled_split(dir.path(), 0, AfterFirstSegment::Continue);
        assert_eq!(dir_entries(dir.path()), 1);
        drop(run);

        let (files_tx, files_rx) = mpsc::channel(1);
        drop(files_rx);
        let path = dir.path().join("undelivered");
        std::fs::write(&path, b"data").unwrap();
        LinkManager::emit_resource_file(
            &Some(ResourceFiles {
                dir: dir.path().to_path_buf(),
                min_size: 0,
                tx: files_tx,
            }),
            ResourceFileCompletion {
                link_id: [1; 16],
                resource_hash: [2; 32],
                last_segment_hash: [2; 32],
                path: path.clone(),
                size: 4,
                metadata: None,
            },
        );
        assert!(!path.exists());
    }

    #[test]
    fn inbound_split_resource_sending_more_than_advertised_is_cut_off() {
        let (events, contexts) = drive_split_with_advertised_size(8 * 1024 + 1, None);
        assert!(matches!(
            inbound_conclusion(&events),
            Some(LinkResourceConclusion::Failed(_))
        ));
        assert_eq!(
            contexts.last(),
            Some(&rns_wire::context::PacketContext::ResourceRcl),
            "the overflowing segment is cancelled, not proved"
        );
        assert_eq!(
            contexts
                .iter()
                .filter(|context| **context == rns_wire::context::PacketContext::ResourcePrf)
                .count(),
            1,
            "only the segment within the advertised size is proved"
        );
    }

    #[test]
    fn one_segment_split_uses_original_hash_for_completion_and_terminal() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (sender_link, receiver_link) = handshaken_link_pair();
        let link_id = receiver_link.link_id;
        let payload = b"small payload through split API".to_vec();
        let encrypt_fn = |data: &[u8]| sender_link.encrypt(data).expect("link encrypt");
        let multi = MultiSegmentOutbound::with_options(
            payload.clone(),
            false,
            None,
            None,
            false,
            Some(&encrypt_fn),
            None,
        )
        .unwrap();
        assert_eq!(multi.total_segments, 1);
        let original_hash = multi.original_hash;
        let mut sender = OutboundTransfer::from_prebuilt(
            multi.segments.into_iter().next().unwrap(),
            std::time::Duration::from_millis(10),
        );

        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0xBB; 16], None);
        manager.active_links.insert(
            link_id,
            ActiveLink {
                link: receiver_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );
        let (completion_tx, mut completion_rx) = mpsc::channel(1);
        manager.set_resource_completion_channel(completion_tx);
        let (accounting_tx, mut accounting_rx) = mpsc::unbounded_channel();
        manager.set_accounting_event_channel(accounting_tx);

        let advertisement = match sender.tick() {
            TransferAction::SendAdvertisement(advertisement) => advertisement,
            other => panic!("unexpected Resource action: {other:?}"),
        };
        manager.handle_inbound_packet(
            &resource_advertisement_packet(&sender_link, &advertisement),
            1,
        );
        assert!(
            next_transport_message(&mut transport_rx).is_ok(),
            "initial ResourceReq"
        );
        for part in &sender.resource.parts {
            manager.handle_inbound_packet(&resource_data_packet(&sender_link, part), 1);
        }

        let completion = completion_rx.try_recv().unwrap();
        assert_eq!(completion.resource_hash, original_hash);
        assert_eq!(completion.data, payload);
        assert!(matches!(
            accounting_rx.try_recv().unwrap(),
            LinkManagerAccountingEvent::ResourceEvent(LinkResourceEvent::Started {
                resource_id,
                ..
            }) if resource_id == original_hash
        ));
        assert!(matches!(
            accounting_rx.try_recv().unwrap(),
            LinkManagerAccountingEvent::ResourceCompletion(completion)
                if completion.resource_hash == original_hash
        ));
        assert!(matches!(
            accounting_rx.try_recv().unwrap(),
            LinkManagerAccountingEvent::ResourceEvent(LinkResourceEvent::Concluded {
                resource_id,
                conclusion: LinkResourceConclusion::Complete,
                ..
            }) if resource_id == original_hash
        ));
        assert!(accounting_rx.try_recv().is_err());
        assert!(manager.active_inbound_lifecycles.is_empty());
    }

    /// Any `total_segments` is admitted, as upstream has no segment limit, and
    /// the coordinator allocates nothing per advertised segment.
    #[tokio::test(flavor = "current_thread")]
    async fn test_split_resource_admits_large_total_segments_without_allocation() {
        let _stamps = crate::destination_stamper::test_settings::shared().await;
        use rns_protocol::resource::ResourceFlags;
        use rns_protocol::resource_adv::ResourceAdvertisement;

        let (sender_link, receiver_link) = handshaken_link_pair();
        let link_id = receiver_link.link_id;

        let (transport_tx, mut _transport_rx) = mpsc::channel(64);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut lm = LinkManager::new(transport_tx, event_rx, [0xCC; 16], None);
        let decision_calls = Arc::new(AtomicUsize::new(0));
        let decision_calls_for_handler = Arc::clone(&decision_calls);
        lm.set_resource_strategy(ResourceStrategy::AcceptApp);
        lm.set_resource_accept_handler(move |_, _| {
            decision_calls_for_handler.fetch_add(1, Ordering::SeqCst);
            true
        });
        lm.active_links.insert(
            link_id,
            ActiveLink {
                link: receiver_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        let large_total = 1_000_000;
        let mut adv = ResourceAdvertisement::with_metadata_size(
            64,
            32,
            1,
            [0x42; 32],
            vec![0x11; 4],
            ResourceFlags {
                split: true,
                ..Default::default()
            },
            &[],
            rns_wire::constants::LINK_MDU,
            0,
        );
        adv.original_hash = [0x99; 32];
        adv.segment_index = 1;
        adv.total_segments = large_total;

        let adv_bytes = adv.pack();
        let encrypted = sender_link.encrypt(&adv_bytes).expect("encrypt");
        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::ResourceAdv,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&encrypted);
        lm.handle_inbound_packet(&raw, 1);

        {
            let active = lm.active_links.get(&link_id).expect("link still present");
            let coordinator = active
                .inbound_split_resources
                .get(&[0x99; 32])
                .expect("large split resource admitted");
            assert_eq!(coordinator.total_segments, large_total);
            assert!(coordinator.segments.capacity() == 0);
            assert!(coordinator.assembled_segments.capacity() == 0);
            assert_eq!(active.inbound_resources.len(), 1);
        }
        assert_eq!(decision_calls.load(Ordering::SeqCst), 1);

        adv.resource_hash = [0x43; 32];
        adv.original_hash = [0x98; 32];
        adv.total_segments = 1;
        adv.segment_index = 0;
        adv.flags.split = false;
        lm.handle_inbound_packet(&resource_advertisement_packet(&sender_link, &adv.pack()), 1);

        let active = lm.active_links.get(&link_id).expect("link still present");
        assert_eq!(
            active.inbound_resources.len(),
            1,
            "segment index 0 must not open a transfer"
        );
        assert_eq!(
            decision_calls.load(Ordering::SeqCst),
            1,
            "structurally invalid Resources must not reserve application state"
        );
    }

    // 1.3.9: an inbound request-resource is ignored (no transfer opened, link
    // kept) when the destination has no request handlers registered.
    #[tokio::test(flavor = "current_thread")]
    async fn test_inbound_request_resource_ignored_without_handlers() {
        let _stamps = crate::destination_stamper::test_settings::shared().await;
        use rns_protocol::resource::ResourceFlags;
        use rns_protocol::resource_adv::ResourceAdvertisement;

        let (sender_link, receiver_link) = handshaken_link_pair();
        let link_id = receiver_link.link_id;

        let (transport_tx, mut _transport_rx) = mpsc::channel(64);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut lm = LinkManager::new(transport_tx, event_rx, [0xCC; 16], None);
        assert!(lm.request_handler.is_none() && lm.request_handler_ex.is_none());
        lm.active_links.insert(
            link_id,
            ActiveLink {
                link: receiver_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        let mut adv = ResourceAdvertisement::with_metadata_size(
            64,
            32,
            1,
            [0x42; 32],
            vec![0x11; 4],
            ResourceFlags {
                is_request: true,
                ..Default::default()
            },
            &[],
            rns_wire::constants::LINK_MDU,
            0,
        );
        adv.request_id = Some(vec![0x22; 16]);
        let encrypted = sender_link.encrypt(&adv.pack()).expect("encrypt");
        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::ResourceAdv,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&encrypted);
        lm.handle_inbound_packet(&raw, 1);

        let active = lm.active_links.get(&link_id).expect("link still present");
        assert!(
            active.inbound_resources.is_empty(),
            "request-resource must not open a transfer without handlers"
        );
    }

    #[test]
    fn resource_application_policy_accepts_rejects_and_ignores() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (sender_link, receiver_link) = handshaken_link_pair();
        let link_id = receiver_link.link_id;
        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0xCE; 16], None);
        manager.active_links.insert(
            link_id,
            ActiveLink {
                link: receiver_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );
        manager.set_resource_strategy(ResourceStrategy::AcceptApp);

        let decision_calls = Arc::new(AtomicUsize::new(0));
        let rejected_calls = Arc::clone(&decision_calls);
        manager.set_resource_accept_handler(move |seen_link, advertisement| {
            assert_eq!(seen_link, link_id);
            assert_eq!(advertisement.data_size, b"rejected".len());
            rejected_calls.fetch_add(1, Ordering::SeqCst);
            false
        });

        for (resource_hash, num_parts) in [([0xC9; 32], 0), ([0xCA; 32], 10_000)] {
            let invalid_advertisement = ResourceAdvertisement::new(
                32,
                32,
                num_parts,
                resource_hash,
                vec![0xCB; 4],
                rns_protocol::resource::ResourceFlags::default(),
                &[],
                rns_wire::constants::LINK_MDU,
            );
            manager.handle_inbound_packet(
                &resource_advertisement_packet(&sender_link, &invalid_advertisement.pack()),
                1,
            );
        }
        assert_eq!(
            decision_calls.load(Ordering::SeqCst),
            0,
            "invalid transfer dimensions, including zero parts, must not reach AcceptApp"
        );
        assert!(next_transport_message(&mut transport_rx).is_err());
        assert!(manager.active_links[&link_id].inbound_resources.is_empty());

        let mut rejected_sender = OutboundTransfer::new_encrypted(
            b"rejected".to_vec(),
            false,
            std::time::Duration::from_millis(10),
            sender_link.session_keys().unwrap(),
        )
        .unwrap();
        let rejected_advertisement = match rejected_sender.tick() {
            TransferAction::SendAdvertisement(advertisement) => advertisement,
            other => panic!("unexpected Resource action: {other:?}"),
        };
        let rejected_hash = rejected_sender.resource.resource_hash;
        manager.handle_inbound_packet(
            &resource_advertisement_packet(&sender_link, &rejected_advertisement),
            1,
        );

        let TransportMessage::Outbound(rejection) =
            next_transport_message(&mut transport_rx).expect("Resource rejection")
        else {
            panic!("expected outbound Resource rejection");
        };
        let (rejection_header, rejection_offset) =
            rns_wire::header::PacketHeader::unpack(&rejection.raw).unwrap();
        assert_eq!(
            rejection_header.context,
            rns_wire::context::PacketContext::ResourceRcl
        );
        assert_eq!(
            sender_link
                .decrypt(&rejection.raw[rejection_offset..])
                .unwrap(),
            rejected_hash
        );
        assert!(manager.active_links[&link_id].inbound_resources.is_empty());

        let accepted_calls = Arc::clone(&decision_calls);
        manager.set_resource_accept_handler(move |seen_link, advertisement| {
            assert_eq!(seen_link, link_id);
            assert_eq!(advertisement.data_size, b"accepted".len());
            accepted_calls.fetch_add(1, Ordering::SeqCst);
            true
        });
        let mut accepted_sender = OutboundTransfer::new_encrypted(
            b"accepted".to_vec(),
            false,
            std::time::Duration::from_millis(10),
            sender_link.session_keys().unwrap(),
        )
        .unwrap();
        let accepted_advertisement = match accepted_sender.tick() {
            TransferAction::SendAdvertisement(advertisement) => advertisement,
            other => panic!("unexpected Resource action: {other:?}"),
        };
        let accepted_hash = accepted_sender.resource.resource_hash;
        manager.handle_inbound_packet(
            &resource_advertisement_packet(&sender_link, &accepted_advertisement),
            1,
        );

        let TransportMessage::Outbound(request) =
            next_transport_message(&mut transport_rx).expect("initial Resource request")
        else {
            panic!("expected outbound Resource request");
        };
        let (request_header, _) = rns_wire::header::PacketHeader::unpack(&request.raw).unwrap();
        assert_eq!(
            request_header.context,
            rns_wire::context::PacketContext::ResourceReq
        );
        assert!(
            manager.active_links[&link_id]
                .inbound_resources
                .contains_key(&accepted_hash)
        );
        assert_eq!(decision_calls.load(Ordering::SeqCst), 2);

        manager.set_resource_strategy(ResourceStrategy::AcceptNone);
        let mut ignored_sender = OutboundTransfer::new_encrypted(
            b"ignored".to_vec(),
            false,
            std::time::Duration::from_millis(10),
            sender_link.session_keys().unwrap(),
        )
        .unwrap();
        let ignored_advertisement = match ignored_sender.tick() {
            TransferAction::SendAdvertisement(advertisement) => advertisement,
            other => panic!("unexpected Resource action: {other:?}"),
        };
        let ignored_hash = ignored_sender.resource.resource_hash;
        manager.handle_inbound_packet(
            &resource_advertisement_packet(&sender_link, &ignored_advertisement),
            1,
        );

        assert!(next_transport_message(&mut transport_rx).is_err());
        assert!(
            !manager.active_links[&link_id]
                .inbound_resources
                .contains_key(&ignored_hash)
        );
        assert_eq!(
            decision_calls.load(Ordering::SeqCst),
            2,
            "AcceptNone must not invoke the application callback"
        );

        manager.set_request_handler(|_, _, _| None);
        let mut request_sender = OutboundTransfer::new_encrypted(
            b"request resource".to_vec(),
            false,
            std::time::Duration::from_millis(10),
            sender_link.session_keys().unwrap(),
        )
        .unwrap();
        request_sender.resource.flags.is_request = true;
        request_sender.resource.request_id = Some(vec![0x33; 16]);
        let request_advertisement = match request_sender.tick() {
            TransferAction::SendAdvertisement(advertisement) => advertisement,
            other => panic!("unexpected Resource action: {other:?}"),
        };
        let request_hash = request_sender.resource.resource_hash;
        manager.handle_inbound_packet(
            &resource_advertisement_packet(&sender_link, &request_advertisement),
            1,
        );

        let TransportMessage::Outbound(request) =
            next_transport_message(&mut transport_rx).expect("request-Resource acceptance")
        else {
            panic!("expected outbound Resource request");
        };
        let (request_header, _) = rns_wire::header::PacketHeader::unpack(&request.raw).unwrap();
        assert_eq!(
            request_header.context,
            rns_wire::context::PacketContext::ResourceReq
        );
        assert!(
            manager.active_links[&link_id]
                .inbound_resources
                .contains_key(&request_hash),
            "request Resources bypass the ordinary application policy"
        );
        assert_eq!(decision_calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn duplicate_resource_advertisement_does_not_repeat_admission_or_started() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (sender_link, receiver_link) = handshaken_link_pair();
        let link_id = receiver_link.link_id;
        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0xCE; 16], None);
        manager.active_links.insert(
            link_id,
            ActiveLink {
                link: receiver_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );
        manager.set_resource_strategy(ResourceStrategy::AcceptApp);
        let decisions = Arc::new(AtomicUsize::new(0));
        let decisions_for_handler = Arc::clone(&decisions);
        manager.set_resource_accept_handler(move |_, _| {
            decisions_for_handler.fetch_add(1, Ordering::SeqCst);
            true
        });
        let (accounting_tx, mut accounting_rx) = mpsc::unbounded_channel();
        manager.set_accounting_event_channel(accounting_tx);

        let mut sender = OutboundTransfer::new_encrypted(
            b"deduplicate me".to_vec(),
            false,
            std::time::Duration::from_millis(10),
            sender_link.session_keys().unwrap(),
        )
        .unwrap();
        let advertisement = match sender.tick() {
            TransferAction::SendAdvertisement(advertisement) => advertisement,
            other => panic!("unexpected Resource action: {other:?}"),
        };
        let resource_id = sender.resource.resource_hash;
        let packet = resource_advertisement_packet(&sender_link, &advertisement);

        manager.handle_inbound_packet(&packet, 1);
        assert!(
            next_transport_message(&mut transport_rx).is_ok(),
            "initial ResourceReq"
        );
        manager.handle_inbound_packet(&packet, 1);

        assert_eq!(decisions.load(Ordering::SeqCst), 1);
        assert!(next_transport_message(&mut transport_rx).is_err());
        assert!(matches!(
            accounting_rx.try_recv().unwrap(),
            LinkManagerAccountingEvent::ResourceEvent(LinkResourceEvent::Started {
                link_id: seen_link,
                resource_id: seen_resource,
                ..
            }) if seen_link == link_id && seen_resource == resource_id
        ));
        assert!(accounting_rx.try_recv().is_err());
        assert_eq!(manager.active_links[&link_id].inbound_resources.len(), 1);
        assert!(
            manager
                .active_inbound_lifecycles
                .contains_key(&(link_id, resource_id))
        );
    }

    #[test]
    fn invalid_solicited_hmu_immediately_concludes_inbound_resource() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (sender_link, receiver_link) = handshaken_link_pair();
        let link_id = receiver_link.link_id;
        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0xCE; 16], None);
        manager.active_links.insert(
            link_id,
            ActiveLink {
                link: receiver_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );
        let (accounting_tx, mut accounting_rx) = mpsc::unbounded_channel();
        manager.set_accounting_event_channel(accounting_tx);

        let mut sender = OutboundTransfer::new_encrypted(
            vec![0xAB; 2048],
            false,
            std::time::Duration::from_millis(10),
            sender_link.session_keys().unwrap(),
        )
        .unwrap();
        let advertisement = match sender.tick() {
            TransferAction::SendAdvertisement(advertisement) => advertisement,
            other => panic!("unexpected Resource action: {other:?}"),
        };
        let resource_id = sender.resource.resource_hash;
        manager.handle_inbound_packet(
            &resource_advertisement_packet(&sender_link, &advertisement),
            1,
        );
        assert!(
            next_transport_message(&mut transport_rx).is_ok(),
            "initial ResourceReq"
        );
        manager
            .active_links
            .get_mut(&link_id)
            .unwrap()
            .inbound_resources
            .get_mut(&resource_id)
            .unwrap()
            .waiting_for_hmu = true;

        let mut hmu = resource_id.to_vec();
        rmpv::encode::write_value(
            &mut hmu,
            &rmpv::Value::Array(vec![
                rmpv::Value::from(u64::MAX),
                rmpv::Value::Binary(vec![0x11; 4]),
            ]),
        )
        .unwrap();
        let encrypted = sender_link.encrypt(&hmu).unwrap();
        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::ResourceHmu,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&encrypted);
        manager.handle_inbound_packet(&raw, 1);

        assert!(matches!(
            accounting_rx.try_recv().unwrap(),
            LinkManagerAccountingEvent::ResourceEvent(LinkResourceEvent::Started {
                resource_id: seen_resource,
                ..
            }) if seen_resource == resource_id
        ));
        assert!(matches!(
            accounting_rx.try_recv().unwrap(),
            LinkManagerAccountingEvent::ResourceEvent(LinkResourceEvent::Concluded {
                resource_id: seen_resource,
                conclusion: LinkResourceConclusion::Failed(_),
                ..
            }) if seen_resource == resource_id
        ));
        assert!(accounting_rx.try_recv().is_err());
        assert!(manager.active_links[&link_id].inbound_resources.is_empty());
        assert!(manager.active_inbound_lifecycles.is_empty());
    }

    #[test]
    fn inbound_resource_lifecycle_reports_progress_and_completion() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (sender_link, receiver_link) = handshaken_link_pair();
        let link_id = receiver_link.link_id;
        let payload = b"inbound lifecycle".to_vec();
        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0xCF; 16], None);
        let (resource_event_tx, mut resource_event_rx) = mpsc::channel(8);
        manager.set_resource_event_channel(resource_event_tx);
        let (accounting_tx, mut accounting_rx) = mpsc::unbounded_channel();
        manager.set_accounting_event_channel(accounting_tx);
        manager.active_links.insert(
            link_id,
            ActiveLink {
                link: receiver_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        let mut sender = OutboundTransfer::new_encrypted(
            payload.clone(),
            false,
            std::time::Duration::from_millis(10),
            sender_link.session_keys().unwrap(),
        )
        .unwrap();
        let advertisement = match sender.tick() {
            TransferAction::SendAdvertisement(advertisement) => advertisement,
            other => panic!("unexpected Resource action: {other:?}"),
        };
        let resource_id = sender.resource.resource_hash;
        manager.handle_inbound_packet(
            &resource_advertisement_packet(&sender_link, &advertisement),
            1,
        );
        assert_eq!(
            resource_event_rx.try_recv().unwrap(),
            LinkResourceEvent::Started {
                link_id,
                resource_id,
                direction: LinkResourceDirection::Inbound,
                data_size: payload.len(),
                total_segments: 1,
            }
        );

        let TransportMessage::Outbound(request) =
            next_transport_message(&mut transport_rx).expect("initial Resource request")
        else {
            panic!("expected outbound Resource request");
        };
        let (request_header, request_offset) =
            rns_wire::header::PacketHeader::unpack(&request.raw).unwrap();
        assert_eq!(
            request_header.context,
            rns_wire::context::PacketContext::ResourceReq
        );
        let plaintext = sender_link.decrypt(&request.raw[request_offset..]).unwrap();
        let packet_hash =
            rns_wire::hash::packet_hash(&request.raw, request_header.flags.header_type);
        let actions = sender.handle_request_packet(packet_hash, &plaintext);
        assert_eq!(actions.len(), 1);
        let TransferAction::SendPart(_, part) = &actions[0] else {
            panic!("expected one Resource part");
        };
        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::Resource,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(part);
        manager.handle_inbound_packet(&raw, 1);

        assert_eq!(
            resource_event_rx.try_recv().unwrap(),
            LinkResourceEvent::Progress {
                link_id,
                resource_id,
                direction: LinkResourceDirection::Inbound,
                transferred: payload.len(),
                total: payload.len(),
            }
        );
        assert_eq!(
            resource_event_rx.try_recv().unwrap(),
            LinkResourceEvent::Concluded {
                link_id,
                resource_id,
                direction: LinkResourceDirection::Inbound,
                conclusion: LinkResourceConclusion::Complete,
            }
        );

        assert!(matches!(
            accounting_rx.try_recv().unwrap(),
            LinkManagerAccountingEvent::ResourceEvent(LinkResourceEvent::Started {
                link_id: seen_link,
                resource_id: seen_resource,
                direction: LinkResourceDirection::Inbound,
                data_size,
                total_segments: 1,
            }) if seen_link == link_id
                && seen_resource == resource_id
                && data_size == payload.len()
        ));
        let LinkManagerAccountingEvent::ResourceCompletion(completion) =
            accounting_rx.try_recv().unwrap()
        else {
            panic!("expected ordered Resource completion");
        };
        assert_eq!(completion.link_id, link_id);
        assert_eq!(completion.resource_hash, resource_id);
        assert_eq!(completion.data, payload);
        assert!(matches!(
            accounting_rx.try_recv().unwrap(),
            LinkManagerAccountingEvent::ResourceEvent(LinkResourceEvent::Concluded {
                link_id: seen_link,
                resource_id: seen_resource,
                direction: LinkResourceDirection::Inbound,
                conclusion: LinkResourceConclusion::Complete,
            }) if seen_link == link_id && seen_resource == resource_id
        ));
        assert!(
            accounting_rx.try_recv().is_err(),
            "progress is intentionally excluded from accounting"
        );

        let TransportMessage::Outbound(proof) =
            next_transport_message(&mut transport_rx).expect("Resource proof")
        else {
            panic!("expected outbound Resource proof");
        };
        let (proof_header, proof_offset) =
            rns_wire::header::PacketHeader::unpack(&proof.raw).unwrap();
        assert_eq!(
            proof_header.context,
            rns_wire::context::PacketContext::ResourcePrf
        );
        assert!(sender.handle_proof(&proof.raw[proof_offset..]));
        assert!(manager.active_links[&link_id].inbound_resources.is_empty());
    }

    #[test]
    fn corrupt_inbound_resource_concludes_failed_and_releases_ownership() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (sender_link, receiver_link) = handshaken_link_pair();
        let (wrong_sender_link, _) = handshaken_link_pair();
        let link_id = receiver_link.link_id;
        let (transport_tx, mut transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0xCF; 16], None);
        manager.active_links.insert(
            link_id,
            ActiveLink {
                link: receiver_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );
        let (completion_tx, mut completion_rx) = mpsc::channel(1);
        manager.set_resource_completion_channel(completion_tx);
        let (accounting_tx, mut accounting_rx) = mpsc::unbounded_channel();
        manager.set_accounting_event_channel(accounting_tx);

        // The ADV rides the real Link, but the Resource ciphertext was built
        // with unrelated session keys. Map hashes remain valid; final Link
        // decryption is therefore the failure boundary under test.
        let mut sender = OutboundTransfer::new_encrypted(
            b"wrong link keys".to_vec(),
            false,
            std::time::Duration::from_millis(10),
            wrong_sender_link.session_keys().unwrap(),
        )
        .unwrap();
        let advertisement = match sender.tick() {
            TransferAction::SendAdvertisement(advertisement) => advertisement,
            other => panic!("unexpected Resource action: {other:?}"),
        };
        let resource_id = sender.resource.resource_hash;
        manager.handle_inbound_packet(
            &resource_advertisement_packet(&sender_link, &advertisement),
            1,
        );
        assert!(
            next_transport_message(&mut transport_rx).is_ok(),
            "initial ResourceReq"
        );
        for part in &sender.resource.parts {
            manager.handle_inbound_packet(&resource_data_packet(&sender_link, part), 1);
        }

        assert!(matches!(
            accounting_rx.try_recv().unwrap(),
            LinkManagerAccountingEvent::ResourceEvent(LinkResourceEvent::Started {
                resource_id: seen_resource,
                ..
            }) if seen_resource == resource_id
        ));
        assert!(matches!(
            accounting_rx.try_recv().unwrap(),
            LinkManagerAccountingEvent::ResourceEvent(LinkResourceEvent::Concluded {
                resource_id: seen_resource,
                conclusion: LinkResourceConclusion::Failed(_),
                ..
            }) if seen_resource == resource_id
        ));
        assert!(accounting_rx.try_recv().is_err());
        assert!(completion_rx.try_recv().is_err());
        assert!(manager.active_links[&link_id].inbound_resources.is_empty());
        assert!(
            !manager
                .active_inbound_lifecycles
                .contains_key(&(link_id, resource_id))
        );
    }

    #[test]
    fn inter_segment_deadline_concludes_once_and_cleans_coordinator() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (_sender_link, receiver_link) = handshaken_link_pair();
        let link_id = receiver_link.link_id;
        let resource_id = [0xDA; 32];
        let (transport_tx, _transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0xCF; 16], None);
        manager.active_links.insert(
            link_id,
            ActiveLink {
                link: receiver_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::from([(
                    resource_id,
                    MultiSegmentInbound::new(2, resource_id),
                )]),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );
        manager.active_inbound_lifecycles.insert(
            (link_id, resource_id),
            InboundResourceLifecycle {
                data_size: 1024,
                total_segments: 2,
                current_segment: None,
                is_request: false,
                is_response: false,
                request_id: None,
                inter_segment_deadline: Some(
                    std::time::Instant::now() - std::time::Duration::from_secs(1),
                ),
            },
        );
        let (accounting_tx, mut accounting_rx) = mpsc::unbounded_channel();
        manager.set_accounting_event_channel(accounting_tx);

        manager.tick();
        assert!(matches!(
            accounting_rx.try_recv().unwrap(),
            LinkManagerAccountingEvent::ResourceEvent(LinkResourceEvent::Concluded {
                resource_id: seen_resource,
                conclusion: LinkResourceConclusion::Failed(_),
                ..
            }) if seen_resource == resource_id
        ));
        assert!(accounting_rx.try_recv().is_err());
        assert!(manager.active_inbound_lifecycles.is_empty());
        assert!(
            manager.active_links[&link_id]
                .inbound_split_resources
                .is_empty()
        );

        manager.tick();
        assert!(
            accounting_rx.try_recv().is_err(),
            "a claimed deadline must not emit a second terminal"
        );
    }

    #[test]
    fn accounting_stream_survives_full_legacy_channels() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let link_id = [0xD1; 16];
        let resource_id = [0xD2; 32];
        let payload = b"capacity-lossless completion".to_vec();
        let (legacy_event_tx, mut legacy_event_rx) = mpsc::channel(1);
        legacy_event_tx
            .try_send(LinkResourceEvent::Progress {
                link_id: [0xEE; 16],
                resource_id: [0xEE; 32],
                direction: LinkResourceDirection::Inbound,
                transferred: 1,
                total: 2,
            })
            .unwrap();
        let (legacy_completion_tx, mut legacy_completion_rx) = mpsc::channel(1);
        legacy_completion_tx
            .try_send(ResourceCompletion {
                link_id: [0xEE; 16],
                resource_hash: [0xEE; 32],
                last_segment_hash: [0xEE; 32],
                data: b"already queued".to_vec(),
                metadata: None,
            })
            .unwrap();
        let (legacy_tuple_tx, mut legacy_tuple_rx) = mpsc::channel(1);
        legacy_tuple_tx
            .try_send((b"legacy tuple queued".to_vec(), [0xEE; 16]))
            .unwrap();
        let (accounting_tx, mut accounting_rx) = mpsc::unbounded_channel();
        let legacy_event_tx = ResourceEvents {
            tx: Some(legacy_event_tx),
            ..ResourceEvents::default()
        };
        let legacy_completion_tx = Some(legacy_completion_tx);
        let legacy_tuple_tx = Some(legacy_tuple_tx);
        let accounting_tx = Some(accounting_tx);

        LinkManager::emit_resource_event(
            &legacy_event_tx,
            &accounting_tx,
            LinkResourceEvent::Started {
                link_id,
                resource_id,
                direction: LinkResourceDirection::Inbound,
                data_size: payload.len(),
                total_segments: 1,
            },
        );
        LinkManager::emit_resource_completion(
            &legacy_completion_tx,
            &legacy_tuple_tx,
            &accounting_tx,
            ResourceCompletion {
                link_id,
                resource_hash: resource_id,
                last_segment_hash: resource_id,
                data: payload.clone(),
                metadata: Some(b"metadata".to_vec()),
            },
        );
        LinkManager::emit_resource_event(
            &legacy_event_tx,
            &accounting_tx,
            LinkResourceEvent::Concluded {
                link_id,
                resource_id,
                direction: LinkResourceDirection::Inbound,
                conclusion: LinkResourceConclusion::Complete,
            },
        );

        assert!(matches!(
            legacy_event_rx.try_recv().unwrap(),
            LinkResourceEvent::Progress {
                link_id: seen_link,
                ..
            } if seen_link == [0xEE; 16]
        ));
        assert_eq!(
            legacy_completion_rx.try_recv().unwrap().data,
            b"already queued"
        );
        assert_eq!(
            legacy_tuple_rx.try_recv().unwrap(),
            (b"legacy tuple queued".to_vec(), [0xEE; 16])
        );
        assert!(matches!(
            accounting_rx.try_recv().unwrap(),
            LinkManagerAccountingEvent::ResourceEvent(LinkResourceEvent::Started {
                link_id: seen_link,
                resource_id: seen_resource,
                ..
            }) if seen_link == link_id && seen_resource == resource_id
        ));
        let LinkManagerAccountingEvent::ResourceCompletion(completion) =
            accounting_rx.try_recv().unwrap()
        else {
            panic!("expected capacity-lossless completion");
        };
        assert_eq!(completion.link_id, link_id);
        assert_eq!(completion.resource_hash, resource_id);
        assert_eq!(completion.data, payload);
        assert_eq!(completion.metadata, Some(b"metadata".to_vec()));
        assert!(matches!(
            accounting_rx.try_recv().unwrap(),
            LinkManagerAccountingEvent::ResourceEvent(LinkResourceEvent::Concluded {
                link_id: seen_link,
                resource_id: seen_resource,
                conclusion: LinkResourceConclusion::Complete,
                ..
            }) if seen_link == link_id && seen_resource == resource_id
        ));
        assert!(accounting_rx.try_recv().is_err());
    }

    #[test]
    fn accounting_debug_redacts_completion_content() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let event = LinkManagerAccountingEvent::ResourceCompletion(ResourceCompletion {
            link_id: [0xD6; 16],
            resource_hash: [0xD7; 32],
            last_segment_hash: [0xD7; 32],
            data: b"secret payload".to_vec(),
            metadata: Some(b"secret metadata".to_vec()),
        });

        let rendered = format!("{event:?}");
        assert!(rendered.contains("data_len: 14"));
        assert!(rendered.contains("metadata_len: Some(15)"));
        assert!(!rendered.contains("secret payload"));
        assert!(!rendered.contains("secret metadata"));
    }

    #[test]
    fn link_close_accounting_survives_full_legacy_channels_in_actor_order() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (_peer_link, mut local_link, _identity_key) = handshaken_link_pair_with_identity();
        let link_id = local_link.link_id;
        let (transport_tx, _transport_rx) = mpsc::channel(16);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut manager = LinkManager::new(transport_tx, event_rx, [0xD3; 16], None);
        let outbound =
            rns_protocol::resource::OutboundResource::new(vec![0xAB; 2000], false, None).unwrap();
        let resource_id = outbound.resource_hash;
        let transfer = InboundTransfer::from_advertisement(
            outbound.num_parts(),
            outbound.total_size,
            outbound.data.len(),
            outbound.random_hash,
            resource_id,
            outbound.flags,
            outbound.map_hashes,
            std::time::Duration::from_millis(1),
        )
        .unwrap();
        local_link.track_incoming_resource(resource_id);
        manager.active_links.insert(
            link_id,
            ActiveLink {
                link: local_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::from([(resource_id, transfer)]),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        let (legacy_event_tx, mut legacy_event_rx) = mpsc::channel(1);
        legacy_event_tx
            .try_send(LinkResourceEvent::Progress {
                link_id,
                resource_id,
                direction: LinkResourceDirection::Inbound,
                transferred: 1,
                total: 2,
            })
            .unwrap();
        manager.set_resource_event_channel(legacy_event_tx);
        let (legacy_close_tx, mut legacy_close_rx) = mpsc::channel(1);
        legacy_close_tx.try_send([0xEE; 16]).unwrap();
        manager.set_link_closed_channel(legacy_close_tx);
        let (accounting_tx, mut accounting_rx) = mpsc::unbounded_channel();
        manager.set_accounting_event_channel(accounting_tx);
        manager.active_inbound_lifecycles.insert(
            (link_id, resource_id),
            InboundResourceLifecycle {
                data_size: outbound.data.len(),
                total_segments: 1,
                current_segment: Some(resource_id),
                is_request: false,
                is_response: false,
                request_id: None,
                inter_segment_deadline: None,
            },
        );

        LinkManager::emit_resource_event(
            &manager.resource_events,
            &manager.accounting_event_tx,
            LinkResourceEvent::Started {
                link_id,
                resource_id,
                direction: LinkResourceDirection::Inbound,
                data_size: outbound.data.len(),
                total_segments: 1,
            },
        );
        assert!(manager.close_active_link(link_id, CloseReason::Timeout, false));

        assert!(matches!(
            legacy_event_rx.try_recv().unwrap(),
            LinkResourceEvent::Progress { .. }
        ));
        assert_eq!(legacy_close_rx.try_recv().unwrap(), [0xEE; 16]);
        assert!(matches!(
            accounting_rx.try_recv().unwrap(),
            LinkManagerAccountingEvent::ResourceEvent(LinkResourceEvent::Started {
                link_id: seen_link,
                resource_id: seen_resource,
                ..
            }) if seen_link == link_id && seen_resource == resource_id
        ));
        assert!(matches!(
            accounting_rx.try_recv().unwrap(),
            LinkManagerAccountingEvent::LinkClosed { link_id: seen_link }
                if seen_link == link_id
        ));
        assert!(matches!(
            accounting_rx.try_recv().unwrap(),
            LinkManagerAccountingEvent::ResourceEvent(LinkResourceEvent::Concluded {
                link_id: seen_link,
                resource_id: seen_resource,
                direction: LinkResourceDirection::Inbound,
                conclusion: LinkResourceConclusion::Failed(_),
            }) if seen_link == link_id && seen_resource == resource_id
        ));
        assert!(accounting_rx.try_recv().is_err());
    }

    #[test]
    fn closed_accounting_receiver_does_not_block_or_panic() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (accounting_tx, accounting_rx) = mpsc::unbounded_channel();
        drop(accounting_rx);
        let accounting_tx = Some(accounting_tx);
        let no_events = ResourceEvents::default();
        let no_completions = None;
        let no_legacy_completions = None;
        LinkManager::emit_resource_event(
            &no_events,
            &accounting_tx,
            LinkResourceEvent::Started {
                link_id: [0xD4; 16],
                resource_id: [0xD5; 32],
                direction: LinkResourceDirection::Inbound,
                data_size: 1,
                total_segments: 1,
            },
        );
        LinkManager::emit_resource_completion(
            &no_completions,
            &no_legacy_completions,
            &accounting_tx,
            ResourceCompletion {
                link_id: [0xD4; 16],
                resource_hash: [0xD5; 32],
                last_segment_hash: [0xD5; 32],
                data: vec![1],
                metadata: None,
            },
        );
        LinkManager::emit_resource_event(
            &no_events,
            &accounting_tx,
            LinkResourceEvent::Concluded {
                link_id: [0xD4; 16],
                resource_id: [0xD5; 32],
                direction: LinkResourceDirection::Inbound,
                conclusion: LinkResourceConclusion::Complete,
            },
        );
    }

    // 1.3.9: a successfully-decrypted but unparseable advertisement tears down
    // the link (the dispatch-exception teardown).
    #[tokio::test(flavor = "current_thread")]
    async fn test_unparseable_advertisement_tears_down_link() {
        let _stamps = crate::destination_stamper::test_settings::shared().await;
        let (sender_link, receiver_link) = handshaken_link_pair();
        let link_id = receiver_link.link_id;

        let (transport_tx, mut _transport_rx) = mpsc::channel(64);
        let (_event_tx, event_rx) = mpsc::channel(16);
        let mut lm = LinkManager::new(transport_tx, event_rx, [0xCC; 16], None);
        lm.active_links.insert(
            link_id,
            ActiveLink {
                link: receiver_link,
                _interface_id: 1,
                interface_owner: None,
                endpoint_authority: None,
                channel: None,
                inbound_resources: HashMap::new(),
                outbound_resources: HashMap::new(),
                outbound_split_queues: HashMap::new(),
                inbound_split_resources: HashMap::new(),
                segment_routing: HashMap::new(),
                inbound_spools: HashMap::new(),
                packet_delivery: None,
            },
        );

        // A payload that decrypts fine but is not a msgpack map fails unpack.
        let encrypted = sender_link
            .encrypt(b"\xff not a resource advertisement")
            .expect("encrypt");
        let header = rns_wire::header::PacketHeader {
            flags: rns_wire::flags::PacketFlags {
                header_type: rns_wire::flags::HeaderType::Header1,
                context_flag: false,
                transport_type: rns_wire::flags::TransportType::Broadcast,
                destination_type: rns_wire::flags::DestinationType::Link,
                packet_type: rns_wire::flags::PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: link_id,
            context: rns_wire::context::PacketContext::ResourceAdv,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&encrypted);
        lm.handle_inbound_packet(&raw, 1);

        assert!(
            !lm.active_links.contains_key(&link_id),
            "unparseable advertisement must tear the link down"
        );
    }

    #[test]
    fn test_real_link_request_handshake() {
        let _stamps = crate::destination_stamper::test_settings::blocking_shared();
        let (tx, mut transport_rx) = mpsc::channel(64);
        let (_event_tx, event_rx) = mpsc::channel(16);

        let identity_key = Ed25519PrivateKey::generate();
        let dest_hash = [0xEE; 16];
        let mut lm = LinkManager::new(tx, event_rx, dest_hash, Some(identity_key));

        let (initiator_link, request_data) = stamped_initiator(dest_hash, 1);

        let flags = rns_wire::flags::PacketFlags {
            header_type: rns_wire::flags::HeaderType::Header1,
            context_flag: false,
            transport_type: rns_wire::flags::TransportType::Broadcast,
            destination_type: rns_wire::flags::DestinationType::Single,
            packet_type: rns_wire::flags::PacketType::LinkRequest,
        };
        let header = rns_wire::header::PacketHeader {
            flags,
            hops: 0,
            transport_id: None,
            destination_hash: dest_hash,
            context: rns_wire::context::PacketContext::None,
        };
        let mut raw = header.pack();
        raw.extend_from_slice(&request_data);

        lm.handle_link_request(&raw, 1);

        assert_eq!(lm.active_link_count(), 1);
        let link_id = initiator_link.link_id;
        let active = lm.get_link(&link_id).unwrap();
        assert_eq!(active.state, LinkState::Handshake);

        let TransportMessage::BindLinkEndpoint {
            result_tx,
            lifecycle_tx,
            ..
        } = transport_rx.try_recv().expect("endpoint bind")
        else {
            panic!("endpoint bind must precede the responder handshake transaction");
        };
        let _ = result_tx.send(LinkEndpointBindResult::Bound);
        std::mem::forget(lifecycle_tx);
        assert!(lm.poll_link_endpoints());
        assert!(matches!(
            next_transport_message(&mut transport_rx),
            Ok(TransportMessage::RegisterLink { link_id: registered, .. }) if registered == link_id
        ));
        assert!(matches!(
            next_transport_message(&mut transport_rx),
            Ok(TransportMessage::OutboundAttached { .. })
        ));
    }
}
