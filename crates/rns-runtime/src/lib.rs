//! Reticulum runtime: config, lifecycle, RPC, and the [`reticulum::ReticulumHandle`]
//! that user code holds. Python reference: `RNS/Reticulum.py`.

pub mod buffer_stream;
pub mod config;
pub mod constants;
mod deferred_request;
pub mod destination_resolver;
pub mod destination_runtime;
pub mod destination_stamper;
mod inbound_link_packet;
pub mod interface_factory;
mod interface_registry;
pub mod jobs;
pub mod lifecycle;
pub mod link_client;
mod link_endpoint;
pub mod link_handle;
pub mod link_manager;
mod link_packet_delivery;
pub mod link_session;
mod link_session_events;
pub mod link_stamp;
mod ntpath;
pub mod platform;
pub mod probe;
pub mod remote_management;
pub mod resource_source;
mod resource_spool;
pub mod reticulum;
pub mod rncp;
pub mod rnsh;
pub mod rpc;
pub mod rpc_server;
pub mod shared_instance;
pub mod stamp_events;

/// Common application-facing types for Reticulum programs.
///
/// This is additive convenience; module-qualified paths remain supported.
pub mod prelude {
    pub use crate::destination_resolver::{
        DestinationResolveError, DestinationResolveOptions, resolve_destination_on_transport,
    };
    pub use crate::destination_runtime::{
        DestinationEvents, DestinationHandle, DestinationPacket, DestinationRatchetOptions,
        DestinationRuntimeError, DestinationRuntimeOptions, IdentityGatePolicy,
        RegisteredDestination, ResourceAcceptPolicy,
    };
    pub use crate::lifecycle::ShutdownSignal;
    pub use crate::link_handle::{LinkHandle, LinkHandleError, LinkResourceHandle};
    pub use crate::link_manager::{
        DeferredAdmission, DestinationAnnounceOptions, DestinationRequest, RequestOutcome,
    };
    pub use crate::link_session::{
        LinkSession, LinkSessionChannelError, LinkSessionChannelHandle, LinkSessionCloseReason,
        LinkSessionError, LinkSessionEvent, LinkSessionHandle, LinkSessionResourceError,
        LinkSessionResourceOffer, LinkSessionResponse, PacketDeliveryOutcome,
        PacketDeliveryReceipt, RequestOptions,
    };
    pub use crate::resource_source::{AutoCompress, ResourceOptions, ResourceSource};
    pub use crate::reticulum::{
        AnnounceSubscription, ControlError, InitOptions, InterfaceStats, LinkConnectError,
        LinkConnectOptions, OutboundPacket, PacketReceiptHandle, PacketReceiptStatus,
        RNodeReadinessError, RNodeRuntimeLookupError, RNodeRuntimeObserver, RNodeRuntimeSpawnError,
        RecalledDestination, ReceiptError, ReticulumError, ReticulumHandle, SendError, SendOptions,
        SendResult, SpawnedRNodeRuntime, StartupRNodeRuntime, connect_link_on_transport, init,
        init_with_options, init_with_options_and_rnode_startup_options,
    };
    pub use rns_identity::destination::{
        AllowPolicy, DestType, Destination, DestinationPacketError, DestinationPacketOptions,
        Direction, PackedDestinationPacket, ProofStrategy,
    };
    pub use rns_identity::identity::Identity;
    pub use rns_identity::ratchet::PersistentRatchetRing;
    pub use rns_interface::rnode::{
        RNodeCapabilityAdmissionError, RNodeCapabilityAdmissionFailureClass, RNodeCapabilityState,
        RNodeConfigurationState, RNodeDetectionState, RNodeFirmwareCompatibility,
        RNodeObservedRadioState, RNodePortFailureClass, RNodeRuntimePhase, RNodeRuntimeReason,
        RNodeRuntimeSnapshot, RNodeSpawnError, RNodeStartupOptions, RNodeTransmitFlowState,
        RNodeTransportClass,
    };
    pub use rns_link::link::{CloseReason, ResourceStrategy};
    pub use rns_transport::path_recovery::{
        PathRecoveryError, PathRecoveryHandle, PathRecoveryOutcome,
    };
}
