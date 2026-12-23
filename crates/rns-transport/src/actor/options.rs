use std::sync::Arc;
use std::sync::atomic::AtomicBool;

/// Who owns the storage directory an actor is given (Reticulum.py
/// `is_shared_instance` / `is_standalone_instance` against
/// `is_connected_to_shared_instance`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum StorageRole {
    /// This process owns the directory: it imports legacy files, restores
    /// paths, and writes.
    #[default]
    Owner,
    /// A shared instance owns the directory. This process loads the known
    /// destinations read-only once and writes nothing.
    SharedInstanceClient,
}

/// Settings an actor takes at construction and keeps for its lifetime.
/// `Default` is a foreground actor with a per-boot identity policy and no
/// hop offset.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct TransportActorOptions {
    /// Foreground flag shared with the embedder; `None` keeps a private flag
    /// that stays true.
    pub is_foreground: Option<Arc<AtomicBool>>,
    /// Keep the hash from `SetTransportIdentity` as the wire-facing identity
    /// while forwarding is disabled.
    pub static_transport_identity: bool,
    /// Hop byte for eligible locally originated egress; zero disables it.
    pub local_hops_delta: u8,
    /// Wire-facing hash used while forwarding and the static identity are
    /// both disabled; `None` generates one on first use.
    pub ephemeral_identity_hash: Option<[u8; 16]>,
    /// Where path request stamp generation is reported.
    pub stamp_events: Option<tokio::sync::broadcast::Sender<crate::stamps::StampEvent>>,
    /// Destinations to remember at most, for a host with a memory budget. Past
    /// it the ones never used and not retained go, oldest announce first, with
    /// their paths; a path request brings one back. `None` leaves it to
    /// upstream's linger times.
    pub known_destinations_max: Option<usize>,
}
