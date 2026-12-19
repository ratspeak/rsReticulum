//! One handle for a Link of either role, as Python's single `RNS.Link` type:
//! an initiator's [`LinkSessionHandle`], or a responder Link owned by a
//! [`LinkManager`](crate::link_manager::LinkManager) and reached through its
//! command channel. Packets, Resources, identification and teardown behave
//! alike for both; requests and Channels stay on the role's own API.

use std::time::Duration;

use rns_identity::identity::Identity;
use rns_link::link::CloseReason;
use tokio::sync::{mpsc, oneshot, watch};

use crate::link_manager::{LinkManagerCommand, LinkResourceDirection, LinkSendError};
use crate::link_session::{
    LinkSessionError, LinkSessionHandle, LinkSessionResourceError, LinkSessionResourceHandle,
    LinkSessionResourceReceipt, PacketDeliveryReceipt,
};
use crate::resource_source::ResourceOptions;

#[derive(Debug, thiserror::Error)]
pub enum LinkHandleError {
    #[error(transparent)]
    Session(#[from] LinkSessionError),
    #[error(transparent)]
    Resource(#[from] LinkSessionResourceError),
    #[error(transparent)]
    Responder(#[from] LinkSendError),
    #[error("the Link manager is no longer running")]
    ManagerClosed,
}

#[derive(Clone)]
enum Role {
    Initiator(LinkSessionHandle),
    Responder(mpsc::Sender<LinkManagerCommand>),
}

/// A Link of either role. Cloning shares the Link; dropping it does not close it.
#[derive(Clone)]
pub struct LinkHandle {
    link_id: [u8; 16],
    role: Role,
}

impl std::fmt::Debug for LinkHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkHandle")
            .field("link_id", &hex::encode(self.link_id))
            .field("initiator", &self.is_initiator())
            .finish()
    }
}

impl From<LinkSessionHandle> for LinkHandle {
    fn from(session: LinkSessionHandle) -> Self {
        Self::initiator(session)
    }
}

impl LinkHandle {
    pub fn initiator(session: LinkSessionHandle) -> Self {
        Self {
            link_id: session.link_id(),
            role: Role::Initiator(session),
        }
    }

    /// A responder Link of the manager that `manager` commands.
    pub fn responder(manager: mpsc::Sender<LinkManagerCommand>, link_id: [u8; 16]) -> Self {
        Self {
            link_id,
            role: Role::Responder(manager),
        }
    }

    pub fn link_id(&self) -> [u8; 16] {
        self.link_id
    }

    /// Python `link.initiator`.
    pub fn is_initiator(&self) -> bool {
        matches!(self.role, Role::Initiator(_))
    }

    /// The initiator's session, for requests and Channels.
    pub fn session(&self) -> Option<&LinkSessionHandle> {
        match &self.role {
            Role::Initiator(session) => Some(session),
            Role::Responder(_) => None,
        }
    }

    /// Python `Packet(link, data).send()` and its receipt.
    pub async fn send_packet(
        &self,
        payload: Vec<u8>,
    ) -> Result<PacketDeliveryReceipt, LinkHandleError> {
        let manager = match &self.role {
            Role::Initiator(session) => {
                return Ok(session.send_packet_with_receipt(payload).await?);
            }
            Role::Responder(manager) => manager,
        };
        let (outcome, outcome_rx) = oneshot::channel();
        let (result_tx, result_rx) = oneshot::channel();
        manager
            .send(LinkManagerCommand::SendLinkPacketWithReceipt {
                link_id: self.link_id,
                payload,
                outcome,
                result_tx,
            })
            .await
            .map_err(|_| LinkHandleError::ManagerClosed)?;
        let receipt = result_rx
            .await
            .map_err(|_| LinkHandleError::ManagerClosed)??;
        // The manager keeps the receipt until it concludes; only its exit drops it.
        Ok(PacketDeliveryReceipt::new(
            self.link_id,
            receipt.packet_hash,
            None,
            outcome_rx,
        ))
    }

    /// Python `RNS.Resource(data, link, ...)`. Python compresses by default;
    /// set `options.auto_compress` to match.
    pub async fn send_resource(
        &self,
        data: Vec<u8>,
        options: ResourceOptions,
    ) -> Result<LinkResourceHandle, LinkHandleError> {
        let manager = match &self.role {
            Role::Initiator(session) => {
                return Ok(LinkResourceHandle {
                    inner: ResourceInner::Initiator(
                        session.send_resource_bytes(data, options).await?,
                    ),
                });
            }
            Role::Responder(manager) => manager,
        };
        let (progress, progress_rx) = watch::channel(0.0);
        let (conclusion, conclusion_rx) = oneshot::channel();
        let (result_tx, result_rx) = oneshot::channel();
        manager
            .send(LinkManagerCommand::SendLinkResourceWithReceipt {
                link_id: self.link_id,
                payload: data,
                options,
                progress,
                conclusion,
                result_tx,
            })
            .await
            .map_err(|_| LinkHandleError::ManagerClosed)?;
        let receipt = result_rx
            .await
            .map_err(|_| LinkHandleError::ManagerClosed)??;
        Ok(LinkResourceHandle {
            inner: ResourceInner::Responder {
                link_id: self.link_id,
                resource_id: receipt.resource_hash,
                progress_rx,
                conclusion_rx,
                manager: manager.clone(),
            },
        })
    }

    /// Python `link.identify(identity)`, which only an initiator can do; a
    /// responder Link answers [`LinkSendError::IdentificationUnavailable`].
    pub async fn identify(&self, identity: &Identity) -> Result<(), LinkHandleError> {
        match &self.role {
            Role::Initiator(session) => Ok(session.identify(identity).await?),
            Role::Responder(_) => Err(LinkSendError::IdentificationUnavailable.into()),
        }
    }

    /// Python `link.no_data_for()`.
    pub async fn no_data_for(&self) -> Result<Duration, LinkHandleError> {
        let manager = match &self.role {
            Role::Initiator(session) => return Ok(session.no_data_for().await?),
            Role::Responder(manager) => manager,
        };
        let (result_tx, result_rx) = oneshot::channel();
        manager
            .send(LinkManagerCommand::LinkNoDataFor {
                link_id: self.link_id,
                result_tx,
            })
            .await
            .map_err(|_| LinkHandleError::ManagerClosed)?;
        result_rx
            .await
            .map_err(|_| LinkHandleError::ManagerClosed)?
            .ok_or(LinkHandleError::Responder(LinkSendError::LinkNotFound))
    }

    /// Python `link.teardown()`. Returns once the close is queued.
    pub async fn close(&self) {
        match &self.role {
            Role::Initiator(session) => session.close().await,
            Role::Responder(manager) => {
                let _ = manager
                    .send(LinkManagerCommand::CloseLink {
                        link_id: self.link_id,
                        reason: CloseReason::DestinationClosed,
                        send_teardown: true,
                    })
                    .await;
            }
        }
    }
}

enum ResourceInner {
    Initiator(LinkSessionResourceHandle),
    Responder {
        link_id: [u8; 16],
        resource_id: [u8; 32],
        progress_rx: watch::Receiver<f64>,
        conclusion_rx:
            oneshot::Receiver<Result<LinkSessionResourceReceipt, LinkSessionResourceError>>,
        manager: mpsc::Sender<LinkManagerCommand>,
    },
}

/// An outbound Resource on a [`LinkHandle`], as Python's `RNS.Resource`.
/// Dropping it does not cancel the transfer.
pub struct LinkResourceHandle {
    inner: ResourceInner,
}

impl LinkResourceHandle {
    pub fn link_id(&self) -> [u8; 16] {
        match &self.inner {
            ResourceInner::Initiator(resource) => resource.link_id(),
            ResourceInner::Responder { link_id, .. } => *link_id,
        }
    }

    /// The logical Resource hash, Python's `original_hash`.
    pub fn resource_id(&self) -> [u8; 32] {
        match &self.inner {
            ResourceInner::Initiator(resource) => resource.resource_id(),
            ResourceInner::Responder { resource_id, .. } => *resource_id,
        }
    }

    /// Python `resource.get_progress()`, in `[0.0, 1.0]`.
    pub fn progress(&self) -> watch::Receiver<f64> {
        match &self.inner {
            ResourceInner::Initiator(resource) => resource.progress(),
            ResourceInner::Responder { progress_rx, .. } => progress_rx.clone(),
        }
    }

    /// Python `resource.cancel()`: true when a local transfer was removed.
    pub async fn cancel(&self) -> Result<bool, LinkHandleError> {
        match &self.inner {
            ResourceInner::Initiator(resource) => Ok(resource.cancel().await?),
            ResourceInner::Responder {
                link_id,
                resource_id,
                manager,
                ..
            } => {
                let (result_tx, result_rx) = oneshot::channel();
                manager
                    .send(LinkManagerCommand::CancelLinkResource {
                        link_id: *link_id,
                        resource_id: *resource_id,
                        direction: LinkResourceDirection::Outbound,
                        result_tx: Some(result_tx),
                    })
                    .await
                    .map_err(|_| LinkHandleError::ManagerClosed)?;
                result_rx.await.map_err(|_| LinkHandleError::ManagerClosed)
            }
        }
    }

    /// The Resource's end, as its Python concluded callback sees it:
    /// `Rejected` when the receiver refused it, another error otherwise.
    pub async fn concluded(self) -> Result<LinkSessionResourceReceipt, LinkSessionResourceError> {
        match self.inner {
            ResourceInner::Initiator(resource) => resource.concluded().await,
            ResourceInner::Responder { conclusion_rx, .. } => conclusion_rx
                .await
                .map_err(|_| LinkSessionResourceError::SessionClosed)?,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::link_manager::{LinkPacketSendReceipt, LinkResourceSendReceipt};
    use crate::link_session::PacketDeliveryOutcome;

    /// Answers the commands a responder `LinkHandle` sends, as a manager would.
    fn fake_manager() -> (
        mpsc::Sender<LinkManagerCommand>,
        tokio::task::JoinHandle<Vec<&'static str>>,
    ) {
        let (manager, mut commands) = mpsc::channel(8);
        let task = tokio::spawn(async move {
            let mut seen = Vec::new();
            while let Some(command) = commands.recv().await {
                match command {
                    LinkManagerCommand::SendLinkPacketWithReceipt {
                        link_id,
                        outcome,
                        result_tx,
                        ..
                    } => {
                        seen.push("packet");
                        let _ = result_tx.send(Ok(LinkPacketSendReceipt {
                            link_id,
                            packet_hash: [0x51; 32],
                        }));
                        let _ = outcome.send(PacketDeliveryOutcome::Delivered {
                            rtt: Duration::from_millis(7),
                        });
                    }
                    LinkManagerCommand::SendLinkResourceWithReceipt {
                        link_id,
                        payload,
                        options,
                        progress,
                        conclusion,
                        result_tx,
                    } => {
                        seen.push("resource");
                        assert!(options.app_flag);
                        let _ = result_tx.send(Ok(LinkResourceSendReceipt {
                            link_id,
                            resource_hash: [0x52; 32],
                        }));
                        progress.send_replace(1.0);
                        let _ = conclusion.send(Ok(LinkSessionResourceReceipt {
                            link_id,
                            resource_id: [0x52; 32],
                            last_segment_hash: [0x52; 32],
                            data_size: payload.len(),
                            total_segments: 1,
                            transfer_size: 64,
                        }));
                    }
                    LinkManagerCommand::LinkNoDataFor { result_tx, .. } => {
                        seen.push("no_data_for");
                        let _ = result_tx.send(None);
                    }
                    LinkManagerCommand::CloseLink {
                        reason,
                        send_teardown,
                        ..
                    } => {
                        assert_eq!(reason, CloseReason::DestinationClosed);
                        assert!(send_teardown);
                        seen.push("close");
                    }
                    _ => panic!("unexpected manager command"),
                }
            }
            seen
        });
        (manager, task)
    }

    #[tokio::test]
    async fn a_responder_link_sends_as_an_initiator_does() {
        let (manager, task) = fake_manager();
        let link = LinkHandle::responder(manager, [0x50; 16]);
        assert!(!link.is_initiator());
        assert!(link.session().is_none());

        let receipt = link.send_packet(b"reply".to_vec()).await.unwrap();
        assert_eq!(receipt.link_id(), [0x50; 16]);
        assert_eq!(receipt.packet_hash(), [0x51; 32]);
        assert_eq!(
            receipt.concluded().await,
            PacketDeliveryOutcome::Delivered {
                rtt: Duration::from_millis(7)
            }
        );

        let resource = link
            .send_resource(
                b"deposit".to_vec(),
                ResourceOptions {
                    app_flag: true,
                    ..ResourceOptions::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(resource.link_id(), [0x50; 16]);
        assert_eq!(resource.resource_id(), [0x52; 32]);
        let progress = resource.progress();
        let concluded = resource.concluded().await.unwrap();
        assert_eq!(concluded.data_size, b"deposit".len());
        assert_eq!(*progress.borrow(), 1.0);

        // Only an initiator identifies (Link.identify); an unknown Link has no data age.
        assert!(matches!(
            link.identify(&Identity::new()).await,
            Err(LinkHandleError::Responder(
                LinkSendError::IdentificationUnavailable
            ))
        ));
        assert!(matches!(
            link.no_data_for().await,
            Err(LinkHandleError::Responder(LinkSendError::LinkNotFound))
        ));
        link.close().await;
        drop(link);
        assert_eq!(
            task.await.unwrap(),
            ["packet", "resource", "no_data_for", "close"]
        );
    }

    #[tokio::test]
    async fn a_stopped_manager_fails_sends_and_times_out_receipts() {
        let (manager, commands) = mpsc::channel(1);
        drop(commands);
        let link = LinkHandle::responder(manager, [0x53; 16]);
        assert!(matches!(
            link.send_packet(Vec::new()).await,
            Err(LinkHandleError::ManagerClosed)
        ));

        let (_, outcome_rx) = oneshot::channel();
        let receipt = PacketDeliveryReceipt::new([0x53; 16], [0; 32], None, outcome_rx);
        assert_eq!(receipt.concluded().await, PacketDeliveryOutcome::TimedOut);
    }
}
