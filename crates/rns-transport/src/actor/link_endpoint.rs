use super::*;

impl TransportActor {
    pub(super) fn bind_link_endpoint(
        &mut self,
        binding: crate::messages::LinkEndpointBinding,
        lifecycle_tx: mpsc::UnboundedSender<crate::messages::LinkEndpointLifecycleEvent>,
    ) -> crate::messages::LinkEndpointBindResult {
        use crate::messages::LinkEndpointBindResult;

        let key = (binding.link_id, binding.role);
        self.retire_unpublished_link_endpoint(key);
        if let Some(existing) = self.link_endpoints.get(&key) {
            return if existing.binding == binding {
                LinkEndpointBindResult::AlreadyBound
            } else {
                LinkEndpointBindResult::Conflict {
                    interface_id: existing.binding.interface_id,
                    role: existing.binding.role,
                }
            };
        }

        if !self.link_endpoint_interface_available(binding) {
            return LinkEndpointBindResult::InterfaceUnavailable;
        }

        // Link.py: an initiator binds once the proof validated.
        if binding.role == crate::messages::LinkEndpointRole::Initiator
            && let Some((destination, _)) = self
                .pending_local_link_destinations
                .remove(&binding.link_id)
        {
            self.mark_path_responsive(&destination);
        }
        self.link_endpoints.insert(
            key,
            LinkEndpointEntry {
                binding,
                generation: Arc::new(()),
                publication: None,
                lifecycle_tx,
                egress: VecDeque::new(),
                unbind_after_drain: false,
            },
        );
        debug!(
            link_id = %hex::encode(binding.link_id),
            interface_id = binding.interface_id,
            role = ?binding.role,
            "bound established Link endpoint"
        );
        LinkEndpointBindResult::Bound
    }

    pub(super) fn unbind_link_endpoint(
        &mut self,
        link_id: [u8; 16],
        role: crate::messages::LinkEndpointRole,
    ) -> crate::messages::LinkEndpointUnbindResult {
        use crate::messages::LinkEndpointUnbindResult;

        let key = (link_id, role);
        if let Some(entry) = self.link_endpoints.remove(&key) {
            self.finish_link_endpoint_terminal(
                entry,
                crate::messages::LinkEndpointTerminalReason::Unbound,
                0,
            );
            LinkEndpointUnbindResult::Unbound
        } else if self
            .link_endpoints
            .keys()
            .any(|(candidate, _)| candidate == &link_id)
        {
            LinkEndpointUnbindResult::RoleMismatch
        } else {
            LinkEndpointUnbindResult::NotBound
        }
    }

    pub(super) fn send_link_endpoint(
        &mut self,
        link_id: [u8; 16],
        role: crate::messages::LinkEndpointRole,
        request: crate::messages::OutboundRequest,
    ) -> crate::messages::LinkEndpointSendResult {
        self.send_link_endpoint_admitting(link_id, role, request, false)
    }

    /// `final_packet` admits a Link's last packet (its close) one past the FIFO
    /// bound; the endpoint takes nothing after it.
    fn send_link_endpoint_admitting(
        &mut self,
        link_id: [u8; 16],
        role: crate::messages::LinkEndpointRole,
        request: crate::messages::OutboundRequest,
        final_packet: bool,
    ) -> crate::messages::LinkEndpointSendResult {
        use crate::messages::{LinkEndpointSendResult, LinkEndpointTerminalReason};

        let key = (link_id, role);
        self.retire_unpublished_link_endpoint(key);
        if !self.link_endpoints.contains_key(&key) {
            return if self
                .link_endpoints
                .keys()
                .any(|(candidate, _)| candidate == &link_id)
            {
                LinkEndpointSendResult::RoleMismatch
            } else {
                LinkEndpointSendResult::NotBound
            };
        }
        if self.link_endpoints[&key].unbind_after_drain {
            return LinkEndpointSendResult::Terminated(LinkEndpointTerminalReason::Unbound);
        }

        let interface_id = self.link_endpoints[&key].binding.interface_id;
        // Give previously admitted packets first claim on newly available
        // interface capacity before considering the new packet.
        if !self.link_endpoints[&key].egress.is_empty()
            && let Err(reason) = self.drain_one_link_endpoint(key)
        {
            return LinkEndpointSendResult::Terminated(reason);
        }

        // A full FIFO drops the new packet and keeps the Link, as Python's
        // Backbone/Local TransmitBuffer drops past `tx_hwm`; Link-level
        // retransmission recovers reliable traffic.
        if !final_packet
            && self.link_endpoints[&key].egress.len() >= LINK_ENDPOINT_EGRESS_QUEUE_CAPACITY
        {
            self.count_interface_tx_drop(interface_id, request.raw.len());
            return LinkEndpointSendResult::DroppedBackpressure;
        }

        let Some(raw) = self.prepare_link_endpoint_packet(link_id, interface_id, request) else {
            return LinkEndpointSendResult::InvalidPacket;
        };

        if !self.link_endpoints.contains_key(&key) {
            return LinkEndpointSendResult::NotBound;
        }

        if !self.link_endpoints[&key].egress.is_empty() {
            return self.enqueue_link_endpoint_packet(key, raw);
        }

        match self.try_send_link_endpoint_raw(interface_id, link_id, role, &raw) {
            InterfaceSendOutcome::TooLarge => LinkEndpointSendResult::InvalidPacket,
            InterfaceSendOutcome::Sent => LinkEndpointSendResult::Sent,
            InterfaceSendOutcome::Full => self.enqueue_link_endpoint_packet(key, raw),
            outcome => {
                let reason = terminal_reason_for_interface_outcome(outcome)
                    .expect("non-full, non-sent interface outcome must be terminal");
                if matches!(
                    outcome,
                    InterfaceSendOutcome::Closed | InterfaceSendOutcome::Offline
                ) && interface_id != LOCAL_LINK_INITIATOR_INTERFACE
                    && interface_id != LOCAL_LINK_RESPONDER_INTERFACE
                {
                    self.deregister_interface_with_link_reason(interface_id, reason);
                } else {
                    self.terminate_link_endpoint(key, reason, 0);
                }
                LinkEndpointSendResult::Terminated(reason)
            }
        }
    }

    pub(super) fn send_link_endpoint_and_unbind(
        &mut self,
        link_id: [u8; 16],
        role: crate::messages::LinkEndpointRole,
        request: crate::messages::OutboundRequest,
    ) -> crate::messages::LinkEndpointSendResult {
        use crate::messages::{LinkEndpointSendResult, LinkEndpointTerminalReason};

        let result = self.send_link_endpoint_admitting(link_id, role, request, true);
        let key = (link_id, role);
        match result {
            LinkEndpointSendResult::Sent => {
                if let Some(entry) = self.link_endpoints.remove(&key) {
                    let destination_hash = entry.binding.link_id;
                    self.notify_link_endpoint_terminal(
                        entry,
                        LinkEndpointTerminalReason::Unbound,
                        0,
                    );
                    self.deregister_destination(destination_hash);
                }
            }
            LinkEndpointSendResult::Queued { .. } => {
                if let Some(entry) = self.link_endpoints.get_mut(&key) {
                    entry.unbind_after_drain = true;
                }
            }
            _ => {}
        }
        result
    }

    pub(super) fn send_link_endpoint_best_effort(
        &mut self,
        link_id: [u8; 16],
        role: crate::messages::LinkEndpointRole,
        request: crate::messages::OutboundRequest,
    ) -> crate::messages::LinkEndpointSendResult {
        use crate::messages::{LinkEndpointSendResult, LinkEndpointTerminalReason};

        let key = (link_id, role);
        self.retire_unpublished_link_endpoint(key);
        if !self.link_endpoints.contains_key(&key) {
            return if self
                .link_endpoints
                .keys()
                .any(|(candidate, _)| candidate == &link_id)
            {
                LinkEndpointSendResult::RoleMismatch
            } else {
                LinkEndpointSendResult::NotBound
            };
        }
        if self.link_endpoints[&key].unbind_after_drain {
            return LinkEndpointSendResult::Terminated(LinkEndpointTerminalReason::Unbound);
        }

        // Realtime media must never jump ahead of retained signalling or
        // teardown, and it must not enlarge that reliable FIFO.
        if !self.link_endpoints[&key].egress.is_empty() {
            return LinkEndpointSendResult::DroppedBackpressure;
        }

        let interface_id = self.link_endpoints[&key].binding.interface_id;
        let Some(raw) = self.prepare_link_endpoint_packet(link_id, interface_id, request) else {
            return LinkEndpointSendResult::InvalidPacket;
        };
        if !self.link_endpoints.contains_key(&key) {
            return LinkEndpointSendResult::NotBound;
        }

        match self.try_send_link_endpoint_raw(interface_id, link_id, role, &raw) {
            InterfaceSendOutcome::TooLarge => LinkEndpointSendResult::InvalidPacket,
            InterfaceSendOutcome::Sent => LinkEndpointSendResult::Sent,
            InterfaceSendOutcome::Full => {
                self.count_interface_tx_drop(interface_id, raw.len());
                LinkEndpointSendResult::DroppedBackpressure
            }
            outcome => {
                let reason = terminal_reason_for_interface_outcome(outcome)
                    .expect("non-full, non-sent interface outcome must be terminal");
                if matches!(
                    outcome,
                    InterfaceSendOutcome::Closed | InterfaceSendOutcome::Offline
                ) && interface_id != LOCAL_LINK_INITIATOR_INTERFACE
                    && interface_id != LOCAL_LINK_RESPONDER_INTERFACE
                {
                    self.deregister_interface_with_link_reason(interface_id, reason);
                } else {
                    self.terminate_link_endpoint(key, reason, 0);
                }
                LinkEndpointSendResult::Terminated(reason)
            }
        }
    }

    fn prepare_link_endpoint_packet(
        &mut self,
        link_id: [u8; 16],
        interface_id: InterfaceId,
        request: crate::messages::OutboundRequest,
    ) -> Option<Bytes> {
        // The packet-count FIFO is also a hard byte bound: every admitted
        // packet must fit the negotiated Link MTU's signalling field and the
        // bound interface's capacity.
        if request.raw.len() > rns_wire::link_signalling::MAX_SIGNALLED_LINK_MTU as usize
            || (interface_id != LOCAL_LINK_INITIATOR_INTERFACE
                && interface_id != LOCAL_LINK_RESPONDER_INTERFACE
                && !self
                    .interfaces
                    .get(&interface_id)
                    .is_some_and(|entry| entry.accepts_clear_packet(request.raw.len())))
        {
            return None;
        }
        if request.destination_hash != link_id {
            return None;
        }
        let (header, _) = rns_wire::header::PacketHeader::unpack(&request.raw).ok()?;
        if header.destination_hash != link_id
            || header.flags.destination_type != rns_wire::flags::DestinationType::Link
        {
            return None;
        }

        let packet_hash = rns_wire::hash::packet_hash(&request.raw, header.flags.header_type);
        self.packet_hashlist.insert(packet_hash);
        if header.flags.packet_type == rns_wire::flags::PacketType::Proof
            && header.context == rns_wire::context::PacketContext::ResourcePrf
        {
            self.cache_proof(packet_hash, request.raw.clone());
        }

        if interface_id != LOCAL_LINK_INITIATOR_INTERFACE
            && interface_id != LOCAL_LINK_RESPONDER_INTERFACE
            && self.should_apply_delta(&header, interface_id)
        {
            Some(Bytes::from(self.mangle_hops(&request.raw, &header, false)))
        } else {
            Some(request.raw)
        }
    }

    /// Callers check the FIFO bound before admission; only a Link's final
    /// packet may sit one past it.
    fn enqueue_link_endpoint_packet(
        &mut self,
        key: ([u8; 16], crate::messages::LinkEndpointRole),
        raw: Bytes,
    ) -> crate::messages::LinkEndpointSendResult {
        use crate::messages::LinkEndpointSendResult;

        let entry = self
            .link_endpoints
            .get_mut(&key)
            .expect("validated Link endpoint disappeared before enqueue");
        debug_assert!(entry.egress.len() <= LINK_ENDPOINT_EGRESS_QUEUE_CAPACITY);
        entry.egress.push_back(LinkEndpointQueuedPacket {
            raw,
            completion: None,
        });
        LinkEndpointSendResult::Queued {
            depth: entry.egress.len(),
        }
    }

    fn count_interface_tx_drop(&mut self, interface_id: InterfaceId, len: usize) {
        if let Some(entry) = self.interfaces.get_mut(&interface_id) {
            entry.tx_dropped_bytes = entry.tx_dropped_bytes.saturating_add(len as u64);
            entry
                .tx_drops
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    pub(super) fn drain_link_endpoint_egress(&mut self) {
        let keys: Vec<_> = self.link_endpoints.keys().copied().collect();
        for key in keys {
            let _ = self.drain_one_link_endpoint(key);
        }
    }

    /// Returns the terminal reason if the endpoint became terminal while
    /// draining. `Ok(())` means the FIFO is either empty or still waiting for
    /// interface capacity.
    fn drain_one_link_endpoint(
        &mut self,
        key: ([u8; 16], crate::messages::LinkEndpointRole),
    ) -> Result<(), crate::messages::LinkEndpointTerminalReason> {
        let Some(mut entry) = self.link_endpoints.remove(&key) else {
            return Err(crate::messages::LinkEndpointTerminalReason::InterfaceRemoved);
        };

        if entry
            .publication
            .as_ref()
            .is_some_and(|publication| publication.load(std::sync::atomic::Ordering::Acquire) == 2)
        {
            self.finish_link_endpoint_terminal(
                entry,
                crate::messages::LinkEndpointTerminalReason::Unbound,
                0,
            );
            return Err(crate::messages::LinkEndpointTerminalReason::Unbound);
        }

        // Expiry/cancellation applies to every tracked packet, including those
        // behind a legacy packet blocked on a full driver queue. It never
        // removes other owners' bytes or renews the original deadline.
        entry.egress.retain_mut(|packet| {
            let Some(completion) = packet.completion.as_ref() else {
                return true;
            };
            if let Some(outcome) = completion.terminal_before_admission() {
                let completion = packet.completion.take().expect("checked completion");
                let _ = completion.result_tx.send(outcome);
                return false;
            }
            true
        });

        while let Some(packet) = entry.egress.front() {
            // Recheck immediately before admission: draining a long FIFO may
            // cross a later packet's deadline after the initial prune.
            if let Some(outcome) = packet
                .completion
                .as_ref()
                .and_then(|completion| completion.terminal_before_admission())
            {
                if let Some(completion) = entry.egress.pop_front().and_then(|p| p.completion) {
                    let _ = completion.result_tx.send(outcome);
                }
                continue;
            }
            match self.try_send_link_endpoint_raw(
                entry.binding.interface_id,
                entry.binding.link_id,
                entry.binding.role,
                &packet.raw,
            ) {
                InterfaceSendOutcome::Sent => {
                    let dispatched_at = std::time::Instant::now();
                    let packet = entry.egress.pop_front().expect("admitted FIFO head");
                    if let Some(completion) = packet.completion {
                        let (header, _) = rns_wire::header::PacketHeader::unpack(&packet.raw)
                            .expect("only validated packets enter the endpoint FIFO");
                        let packet_hash =
                            rns_wire::hash::packet_hash(&packet.raw, header.flags.header_type);
                        let _ = completion.result_tx.send(
                            crate::link_endpoint_dispatch::LinkEndpointDispatchOutcome::Sent {
                                packet_hash,
                                dispatched_at,
                            },
                        );
                    }
                }
                InterfaceSendOutcome::TooLarge => {
                    if let Some(completion) = entry.egress.pop_front().and_then(|p| p.completion) {
                        let _ = completion.result_tx.send(
                            crate::link_endpoint_dispatch::LinkEndpointDispatchOutcome::Rejected(
                                crate::messages::LinkEndpointSendResult::InvalidPacket,
                            ),
                        );
                    }
                }
                InterfaceSendOutcome::Full => {
                    self.link_endpoints.insert(key, entry);
                    return Ok(());
                }
                outcome => {
                    let reason = terminal_reason_for_interface_outcome(outcome)
                        .expect("non-full, non-sent interface outcome must be terminal");
                    let interface_id = entry.binding.interface_id;
                    self.finish_link_endpoint_terminal(entry, reason, 0);
                    if matches!(
                        outcome,
                        InterfaceSendOutcome::Closed | InterfaceSendOutcome::Offline
                    ) && interface_id != LOCAL_LINK_INITIATOR_INTERFACE
                        && interface_id != LOCAL_LINK_RESPONDER_INTERFACE
                    {
                        // The endpoint has already been removed. Remove every
                        // sibling endpoint attached to the failed interface.
                        self.deregister_interface_with_link_reason(interface_id, reason);
                    }
                    return Err(reason);
                }
            }
        }

        if entry.unbind_after_drain {
            self.finish_link_endpoint_terminal(
                entry,
                crate::messages::LinkEndpointTerminalReason::Unbound,
                0,
            );
        } else {
            self.link_endpoints.insert(key, entry);
        }
        Ok(())
    }

    /// Python counts every packet an own Link sends in `link_txb` (Packet.py:312).
    fn try_send_link_endpoint_raw(
        &mut self,
        interface_id: InterfaceId,
        link_id: [u8; 16],
        role: crate::messages::LinkEndpointRole,
        raw: &[u8],
    ) -> InterfaceSendOutcome {
        let outcome = self.try_send_link_endpoint_raw_uncounted(interface_id, link_id, role, raw);
        if outcome == InterfaceSendOutcome::Sent {
            self.count_link_bytes(0, raw.len());
        }
        outcome
    }

    fn try_send_link_endpoint_raw_uncounted(
        &mut self,
        interface_id: InterfaceId,
        link_id: [u8; 16],
        role: crate::messages::LinkEndpointRole,
        raw: &[u8],
    ) -> InterfaceSendOutcome {
        use crate::messages::LinkEndpointRole;

        let local_target = match (interface_id, role) {
            (LOCAL_LINK_INITIATOR_INTERFACE, LinkEndpointRole::Initiator) => self
                .local_link_routes
                .get(&link_id)
                .map(|route| (&route.responder_tx, LOCAL_LINK_RESPONDER_INTERFACE)),
            (LOCAL_LINK_RESPONDER_INTERFACE, LinkEndpointRole::Responder) => self
                .local_link_routes
                .get(&link_id)
                .map(|route| (&route.initiator_tx, LOCAL_LINK_INITIATOR_INTERFACE)),
            (LOCAL_LINK_INITIATOR_INTERFACE | LOCAL_LINK_RESPONDER_INTERFACE, _) => {
                return InterfaceSendOutcome::Missing;
            }
            _ => return self.try_send_to_interface(interface_id, raw),
        };

        let Some((target, target_interface)) = local_target else {
            return InterfaceSendOutcome::Missing;
        };
        let event = crate::link_messages::DestinationEvent::InboundPacket {
            interface_owner: self
                .interfaces
                .get(&target_interface)
                .map(|entry| entry.owner.id()),
            raw: Bytes::copy_from_slice(raw),
            interface_id: target_interface,
            metrics: PacketMetrics::default(),
        };
        match target.try_send(event) {
            Ok(()) => InterfaceSendOutcome::Sent,
            Err(mpsc::error::TrySendError::Full(_)) => InterfaceSendOutcome::Full,
            Err(mpsc::error::TrySendError::Closed(_)) => InterfaceSendOutcome::Closed,
        }
    }

    /// True for a Link DATA packet whose established endpoint is bound to
    /// another interface.
    pub(super) fn link_packet_on_unbound_interface(
        &self,
        header: &rns_wire::header::PacketHeader,
        interface_id: InterfaceId,
    ) -> bool {
        use crate::messages::LinkEndpointRole;
        if header.flags.destination_type != rns_wire::flags::DestinationType::Link {
            return false;
        }
        let mut bound = [LinkEndpointRole::Initiator, LinkEndpointRole::Responder]
            .into_iter()
            .filter_map(|role| self.link_endpoints.get(&(header.destination_hash, role)))
            .map(|entry| entry.binding.interface_id)
            .peekable();
        bound.peek().is_some() && bound.all(|id| id != interface_id)
    }

    fn link_endpoint_interface_available(
        &self,
        binding: crate::messages::LinkEndpointBinding,
    ) -> bool {
        use crate::messages::LinkEndpointRole;

        match (binding.interface_id, binding.role) {
            (LOCAL_LINK_INITIATOR_INTERFACE, LinkEndpointRole::Initiator)
            | (LOCAL_LINK_RESPONDER_INTERFACE, LinkEndpointRole::Responder) => {
                binding.interface_owner.is_none()
                    && self.local_link_routes.contains_key(&binding.link_id)
            }
            (LOCAL_LINK_INITIATOR_INTERFACE | LOCAL_LINK_RESPONDER_INTERFACE, _) => false,
            (interface_id, _) => self.interfaces.get(&interface_id).is_some_and(|entry| {
                binding
                    .interface_owner
                    .is_some_and(|owner| owner.matches(&entry.owner))
                    && entry
                        .packet_capacity
                        .link_ceiling(interface_id, entry.active_ifac_bytes())
                        .is_ok()
                    && entry.direction.outbound
                    && !entry.tx.is_closed()
                    && !(entry.role == InterfaceRole::LocalClient
                        && interface_marked_offline(entry))
            }),
        }
    }

    pub(super) fn terminate_link_endpoints_for_interface(
        &mut self,
        interface_id: InterfaceId,
        reason: crate::messages::LinkEndpointTerminalReason,
    ) {
        let keys: Vec<_> = self
            .link_endpoints
            .iter()
            .filter_map(|(key, entry)| (entry.binding.interface_id == interface_id).then_some(*key))
            .collect();
        for key in keys {
            self.terminate_link_endpoint(key, reason, 0);
        }
    }

    pub(super) fn terminate_link_endpoints_for_link(
        &mut self,
        link_id: [u8; 16],
        reason: crate::messages::LinkEndpointTerminalReason,
    ) {
        let keys: Vec<_> = self
            .link_endpoints
            .keys()
            .filter(|(candidate, _)| *candidate == link_id)
            .copied()
            .collect();
        for key in keys {
            self.terminate_link_endpoint(key, reason, 0);
        }
    }

    pub(super) fn terminate_shared_peer_link_endpoints(&mut self) {
        let interface_ids: Vec<_> = self
            .interfaces
            .iter()
            .filter_map(|(id, entry)| {
                (entry.role == InterfaceRole::SharedInstancePeer).then_some(*id)
            })
            .collect();
        for interface_id in interface_ids {
            self.terminate_link_endpoints_for_interface(
                interface_id,
                crate::messages::LinkEndpointTerminalReason::InterfaceOffline,
            );
        }
    }

    pub(super) fn terminate_all_link_endpoints(
        &mut self,
        reason: crate::messages::LinkEndpointTerminalReason,
    ) {
        let keys: Vec<_> = self.link_endpoints.keys().copied().collect();
        for key in keys {
            self.terminate_link_endpoint(key, reason, 0);
        }
    }

    fn terminate_link_endpoint(
        &mut self,
        key: ([u8; 16], crate::messages::LinkEndpointRole),
        reason: crate::messages::LinkEndpointTerminalReason,
        extra_dropped: usize,
    ) {
        if let Some(entry) = self.link_endpoints.remove(&key) {
            self.finish_link_endpoint_terminal(entry, reason, extra_dropped);
        }
    }

    /// Complete one endpoint owner exactly once. An accepted atomic final send
    /// owns both the endpoint and its temporary destination registration, so a
    /// terminal interface/FIFO outcome must release both just like a successful
    /// drain. Ordinary endpoint termination deliberately leaves application
    /// destinations alone.
    fn finish_link_endpoint_terminal(
        &mut self,
        entry: LinkEndpointEntry,
        reason: crate::messages::LinkEndpointTerminalReason,
        extra_dropped: usize,
    ) {
        let deregister_temporary_destination = entry.unbind_after_drain;
        let destination_hash = entry.binding.link_id;
        self.notify_link_endpoint_terminal(entry, reason, extra_dropped);
        if deregister_temporary_destination {
            self.deregister_destination(destination_hash);
        }
    }

    fn notify_link_endpoint_terminal(
        &self,
        entry: LinkEndpointEntry,
        reason: crate::messages::LinkEndpointTerminalReason,
        extra_dropped: usize,
    ) {
        let event = crate::messages::LinkEndpointLifecycleEvent {
            binding: entry.binding,
            reason,
            dropped_packets: entry.egress.len().saturating_add(extra_dropped),
        };
        for packet in entry.egress {
            if let Some(completion) = packet.completion {
                let _ = completion.result_tx.send(
                    crate::link_endpoint_dispatch::LinkEndpointDispatchOutcome::Rejected(
                        crate::messages::LinkEndpointSendResult::Terminated(reason),
                    ),
                );
            }
        }
        let _ = entry.lifecycle_tx.send(event);
        debug!(
            link_id = %hex::encode(entry.binding.link_id),
            interface_id = entry.binding.interface_id,
            role = ?entry.binding.role,
            ?reason,
            dropped_packets = event.dropped_packets,
            "terminated established Link endpoint"
        );
    }

    pub(super) fn retire_unpublished_link_endpoint(
        &mut self,
        key: ([u8; 16], crate::messages::LinkEndpointRole),
    ) {
        if self.link_endpoints.get(&key).is_some_and(|entry| {
            entry.publication.as_ref().is_some_and(|publication| {
                publication.load(std::sync::atomic::Ordering::Acquire) == 2
            })
        }) {
            self.terminate_link_endpoint(
                key,
                crate::messages::LinkEndpointTerminalReason::Unbound,
                0,
            );
        }
    }

    pub(super) fn handle_link_endpoint_dispatch(
        &mut self,
        operation: crate::link_endpoint_dispatch::LinkEndpointDispatchRequest,
    ) {
        use crate::link_endpoint_dispatch::{
            LinkEndpointDispatchOutcome, LinkEndpointDispatchRequest, LinkEndpointDispatchToken,
        };
        use crate::messages::{LinkEndpointBindResult, LinkEndpointSendResult};

        match operation {
            LinkEndpointDispatchRequest::Bind {
                binding,
                lifecycle_tx,
                publication,
                result_tx,
            } => {
                if result_tx.is_closed()
                    || publication.load(std::sync::atomic::Ordering::Acquire) == 2
                {
                    return;
                }
                let result = self.bind_link_endpoint(binding, lifecycle_tx);
                if result != LinkEndpointBindResult::Bound {
                    let _ = result_tx.send(Err(result));
                    return;
                }
                let handle = self.link_endpoint_dispatch_handle();
                let entry = self
                    .link_endpoints
                    .get_mut(&(binding.link_id, binding.role))
                    .expect("freshly bound endpoint");
                entry.publication = Some(publication);
                let token = LinkEndpointDispatchToken {
                    handle,
                    binding,
                    generation: entry.generation.clone(),
                };
                let _ = result_tx.send(Ok(token));
                self.retire_unpublished_link_endpoint((binding.link_id, binding.role));
            }
            LinkEndpointDispatchRequest::Send {
                binding,
                generation,
                request,
                completion,
            } => {
                if let Some(outcome) = completion.terminal_before_admission() {
                    let _ = completion.result_tx.send(outcome);
                    return;
                }
                let key = (binding.link_id, binding.role);
                self.retire_unpublished_link_endpoint(key);
                let Some(entry) = self.link_endpoints.get(&key) else {
                    let _ = completion
                        .result_tx
                        .send(LinkEndpointDispatchOutcome::Rejected(
                            LinkEndpointSendResult::NotBound,
                        ));
                    return;
                };
                if entry.binding != binding || !Arc::ptr_eq(&entry.generation, &generation) {
                    let _ = completion
                        .result_tx
                        .send(LinkEndpointDispatchOutcome::Rejected(
                            LinkEndpointSendResult::NotBound,
                        ));
                    return;
                }
                if entry.unbind_after_drain {
                    let _ = completion
                        .result_tx
                        .send(LinkEndpointDispatchOutcome::Rejected(
                            LinkEndpointSendResult::Terminated(
                                crate::messages::LinkEndpointTerminalReason::Unbound,
                            ),
                        ));
                    return;
                }
                if let Err(reason) = self.drain_one_link_endpoint(key) {
                    let _ = completion
                        .result_tx
                        .send(LinkEndpointDispatchOutcome::Rejected(
                            LinkEndpointSendResult::Terminated(reason),
                        ));
                    return;
                }
                if self.link_endpoints[&key].egress.len() >= LINK_ENDPOINT_EGRESS_QUEUE_CAPACITY {
                    self.count_interface_tx_drop(binding.interface_id, request.raw.len());
                    let _ = completion
                        .result_tx
                        .send(LinkEndpointDispatchOutcome::Rejected(
                            LinkEndpointSendResult::DroppedBackpressure,
                        ));
                    return;
                }
                let Some(raw) = self.prepare_link_endpoint_packet(
                    binding.link_id,
                    binding.interface_id,
                    request,
                ) else {
                    let _ = completion
                        .result_tx
                        .send(LinkEndpointDispatchOutcome::Rejected(
                            LinkEndpointSendResult::InvalidPacket,
                        ));
                    return;
                };
                self.link_endpoints
                    .get_mut(&key)
                    .expect("validated endpoint generation")
                    .egress
                    .push_back(LinkEndpointQueuedPacket {
                        raw,
                        completion: Some(completion),
                    });
                let _ = self.drain_one_link_endpoint(key);
            }
        }
    }
}

fn terminal_reason_for_interface_outcome(
    outcome: InterfaceSendOutcome,
) -> Option<crate::messages::LinkEndpointTerminalReason> {
    use crate::messages::LinkEndpointTerminalReason;
    match outcome {
        InterfaceSendOutcome::Sent
        | InterfaceSendOutcome::Full
        | InterfaceSendOutcome::TooLarge => None,
        InterfaceSendOutcome::Missing => Some(LinkEndpointTerminalReason::InterfaceRemoved),
        InterfaceSendOutcome::Closed => Some(LinkEndpointTerminalReason::InterfaceClosed),
        InterfaceSendOutcome::Offline => Some(LinkEndpointTerminalReason::InterfaceOffline),
        InterfaceSendOutcome::NotOutbound => Some(LinkEndpointTerminalReason::InterfaceNotOutbound),
    }
}
