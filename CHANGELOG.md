# Changelog

## Unreleased

## 1.6.3 - 2027-01-01

- Bluetooth Peer on Windows checks that the adapter can be found by other devices and that Windows really started the advertisement, and says in words why it could not.
- Bluetooth Peer on Windows puts a phone's frames back in order, so messages split into several frames arrive.

## 1.6.2 - 2026-12-24

- Encryption and hashing use the processor's own AES and SHA instructions on ARM (Apple devices, Android, Raspberry Pi), as they already did on Intel and AMD, so both are several times faster there.
- Applications can keep the config file and ratchet keys encrypted: `InitOptions::read_config`, `RatchetRing::to_signed_bytes`, and `RatchetRing::from_signed_bytes`.
- A transport node with many connections uses much less memory: announces waiting to go out are shared between connections, queues and tables give their room back after a burst, and a connection holds no read buffer while it is quiet. With 1,000 connections and a burst of announces, `rnsd-rs` peaks at less than half of what it did.
- Applications on a memory budget can cap how many never-used destinations are remembered (`InitOptions::known_destinations_max`), and read one path without the whole table (`TransportQuery::GetPathEntry`).
- Sending, receiving, and compressing data take much less memory: a short message is compressed in about 1 MB instead of 8 MB, files that can't shrink are sent as they are, and a file in transfer is no longer copied at every step.
- `rns_crypto::sha::sha256_of` hashes data in parts.
- Radios and AutoInterfaces started while running can use a network name and passphrase (`spawn_rnode_runtime_observed_with_ifac` and its Bluetooth, Android USB, and Auto counterparts).
- A transport node on Android keeps the same transport identity across restarts, so paths through it keep working.

## 1.6.1 - 2026-12-19

- Applications can use the complete Link, as Python's `RNS.Link` offers it: one handle for both sides of a Link, delivery receipts, and identification once a Link is up.
- Resources can carry the application flag, and their receipts report the transfer size.
- rns-runtime can be built without SQLite.
- A few Link and Resource options gained fields; see the [1.6 migration guide](api/migrations/1.6.md).

## 1.6.0 - 2026-12-16

- Follows Reticulum 1.6.2's stamp rules by default: announces, path requests and link requests are checked against their stamp costs, and link requests are always stamped (`StampPolicy`, `LinkStampPolicy`). Embedders can still set their own policy.
- Interface discovery stamps are made over the info hash itself, as 1.6.2 makes them, and the earlier form is still accepted. `RNS.Stamps`' default workblock (`WORKBLOCK_EXPAND_ROUNDS`) is the non-expanded one.
- Discovery auto-connects to Backbone hubs on RNS 1.6.1 or rsRNS 1.6.0 and later.
- A discoverable interface is published from a transport instance or one with a static transport identity, and a warning names any other.
- Announces from one destination are spaced at least a second apart: one asked for in the same second waits 2.5 s.
- Outgoing Resources are registered before their advertisement leaves, and concurrent link-request stamps share the CPUs between them.
- A Link's packets reach their consumer in order without ever holding up the Link: past 2048 waiting, the oldest packet makes room and is counted (`LinkSessionHandle::inbound_dropped`, `LinkManager::inbound_packets_dropped`), and a Link's packet callback runs on its own thread, as in Reticulum 1.6.2.
- UV-K1 radios work as KISS interfaces over USB on Android, as in Reticulum 1.6.2: they are listed, use the CDC driver with 64-byte writes and short reads, and a USB write error on Android KISS now counts as an interface error for `panic_on_interface_error`.
- Embedders can show stamp work as it happens: `ReticulumHandle::subscribe_stamp_events` reports destination, link-request and path-request stamps started, finished, cancelled or timed out, and announces held until their stamp is ready, and traffic totals count announces, path requests and link requests dropped for a missing or low stamp.
- `rngit-rs` media conversion decides an image's type from its content, converts only PNG, JPEG, GIF, TIFF, WebP, and BMP up to 32 MiB with the decoder for that type, and finishes within its timeout; `rns_git::media` adds `detect_image_format`, `SUPPORTED_IMAGE_EXTS`, and `convert_file_to_webp`.

## 1.5.5 - 2026-12-14

- Local Network manages its connection better in the background (`mobile-throttle`): presence checks follow the background beacon rate, so links stay steady while the app rests and the phone does less work.

## 1.5.4 - 2026-12-12

- SQLite moves to rusqlite 0.43 (bundled SQLite from libsqlite3-sys 0.40), clearing RUSTSEC-2026-0459 (CVE-2026-119375). `url` 2.5.9 and `zip` 9.0.5 clear RUSTSEC-2026-0592 and RUSTSEC-2026-0548; `anyhow`, `rand`, `rustix` and `tokio` move to versions without their unsoundness advisories. No API or wire changes.

## 1.5.3 - 2026-12-11

- Processes starting together share one transport identity: one that found the file published just after it looked no longer overwrites it as unreadable, which left that process with an identity nobody else had.
- Bluetooth Peer on iPhone and Mac: a link whose server removed or replaced its service (an Android phone turning Bluetooth Peer off and on keeps the radio link up) is ended and reconnected, instead of staying "connected" while every packet sent on it was lost.
- Bluetooth Peer on Mac: turning it off and on again in the same process brings the GATT server back. macOS reports any second CBPeripheralManager in a process as Unsupported, so the first is kept and reused, as the central's already was; before, the Mac stopped advertising after its first stop until restart. A connect still in flight when its session stops is cancelled, instead of finishing later as a link nothing owns, which made every later connect to that device time out and back off for 5 minutes.
- Releases add a `linux-aarch64` archive for Raspberry Pi and other 64-bit ARM Linux, built on an ARM runner with Bluetooth, and the archive check verifies each Linux binary's architecture.
- `ReticulumHandle::set_ble_peer_enabled` starts or stops the configured `BLEPeerInterface` for an embedder's own switch, without turning on `enable_interface_management`; `configured_ble_peer_name` names it.
- `BLEPeerInterface` in the config file runs Bluetooth Peer from `rnsd-rs` and any embedder: `advertise`, `connect`, `max_peers`, `min_rssi` and (Linux) `adapter`, Gateway mode unless set, one per process. Interface stats show it as `BLEPeerInterface[name]` with its peer count, and with no embedder its connects, disconnects and radio state go to the log. Release archives build `rns-tools` with the new `ble` feature (Linux then needs libdbus-1), and `rnsd-rs` on macOS runs beside the main run loop and carries its Bluetooth usage description, so CoreBluetooth works from a terminal. `rnsd-rs --exampleconfig` ends with a commented example. See the [1.5 migration guide](api/migrations/1.5.md).
- An interface that is enabled but needs a feature or platform this build lacks fails start-up (or is recorded with `keep_starting_after_interface_failure`) instead of being skipped silently; `enabled = no` is still a quiet skip.
- Bluetooth Peer counts subscribed centrals as peers, so a node that only serves (`connect = no`) shows On; leaves room for an IFAC tag on a full 500-byte packet; and can pin `max_peers` and `min_rssi` per session.
- Bluetooth Peer on Android follows Bluetooth: switching it off reports "Bluetooth is off" and closes the GATT server and client links, and switching it back on reopens the server, without toggling Bluetooth Peer. A session that starts with Bluetooth off says so at once. A GATT server that fails to open, or whose service Android doesn't add, is reported (`PeripheralUnavailable`) and the interface runs client-only instead of advertising a server with nothing behind it; an advertiser that fails later is retried with backoff when the failure can clear.
- Bluetooth Peer on Android, client role: a link counts as connected only once the peer confirmed the notification subscribe, and a link lost during setup fails the connect instead of reporting success. A connect that finishes after its session stopped is left to the stop instead of tearing down an address a newer session may hold, and a disconnect right after a connect is no longer missed. Stop also cancels connects still in progress.
- Bluetooth Peer on Android, server role: each subscribed phone gets its own notify writer, sized to its own MTU, so a slow or distant phone no longer holds up the others or forces every phone down to the smallest MTU. A phone's first packet after it subscribes is delivered.
- Bluetooth Peer on iPhone and Mac: a GATT server from an earlier session can no longer act on a newer one. Callbacks from a replaced manager are ignored, a start that outlives its session releases its manager, and stop tears down whenever a manager exists, including one still waiting for Bluetooth. A batch of writes gets one answer: success only if every frame was queued, an offset write is refused, and a full inbound queue answers "insufficient resources" so the phone retries instead of losing the packet.
- Bluetooth Peer after iOS relaunches the app: the restored GATT server is adopted, with the centrals still subscribed, instead of being registered a second time; a restored service from an older version is replaced. Restored client links get a writer and their notifications back once Bluetooth is on, instead of failing as "already connected". The client role retries a denied or unsupported Bluetooth on the next start, scans and stops only a powered-on manager, and keeps disconnect reasons only for links it tracks. `ble_central_apple::teardown_central` is deprecated.
- Bluetooth Peer on Linux and Windows recovers on its own. The client role looks the adapter up again after it goes missing or a scan fails, and reports "Bluetooth is off" or "unavailable" instead of failing silently. The Linux GATT server registers again after an adapter replug, a bluetoothd restart or the radio coming back on. The Windows server restarts after its advertisement stops, and stops retrying when the app can't host one (unpackaged). On Linux, starting Bluetooth Peer switches the radio on if it is off, but a radio switched off while it runs stays off.
- Bluetooth Peer on Linux and Windows: a link still closing no longer counts as a failed reconnect (which could put a reachable peer in a 5-minute backoff); a failed write releases the link at once; keepalive writes time out like data writes; and a connect that finishes after the session stopped is closed. Windows notifies each subscribed client on its own, sized to it, and no longer echoes a packet back to the device it came from in either role.
- Bluetooth Peer runs one session per process. A second start while one runs is refused instead of silently orphaning the first, and the teardown of a stale interface handle can no longer stop a newer session (`stop_ble_peer_session`). Each session has its own online flag, its inbound channel lives for the whole session (client-role reception on Apple and Android no longer depends on the GATT server starting), peripheral start-up no longer blocks the spawn, and one place publishes the interface status. See the [1.5 migration guide](api/migrations/1.5.md).
- Bluetooth Peer reassembly keeps one packet in progress per device and direction: START always begins a new packet, other fragments must follow in order with the same total, and a packet is dropped past 1,000 bytes or 30 s. A peer writing to the GATT server can no longer hold about 2 MB per stream, splice fragments of two packets, or evict client-side streams. A packet that fits in one frame now goes unframed up to the full frame size.
- Linux: BLE uses one btleplug manager per process. Each new one leaked a D-Bus connection, and the adapter retry loop made one every 15 s while no adapter was present. The client role now picks the same adapter as the GATT server (`hci0`, else the lowest name).
- Moved to curve25519-dalek 5.1 (x25519-dalek and ed25519-dalek 3.0) and serde_json 1.0.157, clearing RUSTSEC-2026-0620, -0649, -0650 and -0659. No API or wire changes.
- TCP and Backbone interfaces leave socket buffer sizes to the operating system, as Python's TCPInterface does. They pinned them (TCP at 128 KiB, Backbone at 1 MiB with 32 KiB to receive on accepted connections), which turns the kernel's autotuning off and capped each hop at about that much per round trip: a 60 ms hop at about 30 Mbps. Backbone's 32 KiB is a deliberate difference from BackboneInterface.py, which still pins it.
- Bluetooth Peer speaks only its own service. The Columba compatibility service is gone from every platform's GATT server and from scanning: the two never interoperated (Columba requires an identity handshake and frames every packet), so Columba devices only connected to be dropped. `COLUMBA_*` UUIDs, `PeerProtocol::Columba` and `AdvertisedProtocol::Columba` are removed, and `classify_protocol` takes only the Ratspeak UUID; see the [1.5 migration guide](api/migrations/1.5.md).
- Bluetooth Peer on Linux and Windows: our notifications to a connected phone are sized to it. Every frame was 244 bytes, which needs an ATT MTU of 247, so a phone at 185 (common on iPhone) lost every packet over about 180 bytes. Windows uses the smallest subscriber's limit; Linux learns each central's MTU from its writes, under the 182-byte ceiling of our own writes. On Linux, a packet sent right behind another is no longer dropped: the notifier was out of its registry while the previous send ran, so the next frame found none.
- `rnsd-rs --exampleconfig` shows `hop_limiter` in a `[filter]` section, where it takes effect. A `hop_limiter` under `[reticulum]` still has no effect, as in Python Reticulum, and now logs a warning. Thanks @l5yth and @MysticRyuujin.

## 1.5.2 - 2026-12-08

- An incoming Resource refuses parts beyond its advertised transfer size, so a peer can no longer send MTU-sized parts for a small advertisement and fill memory.
- MessagePack from peers (Link requests and responses, Resource advertisements and hashmap updates, discovery announces, tunnel synthesis, rnsh, rncp, rngit) is decoded at most 63 containers deep, through `rns_identity::msgpack::read_value`, instead of rmpv's 512, which overflowed the stack of a debug build.
- TCP server interfaces take `client_limit`, as Backbone listeners do. Python's TCPServerInterface has no limit, so there is none by default.
- `init_with_policy_holding` starts the runtime with named configured interfaces left out of the run, as if disabled, without rewriting the config file, so they start again in a run that does not hold them.
- Apple Bluetooth: a CoreBluetooth manager asks for state restoration only where the app declares the `bluetooth-central` or `bluetooth-peripheral` background mode. iOS raises an exception otherwise, which aborted any process without them, such as a Network Extension, as soon as Bluetooth Peer or a Bluetooth radio started. An Objective-C exception from creating a manager, scanning, or advertising now comes back as an error instead of ending the process.
- Hardware identities: provisioning a YubiKey replaces its PIV management key with a random one it does not keep, once both identity slots are written, so nothing with the factory key can overwrite them. Setting the key up again takes a PIV reset, which needs only the PIN and PUK blocked. `PivSession::rotate_management_key` and `apdu::set_management_key` are new.
- Hardware identities: provisioning with a recovery phrase (`provision_recoverable`, `restore`) blocks the YubiKey's PUK, which was left at the factory `12345678`, so anyone holding the key could reset its PIN; the phrase is the way back. `provision_hardware_only_with_puk` sets a random eight-digit PUK on a key-only identity and returns it for the owner to keep; `provision_hardware_only` still leaves the PUK as it was. `PivSession::change_puk`, `PivSession::block_puk` and `apdu::change_puk` are new.
- A Link initiator goes stale on time when its keepalives drift out of phase, and ignores keepalive requests sent to it, as Link.py does.
- A full Link send queue drops the newest packet and keeps the Link, as Python's interfaces drop past their high-water mark, instead of closing it. `EgressQueueExhausted` is gone; see the [1.5 migration guide](api/migrations/1.5.md).
- Pending delivery proofs on a Link are bounded as Python bounds receipts: at most 1024, culled once a second after the Link's proof timeout. `send_packet_without_receipt` sends a Link packet without keeping one.
- Less CPU and storage churn: an idle USB or TCP RNode writer waits for work instead of waking every 10 ms, each packet is hashed once, routing state and the packet hashlist are saved only when they change, and a split Resource keeps one copy of its payload while joining.
- Apple Bluetooth no longer leaks memory on every write, notification, and scan (now on objc2 0.6), Bluetooth Peer scans actively only for peers it would connect to, and a poisoned lock in a CoreBluetooth callback no longer crashes.
- Embedders can cap the duplicate-packet hashlist and read transport table sizes, ask which interface an established Link uses, and see the emission time of the packet that last refreshed a cached announce.
- The announce a destination stamp was made for goes out before later path responses, as upstream's stamp queue sends it.
- Remembered inbound Resource rejections are capped, Link endpoint tombstones are retired once the transport is gone, and Resource part logs moved to trace.
- `rnpath-rs` reports an invalid config instead of panicking.

## 1.5.1 - 2026-11-18

- Bluetooth Peer runs in Gateway mode, so a node with transport on looks up the paths its Bluetooth peers ask for that it doesn't know yet. Nodes with transport off behave as before.
- TCP and Backbone client interfaces report why they can't connect: `last_connect_error` (`refused`, `timed_out`, `dns`, `unreachable`, `closed_by_peer`, or `other`) and `connect_failures` in the interface stats, so an application can tell a hub that refuses or closes the connection from one still connecting. The shared-instance RPC doesn't carry them.
- I2P interfaces log their `.b32.i2p` address once reachable, at loglevel 5 or higher, as Python Reticulum does.
- Interface start-up code is compiled once instead of again in every crate that starts the runtime, which makes `rnsd-rs` about 1.5 MB smaller.
- Bluetooth RNodes report battery, temperature, and channel load in the interface stats, as USB RNodes already do (`battery_state`, `battery_percent`, `cpu_temp`, `noise_floor`).
- Bluetooth Peer: on Android, a link the app closes after a failed write reports `Disconnected`, so the peer no longer stays listed as connected. On Linux, disconnecting a peer reports it too, and the Central role keeps looking for a Bluetooth adapter that appears after start-up instead of giving up until restart.
- Path requests are handled as in Python Reticulum 1.6.0. A node that knows a path but can't read its cached announce ignores the request instead of searching the network and blocking later requests for 45 seconds. A queued path response is dropped once other nodes are heard answering. Requests that arrive during a path-request burst are counted and checked before they wait, so duplicates no longer crowd out real ones. A search answer now also reaches a requester on the roaming interface it arrived on. A node asked again for a path it's about to answer keeps the answer's time, so a requester that repeats quickly is no longer left waiting forever.
- Announce handler events carry `emitted`, the time the announcer stamped into the announce, so an application can tell an older cached announce in a path response from a newer one. `AnnounceHandlerEvent` struct literals need the new field.
- **Follows Python Reticulum 1.6.1.** Announces and path requests are stamped by default, and `stamp_destinations` / `stamp_prs` can only turn stamping on, as upstream. New `[stamps] max_workers` and `worker_niceness`. Discovery stamps are accepted in both workblock forms. rngit takes `stamp_value` and `link_cost`.
- Announces that can't change a known path are dropped before they are verified, each interface holds at most 64 announces during a burst and drops the useless ones early, and the announce rate table survives restarts. An announce isn't rebroadcast to an interface that already sent it to us, or after it only replaced an unresponsive path. A locally built announce must leave room for a relay's transport id, and is refused with `DestinationError::AnnounceTooLarge` (now `#[non_exhaustive]`) otherwise.
- Paths to an instance's own local clients never time out, are marked responsive, and are answered only to the asker; a local client asking for a known path is answered from the table. A path request that leaves nothing in progress no longer blocks later requests for 45 seconds. Destination type filters take `<hash>` entries and the `known_destination_types` / `flagged_destination_types` files, Backbone listeners honour a `blocked_ips` file, interfaces take `hop_limiter`, and reverse-table entries expire after 3 minutes.
- Tunnel synthesis carries signed stamp costs, version, and transport status, and hubs answer it; a bad signature or a blackholed hub detaches the interface, and an embedder hears each detach through `ReticulumHandle::subscribe_interface_detaches`. An unbound tunnel waits 10 minutes for its interface.
- Received traffic is counted as accepted or filtered, links count their traffic and speeds, and the shared-instance RPC carries everything Python 1.6.1's `rnstatus` and `rnpath` read, plus `known_destinations`, `link_distribution`, and detach by tunnel id. rnstatus-rs and rnpath-rs show the 1.6.1 output, and the tools look for a path of their own before linking. `PathTableEntry.used` is now `Option<f64>`.
- Backbone listeners take `client_limit` (default 500), and auto-connect stops at 12 discovered interfaces unless its caps are disabled.
- A discovered interface's config entry drops line breaks and control characters from announced strings, so a pasted entry can't gain config sections.
- `destination_stamper::prepare` makes and saves a destination's stamp before its first announce.
- A shared-instance client's first announce is no longer lost: its registration path response now waits 250 ms, as upstream, so the shared instance passes the announce on. Integer config values take `_` digit groups (`1_0`), as Python's `int()` does.
- rnsh-rs listeners no longer end a session when a client's identification and first message arrive together, rnx-rs sends results it used to drop silently (16 MB of output failed), and cuts output over about 30 MiB instead of dropping it, so the client prints its usual truncation notice, and rnpath-rs prints `Sending request...` only once its link is up.

## 1.5.0 - 2026-11-13

### Added

- **Network stamps**: announces, path requests, and link requests can carry Reticulum 1.6.0 stamps. Turn them on in the new `[stamps]` section (see `rnsd-rs --exampleconfig`). Stamps that arrive are checked, and required only with `enforce_stamps = yes`.
- **Link MTU discovery**: Links use the largest packets the path allows, so transfers on fast links finish sooner. It's on by default; set `link_mtu_discovery = no` to turn it off.
- **Resources as files**: an application can receive a Resource of any size straight to a file with `DestinationHandle::receive_resource_files` or `LinkSessionResourceOffer::accept_to_file`.
- **Filters**: the new `[filter]` section can drop destination types you don't use and packets that have travelled too many hops.
- **New tools**: `rngit-rs` hosts git repositories over Reticulum, `git-remote-rns` lets `git` clone, fetch, and push `rns://` repositories, `rngcs-rs` signs and checks commits, and `rnx-rs` runs commands on a remote node. `rngit-rs` stops a fork, mirror, or sync after 30 minutes or 1 GB by default.
- **rnodeconf-rs**: every `rnodeconf` option now works, including firmware install and update, device signing, EEPROM bootstrap, and the `-a` guided installer. Flashing uses the same external tools as Python's `rnodeconf`.

### Fixed and improved

- `rnsd-rs` auto-connects to discovered Backbone servers running Python Reticulum 1.5.7 or later, or rsReticulum 1.5.0 or later. Set `autoconnect_unverified_implementations = yes` to allow any.
- Every tool's `--version` names the Reticulum release it follows, for example `rnsd-rs 1.5.0 (Reticulum 1.6.0)`.
- `rnsd-rs` logs at Notice by default, which is quieter than before; set `loglevel = 4` for the old output.
- `rnstatus-rs`, `rnpath-rs`, `rnprobe-rs`, and `rnid-rs` match Python's tools in output, options, and exit codes, and `rnstatus-rs` can attach, detach, and reload interfaces on a running `rnsd-rs`.
- `rncp-rs -f` now takes the remote file before the destination hash, as Python's `rncp` does. Listeners accept files only from allowed identities unless `-n` is given, and files of any size work.
- In `rnsh-rs`, `-c` now names rnsh's own config directory, as in Python's `rnsh`; use `--rnsconfig` for the Reticulum one.
- An interface that fails to start now stops start-up, as in Python Reticulum. Embedders can keep going with `InitOptions::keep_starting_after_interface_failure`.
- RNodeMulti reads `interface_mode` from the device section and `flow_control` from each subinterface.
- AutoInterface, Backbone, and I2P interfaces, path expiry, and announce queues behave as in Python Reticulum 1.6.0.
- Key exchange rejects weak peer keys that would give an all-zero shared secret.

### Build and compatibility

- `ifac_size` is read in bits, as in Python Reticulum. A bare value set under 1.3.0 was in bytes, so multiply it by 8 (16 becomes 128), or convert it with `rnsd-rs config ifac-units`.
- Bluetooth Peer uses new service identifiers, so it doesn't find peers on 1.4.0 or earlier until both update. Bluetooth RNodes aren't affected.
- Known destinations, ratchets, and cached announces are stored in the same SQLite files as Python Reticulum 1.6.0. Old files are imported on first start, so going back to an older release starts with no known destinations.
- Breaking API changes are listed in the [1.5 migration guide](api/migrations/1.5.md); use the `~1.5.0` line. The default `sqlite-store` feature builds a bundled SQLite, so builds need a C compiler.

## 1.4.0 - 2026-11-08

- RNode drivers confirm the settings the radio applies once it is on, on every transport, and stop with the rejected setting named (for example TX power below an amplifier's minimum) instead of transmitting at other settings or retrying forever.
- Serial and TCP RNodes keep retrying a port that is missing, busy or not permitted every 5 seconds, as in Python Reticulum, and report which.
- Android Bluetooth RNode sessions wait for the bridge before starting, so a slow reconnect no longer drops a healthy link.
- Interface status reports IFAC like Python Reticulum: `rnstatus-rs` shows the network name and access line only for interfaces that use IFAC.
- Interfaces start only when `enabled` or `interface_enabled` is yes, as in Python Reticulum. A section with neither key is now skipped with a warning instead of starting, so add `enabled = yes` to it. An RNodeMulti subinterface with its own flag follows that flag, so a subinterface set to no never transmits.
- Durable storage works on any filesystem again, as in Python Reticulum, including ZFS, Docker overlays, external drives and network shares. A flush the filesystem lacks is skipped and logged once, and network or RAM-backed storage logs a warning instead of refusing to start.
- A Link accepts the peer's identification as soon as its handshake completes, as in Python Reticulum, so a request a Python client sends right after identifying no longer fails for lack of an identity. Only the receiving side of a Link accepts identification.
- The receiving side of a Link counts its Link proof as sent traffic, as in Python Reticulum, so it no longer answers keepalives before the Link is established and its traffic totals include the proof.
- A connectable I2P interface now starts alongside a Unix-socket shared instance or another connectable I2P interface, and an I2P interface runs one connection for every configured peer, plus its server when connectable, as in Python Reticulum.
- Hub restarts restore saved paths and tunnels as in Python Reticulum.
- Transport hubs now accept tunnel synthesis, so a Python client that reconnects gets its paths back without announcing again, and losing a tunnel's interface no longer drops paths the hub learned through other interfaces, as in Python Reticulum.
- PLAIN and GROUP packets that arrive from more than one hop away, and announces typed PLAIN or GROUP, are dropped before deduplication, as in Python Reticulum.
- TCP, Backbone and I2P client interfaces open every connection with a tunnel synthesis, so a transport hub restores their paths after a reconnect, and traffic queued while a connection was down or failing to open is dropped when it opens, as in Python Reticulum.
- A client of a Unix-socket shared instance drops traffic queued while the instance was unreachable, as in Python Reticulum.
- I2P interfaces announce their own address for discovery, and the peers listed in `peers` keep Python's defaults, sharing only the interface's IFAC, as in Python Reticulum.
- A bootstrap-only I2P interface keeps running once discovered interfaces connect, as in Python Reticulum, which never detaches an I2P interface.
- A connectable I2P interface keeps its I2P address across restarts. Its key is stored in Python Reticulum's key file under `storage/i2p`, readable by its owner only; as in Python Reticulum, a node without `enable_transport` or `static_transport_identity` gets a new address each start.
- Every validated announce refreshes the identity remembered for its destination, including path responses and replays that leave the path unchanged, so a destination's identity stays recallable as in Python Reticulum.
- Python Reticulum 1.5 `rnstatus` and `rnpath` work against `rnsd-rs`, locally and with `-R`: interface stats carry every field they read, including announce and path request counts, violation counters and the transport instance, and remote management answers on the transport identity, as in Python Reticulum.
- `rnstatus-rs -R` and `rnpath-rs -R` take the remote node's transport identity hash, which `rnstatus` shows as the transport instance on a transport node. A node with `enable_transport` off and no `static_transport_identity` gets a new management destination each start, as in Python Reticulum; set `static_transport_identity = yes` on a leaf you manage remotely. `storage/remote_management_identity` is no longer used and can be deleted.
- Announces held during an ingress burst on an IFAC interface are processed when released instead of being dropped, and released or replayed announces no longer count as received traffic again, as in Python Reticulum.
- Interface discovery announces name this stack, `rsRNS`, and its version. `rnsd-rs` auto-connects only to Backbone interfaces announced by Python Reticulum 1.5.2 or later, or to any announced Backbone interface with `autoconnect_unverified_implementations`, and no longer stores or lists discovered TCP client interfaces, as in Python Reticulum.
- Discovery announces a KISS-framed TCP client as a KISS interface and sends and reads unset radio parameters as nil, so Python and `rnsd-rs` read each other's KISS, Weave and RNode announces, as in Python Reticulum.
- `rns_link::clock::ContinuousInstant` reads a monotonic clock that keeps counting while the system is suspended, for deadlines that must hold in real time across a sleep.
- An interface counts a path request in its stats only once its tag passes the duplicate check, as in Python Reticulum 1.5.
- A realtime Link packet dropped at a full transmit queue counts toward the interface's dropped bytes.
- `rnpath -R` filters the remote path and rate tables as Python Reticulum compares them: a destination hash of another length matches nothing, and the hop limit compares as a number instead of wrapping above 255.
- Remote management Links refuse Resources other than requests and responses, as Python Reticulum's do.
- `rnsd-rs` never auto-connects a discovered interface at an onion address, at 127.0.0.1 or 0.0.0.0, or at a host and port that an interface already connects to, as in Python Reticulum.
- Interface stats name the network an auto-connected interface was discovered through (`autoconnect_source`), as in Python Reticulum.
- Decryption, key derivation and identity and ratchet file handling wipe temporary sensitive buffers, and decryption avoids an extra plaintext copy. Returned plaintext remains caller-owned and must be wrapped in `Zeroizing` when it needs wiping on drop. Identity files larger than 1 KiB are refused.
- A 64-byte identity file always loads as a raw key, as in Python Reticulum. About one key in 29,000 began with bytes that were misread as the older envelope format, and its identity failed to load.
- Writing, verifying and recovering state files retries a read that a signal interrupts instead of failing.
- Interface options wipe their IFAC passphrase when dropped, and the debug output of IFAC settings no longer shows it.
- Each interface's IFAC key lives in one allocation that is wiped when dropped, so interface tables no longer leave copies of it in freed memory.
- I2P interfaces no longer leave their private key in freed memory when they read it, store it or exchange it with the SAM bridge. They refuse a key file larger than 16 KiB and, as Python Reticulum's SAM client does, a SAM reply line longer than 64 KiB.
- Remote management answers the profiling flag of `rnstatus -R -z` with empty results, and leaves a status request that is not a list of flags unanswered, as Python Reticulum does.
- `rnstatus-rs` shows the network an auto-connected interface was discovered through on a `Source` line under its name, as Python's `rnstatus` does, and its JSON output carries it as `autoconnect_source`.
- AutoInterface's `devices` and `ignored_devices` take effect, and they and I2P `peers` are read as Python Reticulum reads lists: a quoted name that contains a comma stays one name, and `devices = ,` allows every interface.
- TCP client interfaces read `i2p_tunneled`, as Python Reticulum does, and give a connection tunneled over I2P its longer I2P socket timeouts.
- TCP server and Backbone interfaces are announced for discovery only with `reachable_on` set, and Backbone clients never, as in Python Reticulum. A discoverable server without `reachable_on` logs a warning and is not announced, so set `reachable_on` to keep announcing it. The `discovery_reachable_on` key is no longer read.
- Corrected packet-size limits across interfaces and Links, including IFAC overhead, and reject unsupported Link setups before sending them.
- Added application-controlled acknowledgements so propagation nodes can confirm a message only after safely storing it.
- Prevent stale interface or Link callbacks from acknowledging a different connection after reconnect or cancellation.
- Reject malformed Resource metadata and invalid timeout values without panics or excessive allocation.
- Added checked durable file operations for identities, ratchets, and application storage, with explicit recovery after interrupted writes.
- Updated public interface, Link, and storage APIs. Use the `~1.4.0` compatibility line for these source-breaking APIs.

## 1.3.0 - 2026-10-12

### Added

- Added Link bind-readiness polling so applications can start sending as soon as the transport is ready.

### Fixed and improved

- Represent unknown discovery latitude, longitude, and height independently as `None` instead of zero, accept Python nil coordinates, and preserve presence through configuration, storage, and `rnstatus-rs`.
- Register and own the interface-discovery destination, advance publication intervals only after driver admission, and preserve pending announcements across bounded backpressure and reconnect.
- Keep learned mesh announcements out of ordinary RNode control/data backlogs until the final writer can send them, while preserving same-radio relay and announce pacing.
- Retain refused local announcements and attached path answers under bounded ownership tied to the exact interface generation.
- Preserve multiple recursive-discovery requesters, slow-radio deadlines, interface replacement safety, and hidden-peer same-radio responses without letting one cancellation affect another requester.
- Updated btleplug to 0.13.4, including upstream Windows discovery and reconnect fixes. Windows can try an explicitly configured RNode MAC or an eligible remembered BLE Peer absent from scan results, with bounded GATT setup, existing backoff, and signed peer identity checks.
- Installed desktop BLE notification receivers before subscribing and limited packet fragments to the negotiated ATT payload.
- Improved Bluetooth Peer packet sizing and flow control, including Apple write handling and queued sends.
- Fixed a remotely triggerable Link panic when a peer reported an infinite, NaN, negative, or oversized RTT. Peer RTTs follow Python's handling and saturate at the 720-second stale window; initiators ignore LRRTT as Python does.
- Require the corrected Windows socket backend so spawned helper processes cannot keep network listeners alive after the owning runtime shuts down.
- Match Python RNS 1.4.2 Channel receive-window admission by dropping sequence numbers more than 48 slots ahead until a retry falls inside the window.
- Report the bundled `rnsh` compatibility level as 0.3.0 and the `rnsd-rs` interactive compatibility level as RNS 1.4.2.

### Build and compatibility

- Discovery coordinates now use `Option<f64>`, and recursive discovery exposes detached observations and exact requester cancellation instead of public mutable state. Both source-breaking changes are covered by the [1.3 migration guide](api/migrations/1.3.md).
- Project minor versions may include breaking APIs. Select `~1.3.0` or an exact reviewed source revision when adopting this release line.
- Raised the full Rust workspace minimum compiler to Rust 1.89. Apple native BLE bindings declare their required features explicitly; Android consumers must use btleplug's matching 0.13.4 Java bridge and JNI 0.22 initialization.
- Promote exact Python RNS 1.4.2 to the complete release baseline, including live interoperability, source oracles, utility vectors, and corpus provenance. RNS 1.5.0 remains deferred.

## 1.2.0 - 2026-08-17

- Designated the existing `rns_runtime::prelude` and compiled examples as the
  canonical application spine while retaining every module-qualified path,
  and added external-consumer, manifest/feature, and additions-only API
  compatibility gates without changing runtime behavior or public signatures.
- Classified every library package and added pinned, CI-enforced public API
  snapshots so compatibility drift is reviewed before any boundary change;
  no visibility or signature changed in this baseline.
- Made source releases reproducible from an existing immutable component tag:
  packages are non-publishable by default, release builds use the committed
  lockfile and Rust 1.87.0, actions are commit-pinned, and CI verifies the
  manifest, changelog, tag, and checkout contract.
- Isolate exact announce subscriptions from legacy aspect-wide deregistration,
  and resolve finite destination identities through validated recall plus
  deadline-bounded path discovery instead of temporary announce handlers.
- Distinguished the Reticulum 1.3.8 compatibility-floor corpus from the
  current 1.4.2 behavior reference instead of presenting the old oracle as the
  newest upstream target.
- Enforce role-specific Link packet proofs: initiators sign with the transient
  LINKREQUEST key, responders sign with the destination identity, and external
  identity backends no longer fall back to an unrelated key.
- Ignore unauthenticated invalid LRPROOF candidates without closing a pending
  initiator, allowing the authentic proof to win an interface race.
- Bind every locally owned established Link endpoint to its validated
  interface and role, with fail-closed routing, bounded ordered control egress,
  terminal interface-loss notification, and bounded best-effort realtime
  egress. Typed send rejection closes only the exact owner, while final
  LINKCLOSE and temporary-destination cleanup drain atomically in order.
  Initial LINKREQUEST discovery remains path-routed or broadcast.
- Forward authenticated non-Link packet delivery proofs from `LinkManager` to
  owning applications through a lossless completion channel.
- Retain and retry destination announcements, including path responses, when
  the bounded transport ingress is temporarily saturated.
- Let one-shot Link clients reuse a validated cached identity when its route is
  still live, matching Python recall behavior and avoiding redundant path
  discovery.
- Keep completed `rncp` Links alive for Python's receiver-side Resource
  conclusion callback before sending the authenticated teardown.
- This source line includes application and runtime API evolution since 1.1.0;
  downstream integrations should qualify against the 1.2 dependency line.

## 1.1.0 - 2026-07-26

- Added application-facing Destination, announce, receipt, Link, request,
  Channel, Buffer, and Resource APIs.
- Added resilient long-running Link sessions with recovery, liveness,
  cancellation, progress, metrics, and responder lifecycle support.
- Hardened delivery proofs, shared-instance authority and reconnection, IFAC
  ingress, persistence, routing snapshots, and orderly shutdown.
- Expanded RNode lifecycle, capability, BLE, USB, TCP, serial, and safe
  `rnodeconf-rs` support.
- Added compiled examples and stricter MSRV, Clippy, interoperability, and
  public-documentation gates.
