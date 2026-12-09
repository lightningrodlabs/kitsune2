//! Real `rns_transport` backend implementation of the `destination` traits.
//!
//! Thin wrappers over `rns_transport::transport::Transport`,
//! `SingleInputDestination`, and `Link`, used by
//! [`crate::node::ReticulumNode::from_config`].
//!
//! # Event bridges
//!
//! `rns_transport` exposes its runtime state through several broadcast
//! channels: `recv_announces`, `in_link_events`, `out_link_events`,
//! `received_data_events`, `resource_events`. The Reticulum transport's
//! routers want a uniform shape — one announce stream, one inbound-link
//! stream, one `(link_id, bytes)` data stream. [`RealEndpoint`] spawns
//! bridge tasks on construction that perform that fan-in.
//!
//! # Peer identity
//!
//! Peer identity on a `Link` is proven, never claimed. An outbound
//! link's peer is the destination identity we linked to: its link
//! proof is signed by that identity. When an outbound link becomes
//! active, this backend sends an RNS identify packet
//! (`Link::identify_packet`) with our main identity. An inbound link is
//! handed to kitsune2 only when `LinkEvent::PeerIdentified` arrives;
//! rns-transport emits that event only after it verifies the identify
//! signature. Data and resources that arrive on an inbound link before
//! then are held back. Both kinds of [`RealLink`] report the proven
//! identity from `peer_identity_hash()`.

use crate::config::{ReticulumInterfaceConfig, ReticulumTransportConfig};
use crate::destination::{
    AnnounceInfo, Destination, DynDestination, DynEndpoint, DynLink, Endpoint,
    Link, LinkId, LinkStatus,
};
use crate::types::{AddressHash, DestinationName, Identity, PrivateIdentity};
use bytes::Bytes;
use kitsune2_api::{BoxFut, K2Error, K2Result};
use rand_core::OsRng;
use rns_transport::destination::new_out;
use std::sync::Arc;
use tokio::sync::{Mutex as TokioMutex, broadcast, mpsc};
use tracing::{debug, info, warn};

/// Shared handle to a live `rns_transport::Transport`.
pub(crate) type SharedTransport =
    Arc<TokioMutex<rns_transport::transport::Transport>>;

/// Build a `DynEndpoint` for the LXMF-rs backend from a
/// `ReticulumTransportConfig` and a caller-supplied identity.
///
/// Constructs the underlying `rns_transport::Transport`, applies the
/// subset of its `TransportConfig` that kitsune2 cares about, brings up
/// the configured interfaces, and wraps the result in a `RealEndpoint`.
/// Called from [`crate::node::ReticulumNode::from_config`] so the
/// backend choice is confined to this crate.
pub(crate) async fn create_endpoint_from_config(
    config: &ReticulumTransportConfig,
    identity: PrivateIdentity,
) -> K2Result<DynEndpoint> {
    let transport_config = build_transport_config(config, &identity);

    let transport = rns_transport::transport::Transport::new(transport_config);
    let transport = Arc::new(TokioMutex::new(transport));

    start_interfaces(&transport, &config.interfaces).await?;

    Ok(Arc::new(RealEndpoint::new(transport, identity).await))
}

/// Build the LXMF-rs `TransportConfig` from a `ReticulumTransportConfig`.
pub(crate) fn build_transport_config(
    config: &ReticulumTransportConfig,
    identity: &PrivateIdentity,
) -> rns_transport::transport::TransportConfig {
    let identity_hash = identity.as_identity().address_hash;

    // `broadcast: true` is load-bearing. rns's internal `path_table`
    // only populates routes for Link IDs once an announce has been
    // observed for that destination; link establishment alone does not
    // add a route. With `broadcast: false`,
    // `Transport::send_packet_with_outcome` hits `DroppedNoRoute`
    // (surfaced to callers as `RnsError::ConnectionError`) whenever
    // it's asked to send a Data packet to a Link ID that hasn't been
    // advertised by announce yet — which is the normal case for
    // resource-manager traffic like our preflight frames on a
    // freshly-Active link. Setting `broadcast: true` makes the
    // fallback branch send the packet on all interfaces, which for a
    // point-to-point TCP interface just means "deliver to the one peer
    // on the other end." See `tests/two_node_tcp_preflight.rs` for the
    // regression target.
    let mut transport_config = rns_transport::transport::TransportConfig::new(
        format!("kitsune2-{}", identity_hash.to_hex_string()),
        identity,
        true,
    );
    transport_config
        .set_link_idle_timeout_secs(config.link_idle_timeout_s as u64);
    transport_config
        .set_link_proof_timeout_secs(config.connect_timeout_s as u64);
    if let Some(v) = config.lxmf.transport_enabled {
        transport_config.set_transport_enabled(v);
    }
    transport_config
}

/// Serialize a `PrivateIdentity` to bytes for on-disk persistence.
///
/// Uses `rns_transport`'s raw-key format — 64 bytes: 32-byte private
/// key followed by 32-byte signing key. Back-compatible with the
/// `identity_path` files written before the backend split.
pub(crate) fn save_identity_bytes(identity: &PrivateIdentity) -> Vec<u8> {
    identity.to_private_key_bytes().to_vec()
}

/// Deserialize a `PrivateIdentity` from bytes written by
/// [`save_identity_bytes`].
pub(crate) fn load_identity_bytes(bytes: &[u8]) -> K2Result<PrivateIdentity> {
    PrivateIdentity::from_private_key_bytes(bytes).map_err(|e| {
        K2Error::other(format!("invalid LXMF-rs identity bytes: {e:?}"))
    })
}

/// Spawn each configured interface on the Transport's `InterfaceManager`.
///
/// Multicast UDP ifaces go through `Transport::add_multicast_udp_interface`
/// so the transport handler learns about the iface's per-peer routing
/// map — that's what lets point-to-point traffic for a
/// multicast-discovered peer go out unicast from the shared socket
/// (instead of flooding the group or needing its own port).
async fn start_interfaces(
    transport: &SharedTransport,
    interfaces: &[ReticulumInterfaceConfig],
) -> K2Result<()> {
    let iface_manager = {
        let t = transport.lock().await;
        t.iface_manager()
    };
    for iface in interfaces {
        match iface {
            ReticulumInterfaceConfig::TcpClient { target } => {
                let mut mgr = iface_manager.lock().await;
                let client = rns_transport::iface::tcp_client::TcpClient::new(
                    target.clone(),
                );
                mgr.spawn(
                    client,
                    rns_transport::iface::tcp_client::TcpClient::spawn,
                );
                info!(%target, "Started Reticulum TCP client interface");
            }
            ReticulumInterfaceConfig::TcpServer { bind } => {
                let mut mgr = iface_manager.lock().await;
                let server = rns_transport::iface::tcp_server::TcpServer::new(
                    bind.clone(),
                    iface_manager.clone(),
                );
                mgr.spawn(
                    server,
                    rns_transport::iface::tcp_server::TcpServer::spawn,
                );
                info!(%bind, "Started Reticulum TCP server interface");
            }
            ReticulumInterfaceConfig::Udp { bind, group } => {
                let (effective_bind, effective_forward) =
                    crate::config::resolve_udp_addrs(bind, group.as_deref());
                let is_mcast =
                    crate::config::is_multicast_addr(&effective_bind)
                        || effective_forward
                            .as_deref()
                            .map(crate::config::is_multicast_addr)
                            .unwrap_or(false);
                if is_mcast {
                    // Route through Transport so it registers the
                    // PeerRouting map with its handler. Taking the
                    // transport lock (not the iface_manager lock) is
                    // required because add_multicast_udp_interface
                    // locks both internally.
                    let t = transport.lock().await;
                    t.add_multicast_udp_interface(
                        effective_bind.clone(),
                        effective_forward.clone(),
                    )
                    .await;
                } else {
                    let mut mgr = iface_manager.lock().await;
                    let udp = rns_transport::iface::udp::UdpInterface::new(
                        effective_bind.clone(),
                        effective_forward.clone(),
                    );
                    mgr.spawn(
                        udp,
                        rns_transport::iface::udp::UdpInterface::spawn,
                    );
                }
                info!(
                    bind = %effective_bind,
                    forward = ?effective_forward,
                    multicast = is_mcast,
                    "Started Reticulum UDP interface",
                );
            }
        }
    }
    Ok(())
}

/// Buffer size for the bridge channels. Large enough to absorb short
/// bursts without dropping; an MPSC pressure dropping is worse than
/// lagging here because kitsune2's gossip can retransmit.
const BRIDGE_CHANNEL_SIZE: usize = 256;

/// Per-link cached status, shared with `RealLink::status()`.
type LinkStatusCache =
    Arc<std::sync::RwLock<std::collections::HashMap<LinkId, LinkStatus>>>;

/// Real `Endpoint` implementation backed by `rns_transport::Transport`.
pub(crate) struct RealEndpoint {
    transport: SharedTransport,
    identity: PrivateIdentity,
    /// Bridged announce stream — one publisher, many subscribers.
    announce_bridge_tx: broadcast::Sender<AnnounceInfo>,
    /// Per-link status mirror, kept in sync with rns link events.
    link_status: LinkStatusCache,
    /// Bridged inbound-link stream. Held on the endpoint to keep the
    /// bridge task's mpsc sender alive for the endpoint's lifetime,
    /// even after `recv_links()` hands off the receiver.
    _links_tx: mpsc::Sender<DynLink>,
    /// Holder for the links receiver until `recv_links()` is called.
    links_rx: TokioMutex<Option<mpsc::Receiver<DynLink>>>,
    /// Bridged link-data stream. Same retention rationale as `_links_tx`.
    _data_tx: mpsc::Sender<(LinkId, Bytes)>,
    /// Holder for the data receiver until `recv_resource_data()` is called.
    data_rx: TokioMutex<Option<mpsc::Receiver<(LinkId, Bytes)>>>,
    /// Bridged link-close stream. Same retention rationale as `_links_tx`.
    _close_tx: mpsc::Sender<LinkId>,
    /// Holder for the close receiver until `recv_link_closures()` is called.
    close_rx: TokioMutex<Option<mpsc::Receiver<LinkId>>>,
}

impl std::fmt::Debug for RealEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealEndpoint")
            .field("identity_hash", &self.identity.as_identity().address_hash)
            .finish()
    }
}

impl RealEndpoint {
    /// Create a new `RealEndpoint`, spawning the three event-bridge tasks.
    pub(crate) async fn new(
        transport: SharedTransport,
        identity: PrivateIdentity,
    ) -> Self {
        let (announce_bridge_tx, _) =
            broadcast::channel::<AnnounceInfo>(BRIDGE_CHANNEL_SIZE);
        let (links_tx, links_rx) =
            mpsc::channel::<DynLink>(BRIDGE_CHANNEL_SIZE);
        let (data_tx, data_rx) =
            mpsc::channel::<(LinkId, Bytes)>(BRIDGE_CHANNEL_SIZE);
        let (close_tx, close_rx) = mpsc::channel::<LinkId>(BRIDGE_CHANNEL_SIZE);

        // Subscribe to the underlying streams once, then let each bridge
        // task own its receiver. We subscribe to `out_link_events` too
        // so link-close notifications fire for outbound-initiated links.
        let (
            announce_rx,
            inbound_link_rx,
            outbound_link_rx,
            received_data_rx,
            resource_rx,
        ) = {
            let t = transport.lock().await;
            (
                t.recv_announces().await,
                t.in_link_events(),
                t.out_link_events(),
                t.received_data_events(),
                t.resource_events(),
            )
        };

        let link_status: LinkStatusCache =
            Arc::new(std::sync::RwLock::new(std::collections::HashMap::new()));

        spawn_announce_bridge(announce_rx, announce_bridge_tx.clone());
        spawn_inbound_bridge(
            InboundStreams {
                links: inbound_link_rx,
                data: received_data_rx,
                resources: resource_rx,
            },
            transport.clone(),
            links_tx.clone(),
            data_tx.clone(),
            close_tx.clone(),
            link_status.clone(),
        );
        spawn_outbound_link_bridge(
            outbound_link_rx,
            transport.clone(),
            identity.clone(),
            close_tx.clone(),
            link_status.clone(),
        );

        Self {
            transport,
            identity,
            announce_bridge_tx,
            link_status,
            _links_tx: links_tx,
            links_rx: TokioMutex::new(Some(links_rx)),
            _data_tx: data_tx,
            data_rx: TokioMutex::new(Some(data_rx)),
            _close_tx: close_tx,
            close_rx: TokioMutex::new(Some(close_rx)),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn identity(&self) -> &PrivateIdentity {
        &self.identity
    }

    #[allow(dead_code)]
    pub(crate) fn transport(&self) -> &SharedTransport {
        &self.transport
    }
}

fn spawn_announce_bridge(
    mut announce_rx: broadcast::Receiver<
        rns_transport::transport::AnnounceEvent,
    >,
    tx: broadcast::Sender<AnnounceInfo>,
) {
    tokio::spawn(async move {
        loop {
            match announce_rx.recv().await {
                Ok(ev) => {
                    let identity = {
                        let dest = ev.destination.lock().await;
                        dest.identity
                    };
                    let app_data =
                        Bytes::copy_from_slice(ev.app_data.as_slice());
                    let info = AnnounceInfo {
                        identity,
                        app_data,
                        name_hash: ev.name_hash,
                        hops: ev.hops,
                    };
                    let _ = tx.send(info);
                }
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    warn!(n, "announce bridge lagged");
                }
                Err(broadcast::error::RecvError::Closed) => {
                    debug!("announce bridge closed");
                    break;
                }
            }
        }
    });
}

/// The rns-transport streams that carry inbound-link state and data.
struct InboundStreams {
    links: broadcast::Receiver<rns_transport::destination::link::LinkEventData>,
    data: broadcast::Receiver<rns_transport::transport::ReceivedData>,
    resources: broadcast::Receiver<rns_transport::resource::ResourceEvent>,
}

/// One payload for the data router, or `None` for an event that carries
/// none.
type DataItem = Option<(LinkId, Bytes)>;

/// Bridge `Transport::in_link_events`, `received_data_events` and
/// `resource_events` → our `recv_links`, data and close mpscs.
///
/// An inbound link is handed to kitsune2 only when rns-transport
/// reports the initiator's verified identity
/// (`LinkEvent::PeerIdentified`). Until then, small data packets and
/// completed resources on that link are held in
/// [`crate::held_frames::HeldFrames`] (capped per link and in link
/// count) and released right after the link. A link whose held data is
/// evicted by the link cap is closed.
/// Data on links this bridge did not see activate inbound (our
/// outbound links) passes straight through.
///
/// One task reads all three streams, in a biased order with link events
/// first. A data packet or resource on a link is published after the
/// link's `Activated` and `PeerIdentified` events, so by the time the
/// task sees the data it has already seen those events.
fn spawn_inbound_bridge(
    mut streams: InboundStreams,
    transport: SharedTransport,
    links_tx: mpsc::Sender<DynLink>,
    data_tx: mpsc::Sender<(LinkId, Bytes)>,
    close_tx: mpsc::Sender<LinkId>,
    status_cache: LinkStatusCache,
) {
    tokio::spawn(async move {
        use rns_transport::destination::link::LinkEvent;
        use std::collections::HashSet;
        let mut identified: HashSet<LinkId> = HashSet::new();
        // Active inbound links that are not identified yet.
        let mut unidentified: HashSet<LinkId> = HashSet::new();
        let mut held = crate::held_frames::HeldFrames::default();
        loop {
            let item = tokio::select! {
                biased;
                ev = streams.links.recv() => match ev {
                    Ok(event) => match event.event {
                        LinkEvent::Activated => {
                            status_cache
                                .write()
                                .expect("poison")
                                .insert(event.id, LinkStatus::Active);
                            if !identified.contains(&event.id) {
                                unidentified.insert(event.id);
                            }
                            None
                        }
                        LinkEvent::PeerIdentified(remote) => {
                            if held.was_evicted(&event.id) {
                                // Already being closed by the link cap.
                                // It stays unidentified, so its later
                                // data is dropped, not passed on.
                                continue;
                            }
                            if !identified.insert(event.id) {
                                debug!(
                                    link_id = ?event.id,
                                    "inbound link identified again -- ignoring"
                                );
                                continue;
                            }
                            unidentified.remove(&event.id);
                            let queued = held.release(&event.id);
                            let link_arc = {
                                let t = transport.lock().await;
                                t.find_in_link(&event.id).await
                            };
                            let Some(link_arc) = link_arc else {
                                debug!(
                                    link_id = ?event.id,
                                    "identified inbound link not found in transport"
                                );
                                continue;
                            };
                            let real = RealLink::from_inner(
                                link_arc,
                                remote.address_hash,
                                status_cache.clone(),
                                transport.clone(),
                            )
                            .await;
                            debug!(
                                link_id = ?event.id,
                                peer = ?remote.address_hash,
                                "inbound link identified"
                            );
                            if links_tx
                                .send(Arc::new(real) as DynLink)
                                .await
                                .is_err()
                            {
                                debug!("inbound links bridge: receiver closed");
                                return;
                            }
                            for data in queued {
                                if data_tx.send((event.id, data)).await.is_err()
                                {
                                    debug!(
                                        "inbound data bridge: receiver closed"
                                    );
                                    return;
                                }
                            }
                            None
                        }
                        LinkEvent::Closed => {
                            identified.remove(&event.id);
                            unidentified.remove(&event.id);
                            held.remove(&event.id);
                            status_cache
                                .write()
                                .expect("poison")
                                .insert(event.id, LinkStatus::Closed);
                            // Forward to the close router so the peer
                            // refcount is decremented and
                            // `peer_disconnect` fires on the last close.
                            if close_tx.send(event.id).await.is_err() {
                                debug!("inbound close bridge: receiver closed");
                                return;
                            }
                            None
                        }
                        // Small-packet data is mirrored into
                        // `received_data_events` by the transport's
                        // internal forwarder; the data arm handles it.
                        LinkEvent::Data(_) => None,
                    },
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        warn!(n, "inbound link bridge lagged");
                        None
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        debug!("inbound link bridge closed");
                        break;
                    }
                },
                ev = streams.data.recv() => match ev {
                    Ok(ev) => received_data_item(ev),
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        warn!(n, "received-data bridge lagged");
                        None
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        debug!("received-data bridge closed");
                        break;
                    }
                },
                ev = streams.resources.recv() => match ev {
                    Ok(ev) => resource_item(ev),
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        warn!(n, "resource bridge lagged");
                        None
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        debug!("resource bridge closed");
                        break;
                    }
                },
            };
            let Some((link_id, data)) = item else {
                continue;
            };
            if unidentified.contains(&link_id) {
                if let Some(evicted) = held.hold(link_id, data) {
                    close_in_link(&transport, &evicted).await;
                }
                continue;
            }
            if data_tx.send((link_id, data)).await.is_err() {
                debug!("inbound data bridge: receiver closed");
                return;
            }
        }
    });
}

/// Tear down inbound link `link_id`, if the transport still has it.
async fn close_in_link(transport: &SharedTransport, link_id: &LinkId) {
    let t = transport.lock().await;
    let Some(link_arc) = t.find_in_link(link_id).await else {
        return;
    };
    if let Err(e) = t.teardown_link(&link_arc).await {
        debug!(?e, ?link_id, "closing evicted inbound link failed");
    }
}

/// Map a `received_data_events` item to a data-router payload.
///
/// rns_transport's internal forwarder sets `ReceivedData.destination =
/// link_id` for data received via a Link::Data event (`data_packet`
/// traffic), so we can use that field directly as the LinkId.
///
/// **Important:** `received_data_events` also sees individual resource
/// fragments (`PacketContext::Resource` and friends) — those must be
/// filtered out, otherwise the data router would see fragments
/// in addition to the assembled `ResourceEvent::Complete` payloads
/// [`resource_item`] forwards. We let through only generic-data
/// (`PacketContext::None`) packets — the framing the kitsune2 data
/// router expects.
fn received_data_item(ev: rns_transport::transport::ReceivedData) -> DataItem {
    use rns_transport::packet::PacketContext;
    if !matches!(ev.context, Some(PacketContext::None) | None) {
        return None;
    }
    Some((ev.destination, Bytes::copy_from_slice(ev.data.as_slice())))
}

/// Map a `resource_events` item to a data-router payload. Only
/// `ResourceEventKind::Complete` surfaces reassembled inbound payloads;
/// `Progress` / `OutboundComplete` are ignored (for now).
fn resource_item(ev: rns_transport::resource::ResourceEvent) -> DataItem {
    use rns_transport::resource::ResourceEventKind;
    match ev.kind {
        ResourceEventKind::Complete(complete) => {
            Some((ev.link_id, Bytes::from(complete.data)))
        }
        _ => None,
    }
}

/// Send an RNS identify packet with our main identity on the outbound
/// link `link_id`, so the remote can key us by our main identity.
async fn identify_outbound_link(
    transport: &SharedTransport,
    identity: &PrivateIdentity,
    link_id: LinkId,
) -> K2Result<()> {
    let t = transport.lock().await;
    let link_arc = t.find_out_link(&link_id).await.ok_or_else(|| {
        K2Error::other("activated outbound link not found in transport")
    })?;
    let packet = {
        let link = link_arc.lock().await;
        link.identify_packet(&link.identify_payload(identity))
            .map_err(|e| {
                K2Error::other(format!(
                    "rns Link::identify_packet failed: {e:?}"
                ))
            })?
    };
    t.send_packet(packet).await;
    Ok(())
}

/// Bridge `Transport::out_link_events` → status cache + close mpsc.
///
/// Outbound links don't surface as new `DynLink`s (we already returned
/// one from `link_to`), but we still need their state transitions to:
/// - send our identify packet once the link is active,
/// - update the per-link status cache so `RealLink::status()` can
///   reflect the live Active state without locking,
/// - forward `Closed` to the link-close router for the same teardown
///   semantics inbound links get.
fn spawn_outbound_link_bridge(
    mut link_rx: broadcast::Receiver<
        rns_transport::destination::link::LinkEventData,
    >,
    transport: SharedTransport,
    identity: PrivateIdentity,
    close_tx: mpsc::Sender<LinkId>,
    status_cache: LinkStatusCache,
) {
    tokio::spawn(async move {
        use rns_transport::destination::link::LinkEvent;
        loop {
            match link_rx.recv().await {
                Ok(event) => match event.event {
                    LinkEvent::Activated => {
                        // Identify before the status flips to Active:
                        // kitsune2 sends its preflight only once the
                        // status is Active, so the identify packet goes
                        // out first.
                        if let Err(e) = identify_outbound_link(
                            &transport, &identity, event.id,
                        )
                        .await
                        {
                            info!(
                                ?e,
                                link_id = ?event.id,
                                "could not identify on outbound link"
                            );
                        }
                        status_cache
                            .write()
                            .expect("poison")
                            .insert(event.id, LinkStatus::Active);
                    }
                    LinkEvent::Closed => {
                        status_cache
                            .write()
                            .expect("poison")
                            .insert(event.id, LinkStatus::Closed);
                        if close_tx.send(event.id).await.is_err() {
                            debug!(
                                "outbound link-close bridge: receiver closed, exiting"
                            );
                            return;
                        }
                    }
                    LinkEvent::Data(_) | LinkEvent::PeerIdentified(_) => {}
                },
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    warn!(n, "outbound link bridge lagged");
                }
                Err(broadcast::error::RecvError::Closed) => {
                    debug!("outbound link bridge closed");
                    break;
                }
            }
        }
    });
}

impl Endpoint for RealEndpoint {
    fn add_destination(
        &self,
        name: DestinationName,
    ) -> BoxFut<'_, K2Result<DynDestination>> {
        Box::pin(async move {
            let identity = self.identity.clone();
            let dest_arc = {
                let t = self.transport.lock().await;
                t.add_destination(identity, name).await
            };
            // The destination needs a handle to the Transport so its
            // `announce()` can actually emit the packet via
            // `send_packet`.
            let dest =
                RealDestination::new(dest_arc, name, self.transport.clone())
                    .await;
            Ok(Arc::new(dest) as DynDestination)
        })
    }

    fn link_to(
        &self,
        identity: Identity,
        app_name: String,
        aspect: String,
    ) -> BoxFut<'_, K2Result<DynLink>> {
        Box::pin(async move {
            // Derive the peer's per-space destination descriptor from
            // their public identity + the aspect string.
            let out_dest = new_out(identity, &app_name, &aspect);
            let desc = out_dest.desc;

            let link_arc = {
                let t = self.transport.lock().await;
                t.link(desc).await
            };
            // The link proof is signed by the destination identity, so
            // the peer is proven once the link is active.
            let real = RealLink::from_inner(
                link_arc,
                identity.address_hash,
                self.link_status.clone(),
                self.transport.clone(),
            )
            .await;
            Ok(Arc::new(real) as DynLink)
        })
    }

    fn send_packet(&self, packet: &[u8]) -> BoxFut<'_, K2Result<()>> {
        // `data_packet` on our `RealLink` returns the encoded Packet
        // bytes. We need an actual `rns_transport::Packet` to hand to
        // `Transport::send_packet`. Decoding it from a byte slice is
        // work we haven't wired up -- in practice the code path used
        // is `RealLink::send_over_link -> send_resource` for large
        // frames. Short packets can be revisited when step 15's
        // functional tests exercise the ≤ MDU path.
        let _ = packet;
        Box::pin(async move {
            Err(K2Error::other(
                "RealEndpoint::send_packet: ≤ MDU send path not yet wired",
            ))
        })
    }

    fn send_resource(
        &self,
        link_id: &LinkId,
        data: &[u8],
    ) -> BoxFut<'_, K2Result<()>> {
        // `rns_transport`'s `Resource` handles advertise / request /
        // fragments / proof / retransmit end-to-end and delivers the
        // reassembled payload via a `ResourceEventKind::Complete`
        // event — which `spawn_resource_bridge` funnels into the same
        // `data_tx` mpsc that single-packet frames use, so `route_data`
        // decodes both the same way via `decode_frame`.
        //
        // The freshly-Active-link `DroppedNoRoute` race (the one
        // `tests/two_node_tcp_preflight.rs` was written to regress)
        // is mitigated by `broadcast: true` in `TransportConfig` —
        // see the comment on `create_endpoint_from_config`.
        let link_id = *link_id;
        let data = data.to_vec();
        Box::pin(async move {
            let t = self.transport.lock().await;
            t.send_resource(&link_id, data, None).await.map_err(|e| {
                K2Error::other(format!("rns send_resource failed: {e:?}"))
            })?;
            Ok(())
        })
    }

    fn supports_resource_transfer(&self) -> bool {
        // rns `Resource` is the LXMF backend's native large-payload
        // path. `crate::routers::send_over_link` routes > MDU frames
        // here instead of through `crate::chunking`.
        true
    }

    fn packet_mdu(&self) -> usize {
        // `Link::data_packet` wraps the plaintext in fernet, which adds
        // `FERNET_OVERHEAD_SIZE` (IV + HMAC = 48 bytes) plus up to
        // `FERNET_MAX_PADDING_SIZE` (AES block = 16 bytes). The
        // resulting ciphertext has to fit in `PACKET_MDU` (464). So the
        // real plaintext ceiling for data_packet is `LXMF_MAX_PAYLOAD`
        // (400). Anything larger must go via `send_resource`.
        rns_transport::packet::LXMF_MAX_PAYLOAD
    }

    fn recv_announces(
        &self,
    ) -> BoxFut<'_, K2Result<broadcast::Receiver<AnnounceInfo>>> {
        Box::pin(async move { Ok(self.announce_bridge_tx.subscribe()) })
    }

    fn recv_resource_data(
        &self,
    ) -> BoxFut<'_, K2Result<mpsc::Receiver<(LinkId, Bytes)>>> {
        Box::pin(async move {
            let mut slot = self.data_rx.lock().await;
            slot.take().ok_or_else(|| {
                K2Error::other(
                    "recv_resource_data can only be called once per RealEndpoint",
                )
            })
        })
    }

    fn recv_links(&self) -> BoxFut<'_, K2Result<mpsc::Receiver<DynLink>>> {
        Box::pin(async move {
            let mut slot = self.links_rx.lock().await;
            slot.take().ok_or_else(|| {
                K2Error::other(
                    "recv_links can only be called once per RealEndpoint",
                )
            })
        })
    }

    fn recv_link_closures(
        &self,
    ) -> BoxFut<'_, K2Result<mpsc::Receiver<LinkId>>> {
        Box::pin(async move {
            let mut slot = self.close_rx.lock().await;
            slot.take().ok_or_else(|| {
                K2Error::other(
                    "recv_link_closures can only be called once per RealEndpoint",
                )
            })
        })
    }
}

/// Real `Destination` implementation.
struct RealDestination {
    inner: Arc<TokioMutex<rns_transport::destination::SingleInputDestination>>,
    name: DestinationName,
    address_hash: AddressHash,
    /// Handle back to the owning Transport so `announce()` can call
    /// `send_packet` on the announce it produces.
    transport: SharedTransport,
}

impl std::fmt::Debug for RealDestination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealDestination")
            .field("address_hash", &self.address_hash)
            .finish()
    }
}

impl RealDestination {
    async fn new(
        inner: Arc<
            TokioMutex<rns_transport::destination::SingleInputDestination>,
        >,
        name: DestinationName,
        transport: SharedTransport,
    ) -> Self {
        let address_hash = {
            let d = inner.lock().await;
            d.desc.address_hash
        };
        Self {
            inner,
            name,
            address_hash,
            transport,
        }
    }
}

impl Destination for RealDestination {
    fn address_hash(&self) -> AddressHash {
        self.address_hash
    }

    fn name(&self) -> DestinationName {
        self.name
    }

    fn announce<'a>(
        &'a self,
        app_data: Option<&'a [u8]>,
    ) -> BoxFut<'a, K2Result<Vec<u8>>> {
        Box::pin(async move {
            // Generate the announce packet and a serialized copy for
            // any caller that wants to inspect the bytes.
            let (packet, bytes) = {
                let mut guard = self.inner.lock().await;
                let p = guard.announce(OsRng, app_data).map_err(|e| {
                    K2Error::other(format!("rns announce failed: {e:?}"))
                })?;
                let b = p.data.as_slice().to_vec();
                (p, b)
            };
            // Actually emit it on the network.
            let tp = self.transport.lock().await;
            tp.send_packet(packet).await;
            Ok(bytes)
        })
    }
}

/// Real `Link` implementation. Caches immutable fields so trait
/// methods can answer without acquiring the link's mutex.
///
/// `peer_hash` is the peer's main identity, proven by the stack: for
/// an outbound link it is the identity the link proof is signed with;
/// for an inbound link it comes from `LinkEvent::PeerIdentified`.
pub(crate) struct RealLink {
    inner: Arc<TokioMutex<rns_transport::destination::link::Link>>,
    id: LinkId,
    peer_hash: AddressHash,
    local_dest_hash: AddressHash,
    /// Handle back to the owning Transport so `send_small` can call
    /// `send_packet` after `data_packet` produces the rns Packet.
    transport: SharedTransport,
    /// Shared status mirror updated by the in/out link event bridges.
    status_cache: LinkStatusCache,
}

impl std::fmt::Debug for RealLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealLink")
            .field("id", &self.id)
            .field("peer_hash", &self.peer_hash)
            .finish()
    }
}

impl RealLink {
    /// Wrap an existing `Arc<Mutex<Link>>` by reading its immutable
    /// fields once under the lock and seeding the status cache.
    async fn from_inner(
        inner: Arc<TokioMutex<rns_transport::destination::link::Link>>,
        peer_hash: AddressHash,
        status_cache: LinkStatusCache,
        transport: SharedTransport,
    ) -> Self {
        let (id, local_dest_hash, status) = {
            let link = inner.lock().await;
            let id = *link.id();
            let local_dest_hash = link.destination().address_hash;
            let status = map_status(link.status());
            (id, local_dest_hash, status)
        };
        status_cache
            .write()
            .expect("poison")
            .entry(id)
            .or_insert(status);
        Self {
            inner,
            id,
            peer_hash,
            local_dest_hash,
            transport,
            status_cache,
        }
    }
}

fn map_status(s: rns_transport::destination::link::LinkStatus) -> LinkStatus {
    use rns_transport::destination::link::LinkStatus as R;
    match s {
        R::Pending => LinkStatus::Pending,
        R::Handshake => LinkStatus::Handshake,
        R::Active => LinkStatus::Active,
        R::Stale => LinkStatus::Stale,
        R::Closed => LinkStatus::Closed,
    }
}

impl Link for RealLink {
    fn id(&self) -> LinkId {
        self.id
    }

    fn peer_identity_hash(&self) -> AddressHash {
        self.peer_hash
    }

    fn local_destination_hash(&self) -> AddressHash {
        self.local_dest_hash
    }

    fn status(&self) -> LinkStatus {
        // Read from the shared status mirror updated by the in/out
        // link event bridges. No lock contention with rns internals.
        self.status_cache
            .read()
            .expect("poison")
            .get(&self.id)
            .copied()
            .unwrap_or(LinkStatus::Pending)
    }

    fn send_small<'a>(&'a self, data: &'a [u8]) -> BoxFut<'a, K2Result<()>> {
        Box::pin(async move {
            // Build the rns Packet under the link's lock, then drop
            // the lock before calling Transport::send_packet (which
            // takes its own internal locks).
            let packet = {
                let link = self.inner.lock().await;
                link.data_packet(data).map_err(|e| {
                    K2Error::other(format!(
                        "rns Link::data_packet failed: {e:?}"
                    ))
                })?
            };
            let tp = self.transport.lock().await;
            tp.send_packet(packet).await;
            Ok(())
        })
    }

    fn teardown(&self) -> Option<Vec<u8>> {
        None
    }

    fn close(&self) -> BoxFut<'_, K2Result<()>> {
        // Sends the link-close packet (if the link can still send one)
        // and drops the link from the transport. rns posts
        // `LinkEvent::Closed`, which the bridges forward as usual.
        Box::pin(async move {
            let t = self.transport.lock().await;
            t.teardown_link(&self.inner).await.map_err(|e| {
                K2Error::other(format!("rns teardown_link failed: {e:?}"))
            })?;
            Ok(())
        })
    }
}
