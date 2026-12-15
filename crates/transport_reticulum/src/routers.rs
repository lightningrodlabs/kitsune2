//! Global router tasks that glue the per-link Reticulum event streams
//! to the kitsune2 `TxImpHnd` handler callbacks.
//!
//! Two tasks run for the lifetime of the transport:
//!
//! - [`spawn_links_router`] consumes the endpoint's inbound-link stream.
//!   For each new inbound link, it looks up which local per-space
//!   destination the peer linked to (via
//!   `Link::local_destination_hash`), maps that to a `SpaceId`, inserts
//!   the link into the right `PeerState` entry (creating one if
//!   necessary), and kicks off the outbound preflight frame via
//!   [`start_preflight`] if ours has not gone out yet. Last-link-close triggers
//!   `TxImpHnd::peer_disconnect`.
//! - [`spawn_data_router`] consumes the endpoint's resource-data stream.
//!   Each incoming `(LinkId, Bytes)` is decoded as a `ReticulumFrame`
//!   and dispatched: `Preflight` frames are validated via
//!   `TxImpHnd::recv_data` and flip the per-peer preflight state to
//!   `Ready`, and one that asks for a reply makes us send ours again;
//!   `Data` frames are handed to `TxImpHnd::recv_data` — but
//!   only once preflight is ready. Agent info request and response
//!   frames ([`crate::agent_fetch`]) are handled here too, without the
//!   preflight gate.
//!
//! All of this is driven through the `Endpoint` trait, so unit tests
//! can exercise the full flow against the in-memory fake.

use crate::agent_fetch::{
    LocalAgentInfos, MAX_AGENT_INFO_RESPONSE_FRAME_BYTES,
    PendingAgentInfoRequests, serve_agent_info_request,
};
use crate::chunking::{
    IngestResult, RecvChunkStates, SendChunkStates,
    drop_link as drop_chunk_link, fragment_data, get_or_init_send_state,
    ingest_fragment, sweep_expired,
};
use crate::destination::{DynEndpoint, DynLink, LinkId, LinkStatus};
use crate::frame::{ReticulumFrame, decode_frame, encode_frame};
use crate::node::ReticulumNode;
use crate::peer_state::{LinkRemoval, PeerState, PendingBudget};
use crate::types::AddressHash;
use crate::url::{identity_hash_to_url, url_to_identity_hash};
use bytes::Bytes;
use kitsune2_api::{K2Error, K2Result, SpaceId, Timestamp, TxImpHnd, Url};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::task::{AbortHandle, JoinSet};
use tracing::{debug, info, trace, warn};

/// Periodic sweeper tick for dropping stale reassembly sequences.
/// 5 s is coarse but correct — the plan's reassembly timeout is 30 s,
/// so missing by one tick is immaterial.
const CHUNK_SWEEPER_INTERVAL: Duration = Duration::from_secs(5);

/// One registered link: the peer and space it belongs to, plus the
/// link itself so the data router can check its identity proof and
/// close it.
#[derive(Clone, Debug)]
pub(crate) struct RegisteredLink {
    /// URL of the peer the link belongs to.
    pub peer_url: Url,
    /// Space the link belongs to.
    pub space_id: SpaceId,
    /// The link.
    pub link: DynLink,
}

/// Maps a `LinkId` → [`RegisteredLink`] so the data router can find
/// the right `PeerState` without iterating every peer.
pub(crate) type LinkRegistry = Arc<RwLock<HashMap<LinkId, RegisteredLink>>>;

/// Shared state accessed by both router tasks plus `TxImp::send`.
#[derive(Clone, Debug)]
pub(crate) struct RouterState {
    /// Map of `our-destination-hash` → `space_id`, populated on
    /// `register_space`.
    pub dest_hash_to_space: Arc<RwLock<HashMap<AddressHash, SpaceId>>>,
    /// Peer-state map keyed by peer URL.
    pub peer_states: Arc<RwLock<HashMap<Url, Arc<PeerState>>>>,
    /// Link ID → (peer, space) index.
    pub link_registry: LinkRegistry,
    /// Max frame bytes for encoded sends.
    pub max_frame_bytes: usize,
    /// How long to wait for an rns Link to reach `Active` before giving
    /// up (applies to both outbound and inbound handshakes). Carried in
    /// the router state so inbound handlers — which have no access to
    /// the top-level `ReticulumTransportConfig` — can apply it too.
    pub connect_timeout_s: u32,
    /// Reassembly timeout for multi-fragment Data frames. Stored as a
    /// `Duration` so the sweeper task can consume it without
    /// converting on every tick.
    pub chunk_reassembly_timeout: Duration,
    /// Send-side chunker state (one monotonic sequence_id counter per
    /// live link).
    pub send_chunk_states: SendChunkStates,
    /// Receive-side chunker state (at most one in-flight reassembly
    /// per link).
    pub recv_chunk_states: RecvChunkStates,
    /// Our own agent infos, served to peers that fetch them. The
    /// transport shares the node's map here; empty by default.
    pub local_agent_infos: LocalAgentInfos,
    /// Our agent info fetches waiting for a response.
    pub agent_info_requests: PendingAgentInfoRequests,
    /// Bytes of Data frames buffered before preflight, across peers.
    pub pending_budget: PendingBudget,
}

impl RouterState {
    pub(crate) fn new(
        max_frame_bytes: usize,
        connect_timeout_s: u32,
        chunk_reassembly_timeout_s: u32,
    ) -> Self {
        Self {
            dest_hash_to_space: Arc::new(RwLock::new(HashMap::new())),
            peer_states: Arc::new(RwLock::new(HashMap::new())),
            link_registry: Arc::new(RwLock::new(HashMap::new())),
            max_frame_bytes,
            connect_timeout_s,
            chunk_reassembly_timeout: Duration::from_secs(
                chunk_reassembly_timeout_s as u64,
            ),
            send_chunk_states: Arc::new(RwLock::new(HashMap::new())),
            recv_chunk_states: Arc::new(RwLock::new(HashMap::new())),
            local_agent_infos: Arc::new(RwLock::new(HashMap::new())),
            agent_info_requests: PendingAgentInfoRequests::default(),
            pending_budget: PendingBudget::default(),
        }
    }

    pub(crate) fn register_dest(
        &self,
        dest_hash: AddressHash,
        space_id: SpaceId,
    ) {
        self.dest_hash_to_space
            .write()
            .expect("poison")
            .insert(dest_hash, space_id);
    }
}

/// Forget `space_id`: its destination, and its links. Each link is
/// removed as [`remove_link`] does, so a peer whose last link it was is
/// disconnected. Returns the removed links, which the caller must
/// close; the close the backend reports later finds nothing to remove.
pub(crate) fn unregister_space(
    state: &RouterState,
    handler: &Arc<TxImpHnd>,
    space_id: &SpaceId,
) -> Vec<DynLink> {
    state
        .dest_hash_to_space
        .write()
        .expect("poison")
        .retain(|_, v| v != space_id);
    let links: Vec<DynLink> = state
        .link_registry
        .read()
        .expect("poison")
        .values()
        .filter(|entry| &entry.space_id == space_id)
        .map(|entry| entry.link.clone())
        .collect();
    for link in &links {
        remove_link_now(
            &link.id(),
            Some("space unregistered".to_string()),
            state,
            handler,
        );
    }
    links
}

/// Spawn the inbound-link router. Returns an abort handle the caller
/// must retain for the life of the transport.
///
/// Each link is registered at once, so the data router finds it within
/// its parking grace ([`UNREGISTERED_LINK_GRACE`]). The network work a
/// link needs (our preflight, or closing a link we cannot route) runs
/// in tasks the router owns: aborting the router aborts them.
pub(crate) fn spawn_links_router(
    mut rx: tokio::sync::mpsc::Receiver<DynLink>,
    state: RouterState,
    handler: Arc<TxImpHnd>,
    endpoint: DynEndpoint,
    local_main_identity: AddressHash,
) -> AbortHandle {
    tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        loop {
            while tasks.try_join_next().is_some() {}
            let Some(link) = rx.recv().await else {
                break;
            };
            route_new_link(
                link,
                &state,
                &handler,
                &endpoint,
                local_main_identity,
                &mut tasks,
            );
        }
        debug!("links router: channel closed");
    })
    .abort_handle()
}

fn route_new_link(
    link: DynLink,
    state: &RouterState,
    handler: &Arc<TxImpHnd>,
    endpoint: &DynEndpoint,
    local_main_identity: AddressHash,
    tasks: &mut JoinSet<()>,
) {
    // Map the local destination hash back to a SpaceId.
    let local_dest = link.local_destination_hash();
    let space_id = {
        let map = state.dest_hash_to_space.read().expect("poison");
        map.get(&local_dest).cloned()
    };
    let Some(space_id) = space_id else {
        // Nothing would route this link's frames, so close it rather
        // than leave it open for the peer to send on.
        debug!(
            ?local_dest,
            link_id = ?link.id(),
            "inbound link for unknown local destination -- closing"
        );
        tasks.spawn(async move {
            if let Err(e) = link.close().await {
                debug!(?e, link_id = ?link.id(), "closing link failed");
            }
        });
        return;
    };

    let peer_hash = link.peer_identity_hash();
    let peer_url = match identity_hash_to_url(&peer_hash) {
        Ok(u) => u,
        Err(e) => {
            warn!(?e, "Failed to derive peer URL from identity hash");
            return;
        }
    };

    let peer_state = attach_link(state, &peer_url, &space_id, &link, "inbound");

    // Run the preflight if ours has not gone out yet: on the peer's
    // first link, or because an earlier attempt failed (for example
    // before a local agent joined). The send claim makes this safe to
    // run beside any other sender.
    let state = state.clone();
    let handler = handler.clone();
    let endpoint = endpoint.clone();
    tasks.spawn(async move {
        if let Err(e) = ensure_preflight_sent(
            &peer_url,
            local_main_identity,
            &link,
            &peer_state,
            &handler,
            &endpoint,
            &state,
        )
        .await
        {
            debug!(?e, %peer_url, "inbound preflight failed");
        }
    });
}

/// Get the link to `remote_url` for `space_id`, opening it if there is
/// none yet. A new link is registered. The returned link is `Active`:
/// every link, new or reused, is waited on until it is (see
/// [`wait_active_or_close`]), because both backends' sends are
/// fire-and-forget and a frame sent on a `Pending` link is lost. While
/// our preflight to the peer has not gone out, it is sent (see
/// [`ensure_preflight_sent`]). Does not wait for the exchange to
/// finish.
///
/// Shared by `TxImp::send` / `TxImp::dial` (which then wait for
/// preflight) and the agent info fetch (which does not need it).
pub(crate) async fn ensure_link(
    node: &ReticulumNode,
    handler: &Arc<TxImpHnd>,
    state: &RouterState,
    remote_url: &Url,
    space_id: &SpaceId,
) -> K2Result<(DynLink, Arc<PeerState>)> {
    // Reuse a link we already have, including one the peer opened to
    // us. Its identity is proven by the link, so it does not need the
    // peer's announce. The announce can arrive after the link: a relay
    // forwards link traffic at once but rebroadcasts announces with a
    // delay, so the responder of a fresh link may not know the peer yet.
    let existing = state
        .peer_states
        .read()
        .expect("poison")
        .get(remote_url)
        .cloned();
    if let Some(peer_state) = existing
        && let Some(link) = peer_state.get_link(space_id)
    {
        wait_active_or_close(remote_url, &link, state, handler).await?;
        ensure_preflight_sent(
            remote_url,
            node.local_identity_hash(),
            &link,
            &peer_state,
            handler,
            node.endpoint(),
            state,
        )
        .await?;
        return Ok((link, peer_state));
    }

    // Opening a link needs the remote identity from our announce cache.
    let identity_hash = url_to_identity_hash(remote_url)?;
    let peer_identity = match node.get_peer_identity(&identity_hash) {
        Some(id) => id,
        None => {
            // Peer not yet discovered via announce. Mark unresponsive
            // so kitsune2 doesn't keep retrying on the same URL.
            let _ = handler
                .set_unresponsive(remote_url.clone(), Timestamp::now())
                .await;
            return Err(K2Error::other(format!(
                "No known identity for peer {remote_url}"
            )));
        }
    };

    // Open a new link to this peer's per-space destination. A
    // concurrent caller or inbound link may fill the slot meanwhile;
    // the newer link then replaces it.
    let space_hash = crate::hex_encode_space(space_id);
    let link = node
        .endpoint()
        .link_to(peer_identity, "kitsune2".to_string(), space_hash)
        .await?;
    let peer_state =
        attach_link(state, remote_url, space_id, &link, "outbound");

    wait_active_or_close(remote_url, &link, state, handler).await?;
    ensure_preflight_sent(
        remote_url,
        node.local_identity_hash(),
        &link,
        &peer_state,
        handler,
        node.endpoint(),
        state,
    )
    .await?;
    Ok((link, peer_state))
}

/// Put `link` in the slot of `space_id` in the peer's `PeerState`,
/// creating the `PeerState` if the map has none, and index the link in
/// the registry. Returns the `PeerState`.
///
/// The map lookup and the insert happen under the `peer_states` write
/// lock, under which [`remove_link`] also drops a `PeerState` that has
/// no links left. So the link never lands in a `PeerState` that was
/// just dropped from the map, where the routers could not find it.
fn attach_link(
    state: &RouterState,
    peer_url: &Url,
    space_id: &SpaceId,
    link: &DynLink,
    direction: &'static str,
) -> Arc<PeerState> {
    let (peer_state, created_new, insert, link_count) = {
        let mut states = state.peer_states.write().expect("poison");
        let exists = states.contains_key(peer_url);
        let peer_state = states
            .entry(peer_url.clone())
            .or_insert_with(|| {
                PeerState::with_pending_budget(state.pending_budget.clone())
            })
            .clone();
        let insert = peer_state.insert_link(space_id.clone(), link.clone());
        let link_count = peer_state.link_count();
        (peer_state, !exists, insert, link_count)
    };
    if created_new {
        info!(%peer_url, direction, "[pf] PeerState created");
    }
    if let Some(replaced) = insert.replaced {
        debug!(
            %peer_url,
            ?space_id,
            ?replaced,
            link_id = ?link.id(),
            direction,
            "link replaces the peer's link for this space"
        );
    }

    // Index the link so the data router can find (peer, space) fast.
    state.link_registry.write().expect("poison").insert(
        link.id(),
        RegisteredLink {
            peer_url: peer_url.clone(),
            space_id: space_id.clone(),
            link: link.clone(),
        },
    );
    info!(
        %peer_url,
        ?space_id,
        link_id = ?link.id(),
        first_link = insert.first_link,
        link_count,
        direction,
        "[pf] link registered"
    );
    peer_state
}

/// Wait up to `connect_timeout_s` for `link` to become `Active`.
///
/// rns returns a link object at once, but the link stays `Pending` /
/// `Handshake` until the proof round-trip completes. Sending before
/// then races the remote: the local send may report success while the
/// remote drops the packets because its end is not `Active` yet. If the
/// link does not become `Active`, it is closed and removed, so the next
/// attempt opens a fresh one.
async fn wait_active_or_close(
    peer_url: &Url,
    link: &DynLink,
    state: &RouterState,
    handler: &Arc<TxImpHnd>,
) -> K2Result<()> {
    let timeout = Duration::from_secs(state.connect_timeout_s as u64);
    if let Err(e) = wait_for_link_active(link, timeout).await {
        debug!(?e, %peer_url, link_id = ?link.id(), "link did not become active -- closing");
        close_and_remove_link(
            link,
            format!("link did not become active: {e}"),
            state,
            handler,
        )
        .await;
        return Err(e);
    }
    Ok(())
}

/// Send our preflight to the peer over `link`, unless it went out
/// already. The link is first waited on until `Active` (see
/// [`wait_active_or_close`]).
///
/// Called for every link use while `local_sent` is false, so a
/// preflight that failed (no local agent yet, a lost packet) is retried
/// on the next send instead of leaving the peer stuck. Only one caller
/// per peer sends at a time; see [`start_preflight`].
pub(crate) async fn ensure_preflight_sent(
    peer_url: &Url,
    local_main_identity: AddressHash,
    link: &DynLink,
    peer_state: &Arc<PeerState>,
    handler: &Arc<TxImpHnd>,
    endpoint: &DynEndpoint,
    state: &RouterState,
) -> K2Result<()> {
    if peer_state
        .preflight_state
        .lock()
        .expect("poison")
        .local_sent
    {
        return Ok(());
    }
    wait_active_or_close(peer_url, link, state, handler).await?;
    start_preflight(
        peer_url,
        local_main_identity,
        link,
        peer_state,
        handler,
        endpoint,
        state,
    )
    .await
}

/// Kick off the outbound preflight exchange for a peer on the given link.
///
/// Fetches preflight bytes from `handler.peer_connect(url)`, encodes a
/// `ReticulumFrame::Preflight` (carrying our main identity, which the
/// receiver checks against the identity the link proves), sends it
/// over the link, and flips `local_sent`. If flipping `local_sent` now
/// makes the peer ready (remote preflight already arrived), drains any
/// buffered Data frames up to the handler.
pub(crate) async fn start_preflight(
    peer_url: &Url,
    local_main_identity: AddressHash,
    link: &DynLink,
    peer_state: &Arc<PeerState>,
    handler: &Arc<TxImpHnd>,
    endpoint: &DynEndpoint,
    state: &RouterState,
) -> kitsune2_api::K2Result<()> {
    // Claim the send under the same lock that guards `local_sent`, so
    // at most one preflight per peer is in flight. A caller that finds
    // the preflight sent, or another caller sending it, returns and
    // leaves readiness to `wait_for_preflight_ready`. Note: we do NOT
    // check `remote_received` here: the remote's preflight may already
    // have arrived, but we still need to send ours so the remote can
    // mark its own state Ready. `local_sent` only flips after the send
    // succeeds, so a failed send leaves the state retryable.
    let Some((claim, need_reply)) = PreflightSendClaim::take(peer_state) else {
        trace!(?peer_url, "preflight already sent or in flight");
        return Ok(());
    };

    let preflight_bytes = handler.peer_connect(peer_url.clone()).await?;
    let frame = ReticulumFrame::Preflight {
        sender_main_identity: local_main_identity,
        need_reply,
        payload: preflight_bytes,
    };
    let encoded = encode_frame(&frame, state.max_frame_bytes)?;
    send_over_link(link, &encoded, endpoint, state).await?;

    // Send succeeded: commit the state flip and see if we just
    // completed preflight (remote's frame may have arrived already).
    let (newly_ready, pf_after_local_sent) = claim.complete();
    info!(
        %peer_url,
        local_sent = pf_after_local_sent.local_sent,
        remote_received = pf_after_local_sent.remote_received,
        ready = pf_after_local_sent.is_ready(),
        "[pf] local_sent flipped true (post-send)"
    );
    info!(%peer_url, "[pf] preflight bytes sent on wire");

    if newly_ready {
        drain_pending_data(peer_url, peer_state, handler).await;
    }
    Ok(())
}

/// The right to send our preflight to a peer, taken by
/// [`start_preflight`]. Holds the peer's `local_sending` flag. If it
/// is dropped before [`Self::complete`] (the send failed, timed out or
/// its future was cancelled), the flag is cleared so a later caller
/// sends again.
struct PreflightSendClaim<'a> {
    peer_state: &'a PeerState,
    completed: bool,
}

impl<'a> PreflightSendClaim<'a> {
    /// Take the claim, unless our preflight is sent already or another
    /// caller holds the claim. Also returns whether the preflight must
    /// ask for the peer's: it does while we have not received it.
    fn take(peer_state: &'a PeerState) -> Option<(Self, bool)> {
        let mut pf = peer_state.preflight_state.lock().expect("poison");
        if pf.local_sent || pf.local_sending {
            return None;
        }
        pf.local_sending = true;
        Some((
            Self {
                peer_state,
                completed: false,
            },
            !pf.remote_received,
        ))
    }

    /// Mark the preflight sent and release the claim. Returns whether
    /// this made the peer ready, and the state after the flip.
    fn complete(mut self) -> (bool, crate::peer_state::PreflightState) {
        self.completed = true;
        let mut pf = self.peer_state.preflight_state.lock().expect("poison");
        let was_ready = pf.is_ready();
        pf.local_sending = false;
        pf.local_sent = true;
        (!was_ready && pf.is_ready(), *pf)
    }
}

impl Drop for PreflightSendClaim<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.peer_state
                .preflight_state
                .lock()
                .expect("poison")
                .local_sending = false;
        }
    }
}

/// Drain any Data frames buffered while preflight was incomplete and
/// dispatch them to the handler in FIFO order. Called from whichever
/// task flipped the final bit of `PreflightState`.
///
/// Dispatched under `peer_url`, the peer's main URL: every link is
/// keyed by the main identity the Reticulum stack proves for it.
async fn drain_pending_data(
    peer_url: &Url,
    peer_state: &Arc<PeerState>,
    handler: &Arc<TxImpHnd>,
) {
    let queued = peer_state.drain_pending();
    if queued.is_empty() {
        return;
    }
    debug!(
        ?peer_url,
        count = queued.len(),
        "draining buffered data frames now that preflight is ready"
    );
    for bytes in queued {
        if let Err(e) = handler.recv_data(peer_url.clone(), bytes).await {
            debug!(
                ?e,
                ?peer_url,
                "recv_data failed while draining buffered frame"
            );
        }
    }
}

/// Send one encoded frame over a link.
///
/// Size-based dispatch, then backend-capability-based dispatch:
///
/// - **≤ MDU**: ship verbatim via `Link::send_small`. Works for any
///   frame type (preflight, data, chunked).
/// - **> MDU, backend supports Resource transfer** (LXMF):
///   [`Endpoint::send_resource`] hands the whole encoded frame to
///   rns's `Resource` primitive, which takes care of
///   advertise/request/fragments/proof/retransmit. The reassembled
///   payload arrives at the peer as one `ResourceEventKind::Complete`
///   event and is bridged to the same data mpsc as single-packet
///   frames, so `route_data` decodes it the same way.
/// - **> MDU, backend without Resource transfer** (Beechat): the
///   in-tree chunker ([`crate::chunking`]) fragments `TAG_DATA`
///   payloads into N `TAG_CHUNKED` packets over `Link::send_small`.
///   Strictly fire-and-forget — no proof, no retransmit, single
///   in-flight sequence per link. A dropped fragment silently kills
///   the whole payload at the reassembly timeout. Non-Data frames
///   on such backends must fit in MDU by construction.
pub(crate) async fn send_over_link(
    link: &DynLink,
    encoded: &[u8],
    endpoint: &DynEndpoint,
    state: &RouterState,
) -> kitsune2_api::K2Result<()> {
    if encoded.is_empty() {
        return Err(kitsune2_api::K2Error::other(
            "send_over_link: refusing to send empty frame",
        ));
    }

    let plaintext_mdu = endpoint.packet_mdu();
    if encoded.len() <= plaintext_mdu {
        return link.send_small(encoded).await;
    }

    if endpoint.supports_resource_transfer() {
        return endpoint.send_resource(&link.id(), encoded).await;
    }

    // Chunker path. Only `TAG_DATA` is supported — preflight frames on
    // backends without Resource transfer must fit in MDU. At Beechat's
    // plaintext MDU (1984) a real preflight (~445 B) does fit; if this
    // ever changes, the chunker needs to learn to preserve the outer
    // tag across fragments and re-decode on reassembly.
    let tag = encoded[0];
    if tag != crate::frame::TAG_DATA {
        return Err(kitsune2_api::K2Error::other(format!(
            "send_over_link: non-Data frame (tag=0x{:02x}) {} bytes exceeds plaintext MDU {} on backend without Resource transfer",
            tag,
            encoded.len(),
            plaintext_mdu,
        )));
    }
    let chunk_state =
        get_or_init_send_state(&state.send_chunk_states, link.id());
    let payload = &encoded[1..];
    let fragments = fragment_data(
        payload,
        plaintext_mdu,
        state.max_frame_bytes,
        &chunk_state,
    )?;
    let multi = fragments.len() > 1;
    if multi {
        debug!(
            fragment_count = fragments.len(),
            payload_len = payload.len(),
            plaintext_mdu,
            "chunking: sending multi-fragment sequence"
        );
    }
    for fragment in &fragments {
        link.send_small(fragment).await?;
        // Pace between fragments on the chunked path. Beechat
        // upstream dispatches inbound `LinkEvent::Data` events via a
        // `broadcast::channel(16)`; faster-than-drain bursts overflow
        // the channel and the excess events are silently dropped via
        // `RecvError::Lagged`. 100 ms matches the observed per-packet
        // processing budget on localhost TCP.
        if multi {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }
    Ok(())
}

/// How long the data router keeps frames for a link that is not
/// registered yet. The backends hand a link to the links router before
/// they release its data, but the two routers are separate tasks, so a
/// frame can reach the data router first.
pub(crate) const UNREGISTERED_LINK_GRACE: Duration = Duration::from_millis(400);

/// How often the data router checks parked frames while it has any.
const PARKED_FRAMES_POLL: Duration = Duration::from_millis(20);

/// Most frames parked for one unregistered link.
pub(crate) const MAX_PARKED_FRAMES_PER_LINK: usize = 16;

/// Most unregistered links with parked frames.
pub(crate) const MAX_PARKED_LINKS: usize = 64;

/// Most bytes parked for one unregistered link. A frame of the default
/// `max_frame_bytes` (1 MiB) fits.
pub(crate) const MAX_PARKED_BYTES_PER_LINK: usize = 1024 * 1024;

/// Most bytes parked across all unregistered links.
pub(crate) const MAX_PARKED_BYTES_TOTAL: usize = 8 * 1024 * 1024;

/// Frames for links the links router has not registered yet, held
/// without blocking frames for other links.
#[derive(Default)]
pub(crate) struct ParkedFrames {
    /// Per link: its parked frames.
    links: HashMap<LinkId, ParkedLink>,
    /// Bytes parked across all links.
    bytes: usize,
}

/// The frames parked for one link.
struct ParkedLink {
    /// When the first frame was parked.
    since: Instant,
    /// The frames, in arrival order.
    frames: Vec<Bytes>,
    /// Bytes in `frames`.
    bytes: usize,
    /// A frame was dropped for this link; drop all later ones too, so
    /// the parked frames stay a prefix of what arrived.
    full: bool,
}

impl ParkedFrames {
    pub(crate) fn is_empty(&self) -> bool {
        self.links.is_empty()
    }

    /// Park `data` for `link_id`. Drops it if a cap is hit.
    pub(crate) fn park(&mut self, link_id: LinkId, data: Bytes) {
        if !self.links.contains_key(&link_id)
            && self.links.len() >= MAX_PARKED_LINKS
        {
            debug!(
                ?link_id,
                "data router: too many unregistered links -- dropping frame"
            );
            return;
        }
        let total = self.bytes;
        let parked = self.links.entry(link_id).or_insert_with(|| ParkedLink {
            since: Instant::now(),
            frames: Vec::new(),
            bytes: 0,
            full: false,
        });
        if parked.full
            || parked.frames.len() >= MAX_PARKED_FRAMES_PER_LINK
            || parked.bytes + data.len() > MAX_PARKED_BYTES_PER_LINK
            || total + data.len() > MAX_PARKED_BYTES_TOTAL
        {
            parked.full = true;
            debug!(
                ?link_id,
                len = data.len(),
                "data router: parking cap hit for an unregistered link -- dropping"
            );
            return;
        }
        parked.bytes += data.len();
        self.bytes += data.len();
        parked.frames.push(data);
    }

    /// Route a new frame for `link_id`, after [`Self::take_ready`] ran:
    /// returns the frames to dispatch now, in order. A frame for an
    /// unregistered link is parked.
    ///
    /// The links router may have registered the link since
    /// `take_ready` ran. If frames for it are still parked, the new
    /// frame is parked behind them and the parked frames are taken
    /// again, so the link's frames keep their order.
    pub(crate) fn admit(
        &mut self,
        link_id: LinkId,
        data: Bytes,
        registry: &LinkRegistry,
    ) -> Vec<(LinkId, Bytes)> {
        if self.links.contains_key(&link_id) {
            self.park(link_id, data);
            return self.take_ready(registry);
        }
        let registered =
            registry.read().expect("poison").contains_key(&link_id);
        if registered {
            return vec![(link_id, data)];
        }
        trace!(
            ?link_id,
            "data router: link not yet registered -- parking frame"
        );
        self.park(link_id, data);
        Vec::new()
    }

    /// Take the frames of every parked link that is now registered,
    /// and drop those of links parked longer than
    /// [`UNREGISTERED_LINK_GRACE`].
    pub(crate) fn take_ready(
        &mut self,
        registry: &LinkRegistry,
    ) -> Vec<(LinkId, Bytes)> {
        let mut ready = Vec::new();
        let mut released = 0;
        let reg = registry.read().expect("poison");
        self.links.retain(|link_id, parked| {
            if reg.contains_key(link_id) {
                released += parked.bytes;
                ready.extend(parked.frames.drain(..).map(|f| (*link_id, f)));
                return false;
            }
            if parked.since.elapsed() >= UNREGISTERED_LINK_GRACE {
                debug!(
                    ?link_id,
                    dropped = parked.frames.len(),
                    "data router: link still unregistered -- dropping its frames"
                );
                released += parked.bytes;
                return false;
            }
            true
        });
        self.bytes -= released;
        ready
    }
}

/// Spawn the resource-data router. Consumes `(LinkId, Bytes)` events,
/// decodes `ReticulumFrame` and dispatches to `TxImpHnd`. Requires an
/// already-subscribed receiver.
///
/// A frame for a link that is not registered yet is parked (see
/// [`UNREGISTERED_LINK_GRACE`]) and routed once the links router
/// registers the link, before any later frame for it. Parked frames
/// never hold up frames for registered links.
///
/// `endpoint` sends the responses to agent info requests and the
/// preflights that answer a peer's "need reply" (see
/// [`ReticulumFrame::Preflight`]). Those replies run as tasks owned by
/// the router, so they end with it.
pub(crate) fn spawn_data_router(
    mut rx: tokio::sync::mpsc::Receiver<(LinkId, Bytes)>,
    state: RouterState,
    handler: Arc<TxImpHnd>,
    endpoint: DynEndpoint,
    local_main_identity: AddressHash,
) -> AbortHandle {
    tokio::spawn(async move {
        let mut parked = ParkedFrames::default();
        let mut replies = JoinSet::new();
        let ctx = DataRouterCtx {
            state: &state,
            handler: &handler,
            endpoint: &endpoint,
            local_main_identity,
        };
        loop {
            while replies.try_join_next().is_some() {}
            let next = if parked.is_empty() {
                rx.recv().await
            } else {
                tokio::select! {
                    next = rx.recv() => next,
                    _ = tokio::time::sleep(PARKED_FRAMES_POLL) => {
                        for (link_id, data) in
                            parked.take_ready(&state.link_registry)
                        {
                            dispatch(&link_id, data, &ctx, &mut replies).await;
                        }
                        continue;
                    }
                }
            };
            let Some((link_id, data)) = next else {
                break;
            };
            // Parked frames of a link registered meanwhile go first, so
            // a link's frames keep their order.
            if !parked.is_empty() {
                for (id, frame) in parked.take_ready(&state.link_registry) {
                    dispatch(&id, frame, &ctx, &mut replies).await;
                }
            }
            for (id, frame) in parked.admit(link_id, data, &state.link_registry)
            {
                dispatch(&id, frame, &ctx, &mut replies).await;
            }
        }
        debug!("data router: channel closed");
    })
    .abort_handle()
}

/// What the data router passes to each frame it routes.
struct DataRouterCtx<'a> {
    state: &'a RouterState,
    handler: &'a Arc<TxImpHnd>,
    endpoint: &'a DynEndpoint,
    local_main_identity: AddressHash,
}

/// Route one frame, logging a failure. Failures come from what the
/// peer sent or from a send back to it, so they are logged at debug.
/// Preflight replies are spawned into `replies`.
async fn dispatch(
    link_id: &LinkId,
    data: Bytes,
    ctx: &DataRouterCtx<'_>,
    replies: &mut JoinSet<()>,
) {
    if let Err(e) = route_data(link_id, data, ctx, replies).await {
        debug!(?e, ?link_id, "data router: dispatch failed");
    }
}

async fn route_data(
    link_id: &LinkId,
    data: Bytes,
    ctx: &DataRouterCtx<'_>,
    replies: &mut JoinSet<()>,
) -> kitsune2_api::K2Result<()> {
    let DataRouterCtx {
        state,
        handler,
        endpoint,
        ..
    } = *ctx;
    // The caller checked the registry, but the link may have been
    // removed since.
    let entry = state
        .link_registry
        .read()
        .expect("poison")
        .get(link_id)
        .cloned();
    let Some(entry) = entry else {
        debug!(
            ?link_id,
            "data router: link no longer registered -- dropping"
        );
        return Ok(());
    };
    let peer_url = entry.peer_url.clone();

    let peer_state = {
        let states = state.peer_states.read().expect("poison");
        match states.get(&peer_url) {
            Some(s) => s.clone(),
            None => {
                trace!(?peer_url, "data for unknown peer -- dropping");
                return Ok(());
            }
        }
    };

    // The outer ReticulumFrame tag is our own transport-level preflight
    // state machine hint. The inner bytes are always an encoded K2Proto;
    // `TxImpHnd::recv_data` decodes it and routes Preflight / Notify /
    // Module / Disconnect internally.
    // A valid agent info response is small. Drop a larger one before
    // decoding copies it.
    if data.first() == Some(&crate::frame::TAG_AGENT_INFO_RESPONSE)
        && data.len() > MAX_AGENT_INFO_RESPONSE_FRAME_BYTES
    {
        debug!(
            ?peer_url,
            ?link_id,
            len = data.len(),
            cap = MAX_AGENT_INFO_RESPONSE_FRAME_BYTES,
            "agent info response over the size cap -- dropping"
        );
        return Ok(());
    }
    let frame = decode_frame(&data)?;
    match frame {
        ReticulumFrame::Preflight {
            sender_main_identity,
            need_reply,
            payload,
        } => {
            // The link proves who the peer is, and the PeerState is
            // keyed by that identity. The frame's claim must agree.
            if sender_main_identity != entry.link.peer_identity_hash() {
                reject_spoofed_preflight(
                    link_id,
                    &entry,
                    sender_main_identity,
                    state,
                    handler,
                )
                .await;
                return Ok(());
            }
            let main_peer_url = peer_url;
            let ps = peer_state;
            if !ps.admit_preflight(Instant::now()) {
                debug!(
                    peer_url = %main_peer_url,
                    ?link_id,
                    max = crate::peer_state::MAX_PREFLIGHTS_PER_WINDOW,
                    window = ?crate::peer_state::PREFLIGHT_RATE_WINDOW,
                    "[pf] too many preflights from the peer -- dropping"
                );
                return Ok(());
            }

            if let Err(e) =
                handler.recv_data(main_peer_url.clone(), payload).await
            {
                // As transport_iroh does: a rejected preflight ends the
                // connection, so the peer does not stay half connected.
                debug!(
                    ?e,
                    peer_url = %main_peer_url,
                    ?link_id,
                    "[pf] preflight rejected -- closing link"
                );
                close_and_remove_link(
                    &entry.link,
                    format!("preflight rejected: {e}"),
                    state,
                    handler,
                )
                .await;
                return Ok(());
            }
            let (newly_ready, pf_after_recv) = {
                let mut pf = ps.preflight_state.lock().expect("poison");
                let was_ready = pf.is_ready();
                pf.remote_received = true;
                (!was_ready && pf.is_ready(), *pf)
            };
            info!(
                peer_url = %main_peer_url,
                local_sent = pf_after_recv.local_sent,
                remote_received = pf_after_recv.remote_received,
                ready = pf_after_recv.is_ready(),
                need_reply,
                "[pf] remote_received flipped true"
            );
            if newly_ready {
                drain_pending_data(&main_peer_url, &ps, handler).await;
            }
            if need_reply {
                reply_to_preflight(main_peer_url, entry.link, ps, ctx, replies);
            }
        }
        ReticulumFrame::Data(bytes) => {
            dispatch_data_frame(bytes, &peer_url, &peer_state, handler).await?;
        }
        ReticulumFrame::Chunked {
            sequence_id,
            fragment_index,
            fragment_count,
            payload,
        } => {
            let fragment = crate::chunking::Fragment {
                sequence_id,
                fragment_index,
                fragment_count,
                payload,
            };
            let result = ingest_fragment(
                &state.recv_chunk_states,
                link_id,
                fragment,
                state.max_frame_bytes,
                Instant::now(),
            );
            match result {
                IngestResult::Buffered | IngestResult::Rejected => {}
                IngestResult::Completed(bytes) => {
                    debug!(
                        ?peer_url,
                        sequence_id,
                        fragment_count,
                        reassembled_bytes = bytes.len(),
                        "chunking: sequence completed — dispatching as Data"
                    );
                    dispatch_data_frame(bytes, &peer_url, &peer_state, handler)
                        .await?;
                }
            }
        }
        // Agent infos are public: any registered (so identified) link
        // may fetch them, before or after preflight.
        ReticulumFrame::AgentInfoRequest { request_id, agent } => {
            serve_agent_info_request(
                &entry, request_id, agent, state, endpoint,
            )
            .await?;
        }
        ReticulumFrame::AgentInfoResponse { request_id, info } => {
            if !state
                .agent_info_requests
                .complete(link_id, request_id, info)
            {
                debug!(
                    ?peer_url,
                    ?link_id,
                    request_id,
                    "agent info response matches no request on this link -- dropping"
                );
            }
        }
    }
    Ok(())
}

/// The peer asked for our preflight: it has not received it (it was
/// lost, or the peer restarted). Clear `local_sent`, unless a send is in
/// flight already, and send ours again on `link` in a task in
/// `replies`. The reply asks for the peer's only if we lack it, which
/// we do not, since the peer's preflight just arrived.
fn reply_to_preflight(
    peer_url: Url,
    link: DynLink,
    peer_state: Arc<PeerState>,
    ctx: &DataRouterCtx<'_>,
    replies: &mut JoinSet<()>,
) {
    {
        let mut pf = peer_state.preflight_state.lock().expect("poison");
        if pf.local_sending {
            return;
        }
        pf.local_sent = false;
    }
    debug!(%peer_url, link_id = ?link.id(), "[pf] peer needs our preflight -- sending it again");
    let state = ctx.state.clone();
    let handler = ctx.handler.clone();
    let endpoint = ctx.endpoint.clone();
    let local_main_identity = ctx.local_main_identity;
    replies.spawn(async move {
        if let Err(e) = ensure_preflight_sent(
            &peer_url,
            local_main_identity,
            &link,
            &peer_state,
            &handler,
            &endpoint,
            &state,
        )
        .await
        {
            debug!(?e, %peer_url, "[pf] preflight reply failed");
        }
    });
}

/// Reject a `Preflight` frame whose claimed main identity differs from
/// the identity the link proves.
///
/// kitsune2 grants access by peer URL, so accepting the claim would
/// let the sender act as the claimed peer. The link is closed and
/// unregistered. The claimed URL's `PeerState` is not touched.
async fn reject_spoofed_preflight(
    link_id: &LinkId,
    entry: &RegisteredLink,
    claimed_identity: AddressHash,
    state: &RouterState,
    handler: &Arc<TxImpHnd>,
) {
    let claimed = identity_hash_to_url(&claimed_identity)
        .map(|u| u.to_string())
        .unwrap_or_else(|_| format!("{claimed_identity:?}"));
    info!(
        peer_url = %entry.peer_url,
        %claimed,
        ?link_id,
        "[pf] preflight claims a different identity than the link proves -- closing link"
    );
    close_and_remove_link(
        &entry.link,
        "preflight identity does not match the link identity".into(),
        state,
        handler,
    )
    .await;
}

/// Close `link` and remove it as [`remove_link`] does, passing `reason`
/// on to `peer_disconnect` if it was the peer's last link.
pub(crate) async fn close_and_remove_link(
    link: &DynLink,
    reason: String,
    state: &RouterState,
    handler: &Arc<TxImpHnd>,
) {
    let link_id = link.id();
    if let Err(e) = link.close().await {
        debug!(?e, ?link_id, "closing link failed");
    }
    remove_link(&link_id, Some(reason), state, handler).await;
}

/// Deliver a Data-frame payload to the handler, subject to the
/// preflight-readiness gate. If preflight is not yet Ready for this
/// peer, buffer the payload so the eventual drain (triggered when the
/// other side of the handshake flips Ready) dispatches it.
///
/// Shared by the `TAG_DATA` arm and the `TAG_CHUNKED` completion
/// path so both routes through `route_data` converge on the same
/// gate. Without this factoring, a large (chunked) Data frame that
/// arrives before preflight readiness would bypass the buffer and
/// get dropped.
async fn dispatch_data_frame(
    bytes: Bytes,
    peer_url: &Url,
    peer_state: &Arc<PeerState>,
    handler: &Arc<TxImpHnd>,
) -> kitsune2_api::K2Result<()> {
    // Gate on preflight readiness. The two router tasks run on
    // independent tokio schedulers, so a Data frame genuinely
    // can arrive before this side's links router has had a
    // chance to flip `local_sent` in `start_preflight`. Buffer
    // rather than drop — the drain runs when whichever task
    // finally completes the handshake.
    let ready = peer_state
        .preflight_state
        .lock()
        .expect("poison")
        .is_ready();
    if !ready {
        if peer_state.push_pending(bytes) {
            debug!(?peer_url, "data frame before preflight ready -- buffering");
        } else {
            debug!(
                ?peer_url,
                "pending-data cap (frames or bytes) hit -- dropping frame"
            );
        }
        return Ok(());
    }
    handler.recv_data(peer_url.clone(), bytes).await?;
    Ok(())
}

/// Remove a link that has closed, decrementing the peer's refcount
/// and firing `peer_disconnect` on the last close.
///
/// Currently unused at runtime — link-close detection requires a
/// `LinkEvent::Closed` bridge from `rns_transport::Transport::in_link_events`
/// which is not yet implemented. The function exists so the data router
/// and tests can trigger the teardown path uniformly.
pub(crate) async fn remove_link(
    link_id: &LinkId,
    reason: Option<String>,
    state: &RouterState,
    handler: &Arc<TxImpHnd>,
) {
    remove_link_now(link_id, reason, state, handler);
}

/// [`remove_link`], for callers that cannot await. Nothing in it
/// awaits.
fn remove_link_now(
    link_id: &LinkId,
    reason: Option<String>,
    state: &RouterState,
    handler: &Arc<TxImpHnd>,
) {
    // Drop chunker state regardless of whether the link was registered;
    // an unregistered close is rare but possible and leaking state
    // would outlive the link forever.
    drop_chunk_link(
        &state.send_chunk_states,
        &state.recv_chunk_states,
        link_id,
    );
    state.agent_info_requests.drop_link(link_id);

    let entry = state.link_registry.write().expect("poison").remove(link_id);
    let (peer_url, space_id) = match entry {
        Some(e) => (e.peer_url, e.space_id),
        None => return,
    };

    let (peer_state, last_link, remaining_count) = {
        let states = state.peer_states.read().expect("poison");
        match states.get(&peer_url) {
            Some(ps) => match ps.remove_link(&space_id, link_id) {
                LinkRemoval::Removed { last_link } => {
                    if !last_link {
                        reset_unready_local_preflight(&peer_url, ps);
                    }
                    (ps.clone(), last_link, ps.link_count())
                }
                LinkRemoval::NotInSlot => {
                    debug!(
                        %peer_url,
                        ?space_id,
                        ?link_id,
                        "[pf] closed link was already replaced -- PeerState unchanged"
                    );
                    return;
                }
            },
            None => return,
        }
    };
    info!(
        %peer_url,
        ?space_id,
        ?link_id,
        ?reason,
        last_link,
        remaining_count,
        "[pf] link removed"
    );

    if !last_link {
        return;
    }
    // The read lock was released: a link may have been attached since
    // (see `attach_link`), or the PeerState replaced. Drop it only if
    // the map still holds this one, still empty.
    let dropped = {
        let mut states = state.peer_states.write().expect("poison");
        let still_empty = states.get(&peer_url).is_some_and(|cur| {
            Arc::ptr_eq(cur, &peer_state) && cur.link_count() == 0
        });
        if still_empty {
            states.remove(&peer_url);
        }
        still_empty
    };
    if dropped {
        info!(%peer_url, "[pf] PeerState dropped (last link closed)");
        handler.peer_disconnect(peer_url, reason);
    } else {
        debug!(
            %peer_url,
            "[pf] a link was attached after the last one closed -- PeerState kept"
        );
    }
}

/// After one of a peer's links is removed while others stay open: if
/// the peer is not ready although our preflight went out, clear
/// `local_sent`, so the next use of a remaining link sends it again.
/// The preflight may have been lost with the removed link. Without
/// this, the peer would stay not ready until all its links closed.
/// A duplicate preflight is harmless: the remote validates it again.
fn reset_unready_local_preflight(peer_url: &Url, peer_state: &PeerState) {
    let mut pf = peer_state.preflight_state.lock().expect("poison");
    if pf.local_sent && !pf.is_ready() {
        pf.local_sent = false;
        debug!(
            %peer_url,
            "[pf] link removed before preflight completed -- will resend ours"
        );
    }
}

/// Best-effort read of a link's status for diagnostics.
#[allow(dead_code)]
pub(crate) fn link_is_active(link: &DynLink) -> bool {
    matches!(link.status(), LinkStatus::Active | LinkStatus::Handshake)
}

/// Block until the peer's preflight state is `Ready` (or timeout).
///
/// The data router on the remote side drops `Data` frames that arrive
/// before its preflight state is Ready. rns sends our preflight and
/// data as two independent Resource transfers with no ordering
/// guarantee, so a fast data frame can lap the preflight on the wire.
/// Waiting locally for our own state to flip — which happens when we
/// receive the remote's preflight in response — is a serviceable
/// proxy for "the link's preflight handshake is done in both
/// directions."
///
/// While waiting, whenever our preflight is neither sent nor being
/// sent, this sends it over `link` (see [`ensure_preflight_sent`]). That
/// happens when another caller held the send claim and its send failed,
/// or when `local_sent` was reset (a link closed, or the peer asked for
/// our preflight). So a waiter learns of a failed send at once and
/// retries it, instead of waiting out `timeout`. If its own send fails,
/// it returns that error.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn wait_for_preflight_ready(
    peer_url: &Url,
    local_main_identity: AddressHash,
    link: &DynLink,
    peer_state: &Arc<PeerState>,
    handler: &Arc<TxImpHnd>,
    endpoint: &DynEndpoint,
    state: &RouterState,
    timeout: std::time::Duration,
) -> kitsune2_api::K2Result<()> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let (ready, unsent) = {
            let pf = peer_state.preflight_state.lock().expect("poison");
            (pf.is_ready(), !pf.local_sent && !pf.local_sending)
        };
        if ready {
            return Ok(());
        }
        if unsent {
            debug!(%peer_url, "[pf] our preflight is not out -- sending it");
            ensure_preflight_sent(
                peer_url,
                local_main_identity,
                link,
                peer_state,
                handler,
                endpoint,
                state,
            )
            .await?;
            continue;
        }
        if std::time::Instant::now() >= deadline {
            return Err(kitsune2_api::K2Error::other(format!(
                "timed out waiting for preflight Ready (timeout {timeout:?})"
            )));
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// Block until the link reaches `Active` (or `Closed` / timeout).
///
/// rns's `Transport::link()` returns immediately with a Link in
/// `Pending` state; the proof round-trip happens in the background.
/// Sending resources on a non-Active link races the remote's link
/// mirror — locally the send reports success while the remote drops
/// fragments because reassembly requires the link to be live on its
/// side first. This helper polls `Link::status()` so the caller can
/// hold off until the handshake settles.
pub(crate) async fn wait_for_link_active(
    link: &DynLink,
    timeout: std::time::Duration,
) -> kitsune2_api::K2Result<()> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match link.status() {
            LinkStatus::Active => return Ok(()),
            LinkStatus::Closed => {
                return Err(kitsune2_api::K2Error::other(
                    "link closed during wait_for_link_active",
                ));
            }
            _ => {}
        }
        if std::time::Instant::now() >= deadline {
            return Err(kitsune2_api::K2Error::other(format!(
                "timed out waiting for link to become Active (timeout {timeout:?})"
            )));
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// Spawn the link-close router. Consumes `LinkId`s from
/// `Endpoint::recv_link_closures()` and hands them to [`remove_link`],
/// which decrements the per-peer refcount and fires
/// `TxImpHnd::peer_disconnect` on the last close.
pub(crate) fn spawn_close_router(
    mut rx: tokio::sync::mpsc::Receiver<LinkId>,
    state: RouterState,
    handler: Arc<TxImpHnd>,
) -> AbortHandle {
    tokio::spawn(async move {
        while let Some(link_id) = rx.recv().await {
            remove_link(&link_id, None, &state, &handler).await;
        }
        debug!("close router: channel closed");
    })
    .abort_handle()
}

/// Spawn the reassembly-sweeper task. Ticks on a fixed interval and
/// drops any in-flight chunked sequence that has been buffered longer
/// than `state.chunk_reassembly_timeout`. A single task handles every
/// link — cheaper than one timer per sequence, and coarse accuracy
/// (± one tick) is acceptable because the timeout is measured in
/// seconds, not milliseconds.
pub(crate) fn spawn_chunk_reassembly_sweeper(
    state: RouterState,
) -> AbortHandle {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(CHUNK_SWEEPER_INTERVAL);
        // Skip the immediate first tick — there's nothing to sweep at startup.
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let evicted = sweep_expired(
                &state.recv_chunk_states,
                Instant::now(),
                state.chunk_reassembly_timeout,
            );
            if evicted > 0 {
                debug!(evicted, "chunking: sweeper evicted stale sequences");
            }
        }
    })
    .abort_handle()
}
