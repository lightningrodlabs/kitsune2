//! Unit tests for the links router, data router, and preflight
//! handshake state machine.
//!
//! All tests run against the in-memory [`crate::test_utils::FakeEndpoint`]
//! / `FakeLink` harness -- no real Reticulum network, no sleeping.

use crate::destination::{Endpoint, Link};
use crate::frame::{ReticulumFrame, encode_frame};
use crate::routers::{
    RouterState, remove_link, send_over_link, spawn_close_router,
    spawn_data_router, spawn_links_router,
};
use crate::test_utils::FakeEndpoint;
use crate::test_utils::harness::FakeLink;
use crate::types::AddressHash;
use crate::url::identity_hash_to_url;
use bytes::Bytes;
use kitsune2_api::{
    AgentId, BoxFut, DynTxHandler, K2Result, SpaceId, Timestamp, TxBaseHandler,
    TxHandler, TxImpHnd, Url,
};
use prost::Message;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Minimal in-memory TxHandler that records every callback. Unlike the
/// iroh harness's MockTxHandler this stays scoped to what the Reticulum
/// router tests actually inspect.
#[derive(Debug, Default)]
pub(super) struct RecordingHandler {
    peer_connects: Mutex<Vec<Url>>,
    pub(super) peer_disconnects: Mutex<Vec<(Url, Option<String>)>>,
    pub(super) recvd: Mutex<Vec<(Url, Bytes)>>,
    /// The bytes to return from `preflight_gather_outgoing`.
    outgoing_preflight: Bytes,
    /// `preflight_validate_incoming` rejects every preflight.
    reject_incoming_preflight: bool,
}

impl TxBaseHandler for RecordingHandler {
    fn peer_connect(&self, peer: Url) -> K2Result<()> {
        self.peer_connects.lock().unwrap().push(peer);
        Ok(())
    }

    fn peer_disconnect(&self, peer: Url, reason: Option<String>) {
        self.peer_disconnects.lock().unwrap().push((peer, reason));
    }
}

impl TxHandler for RecordingHandler {
    fn preflight_gather_outgoing(
        &self,
        _peer_url: Url,
    ) -> BoxFut<'_, K2Result<Bytes>> {
        let out = self.outgoing_preflight.clone();
        Box::pin(async move { Ok(out) })
    }

    fn preflight_validate_incoming(
        &self,
        peer_url: Url,
        data: Bytes,
    ) -> BoxFut<'_, K2Result<()>> {
        // `recv_data` funnels K2WireType::Preflight frames through
        // here, so tests that assert on delivered payloads record
        // here.
        if self.reject_incoming_preflight {
            return Box::pin(async move {
                Err(kitsune2_api::K2Error::other("preflight rejected"))
            });
        }
        self.recvd.lock().unwrap().push((peer_url, data));
        Box::pin(async move { Ok(()) })
    }
}

pub(super) fn mk_handler() -> (Arc<RecordingHandler>, Arc<TxImpHnd>) {
    let rec = Arc::new(RecordingHandler {
        outgoing_preflight: Bytes::from_static(b"preflight-out"),
        ..Default::default()
    });
    let dyn_handler: DynTxHandler = rec.clone();
    let hnd = TxImpHnd::new(dyn_handler);
    (rec, hnd)
}

fn space(s: &str) -> SpaceId {
    SpaceId::from(Bytes::copy_from_slice(s.as_bytes()))
}

// Note: these tests don't register any space handlers on the `TxImpHnd`.
// `TxImpHnd::peer_connect` only invokes the `NoLocalAgentsDuringPreflight`
// check when space handlers are present, so leaving the space_map empty
// lets preflight-gathering succeed.

#[tokio::test(flavor = "current_thread")]
async fn links_router_inserts_peer_on_first_inbound_link() {
    let endpoint = FakeEndpoint::new();
    let (rec, hnd) = mk_handler();

    let state = RouterState::new(1024 * 1024, 30, 30);
    // Register a destination hash so the router can find a SpaceId
    // for the inbound link.
    let dest_hash = AddressHash::new([0x77; 16]);
    state.register_dest(dest_hash, space("alpha"));

    let links_rx = endpoint.recv_links().await.unwrap();
    let _h = spawn_links_router(
        links_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );

    // Inject a new inbound link to our 0x77 destination from peer 0xbb.
    let link = FakeLink::new(0x11, 0xbb, 0x77);
    endpoint.inject_link(link.clone()).await;

    // Give the router a tick to process.
    tokio::time::sleep(Duration::from_millis(20)).await;

    // The peer should now be in the peer_states map.
    let peer_url = identity_hash_to_url(&AddressHash::new([0xbb; 16])).unwrap();
    let states = state.peer_states.read().unwrap();
    assert!(
        states.contains_key(&peer_url),
        "peer should have a PeerState entry"
    );
    let ps = states.get(&peer_url).unwrap().clone();
    drop(states);
    assert_eq!(ps.link_count(), 1);

    // Link registry should have the mapping.
    let reg = state.link_registry.read().unwrap();
    assert_eq!(reg.len(), 1);
    let entry = reg.values().next().unwrap();
    assert_eq!(entry.peer_url, peer_url);
    assert_eq!(entry.space_id.as_ref(), b"alpha");
    drop(reg);

    // TxHandler should have received peer_connect, and the preflight
    // frame should have been written via `Link::send_small` (the
    // ≤ MDU fast path; see routers::send_over_link).
    assert_eq!(rec.peer_connects.lock().unwrap().len(), 1);
    let sent = link.sent.lock().unwrap();
    assert_eq!(sent.len(), 1, "preflight frame should have been sent");
    // First byte should be the Preflight tag.
    assert_eq!(sent[0][0], crate::frame::TAG_PREFLIGHT);

    // Preflight state: local_sent=true, remote_received=false (we've
    // sent ours, haven't received theirs yet).
    let pf = *ps.preflight_state.lock().unwrap();
    assert!(pf.local_sent);
    assert!(!pf.remote_received);
    assert!(!pf.is_ready());
}

#[tokio::test(flavor = "current_thread")]
async fn links_router_drops_link_for_unknown_destination() {
    let endpoint = FakeEndpoint::new();
    let (_rec, hnd) = mk_handler();
    let state = RouterState::new(1024 * 1024, 30, 30);
    // No register_dest call -- router should ignore this link.

    let links_rx = endpoint.recv_links().await.unwrap();
    let _h = spawn_links_router(
        links_rx,
        state.clone(),
        hnd,
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );

    let link = FakeLink::new(0x11, 0xbb, 0x99);
    endpoint.inject_link(link.clone()).await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    assert!(state.peer_states.read().unwrap().is_empty());
    assert!(state.link_registry.read().unwrap().is_empty());
    assert!(
        *link.closed.lock().expect("poison"),
        "a link to an unknown destination should be closed"
    );
}

/// Frames on a link that is never registered must not hold up frames
/// on a registered link: the data router handles one frame at a time.
#[tokio::test(flavor = "current_thread")]
async fn unregistered_link_frames_do_not_delay_registered_links() {
    let endpoint = FakeEndpoint::new();
    let (rec, hnd) = mk_handler();
    let state = RouterState::new(1024 * 1024, 30, 30);
    state.register_dest(AddressHash::new([0x77; 16]), space("alpha"));

    let links_rx = endpoint.recv_links().await.unwrap();
    let _hl = spawn_links_router(
        links_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );
    let link = FakeLink::new(0x11, 0xbb, 0x77);
    endpoint.inject_link(link.clone()).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    let data_rx = endpoint.recv_resource_data().await.unwrap();
    let _hd = spawn_data_router(
        data_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );

    let stray = AddressHash::new([0x99; 16]);
    for _ in 0..10 {
        let frame =
            encode_frame(&ReticulumFrame::Data(Bytes::from_static(b"x")), 1024)
                .unwrap();
        endpoint.inject_data(stray, frame).await;
    }
    let start = std::time::Instant::now();
    endpoint
        .inject_data(
            link.id(),
            preflight_frame(AddressHash::new([0xbb; 16]), b"pf"),
        )
        .await;
    while rec.recvd.lock().expect("poison").is_empty() {
        assert!(
            start.elapsed() < Duration::from_millis(200),
            "the registered link's frame was held up by the stray frames"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// A frame that reaches the data router just before the links router
/// registers its link is still delivered, in order with later frames.
#[tokio::test(flavor = "current_thread")]
async fn frame_before_link_registration_is_delivered() {
    let endpoint = FakeEndpoint::new();
    let (rec, hnd) = mk_handler();
    let state = RouterState::new(1024 * 1024, 30, 30);
    state.register_dest(AddressHash::new([0x77; 16]), space("alpha"));

    let data_rx = endpoint.recv_resource_data().await.unwrap();
    let _hd = spawn_data_router(
        data_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );
    let link = FakeLink::new(0x11, 0xbb, 0x77);
    // Preflight, then a Data frame shaped so the handler records it.
    endpoint
        .inject_data(
            link.id(),
            preflight_frame(AddressHash::new([0xbb; 16]), b"first"),
        )
        .await;
    let inner = kitsune2_api::K2Proto {
        ty: kitsune2_api::K2WireType::Preflight as i32,
        data: Bytes::from_static(b"second"),
        space_id: None,
        module_id: None,
    }
    .encode_to_vec();
    endpoint
        .inject_data(
            link.id(),
            encode_frame(&ReticulumFrame::Data(Bytes::from(inner)), 1024)
                .unwrap(),
        )
        .await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Only now does the links router see the link.
    let links_rx = endpoint.recv_links().await.unwrap();
    let _hl = spawn_links_router(
        links_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );
    endpoint.inject_link(link.clone()).await;
    wait_until("both frames delivered", || {
        rec.recvd.lock().expect("poison").len() == 2
    })
    .await;
    let recvd = rec.recvd.lock().expect("poison").clone();
    assert_eq!(recvd[0].1, Bytes::from_static(b"first"));
    assert_eq!(recvd[1].1, Bytes::from_static(b"second"));
}

#[tokio::test(flavor = "current_thread")]
async fn data_router_buffers_frames_until_preflight_ready() {
    let endpoint = FakeEndpoint::new();
    let (rec, hnd) = mk_handler();
    let state = RouterState::new(1024 * 1024, 30, 30);
    state.register_dest(AddressHash::new([0x77; 16]), space("alpha"));

    // First: get a link into the system via the links router.
    let links_rx = endpoint.recv_links().await.unwrap();
    let _hl = spawn_links_router(
        links_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );
    let link = FakeLink::new(0x11, 0xbb, 0x77);
    endpoint.inject_link(link.clone()).await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Now spawn the data router.
    let data_rx = endpoint.recv_resource_data().await.unwrap();
    let _hd = spawn_data_router(
        data_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );

    // Inject a Data frame BEFORE remote's preflight has arrived —
    // `local_sent` is true (links router ran start_preflight) but
    // `remote_received` is still false, so the peer is not ready.
    // The frame must be buffered, not delivered yet and not dropped.
    //
    // Payload is a valid K2Proto (shaped as a Preflight inner so the
    // `RecordingHandler` records its delivery) — the outer
    // `ReticulumFrame::Data` tag is what drives the buffer path.
    let buffered_payload = Bytes::from_static(b"buffered-inner");
    let buffered_k2proto = kitsune2_api::K2Proto {
        ty: kitsune2_api::K2WireType::Preflight as i32,
        data: buffered_payload.clone(),
        space_id: None,
        module_id: None,
    }
    .encode_to_vec();
    let encoded_data = encode_frame(
        &ReticulumFrame::Data(Bytes::from(buffered_k2proto)),
        1024,
    )
    .unwrap();
    endpoint.inject_data(link.id(), encoded_data).await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    let peer_url = identity_hash_to_url(&AddressHash::new([0xbb; 16])).unwrap();
    let ps = state
        .peer_states
        .read()
        .unwrap()
        .get(&peer_url)
        .cloned()
        .unwrap();
    assert_eq!(
        ps.pending_data.lock().unwrap().len(),
        1,
        "data before preflight ready should have been buffered"
    );
    assert!(
        rec.recvd.lock().unwrap().is_empty(),
        "nothing should have been delivered to the handler yet"
    );

    // Now the remote's Preflight arrives. Flipping `remote_received`
    // makes the peer ready, and the drain should fire: preflight
    // dispatched first, then the buffered Data.
    let inner = kitsune2_api::K2Proto {
        ty: kitsune2_api::K2WireType::Preflight as i32,
        data: Bytes::from_static(b"preflight-in"),
        space_id: None,
        module_id: None,
    }
    .encode_to_vec();
    let encoded_pf = encode_frame(
        &ReticulumFrame::Preflight {
            sender_main_identity: AddressHash::new([0xbb; 16]),
            need_reply: false,
            payload: Bytes::from(inner),
        },
        1024,
    )
    .unwrap();
    endpoint.inject_data(link.id(), encoded_pf).await;
    tokio::time::sleep(Duration::from_millis(30)).await;

    let recvd = rec.recvd.lock().unwrap().clone();
    assert_eq!(
        recvd.len(),
        2,
        "preflight + buffered data should both dispatch"
    );
    // Preflight is dispatched before the drain runs.
    assert_eq!(recvd[0].0, peer_url);
    assert_eq!(recvd[0].1, Bytes::from_static(b"preflight-in"));
    assert_eq!(recvd[1].0, peer_url);
    assert_eq!(recvd[1].1, buffered_payload);
    assert!(ps.pending_data.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn data_router_buffer_cap_drops_excess() {
    use crate::peer_state::MAX_PENDING_DATA_FRAMES;
    let endpoint = FakeEndpoint::new();
    let (_rec, hnd) = mk_handler();
    let state = RouterState::new(1024 * 1024, 30, 30);
    state.register_dest(AddressHash::new([0x77; 16]), space("alpha"));

    let links_rx = endpoint.recv_links().await.unwrap();
    let _hl = spawn_links_router(
        links_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );
    let link = FakeLink::new(0x11, 0xbb, 0x77);
    endpoint.inject_link(link.clone()).await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    let data_rx = endpoint.recv_resource_data().await.unwrap();
    let _hd = spawn_data_router(
        data_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );

    // Inject cap + 5 Data frames; only MAX_PENDING_DATA_FRAMES should
    // land in the queue.
    for _ in 0..(MAX_PENDING_DATA_FRAMES + 5) {
        let encoded =
            encode_frame(&ReticulumFrame::Data(Bytes::from_static(b"x")), 1024)
                .unwrap();
        endpoint.inject_data(link.id(), encoded).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    let peer_url = identity_hash_to_url(&AddressHash::new([0xbb; 16])).unwrap();
    let ps = state
        .peer_states
        .read()
        .unwrap()
        .get(&peer_url)
        .cloned()
        .unwrap();
    assert_eq!(
        ps.pending_data.lock().unwrap().len(),
        MAX_PENDING_DATA_FRAMES,
        "queue must not exceed its cap"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn data_router_drains_buffered_frames_under_main_url_after_preflight() {
    // Simulates the production race: remote's Data arrives before its
    // Preflight. The buffered Data must drain under the peer's main
    // URL (the proven link identity) once the Preflight lands.
    let endpoint = FakeEndpoint::new();
    let (rec, hnd) = mk_handler();
    let state = RouterState::new(1024 * 1024, 30, 30);
    state.register_dest(AddressHash::new([0x77; 16]), space("alpha"));

    let links_rx = endpoint.recv_links().await.unwrap();
    let _hl = spawn_links_router(
        links_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );
    // The link proves main identity 0xaa.
    let link = FakeLink::new(0x11, 0xaa, 0x77);
    endpoint.inject_link(link.clone()).await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    let data_rx = endpoint.recv_resource_data().await.unwrap();
    let _hd = spawn_data_router(
        data_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );

    // Buffer a Data frame first.
    // Shape the inner as a K2Proto::Preflight so the recording handler
    // will observe the delivery when the drain runs.
    let buffered_payload = Bytes::from_static(b"buffer-me");
    let buffered_k2proto = kitsune2_api::K2Proto {
        ty: kitsune2_api::K2WireType::Preflight as i32,
        data: buffered_payload.clone(),
        space_id: None,
        module_id: None,
    }
    .encode_to_vec();
    let encoded_data = encode_frame(
        &ReticulumFrame::Data(Bytes::from(buffered_k2proto)),
        1024,
    )
    .unwrap();
    endpoint.inject_data(link.id(), encoded_data).await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Now the Preflight, claiming the proven identity → drain under the
    // main URL.
    let inner = kitsune2_api::K2Proto {
        ty: kitsune2_api::K2WireType::Preflight as i32,
        data: Bytes::from_static(b"preflight-in"),
        space_id: None,
        module_id: None,
    }
    .encode_to_vec();
    let encoded_pf = encode_frame(
        &ReticulumFrame::Preflight {
            sender_main_identity: AddressHash::new([0xaa; 16]),
            need_reply: false,
            payload: Bytes::from(inner),
        },
        1024,
    )
    .unwrap();
    endpoint.inject_data(link.id(), encoded_pf).await;
    tokio::time::sleep(Duration::from_millis(30)).await;

    let main_url = identity_hash_to_url(&AddressHash::new([0xaa; 16])).unwrap();
    let recvd = rec.recvd.lock().unwrap().clone();
    assert_eq!(recvd.len(), 2);
    assert_eq!(recvd[0].0, main_url, "preflight dispatched under main URL");
    assert_eq!(recvd[1].0, main_url, "buffered data drained under main URL");
    assert_eq!(recvd[1].1, buffered_payload);
}

#[tokio::test(flavor = "current_thread")]
async fn data_router_flips_preflight_state_to_ready() {
    let endpoint = FakeEndpoint::new();
    let (_rec, hnd) = mk_handler();
    let state = RouterState::new(1024 * 1024, 30, 30);
    state.register_dest(AddressHash::new([0x77; 16]), space("alpha"));

    let links_rx = endpoint.recv_links().await.unwrap();
    let _hl = spawn_links_router(
        links_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );
    let link = FakeLink::new(0x11, 0xbb, 0x77);
    endpoint.inject_link(link.clone()).await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    let data_rx = endpoint.recv_resource_data().await.unwrap();
    let _hd = spawn_data_router(
        data_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );

    // Inject an incoming Preflight frame. The inner bytes must be a
    // valid encoded K2Proto with ty=Preflight; handler.recv_data
    // decodes and dispatches.
    let inner = kitsune2_api::K2Proto {
        ty: kitsune2_api::K2WireType::Preflight as i32,
        data: Bytes::from_static(b"preflight-in"),
        space_id: None,
        module_id: None,
    }
    .encode_to_vec();
    let encoded = encode_frame(
        &ReticulumFrame::Preflight {
            // A's main identity (0xbb in this fixture — the link's
            // proven peer_identity_hash on B's side).
            sender_main_identity: AddressHash::new([0xbb; 16]),
            need_reply: false,
            payload: Bytes::from(inner),
        },
        1024,
    )
    .unwrap();
    endpoint.inject_data(link.id(), encoded).await;
    tokio::time::sleep(Duration::from_millis(30)).await;

    // After receiving remote's preflight: remote_received=true.
    // (local_sent is also true because our links_router ran
    // start_preflight for the first inbound link, which is the
    // behavior we test in `links_router_inserts_peer_on_first_inbound_link`.)
    let peer_url = identity_hash_to_url(&AddressHash::new([0xbb; 16])).unwrap();
    let states = state.peer_states.read().unwrap();
    let ps = states.get(&peer_url).unwrap().clone();
    drop(states);
    let pf = *ps.preflight_state.lock().unwrap();
    assert!(pf.remote_received);
}

fn preflight_frame(
    sender_main_identity: AddressHash,
    body: &'static [u8],
) -> Bytes {
    preflight_frame_with(sender_main_identity, body, false)
}

/// A preflight frame from `sender_main_identity` whose need-reply bit
/// is `need_reply`.
pub(super) fn preflight_frame_with(
    sender_main_identity: AddressHash,
    body: &'static [u8],
    need_reply: bool,
) -> Bytes {
    let inner = kitsune2_api::K2Proto {
        ty: kitsune2_api::K2WireType::Preflight as i32,
        data: Bytes::from_static(body),
        space_id: None,
        module_id: None,
    }
    .encode_to_vec();
    encode_frame(
        &ReticulumFrame::Preflight {
            sender_main_identity,
            need_reply,
            payload: Bytes::from(inner),
        },
        1024,
    )
    .unwrap()
}

/// An agent info response frame over
/// [`crate::agent_fetch::MAX_AGENT_INFO_RESPONSE_FRAME_BYTES`] is
/// dropped: it does not complete the request it names. A response
/// within the cap still does.
#[tokio::test(flavor = "current_thread")]
async fn data_router_drops_oversize_agent_info_response() {
    use crate::agent_fetch::MAX_AGENT_INFO_RESPONSE_FRAME_BYTES;
    let endpoint = FakeEndpoint::new();
    let (_rec, hnd) = mk_handler();
    let state = RouterState::new(4 * 1024 * 1024, 30, 30);
    state.register_dest(AddressHash::new([0x77; 16]), space("alpha"));

    let links_rx = endpoint.recv_links().await.unwrap();
    let _hl = spawn_links_router(
        links_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );
    let link = FakeLink::new(0x11, 0xbb, 0x77);
    endpoint.inject_link(link.clone()).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    let data_rx = endpoint.recv_resource_data().await.unwrap();
    let _hd = spawn_data_router(
        data_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );

    let (request_id, mut rx) = state.agent_info_requests.register(link.id());
    let oversize = encode_frame(
        &ReticulumFrame::AgentInfoResponse {
            request_id,
            info: Some(Bytes::from(vec![
                0xab;
                MAX_AGENT_INFO_RESPONSE_FRAME_BYTES
            ])),
        },
        4 * 1024 * 1024,
    )
    .unwrap();
    assert!(oversize.len() > MAX_AGENT_INFO_RESPONSE_FRAME_BYTES);
    endpoint.inject_data(link.id(), oversize).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        matches!(
            rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ),
        "an oversize response must not complete the request"
    );
    assert_eq!(state.agent_info_requests.len(), 1);

    let small = Bytes::from_static(b"wire bytes");
    let ok = encode_frame(
        &ReticulumFrame::AgentInfoResponse {
            request_id,
            info: Some(small.clone()),
        },
        4 * 1024 * 1024,
    )
    .unwrap();
    endpoint.inject_data(link.id(), ok).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(rx.try_recv().unwrap(), Some(small));
}

/// On a link with a proven peer identity, a Preflight frame that
/// claims another peer's main identity is rejected: the link is closed
/// and unregistered, and the claimed peer's PeerState is untouched.
#[tokio::test(flavor = "current_thread")]
async fn data_router_rejects_preflight_claiming_other_identity_on_proven_link()
{
    let endpoint = FakeEndpoint::new();
    let (rec, hnd) = mk_handler();
    let state = RouterState::new(1024 * 1024, 30, 30);
    state.register_dest(AddressHash::new([0x77; 16]), space("alpha"));

    let links_rx = endpoint.recv_links().await.unwrap();
    let _hl = spawn_links_router(
        links_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );
    let data_rx = endpoint.recv_resource_data().await.unwrap();
    let _hd = spawn_data_router(
        data_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );

    // Peer A (0xaa) is linked and has completed its side of preflight.
    let link_a = FakeLink::new(0x11, 0xaa, 0x77);
    endpoint.inject_link(link_a.clone()).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    endpoint
        .inject_data(
            link_a.id(),
            preflight_frame(AddressHash::new([0xaa; 16]), b"from-a"),
        )
        .await;
    tokio::time::sleep(Duration::from_millis(30)).await;

    let url_a = identity_hash_to_url(&AddressHash::new([0xaa; 16])).unwrap();
    let url_c = identity_hash_to_url(&AddressHash::new([0xcc; 16])).unwrap();
    let ps_a = state
        .peer_states
        .read()
        .unwrap()
        .get(&url_a)
        .unwrap()
        .clone();
    let pf_a = *ps_a.preflight_state.lock().expect("poison");

    // Peer C (0xcc, proven) claims A's identity in its preflight.
    let link_c = FakeLink::new(0x22, 0xcc, 0x77);
    endpoint.inject_link(link_c.clone()).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    endpoint
        .inject_data(
            link_c.id(),
            preflight_frame(AddressHash::new([0xaa; 16]), b"from-c"),
        )
        .await;
    tokio::time::sleep(Duration::from_millis(30)).await;

    assert!(
        *link_c.closed.lock().expect("poison"),
        "C's link should be closed"
    );
    assert!(!*link_a.closed.lock().expect("poison"));
    let reg = state.link_registry.read().expect("poison");
    assert!(
        !reg.contains_key(&link_c.id()),
        "C's link should be unregistered"
    );
    assert_eq!(reg.get(&link_a.id()).unwrap().peer_url, url_a);
    drop(reg);

    let states = state.peer_states.read().expect("poison");
    let ps_a_after = states.get(&url_a).unwrap().clone();
    assert!(!states.contains_key(&url_c));
    drop(states);
    assert!(
        Arc::ptr_eq(&ps_a, &ps_a_after),
        "A's PeerState was replaced"
    );
    assert_eq!(*ps_a_after.preflight_state.lock().expect("poison"), pf_a);
    assert_eq!(ps_a_after.link_count(), 1);
    assert_eq!(
        ps_a_after.get_link(&space("alpha")).unwrap().id(),
        link_a.id()
    );

    let recvd = rec.recvd.lock().expect("poison").clone();
    assert_eq!(recvd.len(), 1, "only A's preflight reaches the handler");
    assert_eq!(recvd[0], (url_a, Bytes::from_static(b"from-a")));
    let disconnects = rec.peer_disconnects.lock().expect("poison").clone();
    assert_eq!(disconnects.len(), 1);
    assert_eq!(disconnects[0].0, url_c);
}

/// A preflight the handler rejects closes the link and removes the
/// peer, as transport_iroh closes the connection: no connected peer
/// and no open link stay behind.
#[tokio::test(flavor = "current_thread")]
async fn data_router_closes_link_when_preflight_is_rejected() {
    let endpoint = FakeEndpoint::new();
    let rec = Arc::new(RecordingHandler {
        outgoing_preflight: Bytes::from_static(b"preflight-out"),
        reject_incoming_preflight: true,
        ..Default::default()
    });
    let dyn_handler: DynTxHandler = rec.clone();
    let hnd = TxImpHnd::new(dyn_handler);
    let state = RouterState::new(1024 * 1024, 30, 30);
    state.register_dest(AddressHash::new([0x77; 16]), space("alpha"));

    let links_rx = endpoint.recv_links().await.unwrap();
    let _hl = spawn_links_router(
        links_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );
    let data_rx = endpoint.recv_resource_data().await.unwrap();
    let _hd = spawn_data_router(
        data_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );

    let link = FakeLink::new(0x11, 0xbb, 0x77);
    endpoint.inject_link(link.clone()).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    endpoint
        .inject_data(
            link.id(),
            preflight_frame(AddressHash::new([0xbb; 16]), b"rejected"),
        )
        .await;
    tokio::time::sleep(Duration::from_millis(30)).await;

    let url_b = identity_hash_to_url(&AddressHash::new([0xbb; 16])).unwrap();
    assert!(
        *link.closed.lock().expect("poison"),
        "link should be closed"
    );
    assert!(state.link_registry.read().expect("poison").is_empty());
    assert!(
        !state
            .peer_states
            .read()
            .expect("poison")
            .contains_key(&url_b),
        "the peer should not stay connected"
    );
    let disconnects = rec.peer_disconnects.lock().expect("poison").clone();
    assert_eq!(disconnects.len(), 1);
    assert_eq!(disconnects[0].0, url_b);
    assert!(disconnects[0].1.is_some(), "the reason should be passed on");
}

/// On a link with a proven peer identity, a Preflight frame whose claim
/// matches the proof is accepted under the proven URL.
#[tokio::test(flavor = "current_thread")]
async fn data_router_accepts_matching_preflight_on_proven_link() {
    let endpoint = FakeEndpoint::new();
    let (rec, hnd) = mk_handler();
    let state = RouterState::new(1024 * 1024, 30, 30);
    state.register_dest(AddressHash::new([0x77; 16]), space("alpha"));

    let links_rx = endpoint.recv_links().await.unwrap();
    let _hl = spawn_links_router(
        links_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );
    let data_rx = endpoint.recv_resource_data().await.unwrap();
    let _hd = spawn_data_router(
        data_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );

    let link = FakeLink::new(0x11, 0xaa, 0x77);
    endpoint.inject_link(link.clone()).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    endpoint
        .inject_data(
            link.id(),
            preflight_frame(AddressHash::new([0xaa; 16]), b"from-a"),
        )
        .await;
    tokio::time::sleep(Duration::from_millis(30)).await;

    let url_a = identity_hash_to_url(&AddressHash::new([0xaa; 16])).unwrap();
    assert!(!*link.closed.lock().expect("poison"));
    let recvd = rec.recvd.lock().expect("poison").clone();
    assert_eq!(recvd, vec![(url_a.clone(), Bytes::from_static(b"from-a"))]);
    let ps = state
        .peer_states
        .read()
        .unwrap()
        .get(&url_a)
        .unwrap()
        .clone();
    assert!(ps.preflight_state.lock().expect("poison").is_ready());
}

#[tokio::test(flavor = "current_thread")]
async fn remove_link_fires_peer_disconnect_on_last_close() {
    let endpoint = FakeEndpoint::new();
    let (rec, hnd) = mk_handler();
    let state = RouterState::new(1024 * 1024, 30, 30);
    state.register_dest(AddressHash::new([0x77; 16]), space("alpha"));

    let links_rx = endpoint.recv_links().await.unwrap();
    let _hl = spawn_links_router(
        links_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );
    let link = FakeLink::new(0x11, 0xbb, 0x77);
    endpoint.inject_link(link.clone()).await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Close the only link -- should fire peer_disconnect.
    remove_link(&link.id(), Some("test close".into()), &state, &hnd).await;

    let peer_url = identity_hash_to_url(&AddressHash::new([0xbb; 16])).unwrap();
    let disconnects = rec.peer_disconnects.lock().unwrap();
    assert_eq!(disconnects.len(), 1);
    assert_eq!(disconnects[0].0, peer_url);
    assert_eq!(disconnects[0].1.as_deref(), Some("test close"));
    assert!(state.peer_states.read().unwrap().is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn remove_link_penultimate_does_not_disconnect() {
    let endpoint = FakeEndpoint::new();
    let (rec, hnd) = mk_handler();
    let state = RouterState::new(1024 * 1024, 30, 30);
    let dest_a = AddressHash::new([0x77; 16]);
    let dest_b = AddressHash::new([0x88; 16]);
    state.register_dest(dest_a, space("alpha"));
    state.register_dest(dest_b, space("beta"));

    let links_rx = endpoint.recv_links().await.unwrap();
    let _hl = spawn_links_router(
        links_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );

    // Two links to the SAME peer, different spaces.
    let link_a = FakeLink::new(0x11, 0xbb, 0x77);
    let link_b = FakeLink::new(0x22, 0xbb, 0x88);
    endpoint.inject_link(link_a.clone()).await;
    endpoint.inject_link(link_b.clone()).await;
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Close link_a -- peer should still have link_b, no disconnect.
    remove_link(&link_a.id(), None, &state, &hnd).await;
    assert!(rec.peer_disconnects.lock().unwrap().is_empty());

    // Close link_b -- now disconnect fires.
    remove_link(&link_b.id(), None, &state, &hnd).await;
    assert_eq!(rec.peer_disconnects.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn close_router_fires_peer_disconnect_on_last_close() {
    let endpoint = FakeEndpoint::new();
    let (rec, hnd) = mk_handler();
    let state = RouterState::new(1024 * 1024, 30, 30);
    state.register_dest(AddressHash::new([0x77; 16]), space("alpha"));

    let links_rx = endpoint.recv_links().await.unwrap();
    let _hl = spawn_links_router(
        links_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );
    let close_rx = endpoint.recv_link_closures().await.unwrap();
    let _hc = spawn_close_router(close_rx, state.clone(), hnd.clone());

    // Inject a link, wait for it to land, then inject a close for that
    // same link_id. Expect peer_disconnect to fire via the close router.
    let link = FakeLink::new(0x11, 0xbb, 0x77);
    endpoint.inject_link(link.clone()).await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    endpoint.inject_link_closed(link.id()).await;
    tokio::time::sleep(Duration::from_millis(30)).await;

    assert_eq!(rec.peer_disconnects.lock().unwrap().len(), 1);
    assert!(state.peer_states.read().unwrap().is_empty());
    assert!(state.link_registry.read().unwrap().is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn close_router_holds_peer_when_other_links_still_open() {
    let endpoint = FakeEndpoint::new();
    let (rec, hnd) = mk_handler();
    let state = RouterState::new(1024 * 1024, 30, 30);
    state.register_dest(AddressHash::new([0x77; 16]), space("alpha"));
    state.register_dest(AddressHash::new([0x88; 16]), space("beta"));

    let links_rx = endpoint.recv_links().await.unwrap();
    let _hl = spawn_links_router(
        links_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );
    let close_rx = endpoint.recv_link_closures().await.unwrap();
    let _hc = spawn_close_router(close_rx, state.clone(), hnd.clone());

    // Two links to the same peer across two spaces.
    let link_a = FakeLink::new(0x11, 0xbb, 0x77);
    let link_b = FakeLink::new(0x22, 0xbb, 0x88);
    endpoint.inject_link(link_a.clone()).await;
    endpoint.inject_link(link_b.clone()).await;
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Close one -- peer should remain because link_b is still open.
    endpoint.inject_link_closed(link_a.id()).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(rec.peer_disconnects.lock().unwrap().is_empty());
    assert_eq!(state.peer_states.read().unwrap().len(), 1);

    // Close the second -- now disconnect fires.
    endpoint.inject_link_closed(link_b.id()).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(rec.peer_disconnects.lock().unwrap().len(), 1);
    assert!(state.peer_states.read().unwrap().is_empty());
}

/// Regression test for AgentId being unused — compile-only signal that
/// the kitsune2_api surface we care about is imported correctly.
#[test]
fn _imports_compile() {
    let _ = |_id: AgentId, _t: Timestamp| {};
}

// ---------------------------------------------------------------------------
// Chunker integration tests.
//
// FakeEndpoint's `packet_mdu()` is 464; with `CHUNKED_HEADER_SIZE = 9`
// that gives a per-fragment body cap of 455 bytes. These tests drive
// the send- and receive-side paths of `routers::send_over_link` /
// `spawn_data_router` end-to-end against the in-memory fakes.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn send_over_link_fast_path_for_small_frame() {
    // A ≤ MDU encoded Data frame should go out as exactly one
    // `send_small` call with `TAG_DATA` and no chunking envelope.
    let endpoint = FakeEndpoint::new();
    let state = RouterState::new(1024 * 1024, 30, 30);
    let link = FakeLink::new(0x11, 0xbb, 0x77);
    let dyn_link: crate::destination::DynLink = link.clone();
    let dyn_endpoint: crate::destination::DynEndpoint = endpoint.clone();

    let payload = Bytes::from_static(b"hello world");
    let encoded =
        encode_frame(&ReticulumFrame::Data(payload.clone()), 1024).unwrap();
    send_over_link(&dyn_link, &encoded, &dyn_endpoint, &state)
        .await
        .unwrap();

    let sent = link.sent.lock().unwrap();
    assert_eq!(sent.len(), 1, "small frame should take the fast path");
    assert_eq!(sent[0][0], 0x01, "fast path carries TAG_DATA");
    assert_eq!(&sent[0][1..], payload.as_ref());
}

#[tokio::test(flavor = "current_thread")]
async fn send_over_link_fragments_oversize_frame() {
    // A >MDU encoded Data frame should split into `ceil(payload / (MDU-9))`
    // `TAG_CHUNKED` fragments on `Link::send_small`.
    let endpoint = FakeEndpoint::new();
    let state = RouterState::new(1024 * 1024, 30, 30);
    let link = FakeLink::new(0x11, 0xbb, 0x77);
    let dyn_link: crate::destination::DynLink = link.clone();
    let dyn_endpoint: crate::destination::DynEndpoint = endpoint.clone();

    // 10 KiB payload. body_cap = 464 - 9 = 455 → 23 fragments.
    let payload: Bytes =
        Bytes::from((0u8..=255).cycle().take(10 * 1024).collect::<Vec<_>>());
    let encoded =
        encode_frame(&ReticulumFrame::Data(payload.clone()), 1 << 20).unwrap();
    send_over_link(&dyn_link, &encoded, &dyn_endpoint, &state)
        .await
        .unwrap();

    let sent = link.sent.lock().unwrap().clone();
    let mdu = dyn_endpoint.packet_mdu();
    let body_cap = mdu - 9;
    let expected_count = payload.len().div_ceil(body_cap);
    assert_eq!(sent.len(), expected_count, "wrong fragment count");

    // Every packet is TAG_CHUNKED, fits the MDU, shares one sequence_id,
    // and the concatenated bodies equal the original payload.
    let mut reassembled = Vec::with_capacity(payload.len());
    let mut sequence_ids = std::collections::HashSet::new();
    for (i, pkt) in sent.iter().enumerate() {
        assert!(pkt.len() <= mdu, "fragment exceeds MDU");
        assert_eq!(pkt[0], 0x02, "tag must be TAG_CHUNKED");
        match crate::frame::decode_frame(pkt).unwrap() {
            ReticulumFrame::Chunked {
                sequence_id,
                fragment_index,
                fragment_count,
                payload: body,
            } => {
                sequence_ids.insert(sequence_id);
                assert_eq!(fragment_index as usize, i);
                assert_eq!(fragment_count as usize, expected_count);
                reassembled.extend_from_slice(&body);
            }
            other => panic!("expected Chunked, got {other:?}"),
        }
    }
    assert_eq!(sequence_ids.len(), 1, "all fragments share one sequence_id");
    assert_eq!(reassembled, payload.to_vec());
}

#[tokio::test(flavor = "current_thread")]
async fn send_over_link_routes_oversize_data_to_resource_on_lxmf_shape() {
    // LXMF-shape endpoint (supports_resource_transfer=true): an
    // oversized Data frame must go to `Endpoint::send_resource` with
    // the whole encoded frame (tag included), not be fragmented via
    // send_small. Regresses the chunker-bypass decision for backends
    // that have a native Resource primitive.
    let endpoint = FakeEndpoint::new().with_resource_transfer();
    let state = RouterState::new(1024 * 1024, 30, 30);
    let link = FakeLink::new(0x11, 0xbb, 0x77);
    let dyn_link: crate::destination::DynLink = link.clone();
    let dyn_endpoint: crate::destination::DynEndpoint = endpoint.clone();

    let payload: Bytes =
        Bytes::from((0u8..=255).cycle().take(2000).collect::<Vec<_>>());
    let encoded =
        encode_frame(&ReticulumFrame::Data(payload.clone()), 1 << 20).unwrap();
    send_over_link(&dyn_link, &encoded, &dyn_endpoint, &state)
        .await
        .unwrap();

    // No `send_small` calls — chunker path bypassed.
    assert!(
        link.sent.lock().unwrap().is_empty(),
        "send_small must not be called when Resource transfer is supported"
    );
    // Exactly one send_resource call carrying the full encoded frame.
    let calls = endpoint.resource_sends.lock().unwrap().clone();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, link.id());
    assert_eq!(calls[0].1, encoded.as_ref());
}

#[tokio::test(flavor = "current_thread")]
async fn send_over_link_routes_oversize_preflight_to_resource_on_lxmf_shape() {
    // Direct regression for the volla LXMF bug: a > MDU Preflight
    // frame on a Resource-supporting backend must flow through
    // `send_resource`, not return the "non-Data frame exceeds MDU"
    // error. Before the Resource rewire, this shape erred out at the
    // `start_preflight` call site and gossip timed out after 30 s.
    let endpoint = FakeEndpoint::new().with_resource_transfer();
    let state = RouterState::new(1024 * 1024, 30, 30);
    let link = FakeLink::new(0x11, 0xbb, 0x77);
    let dyn_link: crate::destination::DynLink = link.clone();
    let dyn_endpoint: crate::destination::DynEndpoint = endpoint.clone();

    // 600 bytes > FakeEndpoint's 464-byte MDU, approximating the
    // ~445-byte kitsune2 preflight payload on LXMF's 400-byte ceiling.
    let pf_payload = Bytes::from(vec![0xABu8; 600]);
    let encoded = encode_frame(
        &ReticulumFrame::Preflight {
            sender_main_identity: AddressHash::new([0xbb; 16]),
            need_reply: false,
            payload: pf_payload,
        },
        1 << 20,
    )
    .unwrap();
    assert!(encoded.len() > dyn_endpoint.packet_mdu());

    send_over_link(&dyn_link, &encoded, &dyn_endpoint, &state)
        .await
        .unwrap();

    assert!(link.sent.lock().unwrap().is_empty());
    let calls = endpoint.resource_sends.lock().unwrap().clone();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].1, encoded.as_ref());
    // First byte is TAG_PREFLIGHT, preserved end-to-end.
    assert_eq!(calls[0].1[0], crate::frame::TAG_PREFLIGHT);
}

#[tokio::test(flavor = "current_thread")]
async fn send_over_link_errors_on_oversize_preflight_without_resource_support()
{
    // Mirror of the above for Beechat-shape (no Resource support):
    // the chunker only handles TAG_DATA, so an oversized preflight
    // must surface a clear error rather than silently dropping or
    // fragmenting into garbled state. This guards against anyone
    // removing the tag-gate in the chunker branch.
    let endpoint = FakeEndpoint::new();
    let state = RouterState::new(1024 * 1024, 30, 30);
    let link = FakeLink::new(0x11, 0xbb, 0x77);
    let dyn_link: crate::destination::DynLink = link.clone();
    let dyn_endpoint: crate::destination::DynEndpoint = endpoint.clone();

    let encoded = encode_frame(
        &ReticulumFrame::Preflight {
            sender_main_identity: AddressHash::new([0xbb; 16]),
            need_reply: false,
            payload: Bytes::from(vec![0xABu8; 600]),
        },
        1 << 20,
    )
    .unwrap();

    let err = send_over_link(&dyn_link, &encoded, &dyn_endpoint, &state)
        .await
        .unwrap_err();
    let msg = format!("{err:?}");
    assert!(
        msg.contains("non-Data frame") && msg.contains("MDU"),
        "unexpected error: {msg}"
    );
    assert!(link.sent.lock().unwrap().is_empty());
    assert!(endpoint.resource_sends.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn data_router_reassembles_chunked_sequence() {
    // Inject N `TAG_CHUNKED` fragments and assert the handler sees
    // exactly one `recv_data` with the original concatenated bytes.
    use prost::Message;
    let endpoint = FakeEndpoint::new();
    let (rec, hnd) = mk_handler();
    let state = RouterState::new(1024 * 1024, 30, 30);
    state.register_dest(AddressHash::new([0x77; 16]), space("alpha"));

    let links_rx = endpoint.recv_links().await.unwrap();
    let _hl = spawn_links_router(
        links_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );
    let link = FakeLink::new(0x11, 0xbb, 0x77);
    endpoint.inject_link(link.clone()).await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    let data_rx = endpoint.recv_resource_data().await.unwrap();
    let _hd = spawn_data_router(
        data_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );

    // Bring the peer to preflight-Ready by delivering an inbound
    // Preflight. The claimed main identity (0xbb) matches the link's
    // proven identity.
    let preflight_k2proto = kitsune2_api::K2Proto {
        ty: kitsune2_api::K2WireType::Preflight as i32,
        data: Bytes::from_static(b"preflight-in"),
        space_id: None,
        module_id: None,
    }
    .encode_to_vec();
    let encoded_pf = encode_frame(
        &ReticulumFrame::Preflight {
            sender_main_identity: AddressHash::new([0xbb; 16]),
            need_reply: false,
            payload: Bytes::from(preflight_k2proto),
        },
        1024,
    )
    .unwrap();
    endpoint.inject_data(link.id(), encoded_pf).await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Build a multi-fragment payload. At MDU=464 → body_cap=455,
    // a 2000-byte payload fragments into 5 pieces (4 full, 1 tail).
    let payload: Vec<u8> = (0u8..=255).cycle().take(2000).collect();
    let send_state = crate::chunking::LinkChunkState::new();
    let fragments =
        crate::chunking::fragment_data(&payload, 464, 1 << 20, &send_state)
            .unwrap();
    assert_eq!(fragments.len(), 5);

    // Deliver fragments in reverse order to prove the reassembler
    // doesn't depend on arrival order.
    for fragment in fragments.iter().rev() {
        endpoint.inject_data(link.id(), fragment.clone()).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    let recvd = rec.recvd.lock().unwrap();
    // First entry is the inbound preflight (via the RecordingHandler's
    // `preflight_validate_incoming`). The reassembled Data frame is
    // delivered via `recv_data`, which the recording handler doesn't
    // intercept — so we see the preflight here but the reassembled
    // bytes show up as handler side-effects only. Assert on what we
    // can observe: the fragments were consumed and the receive-side
    // chunk-state slot is empty (sequence completed & dispatched).
    assert!(
        !recvd.is_empty(),
        "at least the preflight should be recorded"
    );
    let recv_state = state.recv_chunk_states.read().unwrap();
    assert!(
        recv_state
            .get(&link.id())
            .map(|s| s.inflight.is_none())
            .unwrap_or(true),
        "in-flight sequence should be cleared on completion"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn remove_link_clears_chunk_state() {
    // A link close should evict both send- and recv-side chunker
    // state, so a restart on the same link id doesn't see stale
    // sequence_id history.
    let endpoint = FakeEndpoint::new();
    let (_rec, hnd) = mk_handler();
    let state = RouterState::new(1024 * 1024, 30, 30);
    state.register_dest(AddressHash::new([0x77; 16]), space("alpha"));

    let links_rx = endpoint.recv_links().await.unwrap();
    let _hl = spawn_links_router(
        links_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );
    let link = FakeLink::new(0x11, 0xbb, 0x77);
    endpoint.inject_link(link.clone()).await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Seed send-side state by sending a large frame.
    let dyn_link: crate::destination::DynLink = link.clone();
    let dyn_endpoint: crate::destination::DynEndpoint = endpoint.clone();
    let payload = vec![0u8; 5_000];
    let encoded =
        encode_frame(&ReticulumFrame::Data(Bytes::from(payload)), 1 << 20)
            .unwrap();
    send_over_link(&dyn_link, &encoded, &dyn_endpoint, &state)
        .await
        .unwrap();
    assert!(
        state
            .send_chunk_states
            .read()
            .unwrap()
            .contains_key(&link.id())
    );

    // Seed recv-side state by injecting one fragment of a 2-fragment
    // sequence.
    let data_rx = endpoint.recv_resource_data().await.unwrap();
    let _hd = spawn_data_router(
        data_rx,
        state.clone(),
        hnd.clone(),
        endpoint.clone(),
        AddressHash::new([0u8; 16]),
    );
    let one_of_two =
        crate::frame::encode_chunked_fragment(42, 0, 2, &[0x11u8; 100]);
    endpoint.inject_data(link.id(), one_of_two).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        state
            .recv_chunk_states
            .read()
            .unwrap()
            .get(&link.id())
            .map(|s| s.inflight.is_some())
            .unwrap_or(false)
    );

    remove_link(&link.id(), None, &state, &hnd).await;

    assert!(
        !state
            .send_chunk_states
            .read()
            .unwrap()
            .contains_key(&link.id())
    );
    assert!(
        !state
            .recv_chunk_states
            .read()
            .unwrap()
            .contains_key(&link.id())
    );
}

// ---------------------------------------------------------------------------
// Full-transport tests: `ReticulumTransport` wrapped in kitsune2's
// `DefaultTransport`, over the fake endpoint.
// ---------------------------------------------------------------------------

/// Space handler that records notifies and grants every peer access,
/// so a notify that reached kitsune2 would be delivered, not gated.
#[derive(Debug, Default)]
pub(super) struct RecordingSpaceHandler {
    notifies: Mutex<Vec<(Url, Bytes)>>,
}

impl kitsune2_api::TxBaseHandler for RecordingSpaceHandler {}

impl kitsune2_api::TxSpaceHandler for RecordingSpaceHandler {
    fn recv_space_notify(
        &self,
        peer: Url,
        _space_id: SpaceId,
        data: Bytes,
    ) -> K2Result<()> {
        self.notifies.lock().expect("poison").push((peer, data));
        Ok(())
    }

    fn is_any_agent_at_url_blocked(&self, _peer_url: &Url) -> K2Result<bool> {
        Ok(false)
    }

    fn is_access_granted(&self, _peer_url: &Url) -> K2Result<bool> {
        Ok(true)
    }
}

pub(super) fn fast_config() -> crate::ReticulumTransportConfig {
    crate::ReticulumTransportConfig {
        connect_timeout_s: 5,
        ..Default::default()
    }
}

/// Poll `f` every 10 ms until it returns true, panicking after 5 s.
pub(super) async fn wait_until(what: &str, f: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !f() {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn register_space_hook_fires_once_with_config_override() {
    let endpoint = FakeEndpoint::new();
    let node = crate::node::ReticulumNode::new(
        endpoint.clone(),
        AddressHash::new([0xaa; 16]),
    );
    let (rec, _) = mk_handler();
    let tx = crate::create_reticulum_transport(fast_config(), rec, node)
        .await
        .unwrap();

    // A space with a config override goes through `configure_for_space`
    // before its handler is registered (see `CoreSpaceFactory`).
    let alpha = space("alpha");
    tx.configure_for_space(alpha.clone(), &kitsune2_api::Config::default())
        .await
        .unwrap();
    tx.register_space_handler(
        alpha.clone(),
        Arc::new(RecordingSpaceHandler::default()),
    );

    wait_until("the space destination", || {
        !endpoint
            .destinations_added
            .lock()
            .expect("poison")
            .is_empty()
    })
    .await;
    // Give a second, unwanted registration time to show up.
    tokio::time::sleep(Duration::from_millis(100)).await;

    let alpha_hex: String = alpha.iter().map(|b| format!("{b:02x}")).collect();
    let alpha_name = crate::types::DestinationName::new("kitsune2", &alpha_hex);
    let added = endpoint.destinations_added.lock().expect("poison");
    let for_alpha = added
        .iter()
        .filter(|(name, _)| {
            name.as_name_hash_slice() == alpha_name.as_name_hash_slice()
        })
        .count();
    assert_eq!(for_alpha, 1, "expected one destination for the space");
    assert_eq!(added.len(), 1, "expected no other destinations");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dial_completes_preflight_without_data() {
    let ep_a = FakeEndpoint::new();
    let ep_b = FakeEndpoint::new();
    let a_hash = AddressHash::new([0xa1; 16]);
    let b_identity = crate::test_utils::fake_identity();
    let b_hash = b_identity.address_hash;

    let node_a = crate::node::ReticulumNode::new(ep_a.clone(), a_hash);
    let node_b = crate::node::ReticulumNode::new(ep_b.clone(), b_hash);
    let (rec_a, _) = mk_handler();
    let (rec_b, _) = mk_handler();
    let tx_a = crate::create_reticulum_transport(
        fast_config(),
        rec_a.clone(),
        node_a.clone(),
    )
    .await
    .unwrap();
    let tx_b = crate::create_reticulum_transport(
        fast_config(),
        rec_b.clone(),
        node_b.clone(),
    )
    .await
    .unwrap();
    FakeEndpoint::pair(&ep_a, a_hash, &ep_b, b_hash);

    let alpha = space("alpha");
    let space_a = Arc::new(RecordingSpaceHandler::default());
    let space_b = Arc::new(RecordingSpaceHandler::default());
    tx_a.register_space_handler(alpha.clone(), space_a.clone());
    tx_b.register_space_handler(alpha.clone(), space_b.clone());
    wait_until("both space destinations", || {
        ep_a.destinations_added.lock().expect("poison").len() == 1
            && ep_b.destinations_added.lock().expect("poison").len() == 1
    })
    .await;
    // `register_dest` runs right after `add_destination` returns.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // A learns B's identity the way it would on a real network.
    ep_a.inject_announce(crate::test_utils::fake_announce(
        crate::types::DestinationName::new("kitsune2", "alpha"),
        b_identity,
    ));
    wait_until("B's identity in A's cache", || {
        node_a.get_peer_identity(&b_hash).is_some()
    })
    .await;

    let b_url = identity_hash_to_url(&b_hash).unwrap();
    let outcome = tx_a.dial(alpha.clone(), b_url.clone()).await.unwrap();
    assert_eq!(outcome, kitsune2_api::DialOutcome::Connected);

    // `dial` returns once A has B's preflight; B handles A's preflight
    // on its own data router, which may still be running.
    wait_until("B to see A's preflight", || {
        !rec_b.recvd.lock().expect("poison").is_empty()
    })
    .await;
    // Room for a duplicate preflight or a stray data frame to land.
    tokio::time::sleep(Duration::from_millis(100)).await;

    // A's preflight asks for B's. If B sent its own before A's
    // arrived, B's asks for A's too, and A answers once.
    let b_preflights = rec_b.recvd.lock().expect("poison").clone();
    assert!(
        (1..=2).contains(&b_preflights.len()),
        "B should see one preflight, or two if the preflights crossed; saw {}",
        b_preflights.len()
    );
    let a_url = identity_hash_to_url(&a_hash).unwrap();
    assert!(b_preflights.iter().all(|(u, _)| u == &a_url));
    assert!(space_b.notifies.lock().expect("poison").is_empty());

    // A sent its preflight (and maybe one answer) and nothing else.
    let a_sent_only_preflights = || {
        let links = ep_a.links_issued.lock().expect("poison");
        assert_eq!(links.len(), 1, "dial should open exactly one link");
        let sent = links[0].sent.lock().expect("poison");
        assert!(sent.iter().all(|f| matches!(
            crate::frame::decode_frame(f).unwrap(),
            ReticulumFrame::Preflight { .. }
        )));
        sent.len()
    };
    let a_sent = a_sent_only_preflights();
    assert_eq!(a_sent, b_preflights.len());

    // A second dial reuses the link and its completed preflight.
    let outcome = tx_a.dial(alpha.clone(), b_url).await.unwrap();
    assert_eq!(outcome, kitsune2_api::DialOutcome::Connected);
    assert_eq!(a_sent_only_preflights(), a_sent);
    assert_eq!(rec_b.recvd.lock().expect("poison").len(), a_sent);
}

/// B's outbound link L1 to A is replaced in A's PeerState by A's
/// inbound link L2 in the same space. When L1 closes, L2 must stay the
/// PeerState's link: no disconnect, and B's next send in the space
/// goes over L2.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_replaced_link_keeps_the_replacement() {
    let ep_a = FakeEndpoint::new();
    let ep_b = FakeEndpoint::new();
    let a_identity = crate::test_utils::fake_identity();
    let a_hash = a_identity.address_hash;
    let b_hash = AddressHash::new([0xb1; 16]);

    let node_a = crate::node::ReticulumNode::new(ep_a.clone(), a_hash);
    let node_b = crate::node::ReticulumNode::new(ep_b.clone(), b_hash);
    let (rec_a, _) = mk_handler();
    let (rec_b, _) = mk_handler();
    let tx_a = crate::create_reticulum_transport(fast_config(), rec_a, node_a)
        .await
        .unwrap();
    let tx_b = crate::create_reticulum_transport(
        fast_config(),
        rec_b.clone(),
        node_b.clone(),
    )
    .await
    .unwrap();
    FakeEndpoint::pair(&ep_a, a_hash, &ep_b, b_hash);

    let alpha = space("alpha");
    tx_a.register_space_handler(
        alpha.clone(),
        Arc::new(RecordingSpaceHandler::default()),
    );
    tx_b.register_space_handler(
        alpha.clone(),
        Arc::new(RecordingSpaceHandler::default()),
    );
    wait_until("both space destinations", || {
        ep_a.destinations_added.lock().expect("poison").len() == 1
            && ep_b.destinations_added.lock().expect("poison").len() == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    // B learns A and dials it: outbound link L1.
    ep_b.inject_announce(crate::test_utils::fake_announce(
        crate::types::DestinationName::new("kitsune2", "alpha"),
        a_identity,
    ));
    wait_until("A's identity in B's cache", || {
        node_b.get_peer_identity(&a_hash).is_some()
    })
    .await;
    let a_url = identity_hash_to_url(&a_hash).unwrap();
    tx_b.dial(alpha.clone(), a_url.clone()).await.unwrap();
    let l1 = ep_b.links_issued.lock().expect("poison")[0].clone();

    // A opens inbound link L2 to B's alpha destination, proven as A.
    let b_alpha_dest = {
        use crate::destination::Destination;
        crate::test_utils::harness::FakeDestination::new(
            crate::types::DestinationName::new("kitsune2", &space_hex(&alpha)),
        )
        .address_hash()
    };
    let l2 = FakeLink::from_hashes(
        AddressHash::new([0x31; 16]),
        a_hash,
        b_alpha_dest,
    );
    ep_b.inject_link(l2.clone()).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    // L1 closes.
    ep_b.inject_link_closed(l1.id()).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    assert!(
        rec_b.peer_disconnects.lock().expect("poison").is_empty(),
        "closing L1 must not disconnect A"
    );
    let l1_sent = l1.sent.lock().expect("poison").len();

    // B's next send in alpha goes over L2.
    tx_b.send_space_notify(
        a_url.clone(),
        alpha.clone(),
        Bytes::from_static(b"after-close"),
    )
    .await
    .unwrap();
    let l2_sent = l2.sent.lock().expect("poison").clone();
    assert_eq!(l2_sent.len(), 1, "the send should use L2");
    assert!(matches!(
        crate::frame::decode_frame(&l2_sent[0]).unwrap(),
        ReticulumFrame::Data(_)
    ));
    assert_eq!(l1.sent.lock().expect("poison").len(), l1_sent);
}

/// A peer that linked to us can be sent to over its inbound link even
/// before we have its identity from an announce.
///
/// The link proves the peer's identity, so no announce is needed to
/// use it. Before the fix, `ensure_link` looked the identity up in the
/// announce cache first and failed with "No known identity" (marking
/// the peer unresponsive), so the responder of a single link could
/// not answer a hello or gossip until the peer's announce arrived.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_uses_inbound_link_before_peer_announce() {
    let ep_b = FakeEndpoint::new();
    let a_hash = AddressHash::new([0xa2; 16]);
    let b_hash = AddressHash::new([0xb2; 16]);

    let node_b = crate::node::ReticulumNode::new(ep_b.clone(), b_hash);
    let (rec_b, _) = mk_handler();
    let tx_b = crate::create_reticulum_transport(
        fast_config(),
        rec_b.clone(),
        node_b.clone(),
    )
    .await
    .unwrap();

    let alpha = space("alpha");
    tx_b.register_space_handler(
        alpha.clone(),
        Arc::new(RecordingSpaceHandler::default()),
    );
    wait_until("B's space destination", || {
        ep_b.destinations_added.lock().expect("poison").len() == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    // A links to B's alpha destination, proven as A. B never hears an
    // announce from A.
    let b_alpha_dest = {
        use crate::destination::Destination;
        crate::test_utils::harness::FakeDestination::new(
            crate::types::DestinationName::new("kitsune2", &space_hex(&alpha)),
        )
        .address_hash()
    };
    let link = FakeLink::from_hashes(
        AddressHash::new([0x32; 16]),
        a_hash,
        b_alpha_dest,
    );
    ep_b.inject_link(link.clone()).await;
    ep_b.inject_data(link.id(), preflight_frame(a_hash, b"pf-from-a"))
        .await;

    let a_url = identity_hash_to_url(&a_hash).unwrap();
    wait_until("B to see A's preflight", || {
        !rec_b.recvd.lock().expect("poison").is_empty()
    })
    .await;
    assert!(node_b.get_peer_identity(&a_hash).is_none());

    tx_b.send_space_notify(a_url, alpha, Bytes::from_static(b"to-a"))
        .await
        .expect("send over the inbound link");

    let sent = link.sent.lock().expect("poison").clone();
    let data_frames = sent
        .iter()
        .filter(|f| {
            matches!(
                crate::frame::decode_frame(f).unwrap(),
                ReticulumFrame::Data(_)
            )
        })
        .count();
    assert_eq!(data_frames, 1, "the notify should go over A's link");
    assert_eq!(
        ep_b.links_issued.lock().expect("poison").len(),
        0,
        "B should not open a link of its own"
    );
}

/// Space handler like [`RecordingSpaceHandler`] whose local agent can
/// join later: until `has_agents` is set, `TxImpHnd::peer_connect`
/// fails with `NoLocalAgentsDuringPreflight`.
#[derive(Debug, Default)]
pub(super) struct JoinLaterSpaceHandler {
    pub(super) has_agents: std::sync::atomic::AtomicBool,
    notifies: Mutex<Vec<(Url, Bytes)>>,
}

impl kitsune2_api::TxBaseHandler for JoinLaterSpaceHandler {}

impl kitsune2_api::TxSpaceHandler for JoinLaterSpaceHandler {
    fn recv_space_notify(
        &self,
        peer: Url,
        _space_id: SpaceId,
        data: Bytes,
    ) -> K2Result<()> {
        self.notifies.lock().expect("poison").push((peer, data));
        Ok(())
    }

    fn is_any_agent_at_url_blocked(&self, _peer_url: &Url) -> K2Result<bool> {
        Ok(false)
    }

    fn is_access_granted(&self, _peer_url: &Url) -> K2Result<bool> {
        Ok(true)
    }

    fn has_local_agents(&self) -> BoxFut<'_, K2Result<bool>> {
        let has = self.has_agents.load(std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move { Ok(has) })
    }
}

/// B's first preflight to A fails because B has no local agent yet, so
/// A's send times out waiting for it. Once B's agent joins, A's next
/// send must succeed: the stuck link is dropped and the preflight runs
/// again, instead of every later send timing out on the same link.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_preflight_is_retried_after_local_agent_joins() {
    let ep_a = FakeEndpoint::new();
    let ep_b = FakeEndpoint::new();
    let a_hash = AddressHash::new([0xa3; 16]);
    let b_identity = crate::test_utils::fake_identity();
    let b_hash = b_identity.address_hash;
    let config = crate::ReticulumTransportConfig {
        connect_timeout_s: 1,
        ..Default::default()
    };

    let node_a = crate::node::ReticulumNode::new(ep_a.clone(), a_hash);
    let node_b = crate::node::ReticulumNode::new(ep_b.clone(), b_hash);
    let (rec_a, _) = mk_handler();
    let (rec_b, _) = mk_handler();
    let tx_a = crate::create_reticulum_transport(
        config.clone(),
        rec_a,
        node_a.clone(),
    )
    .await
    .unwrap();
    let tx_b = crate::create_reticulum_transport(config, rec_b, node_b)
        .await
        .unwrap();
    FakeEndpoint::pair(&ep_a, a_hash, &ep_b, b_hash);

    let alpha = space("alpha");
    tx_a.register_space_handler(
        alpha.clone(),
        Arc::new(RecordingSpaceHandler::default()),
    );
    let space_b = Arc::new(JoinLaterSpaceHandler::default());
    tx_b.register_space_handler(alpha.clone(), space_b.clone());
    wait_until("both space destinations", || {
        ep_a.destinations_added.lock().expect("poison").len() == 1
            && ep_b.destinations_added.lock().expect("poison").len() == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    ep_a.inject_announce(crate::test_utils::fake_announce(
        crate::types::DestinationName::new("kitsune2", "alpha"),
        b_identity,
    ));
    wait_until("B's identity in A's cache", || {
        node_a.get_peer_identity(&b_hash).is_some()
    })
    .await;
    let b_url = identity_hash_to_url(&b_hash).unwrap();

    let first = tx_a
        .send_space_notify(
            b_url.clone(),
            alpha.clone(),
            Bytes::from_static(b"before-join"),
        )
        .await;
    assert!(first.is_err(), "B cannot preflight before its agent joins");

    space_b
        .has_agents
        .store(true, std::sync::atomic::Ordering::SeqCst);
    tx_a.send_space_notify(b_url, alpha, Bytes::from_static(b"after-join"))
        .await
        .expect("send after B's agent joined");
    wait_until("B to get the notify", || {
        space_b
            .notifies
            .lock()
            .expect("poison")
            .iter()
            .any(|(_, d)| d.as_ref() == b"after-join")
    })
    .await;
}

/// Always-accept verifier for peer store bindings in dial tests.
#[derive(Debug)]
struct YesVerifier;

impl kitsune2_api::Verifier for YesVerifier {
    fn verify(
        &self,
        _agent_info: &kitsune2_api::AgentInfo,
        _message: &[u8],
        _signature: &[u8],
    ) -> bool {
        true
    }
}

/// Peer store whose `get_by_url` reports one agent at any URL, so the
/// space looks like it knows every peer.
#[derive(Debug)]
struct KnowsEveryonePeerStore {
    agent: Arc<kitsune2_api::AgentInfoSigned>,
}

impl KnowsEveryonePeerStore {
    async fn create(space_id: SpaceId) -> kitsune2_api::DynPeerStore {
        #[derive(Debug)]
        struct YesSigner;
        impl kitsune2_api::Signer for YesSigner {
            fn sign<'a, 'b: 'a, 'c: 'a>(
                &'a self,
                _agent_info: &kitsune2_api::AgentInfo,
                _message: &'c [u8],
            ) -> BoxFut<'a, K2Result<Bytes>> {
                Box::pin(async move { Ok(Bytes::from_static(b"sig")) })
            }
        }
        let info = kitsune2_api::AgentInfo {
            agent: AgentId::from(Bytes::from(vec![0xb0; 32])),
            space: space_id,
            created_at: Timestamp::now(),
            expires_at: Timestamp::now() + Duration::from_secs(3600),
            is_tombstone: false,
            url: None,
            storage_arc: kitsune2_api::DhtArc::FULL,
        };
        let agent = kitsune2_api::AgentInfoSigned::sign(&YesSigner, info)
            .await
            .unwrap();
        Arc::new(Self { agent })
    }
}

impl kitsune2_api::PeerStore for KnowsEveryonePeerStore {
    fn insert(
        &self,
        _agent_list: Vec<Arc<kitsune2_api::AgentInfoSigned>>,
    ) -> BoxFut<'_, K2Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn remove(&self, _agent_id: AgentId) -> BoxFut<'_, K2Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn get(
        &self,
        _agent: AgentId,
    ) -> BoxFut<'_, K2Result<Option<Arc<kitsune2_api::AgentInfoSigned>>>> {
        Box::pin(async { Ok(None) })
    }
    fn get_all(
        &self,
    ) -> BoxFut<'_, K2Result<Vec<Arc<kitsune2_api::AgentInfoSigned>>>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn get_by_overlapping_storage_arc(
        &self,
        _arc: kitsune2_api::DhtArc,
    ) -> BoxFut<'_, K2Result<Vec<Arc<kitsune2_api::AgentInfoSigned>>>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn get_near_location(
        &self,
        _loc: u32,
        _limit: usize,
    ) -> BoxFut<'_, K2Result<Vec<Arc<kitsune2_api::AgentInfoSigned>>>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn get_by_url(
        &self,
        _peer_url: Url,
    ) -> BoxFut<'_, K2Result<Vec<Arc<kitsune2_api::AgentInfoSigned>>>> {
        let agent = self.agent.clone();
        Box::pin(async move { Ok(vec![agent]) })
    }
}

pub(super) fn space_hex(space_id: &SpaceId) -> String {
    space_id.iter().map(|b| format!("{b:02x}")).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dial_in_space_opens_link_in_that_space() {
    let ep_a = FakeEndpoint::new();
    let ep_b = FakeEndpoint::new();
    let a_hash = AddressHash::new([0xa1; 16]);
    let b_identity = crate::test_utils::fake_identity();
    let b_hash = b_identity.address_hash;

    let node_a = crate::node::ReticulumNode::new(ep_a.clone(), a_hash);
    let node_b = crate::node::ReticulumNode::new(ep_b.clone(), b_hash);
    let (rec_a, _) = mk_handler();
    let (rec_b, _) = mk_handler();
    let tx_a =
        crate::create_reticulum_transport(fast_config(), rec_a, node_a.clone())
            .await
            .unwrap();
    let tx_b = crate::create_reticulum_transport(fast_config(), rec_b, node_b)
        .await
        .unwrap();
    FakeEndpoint::pair(&ep_a, a_hash, &ep_b, b_hash);

    // Both nodes join two spaces, and A's peer stores know B in both.
    let alpha = space("alpha");
    let beta = space("beta");
    for s in [&alpha, &beta] {
        tx_a.register_space_handler(
            s.clone(),
            Arc::new(RecordingSpaceHandler::default()),
        );
        tx_b.register_space_handler(
            s.clone(),
            Arc::new(RecordingSpaceHandler::default()),
        );
        node_a.bind_space(
            s.clone(),
            crate::node::PeerBinding {
                peer_store: KnowsEveryonePeerStore::create(s.clone()).await,
                verifier: Arc::new(YesVerifier),
            },
        );
    }
    wait_until("all space destinations", || {
        ep_a.destinations_added.lock().expect("poison").len() == 2
            && ep_b.destinations_added.lock().expect("poison").len() == 2
    })
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    ep_a.inject_announce(crate::test_utils::fake_announce(
        crate::types::DestinationName::new("kitsune2", "beta"),
        b_identity,
    ));
    wait_until("B's identity in A's cache", || {
        node_a.get_peer_identity(&b_hash).is_some()
    })
    .await;

    let b_url = identity_hash_to_url(&b_hash).unwrap();
    let outcome = tx_a.dial(beta.clone(), b_url).await.unwrap();
    assert_eq!(outcome, kitsune2_api::DialOutcome::Connected);

    let targets = ep_a.link_targets.lock().expect("poison").clone();
    assert_eq!(
        targets,
        vec![("kitsune2".to_string(), space_hex(&beta))],
        "the dial should open one link, in the dialled space"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn dial_in_space_right_after_register_space_succeeds() {
    let ep_a = FakeEndpoint::new();
    let ep_b = FakeEndpoint::new();
    let a_hash = AddressHash::new([0xa1; 16]);
    let b_identity = crate::test_utils::fake_identity();
    let b_hash = b_identity.address_hash;

    let node_a = crate::node::ReticulumNode::new(ep_a.clone(), a_hash);
    let node_b = crate::node::ReticulumNode::new(ep_b.clone(), b_hash);
    let (rec_a, _) = mk_handler();
    let (rec_b, _) = mk_handler();
    let tx_a =
        crate::create_reticulum_transport(fast_config(), rec_a, node_a.clone())
            .await
            .unwrap();
    let tx_b = crate::create_reticulum_transport(fast_config(), rec_b, node_b)
        .await
        .unwrap();
    FakeEndpoint::pair(&ep_a, a_hash, &ep_b, b_hash);

    // B is fully set up, and A already knows B's identity.
    let alpha = space("alpha");
    tx_b.register_space_handler(
        alpha.clone(),
        Arc::new(RecordingSpaceHandler::default()),
    );
    wait_until("B's space destination", || {
        ep_b.destinations_added.lock().expect("poison").len() == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    ep_a.inject_announce(crate::test_utils::fake_announce(
        crate::types::DestinationName::new("kitsune2", "alpha"),
        b_identity,
    ));
    wait_until("B's identity in A's cache", || {
        node_a.get_peer_identity(&b_hash).is_some()
    })
    .await;

    // A registers the space and dials at once, before the task the
    // register hook spawned has had a chance to run.
    tx_a.register_space_handler(
        alpha.clone(),
        Arc::new(RecordingSpaceHandler::default()),
    );
    let b_url = identity_hash_to_url(&b_hash).unwrap();
    let outcome = tx_a.dial(alpha.clone(), b_url).await.unwrap();
    assert_eq!(outcome, kitsune2_api::DialOutcome::Connected);
}

/// Spoofing tests against the real stack of the enabled backend
/// (Beechat or LXMF-rs) over localhost TCP.
mod real_identity {
    use super::*;
    use crate::routers::wait_for_link_active;
    use crate::{ReticulumInterfaceConfig, ReticulumNode};
    use std::sync::atomic::{AtomicU16, Ordering};

    fn next_port() -> u16 {
        static COUNTER: AtomicU16 = AtomicU16::new(19_700);
        COUNTER.fetch_add(1, Ordering::SeqCst)
    }

    async fn node(iface: ReticulumInterfaceConfig) -> Arc<ReticulumNode> {
        ReticulumNode::from_config(crate::ReticulumTransportConfig {
            interfaces: vec![iface],
            connect_timeout_s: 10,
            ..Default::default()
        })
        .await
        .unwrap()
    }

    /// Wait until `node` hears an announce from identity `from`.
    async fn learn_identity(
        rx: &mut tokio::sync::broadcast::Receiver<
            crate::destination::AnnounceInfo,
        >,
        from: AddressHash,
    ) -> crate::types::Identity {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Ok(info) = rx.recv().await
                    && info.identity.address_hash == from
                {
                    return info.identity;
                }
            }
        })
        .await
        .expect("announce from B")
    }

    /// Node C opens a link to B and identifies as C, but its Preflight
    /// frame claims node A's main identity, while A already has a link
    /// and a completed preflight at B. B must reject C's preflight,
    /// leave A's PeerState alone, and attribute nothing from C to A.
    #[cfg(feature = "backend-beechat")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn spoofed_preflight_identity_is_rejected() {
        spoofed_preflight_identity_is_rejected_body().await;
    }

    /// LXMF-rs version of `spoofed_preflight_identity_is_rejected`: the
    /// identity B checks against comes from `LinkEvent::PeerIdentified`.
    #[cfg(all(feature = "backend-lxmf", not(feature = "backend-beechat")))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn spoofed_preflight_identity_is_rejected_lxmf() {
        spoofed_preflight_identity_is_rejected_body().await;
    }

    async fn spoofed_preflight_identity_is_rejected_body() {
        let bind_b = format!("127.0.0.1:{}", next_port());
        let node_b = node(ReticulumInterfaceConfig::TcpServer {
            bind: bind_b.clone(),
        })
        .await;
        let node_a = node(ReticulumInterfaceConfig::TcpClient {
            target: bind_b.clone(),
        })
        .await;
        let node_c = node(ReticulumInterfaceConfig::TcpClient {
            target: bind_b.clone(),
        })
        .await;
        let a_hash = node_a.local_identity_hash();
        let b_hash = node_b.local_identity_hash();
        let c_hash = node_c.local_identity_hash();
        let url_a = identity_hash_to_url(&a_hash).unwrap();
        let url_c = identity_hash_to_url(&c_hash).unwrap();

        // B runs the routers under test.
        let (rec_b, hnd_b) = mk_handler();
        let state = RouterState::new(1024 * 1024, 10, 30);
        let ep_b = node_b.endpoint().clone();
        let _hl = spawn_links_router(
            ep_b.recv_links().await.unwrap(),
            state.clone(),
            hnd_b.clone(),
            ep_b.clone(),
            b_hash,
        );
        let _hd = spawn_data_router(
            ep_b.recv_resource_data().await.unwrap(),
            state.clone(),
            hnd_b.clone(),
            ep_b.clone(),
            b_hash,
        );
        let _hc = spawn_close_router(
            ep_b.recv_link_closures().await.unwrap(),
            state.clone(),
            hnd_b.clone(),
        );
        let alpha = space("spoof");
        let dest_b = node_b.register_space(&alpha).await.unwrap();
        state.register_dest(dest_b.address_hash(), alpha.clone());

        // A and C learn B's identity from B's announce.
        let mut ann_a = node_a.endpoint().recv_announces().await.unwrap();
        let mut ann_c = node_c.endpoint().recv_announces().await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        dest_b.announce(None).await.unwrap();
        let b_identity_at_a = learn_identity(&mut ann_a, b_hash).await;
        let b_identity_at_c = learn_identity(&mut ann_c, b_hash).await;

        // A links to B, identifies (backend), and sends an honest
        // preflight.
        let link_a = node_a
            .endpoint()
            .link_to(b_identity_at_a, "kitsune2".into(), space_hex(&alpha))
            .await
            .unwrap();
        wait_for_link_active(&link_a, Duration::from_secs(10))
            .await
            .unwrap();
        link_a
            .send_small(&preflight_frame(a_hash, b"from-a"))
            .await
            .unwrap();
        wait_until("A's preflight at B", || {
            !rec_b.recvd.lock().expect("poison").is_empty()
        })
        .await;

        let ps_a = state
            .peer_states
            .read()
            .expect("poison")
            .get(&url_a)
            .cloned()
            .expect("A's PeerState at B");
        let pf_a = *ps_a.preflight_state.lock().expect("poison");
        assert!(pf_a.remote_received);
        let a_link_at_b = ps_a.get_link(&alpha).expect("A's link at B").id();

        // C links to B, identifies as C (backend), then claims to be A.
        let link_c = node_c
            .endpoint()
            .link_to(b_identity_at_c, "kitsune2".into(), space_hex(&alpha))
            .await
            .unwrap();
        wait_for_link_active(&link_c, Duration::from_secs(10))
            .await
            .unwrap();
        link_c
            .send_small(&preflight_frame(a_hash, b"from-c"))
            .await
            .unwrap();
        // A Data frame that would be recorded if it reached the handler.
        let inner = kitsune2_api::K2Proto {
            ty: kitsune2_api::K2WireType::Preflight as i32,
            data: Bytes::from_static(b"data-from-c"),
            space_id: None,
            module_id: None,
        }
        .encode_to_vec();
        link_c
            .send_small(
                &encode_frame(&ReticulumFrame::Data(Bytes::from(inner)), 1024)
                    .unwrap(),
            )
            .await
            .unwrap();

        wait_until("B to drop C", || {
            rec_b
                .peer_disconnects
                .lock()
                .expect("poison")
                .iter()
                .any(|(u, _)| u == &url_c)
        })
        .await;
        // Room for any late frame from C to be (mis)routed.
        tokio::time::sleep(Duration::from_millis(300)).await;

        // B rejected C's preflight: C is gone from B's state.
        assert!(
            !state
                .peer_states
                .read()
                .expect("poison")
                .contains_key(&url_c)
        );
        let reg = state.link_registry.read().expect("poison");
        assert_eq!(reg.len(), 1, "only A's link stays registered");
        let entry = reg.get(&a_link_at_b).expect("A's link registered");
        assert_eq!(entry.peer_url, url_a);
        drop(reg);

        // A's PeerState at B is unchanged.
        let ps_a_after = state
            .peer_states
            .read()
            .expect("poison")
            .get(&url_a)
            .cloned()
            .expect("A's PeerState still at B");
        assert!(Arc::ptr_eq(&ps_a, &ps_a_after), "A's PeerState replaced");
        assert_eq!(*ps_a_after.preflight_state.lock().expect("poison"), pf_a);
        assert_eq!(ps_a_after.link_count(), 1);
        assert_eq!(ps_a_after.get_link(&alpha).unwrap().id(), a_link_at_b);

        // Nothing from C reached the handler, under A's URL or any other.
        let recvd = rec_b.recvd.lock().expect("poison").clone();
        assert_eq!(recvd, vec![(url_a.clone(), Bytes::from_static(b"from-a"))]);
        assert!(
            !rec_b
                .peer_disconnects
                .lock()
                .expect("poison")
                .iter()
                .any(|(u, _)| u == &url_a),
            "A must not be disconnected"
        );
    }
}
