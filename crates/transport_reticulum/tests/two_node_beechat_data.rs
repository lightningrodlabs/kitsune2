//! End-to-end functional test: two full Beechat-backed
//! `ReticulumTransport`s exchange a kitsune2 space-notify payload over
//! localhost TCP.
//!
//! Mirrors [`two_node_data.rs`] (LXMF-rs), but driven against the
//! Beechat crate. The LXMF test uses an in-process `InterfaceChannel`
//! loopback — Beechat exposes no equivalent test channel on its
//! `InterfaceManager`, so we use real TCP interfaces on distinct
//! 127.0.0.1 ports. Same end-to-end path otherwise:
//!
//! ```text
//!   A.send_space_notify(b_url, space, payload)
//!     -> DefaultTransport encodes K2Proto
//!        -> ReticulumTransport::send
//!           -> RealEndpoint::link_to (Beechat Link request)
//!              -> [TCP] -> B's Beechat Transport
//!                 -> in_link_events Activated
//!                    -> spawn_links_router -> peer_connect + preflight
//!           -> start_preflight (A side)
//!           -> send_over_link:
//!                ≤ MDU -> Link::send_small -> Transport::send_packet
//!                >  MDU -> Endpoint::send_resource  (Beechat: errors)
//!              -> [TCP] -> B
//!                 -> LinkEvent::Data
//!                    -> spawn_data_router
//!                       -> ReticulumFrame::Data (after preflight ready)
//!                          -> TxImpHnd::recv_data
//!                             -> TxSpaceHandler::recv_space_notify  ← target
//! ```
//!
//! Beechat backend only.

#![cfg(feature = "backend-beechat")]

use bytes::Bytes;
use kitsune2_api::{
    BoxFut, DynTxHandler, K2Result, SpaceId, TxBaseHandler, TxHandler,
    TxSpaceHandler, Url,
};
use kitsune2_transport_reticulum::{
    ReticulumInterfaceConfig, ReticulumNode, ReticulumTransportConfig,
    internal_testing,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

// ---------------------------------------------------------------------------
// Recording handlers (identical to the LXMF test harness — the
// kitsune2 TxHandler / TxSpaceHandler traits are backend-agnostic).
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct RecHandler {
    peer_connects: Mutex<Vec<Url>>,
    peer_disconnects: Mutex<Vec<(Url, Option<String>)>>,
}

impl TxBaseHandler for RecHandler {
    fn peer_connect(&self, peer: Url) -> K2Result<()> {
        self.peer_connects.lock().unwrap().push(peer);
        Ok(())
    }
    fn peer_disconnect(&self, peer: Url, reason: Option<String>) {
        self.peer_disconnects.lock().unwrap().push((peer, reason));
    }
}

impl TxHandler for RecHandler {}

#[derive(Debug, Default)]
struct RecSpaceHandler {
    notifies: Mutex<Vec<(Url, SpaceId, Bytes)>>,
    /// While true, `recv_space_notify` blocks, which stalls the
    /// transport's data router.
    stalled: Mutex<bool>,
    unstalled: Condvar,
}

impl RecSpaceHandler {
    fn set_stalled(&self, stalled: bool) {
        *self.stalled.lock().expect("poison") = stalled;
        self.unstalled.notify_all();
    }
}

impl TxBaseHandler for RecSpaceHandler {}

impl TxSpaceHandler for RecSpaceHandler {
    fn recv_space_notify(
        &self,
        peer: Url,
        space_id: SpaceId,
        data: Bytes,
    ) -> K2Result<()> {
        let stalled = self.stalled.lock().expect("poison");
        drop(
            self.unstalled
                .wait_while(stalled, |stalled| *stalled)
                .expect("poison"),
        );
        self.notifies.lock().unwrap().push((peer, space_id, data));
        Ok(())
    }
    fn is_any_agent_at_url_blocked(&self, _peer_url: &Url) -> K2Result<bool> {
        Ok(false)
    }
    // These tests exercise the transport, not access decisions, so every
    // peer counts as granted (the kitsune2 access gate would otherwise
    // drop non-preflight frames from ungranted peers).
    fn is_access_granted(&self, _peer_url: &Url) -> K2Result<bool> {
        Ok(true)
    }
    fn has_local_agents(&self) -> BoxFut<'_, K2Result<bool>> {
        Box::pin(async { Ok(true) })
    }
}

// ---------------------------------------------------------------------------
// Harness.
// ---------------------------------------------------------------------------

/// Allocate a unique-in-process port so concurrent test runs don't
/// collide. Starts above the IANA ephemeral range to avoid system
/// allocations.
fn next_port() -> u16 {
    static COUNTER: AtomicU16 = AtomicU16::new(19_500);
    COUNTER.fetch_add(1, Ordering::SeqCst)
}

fn make_config(
    interfaces: Vec<ReticulumInterfaceConfig>,
) -> ReticulumTransportConfig {
    ReticulumTransportConfig {
        interfaces,
        identity_path: None,
        max_frame_bytes: 1024 * 1024,
        connect_timeout_s: 10,
        // Tight enough for the test to see an announce within a couple
        // of cycles.
        announce_interval_s: 1,
        link_idle_timeout_s: 60,
        chunk_reassembly_timeout_s: 30,
        beechat: Default::default(),
        lxmf: Default::default(),
    }
}

/// Two Beechat-backed transports joined to one space over localhost
/// TCP, with identity caches populated in both directions.
struct Pair {
    node_a: Arc<ReticulumNode>,
    node_b: Arc<ReticulumNode>,
    h_a: Arc<RecHandler>,
    h_b: Arc<RecHandler>,
    trans_a: kitsune2_api::DynTransport,
    trans_b: kitsune2_api::DynTransport,
    space: SpaceId,
    space_b: Arc<RecSpaceHandler>,
}

async fn setup_pair(space_name: &'static [u8]) -> Pair {
    let port_a = next_port();
    let port_b = next_port();
    let bind_a = format!("127.0.0.1:{port_a}");
    let bind_b = format!("127.0.0.1:{port_b}");

    // Asymmetric wiring: A listens, B listens + dials A. With Beechat
    // this is enough for announces to propagate both directions.
    let cfg_a = make_config(vec![ReticulumInterfaceConfig::TcpServer {
        bind: bind_a.clone(),
    }]);
    let cfg_b = make_config(vec![
        ReticulumInterfaceConfig::TcpServer {
            bind: bind_b.clone(),
        },
        ReticulumInterfaceConfig::TcpClient {
            target: bind_a.clone(),
        },
    ]);

    let node_a = ReticulumNode::from_config(cfg_a.clone())
        .await
        .expect("node A");
    let node_b = ReticulumNode::from_config(cfg_b.clone())
        .await
        .expect("node B");

    // Give the TCP interfaces a beat to finish handshaking. Without
    // this, the first announce we publish can race the dial.
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Record kitsune2-layer callbacks.
    let h_a = Arc::new(RecHandler::default());
    let h_b = Arc::new(RecHandler::default());
    let dyn_a: DynTxHandler = h_a.clone();
    let dyn_b: DynTxHandler = h_b.clone();

    // Build full DynTransports — kicks off the announce listener,
    // links router, data router, close router, and bootstrap drain.
    let trans_a = internal_testing::create_transport(
        cfg_a.clone(),
        dyn_a,
        node_a.clone(),
    )
    .await
    .expect("trans A");
    let trans_b = internal_testing::create_transport(
        cfg_b.clone(),
        dyn_b,
        node_b.clone(),
    )
    .await
    .expect("trans B");

    // Register the space on both sides; this starts the per-space
    // announce publisher tasks.
    let space = SpaceId::from(Bytes::from_static(space_name));
    let space_a = Arc::new(RecSpaceHandler::default());
    let space_b = Arc::new(RecSpaceHandler::default());
    let _ = trans_a.register_space_handler(space.clone(), space_a);
    let _ = trans_b.register_space_handler(space.clone(), space_b.clone());

    // Wait for at least one announce cycle so the identity caches
    // populate in both directions. `announce_interval_s = 1` plus
    // Beechat's own announce scheduling — a couple of seconds covers
    // it comfortably on localhost.
    tokio::time::sleep(Duration::from_secs(3)).await;

    Pair {
        node_a,
        node_b,
        h_a,
        h_b,
        trans_a,
        trans_b,
        space,
        space_b,
    }
}

impl Pair {
    /// Poll B's space handler until a notify surfaces.
    async fn wait_for_notify_at_b(&self) {
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        loop {
            if !self.space_b.notifies.lock().expect("poison").is_empty() {
                return;
            }
            if std::time::Instant::now() >= deadline {
                let a_pcs =
                    self.h_a.peer_connects.lock().expect("poison").len();
                let b_pcs =
                    self.h_b.peer_connects.lock().expect("poison").len();
                panic!(
                    "timed out waiting for B's recv_space_notify. \
                     A.peer_connects={a_pcs}, B.peer_connects={b_pcs}",
                );
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

// ---------------------------------------------------------------------------
// The tests.
// ---------------------------------------------------------------------------

/// End-to-end data roundtrip on the Beechat backend: A's
/// `send_space_notify(...)` surfaces on B's
/// `TxSpaceHandler::recv_space_notify` through the real Beechat
/// transport over localhost TCP.
///
/// This exercises every piece the smoke test in `two_node_beechat.rs`
/// does *not*: announce propagation, identity-cache population,
/// outbound-link establishment, preflight handshake, and ≤ MDU data
/// delivery via `Link::send_small`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn data_roundtrip_a_to_b_beechat() {
    let pair = setup_pair(b"beechat-e2e").await;

    // Build B's URL so A knows whom to link to.
    let b_hash = pair.node_b.local_identity_hash();
    let b_url = internal_testing::identity_hash_to_url(&b_hash).expect("b url");

    // Fire the notify. Payload sized well below the 2048-byte
    // Beechat PACKET_MDU so the `Link::send_small` path is exercised.
    let payload = Bytes::from_static(b"hello, kitsune over Beechat Reticulum");
    pair.trans_a
        .send_space_notify(b_url.clone(), pair.space.clone(), payload.clone())
        .await
        .expect("send_space_notify");

    pair.wait_for_notify_at_b().await;

    let notifies = pair.space_b.notifies.lock().expect("poison");
    assert_eq!(notifies.len(), 1, "expected exactly one notify on B");
    let (_peer, sid, data) = &notifies[0];
    assert_eq!(sid, &pair.space);
    assert_eq!(data, &payload);
}

/// B learns who A is from the RNS identify exchange on A's inbound
/// link: the frame A sends surfaces at B under A's main URL, and B
/// lists A among its connected peers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inbound_peer_known_after_remote_identified() {
    let pair = setup_pair(b"beechat-identify").await;

    let a_url = internal_testing::identity_hash_to_url(
        &pair.node_a.local_identity_hash(),
    )
    .expect("a url");
    let b_url = internal_testing::identity_hash_to_url(
        &pair.node_b.local_identity_hash(),
    )
    .expect("b url");

    pair.trans_a
        .send_space_notify(
            b_url,
            pair.space.clone(),
            Bytes::from_static(b"who am I"),
        )
        .await
        .expect("send_space_notify");

    pair.wait_for_notify_at_b().await;

    let notifies = pair.space_b.notifies.lock().expect("poison").clone();
    assert_eq!(notifies.len(), 1, "expected exactly one notify on B");
    assert_eq!(notifies[0].0, a_url, "B attributes the frame to A's URL");

    let connected = pair.trans_b.get_connected_peers().await.expect("peers");
    assert_eq!(connected, vec![a_url], "B lists A as its one peer");
}

/// A burst of frames that arrives while B's consumer is stalled is
/// held, not dropped.
///
/// B's space handler is blocked while A
/// sends more frames than the bridge's data channel holds. The Beechat
/// link-event broadcast then has to buffer the rest until B drains.
/// When that broadcast was 16 deep, the bridge lagged and the overflow
/// was lost for good: Reticulum link packets are not retransmitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn burst_while_receiver_stalled_is_not_lost_beechat() {
    const FRAMES: usize = 400;

    let pair = setup_pair(b"beechat-burst").await;
    let b_url = internal_testing::identity_hash_to_url(
        &pair.node_b.local_identity_hash(),
    )
    .expect("b url");

    // Open the link and finish the preflight before the burst.
    pair.trans_a
        .send_space_notify(
            b_url.clone(),
            pair.space.clone(),
            Bytes::from_static(b"warm-up"),
        )
        .await
        .expect("send warm-up");
    pair.wait_for_notify_at_b().await;

    // Stall B's data router inside `recv_space_notify`.
    pair.space_b.set_stalled(true);
    for i in 0..FRAMES {
        pair.trans_a
            .send_space_notify(
                b_url.clone(),
                pair.space.clone(),
                Bytes::from(format!("frame {i}")),
            )
            .await
            .expect("send burst frame");
    }
    // Let B's Beechat transport take in the whole burst.
    tokio::time::sleep(Duration::from_secs(2)).await;
    pair.space_b.set_stalled(false);

    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        let got = pair.space_b.notifies.lock().expect("poison").len();
        if got == FRAMES + 1 {
            break;
        }
        if std::time::Instant::now() >= deadline {
            panic!("B received {got} of {} frames", FRAMES + 1);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
