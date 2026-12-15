//! Link lifecycle and preflight recovery, over two transports wired
//! together with paired fake endpoints.

use super::routers::{RecordingHandler, RecordingSpaceHandler, wait_until};
use crate::frame::{ReticulumFrame, decode_frame};
use crate::test_utils::FakeEndpoint;
use crate::test_utils::harness::FakeLink;
use crate::types::AddressHash;
use crate::url::identity_hash_to_url;
use bytes::Bytes;
use kitsune2_api::{DynTransport, SpaceId, Url};
use std::sync::Arc;
use std::time::Duration;

fn space(s: &str) -> SpaceId {
    SpaceId::from(Bytes::copy_from_slice(s.as_bytes()))
}

/// Two transports, A and B, on paired fake endpoints. Both joined the
/// given spaces, and A knows B's identity, so A can open links to B.
pub(super) struct Pair {
    pub ep_a: Arc<FakeEndpoint>,
    pub ep_b: Arc<FakeEndpoint>,
    pub rec_a: Arc<RecordingHandler>,
    pub rec_b: Arc<RecordingHandler>,
    pub tx_a: DynTransport,
    pub tx_b: DynTransport,
    pub a_url: Url,
    pub b_url: Url,
}

pub(super) async fn pair(spaces: &[&str], connect_timeout_s: u32) -> Pair {
    let ep_a = FakeEndpoint::new();
    let ep_b = FakeEndpoint::new();
    let a_hash = AddressHash::new([0xa7; 16]);
    let b_identity = crate::test_utils::fake_identity();
    let b_hash = b_identity.address_hash;
    let config = crate::ReticulumTransportConfig {
        connect_timeout_s,
        ..Default::default()
    };

    let node_a = crate::node::ReticulumNode::new(ep_a.clone(), a_hash);
    let node_b = crate::node::ReticulumNode::new(ep_b.clone(), b_hash);
    let (rec_a, _) = super::routers::mk_handler();
    let (rec_b, _) = super::routers::mk_handler();
    let tx_a = crate::create_reticulum_transport(
        config.clone(),
        rec_a.clone(),
        node_a.clone(),
    )
    .await
    .unwrap();
    let tx_b = crate::create_reticulum_transport(config, rec_b.clone(), node_b)
        .await
        .unwrap();
    FakeEndpoint::pair(&ep_a, a_hash, &ep_b, b_hash);

    for s in spaces {
        tx_a.register_space_handler(
            space(s),
            Arc::new(RecordingSpaceHandler::default()),
        );
        tx_b.register_space_handler(
            space(s),
            Arc::new(RecordingSpaceHandler::default()),
        );
    }
    wait_until("all space destinations", || {
        ep_a.destinations_added.lock().expect("poison").len() == spaces.len()
            && ep_b.destinations_added.lock().expect("poison").len()
                == spaces.len()
    })
    .await;
    // `register_dest` runs right after `add_destination` returns.
    tokio::time::sleep(Duration::from_millis(50)).await;

    ep_a.inject_announce(crate::test_utils::fake_announce(
        crate::types::DestinationName::new("kitsune2", spaces[0]),
        b_identity,
    ));
    wait_until("B's identity in A's cache", || {
        node_a.get_peer_identity(&b_hash).is_some()
    })
    .await;

    Pair {
        ep_a,
        ep_b,
        rec_a,
        rec_b,
        tx_a,
        tx_b,
        a_url: identity_hash_to_url(&a_hash).unwrap(),
        b_url: identity_hash_to_url(&b_hash).unwrap(),
    }
}

fn data_frames(link: &FakeLink) -> usize {
    link.sent
        .lock()
        .expect("poison")
        .iter()
        .filter(|f| matches!(decode_frame(f).unwrap(), ReticulumFrame::Data(_)))
        .count()
}

/// A send to a peer that is already ready, in a space with no link yet,
/// opens a new link. Nothing may go out on that link before it is
/// `Active`: both backends' sends are fire-and-forget, so frames sent
/// on a `Pending` link are lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn send_waits_for_new_link_to_become_active() {
    let p = pair(&["alpha", "beta"], 5).await;
    p.tx_a.dial(space("alpha"), p.b_url.clone()).await.unwrap();

    p.ep_a
        .new_links_pending
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let tx_a = p.tx_a.clone();
    let b_url = p.b_url.clone();
    let send = tokio::spawn(async move {
        tx_a.send_space_notify(
            b_url,
            space("beta"),
            Bytes::from_static(b"in-beta"),
        )
        .await
    });
    wait_until("the beta link to open", || {
        p.ep_a.links_issued.lock().expect("poison").len() == 2
    })
    .await;
    let beta_link = p.ep_a.links_issued.lock().expect("poison")[1].clone();

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!send.is_finished(), "send must wait for the link");
    assert_eq!(
        beta_link.sent.lock().expect("poison").len(),
        0,
        "nothing may go out on a Pending link"
    );

    beta_link.set_status(crate::destination::LinkStatus::Active);
    tokio::time::timeout(Duration::from_secs(5), send)
        .await
        .expect("send completes once the link is Active")
        .unwrap()
        .expect("send succeeds");
    assert_eq!(data_frames(&beta_link), 1);
}

fn preflights_sent(link: &FakeLink) -> usize {
    link.sent
        .lock()
        .expect("poison")
        .iter()
        .filter(|f| {
            matches!(decode_frame(f).unwrap(), ReticulumFrame::Preflight { .. })
        })
        .count()
}

/// Case A: A's preflight is lost and B's arrives. A is ready, B is not.
/// B's preflight asks for A's, so A sends it again and B becomes ready,
/// with no link closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lost_local_preflight_is_resent_when_peer_asks() {
    let p = pair(&["alpha"], 5).await;
    p.ep_a
        .drop_next_preflights
        .store(1, std::sync::atomic::Ordering::SeqCst);

    p.tx_a.dial(space("alpha"), p.b_url.clone()).await.unwrap();
    wait_until("B to get A's preflight", || {
        !p.rec_b.recvd.lock().expect("poison").is_empty()
    })
    .await;

    // B is ready: its send to A completes.
    p.tx_b
        .send_space_notify(
            p.a_url.clone(),
            space("alpha"),
            Bytes::from_static(b"b-ready"),
        )
        .await
        .expect("B is ready");
    let a_link = p.ep_a.links_issued.lock().expect("poison")[0].clone();
    assert!(!*a_link.closed.lock().expect("poison"), "no link closed");
    assert_eq!(preflights_sent(&a_link), 2, "lost one, then the reply");
    assert!(p.rec_a.peer_disconnects.lock().expect("poison").is_empty());
    assert!(p.rec_b.peer_disconnects.lock().expect("poison").is_empty());
}

/// Case B: B's preflight is lost and A's arrives. B is ready, A is not.
/// A's preflight asks for B's, so B sends it again and A's dial
/// completes, with no link closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lost_remote_preflight_is_resent_when_we_ask() {
    let p = pair(&["alpha"], 5).await;
    p.ep_b
        .drop_next_preflights
        .store(1, std::sync::atomic::Ordering::SeqCst);
    // Hold A's link Pending, so B's preflight is sent (and lost) before
    // A's goes out.
    p.ep_a
        .new_links_pending
        .store(true, std::sync::atomic::Ordering::SeqCst);

    let tx_a = p.tx_a.clone();
    let b_url = p.b_url.clone();
    let dial =
        tokio::spawn(async move { tx_a.dial(space("alpha"), b_url).await });
    wait_until("A's link to open and B's preflight to be lost", || {
        p.ep_a.links_issued.lock().expect("poison").len() == 1
            && p.ep_b
                .drop_next_preflights
                .load(std::sync::atomic::Ordering::SeqCst)
                == 0
    })
    .await;
    // Let B's send finish before A's preflight arrives.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let a_link = p.ep_a.links_issued.lock().expect("poison")[0].clone();
    a_link.set_status(crate::destination::LinkStatus::Active);

    tokio::time::timeout(Duration::from_secs(3), dial)
        .await
        .expect("A's dial completes before its preflight wait times out")
        .unwrap()
        .expect("A's dial succeeds");
    assert!(!*a_link.closed.lock().expect("poison"), "no link closed");
    assert!(p.rec_a.peer_disconnects.lock().expect("poison").is_empty());
    assert!(p.rec_b.peer_disconnects.lock().expect("poison").is_empty());
}

/// Two peers that completed the exchange send no more preflights: a
/// reply never asks for a reply, so the two cannot ping-pong.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ready_peers_exchange_no_further_preflights() {
    let p = pair(&["alpha"], 5).await;
    p.tx_a.dial(space("alpha"), p.b_url.clone()).await.unwrap();
    wait_until("B to get A's preflight", || {
        !p.rec_b.recvd.lock().expect("poison").is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    let a_link = p.ep_a.links_issued.lock().expect("poison")[0].clone();
    let counts = || {
        (
            p.rec_a.recvd.lock().expect("poison").len(),
            p.rec_b.recvd.lock().expect("poison").len(),
            preflights_sent(&a_link),
        )
    };
    let before = counts();
    assert!(before.0 <= 2 && before.1 <= 2, "{before:?}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(counts(), before, "no preflights after the exchange");
}

/// A peer that keeps sending preflights that ask for ours gets them
/// verified and answered at most `MAX_PREFLIGHTS_PER_WINDOW` times.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_preflights_are_rate_limited() {
    use crate::peer_state::{MAX_PREFLIGHTS_PER_WINDOW, PeerState};
    use crate::routers::{RegisteredLink, RouterState, spawn_data_router};

    let endpoint = FakeEndpoint::new();
    let (rec, hnd) = super::routers::mk_handler();
    let state = RouterState::new(1024 * 1024, 5, 30);
    let peer_hash = AddressHash::new([0xbb; 16]);
    let peer_url = identity_hash_to_url(&peer_hash).unwrap();
    let link = FakeLink::new(0x11, 0xbb, 0x77);
    let peer_state = PeerState::new();
    peer_state.insert_link(space("alpha"), link.clone());
    state.link_registry.write().expect("poison").insert(
        link.id(),
        RegisteredLink {
            peer_url: peer_url.clone(),
            space_id: space("alpha"),
            link: link.clone(),
        },
    );
    state
        .peer_states
        .write()
        .expect("poison")
        .insert(peer_url, peer_state);

    use crate::destination::{Endpoint, Link};
    let _hd = spawn_data_router(
        endpoint.recv_resource_data().await.unwrap(),
        state.clone(),
        hnd,
        endpoint.clone(),
        AddressHash::new([0xaa; 16]),
    );
    let sent = MAX_PREFLIGHTS_PER_WINDOW as usize * 3;
    for _ in 0..sent {
        endpoint
            .inject_data(
                link.id(),
                super::routers::preflight_frame_with(peer_hash, b"pf", true),
            )
            .await;
        // Let each reply finish, so a reply in flight does not absorb
        // the next request.
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    assert_eq!(
        rec.recvd.lock().expect("poison").len(),
        MAX_PREFLIGHTS_PER_WINDOW as usize,
        "only the admitted preflights are verified"
    );
    assert_eq!(
        preflights_sent(&link),
        MAX_PREFLIGHTS_PER_WINDOW as usize,
        "one reply per admitted preflight"
    );
}

/// Router state, with node A (0xaa) knowing the identity of peer P,
/// over an unpaired fake endpoint.
struct RouterFixture {
    endpoint: Arc<FakeEndpoint>,
    node: Arc<crate::node::ReticulumNode>,
    rec: Arc<RecordingHandler>,
    handler: Arc<kitsune2_api::TxImpHnd>,
    state: crate::routers::RouterState,
    peer_url: Url,
}

fn router_fixture() -> RouterFixture {
    let endpoint = FakeEndpoint::new();
    let node = crate::node::ReticulumNode::new(
        endpoint.clone(),
        AddressHash::new([0xaa; 16]),
    );
    let peer = crate::test_utils::fake_identity();
    node.identity_cache()
        .write()
        .expect("poison")
        .insert(peer.address_hash, peer);
    let (rec, handler) = super::routers::mk_handler();
    let state = crate::routers::RouterState::new(1024 * 1024, 5, 30);
    state.register_dest(AddressHash::new([0x71; 16]), space("alpha"));
    RouterFixture {
        endpoint,
        node,
        rec,
        handler,
        state,
        peer_url: identity_hash_to_url(&peer.address_hash).unwrap(),
    }
}

impl RouterFixture {
    async fn ensure_link(&self, s: &str) -> crate::destination::DynLink {
        crate::routers::ensure_link(
            &self.node,
            &self.handler,
            &self.state,
            &self.peer_url,
            &space(s),
        )
        .await
        .unwrap()
        .0
    }

    fn peer_state(&self) -> Option<Arc<crate::peer_state::PeerState>> {
        self.state
            .peer_states
            .read()
            .expect("poison")
            .get(&self.peer_url)
            .cloned()
    }
}

/// Unregistering a space removes its links from the peer's state, not
/// only from the registry. With the peer's last link gone, the peer is
/// disconnected; a later close of that link changes nothing; and when
/// the space registers again, a fresh link is opened.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unregister_space_removes_its_links_from_peer_state() {
    let fx = router_fixture();
    let link = fx.ensure_link("alpha").await;
    assert_eq!(fx.endpoint.links_issued.lock().expect("poison").len(), 1);

    let removed = crate::routers::unregister_space(
        &fx.state,
        &fx.handler,
        &space("alpha"),
    );
    assert_eq!(removed.len(), 1, "the space's link is handed back to close");
    assert!(fx.peer_state().is_none(), "the peer has no links left");
    assert_eq!(
        fx.rec.peer_disconnects.lock().expect("poison").len(),
        1,
        "the peer is disconnected"
    );
    assert!(fx.state.link_registry.read().expect("poison").is_empty());

    // The backend reports the close later. Nothing changes.
    crate::routers::remove_link(&link.id(), None, &fx.state, &fx.handler).await;
    assert_eq!(fx.rec.peer_disconnects.lock().expect("poison").len(), 1);

    // The space registers again: the next use opens a fresh link.
    fx.state
        .register_dest(AddressHash::new([0x71; 16]), space("alpha"));
    fx.ensure_link("alpha").await;
    assert_eq!(
        fx.endpoint.links_issued.lock().expect("poison").len(),
        2,
        "a fresh link, not the unregistered one"
    );
}

/// Unregistering one space keeps the peer's links in other spaces, and
/// the peer stays connected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unregister_space_keeps_links_in_other_spaces() {
    let fx = router_fixture();
    let peer_state = crate::peer_state::PeerState::new();
    for (s, id) in [("alpha", 0x21u8), ("beta", 0x22)] {
        let link: crate::destination::DynLink = FakeLink::new(id, 0xbb, 0x77);
        peer_state.insert_link(space(s), link.clone());
        fx.state.link_registry.write().expect("poison").insert(
            link.id(),
            crate::routers::RegisteredLink {
                peer_url: fx.peer_url.clone(),
                space_id: space(s),
                link,
            },
        );
    }
    fx.state
        .peer_states
        .write()
        .expect("poison")
        .insert(fx.peer_url.clone(), peer_state.clone());

    crate::routers::unregister_space(&fx.state, &fx.handler, &space("alpha"));
    assert!(peer_state.get_link(&space("alpha")).is_none());
    assert!(peer_state.get_link(&space("beta")).is_some());
    assert!(fx.peer_state().is_some());
    assert!(fx.rec.peer_disconnects.lock().expect("poison").is_empty());
}

/// The transport's `unregister_space` closes the space's links.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transport_unregister_space_closes_its_links() {
    let p = pair(&["alpha"], 5).await;
    p.tx_a.dial(space("alpha"), p.b_url.clone()).await.unwrap();
    let a_link = p.ep_a.links_issued.lock().expect("poison")[0].clone();

    p.tx_a.unregister_space(space("alpha")).await;
    wait_until("A's link in the space to close", || {
        *a_link.closed.lock().expect("poison")
    })
    .await;
    assert_eq!(p.rec_a.peer_disconnects.lock().expect("poison").len(), 1);
}

/// While a link to the peer is being opened, the peer's last other
/// link closes and its `PeerState` is dropped. The new link must land
/// in the `PeerState` the map holds, not in the dropped one, or the
/// data router cannot find the peer for its frames.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn link_opened_while_last_link_closes_lands_in_live_peer_state() {
    let fx = Arc::new(router_fixture());
    let beta: crate::destination::DynLink = FakeLink::new(0x22, 0xbb, 0x77);
    let old = crate::peer_state::PeerState::new();
    old.insert_link(space("beta"), beta.clone());
    fx.state.link_registry.write().expect("poison").insert(
        beta.id(),
        crate::routers::RegisteredLink {
            peer_url: fx.peer_url.clone(),
            space_id: space("beta"),
            link: beta.clone(),
        },
    );
    fx.state
        .peer_states
        .write()
        .expect("poison")
        .insert(fx.peer_url.clone(), old);

    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    *fx.endpoint.link_to_gate.lock().expect("poison") = Some(gate.clone());
    let opener = {
        let fx = fx.clone();
        tokio::spawn(async move {
            crate::routers::ensure_link(
                &fx.node,
                &fx.handler,
                &fx.state,
                &fx.peer_url,
                &space("alpha"),
            )
            .await
        })
    };
    wait_until("link_to to start", || {
        fx.endpoint.links_issued.lock().expect("poison").len() == 1
    })
    .await;

    crate::routers::remove_link(&beta.id(), None, &fx.state, &fx.handler).await;
    assert_eq!(fx.rec.peer_disconnects.lock().expect("poison").len(), 1);
    gate.add_permits(1);
    let (alpha, returned) = opener.await.unwrap().unwrap();

    let live = fx.peer_state().expect("the peer has a PeerState");
    assert!(
        Arc::ptr_eq(&live, &returned),
        "ensure_link returns the PeerState the map holds"
    );
    assert_eq!(live.get_link(&space("alpha")).unwrap().id(), alpha.id());
}

/// B holds a link from A, has A's preflight, but could not send its own
/// (no local agent yet). Once B's agent joins, `TxImp::dial` to A over
/// that link sends B's preflight instead of waiting for a readiness
/// that nothing would bring.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dial_over_existing_link_sends_missing_preflight() {
    let ep_a = FakeEndpoint::new();
    let ep_b = FakeEndpoint::new();
    let a_hash = AddressHash::new([0xa8; 16]);
    let b_identity = crate::test_utils::fake_identity();
    let b_hash = b_identity.address_hash;
    let config = crate::ReticulumTransportConfig {
        connect_timeout_s: 1,
        ..Default::default()
    };
    let node_a = crate::node::ReticulumNode::new(ep_a.clone(), a_hash);
    let node_b = crate::node::ReticulumNode::new(ep_b.clone(), b_hash);
    let (rec_a, _) = super::routers::mk_handler();
    let (rec_b, _) = super::routers::mk_handler();
    let tx_a = crate::create_reticulum_transport(
        config.clone(),
        rec_a,
        node_a.clone(),
    )
    .await
    .unwrap();
    // B's `TxImp`, to call its `dial` directly.
    let hnd_b = kitsune2_api::TxImpHnd::new(rec_b.clone());
    let imp_b =
        crate::ReticulumTransport::create(config, hnd_b.clone(), node_b)
            .await
            .unwrap();
    let tx_b = kitsune2_api::DefaultTransport::create(&hnd_b, imp_b.clone());
    FakeEndpoint::pair(&ep_a, a_hash, &ep_b, b_hash);

    tx_a.register_space_handler(
        space("alpha"),
        Arc::new(RecordingSpaceHandler::default()),
    );
    let space_b = Arc::new(super::routers::JoinLaterSpaceHandler::default());
    tx_b.register_space_handler(space("alpha"), space_b.clone());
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

    // A's send opens the link; B accepts A's preflight but cannot send
    // its own.
    let b_url = identity_hash_to_url(&b_hash).unwrap();
    let first = tx_a
        .send_space_notify(b_url, space("alpha"), Bytes::from_static(b"x"))
        .await;
    assert!(first.is_err(), "B cannot preflight before its agent joins");
    assert_eq!(rec_b.recvd.lock().expect("poison").len(), 1);

    space_b
        .has_agents
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let a_url = identity_hash_to_url(&a_hash).unwrap();
    imp_b
        .dial(a_url)
        .await
        .expect("B's dial over its link to A completes");
}

/// When the peer's preflight does not arrive within the connect
/// timeout, `send` closes the link and removes it, so the next attempt
/// opens a fresh one. Here B never sends its preflight: it has no local
/// agent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn preflight_timeout_closes_and_removes_the_link() {
    let ep_a = FakeEndpoint::new();
    let ep_b = FakeEndpoint::new();
    let a_hash = AddressHash::new([0xa9; 16]);
    let b_identity = crate::test_utils::fake_identity();
    let b_hash = b_identity.address_hash;
    let config = crate::ReticulumTransportConfig {
        connect_timeout_s: 1,
        ..Default::default()
    };
    let node_a = crate::node::ReticulumNode::new(ep_a.clone(), a_hash);
    let node_b = crate::node::ReticulumNode::new(ep_b.clone(), b_hash);
    let (rec_a, _) = super::routers::mk_handler();
    let (rec_b, _) = super::routers::mk_handler();
    let tx_a = crate::create_reticulum_transport(
        config.clone(),
        rec_a.clone(),
        node_a.clone(),
    )
    .await
    .unwrap();
    let tx_b = crate::create_reticulum_transport(config, rec_b, node_b)
        .await
        .unwrap();
    FakeEndpoint::pair(&ep_a, a_hash, &ep_b, b_hash);
    tx_a.register_space_handler(
        space("alpha"),
        Arc::new(RecordingSpaceHandler::default()),
    );
    tx_b.register_space_handler(
        space("alpha"),
        Arc::new(super::routers::JoinLaterSpaceHandler::default()),
    );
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
    let start = std::time::Instant::now();
    let res = tx_a
        .send_space_notify(
            b_url.clone(),
            space("alpha"),
            Bytes::from_static(b"x"),
        )
        .await;
    assert!(res.is_err(), "B's preflight never arrives");
    assert!(
        start.elapsed() >= Duration::from_secs(1),
        "waited the timeout"
    );

    let link = ep_a.links_issued.lock().expect("poison")[0].clone();
    assert!(*link.closed.lock().expect("poison"), "the link is closed");
    assert!(
        tx_a.get_connected_peers().await.unwrap().is_empty(),
        "the link and the peer's state are removed"
    );
    let disconnects = rec_a.peer_disconnects.lock().expect("poison").clone();
    assert_eq!(disconnects.len(), 1);
    assert_eq!(disconnects[0].0, b_url);
}
