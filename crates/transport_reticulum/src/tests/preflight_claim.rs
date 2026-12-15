//! At most one preflight send per peer is in flight at a time.
//!
//! These tests hold the first preflight send open with a [`GatedLink`]
//! and check what concurrent callers for the same peer do.

use super::routers::mk_handler;
use crate::destination::{DynLink, Link, LinkStatus};
use crate::frame::{ReticulumFrame, decode_frame};
use crate::peer_state::PeerState;
use crate::routers::{RouterState, ensure_link};
use crate::test_utils::FakeEndpoint;
use crate::types::AddressHash;
use crate::url::identity_hash_to_url;
use bytes::Bytes;
use kitsune2_api::{BoxFut, K2Error, K2Result, SpaceId, TxImpHnd, Url};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Semaphore;

/// Link whose `send_small` blocks until the test releases it, and
/// then succeeds or fails as the test chooses.
#[derive(Debug)]
struct GatedLink {
    id: AddressHash,
    peer: AddressHash,
    /// Number of `send_small` calls started, counted before blocking.
    started: AtomicUsize,
    /// Every frame whose send completed successfully.
    sent: Mutex<Vec<Vec<u8>>>,
    /// Each send takes one permit before it completes.
    gate: Semaphore,
    /// Sends fail after the gate while this is set.
    fail: AtomicBool,
}

impl GatedLink {
    fn new(id: u8, peer: u8) -> Arc<Self> {
        Arc::new(Self {
            id: AddressHash::new([id; 16]),
            peer: AddressHash::new([peer; 16]),
            started: AtomicUsize::new(0),
            sent: Mutex::new(Vec::new()),
            gate: Semaphore::new(0),
            fail: AtomicBool::new(false),
        })
    }

    fn started(&self) -> usize {
        self.started.load(Ordering::SeqCst)
    }

    fn preflights_sent(&self) -> usize {
        self.sent
            .lock()
            .expect("poison")
            .iter()
            .filter(|f| {
                matches!(
                    decode_frame(f).unwrap(),
                    ReticulumFrame::Preflight { .. }
                )
            })
            .count()
    }
}

impl Link for GatedLink {
    fn id(&self) -> AddressHash {
        self.id
    }
    fn peer_identity_hash(&self) -> AddressHash {
        self.peer
    }
    fn local_destination_hash(&self) -> AddressHash {
        AddressHash::new([0x77; 16])
    }
    fn status(&self) -> LinkStatus {
        LinkStatus::Active
    }
    fn send_small<'a>(&'a self, data: &'a [u8]) -> BoxFut<'a, K2Result<()>> {
        Box::pin(async move {
            self.started.fetch_add(1, Ordering::SeqCst);
            self.gate.acquire().await.expect("gate closed").forget();
            if self.fail.load(Ordering::SeqCst) {
                return Err(K2Error::other("gated send failed"));
            }
            self.sent.lock().expect("poison").push(data.to_vec());
            Ok(())
        })
    }
    fn teardown(&self) -> Option<Vec<u8>> {
        None
    }
    fn close(&self) -> BoxFut<'_, K2Result<()>> {
        Box::pin(async move { Ok(()) })
    }
}

fn space(s: &str) -> SpaceId {
    SpaceId::from(Bytes::copy_from_slice(s.as_bytes()))
}

struct Fixture {
    node: Arc<crate::node::ReticulumNode>,
    handler: Arc<TxImpHnd>,
    state: RouterState,
    peer_url: Url,
    peer_state: Arc<PeerState>,
}

/// Router state with one peer (0xbb) that already has `links` for the
/// given spaces and has not had our preflight yet.
fn fixture(links: &[(&str, Arc<GatedLink>)]) -> Fixture {
    let endpoint = FakeEndpoint::new();
    let node =
        crate::node::ReticulumNode::new(endpoint, AddressHash::new([0xaa; 16]));
    let (_rec, handler) = mk_handler();
    let state = RouterState::new(1024 * 1024, 5, 30);
    let peer_url = identity_hash_to_url(&AddressHash::new([0xbb; 16])).unwrap();
    let peer_state = PeerState::new();
    for (s, link) in links {
        let dyn_link: DynLink = link.clone();
        peer_state.insert_link(space(s), dyn_link.clone());
        state.link_registry.write().expect("poison").insert(
            link.id(),
            crate::routers::RegisteredLink {
                peer_url: peer_url.clone(),
                space_id: space(s),
                link: dyn_link,
            },
        );
    }
    state
        .peer_states
        .write()
        .expect("poison")
        .insert(peer_url.clone(), peer_state.clone());
    Fixture {
        node,
        handler,
        state,
        peer_url,
        peer_state,
    }
}

fn spawn_ensure_link(
    fx: &Fixture,
    space_id: &str,
) -> tokio::task::JoinHandle<K2Result<()>> {
    let node = fx.node.clone();
    let handler = fx.handler.clone();
    let state = fx.state.clone();
    let peer_url = fx.peer_url.clone();
    let space_id = space(space_id);
    tokio::spawn(async move {
        ensure_link(&node, &handler, &state, &peer_url, &space_id)
            .await
            .map(|_| ())
    })
}

async fn wait_for_started(link: &GatedLink, n: usize) {
    super::routers::wait_until("a preflight send to start", || {
        link.started() >= n
    })
    .await;
}

/// N concurrent `ensure_link` callers for one peer, while the first
/// preflight send is in flight, put one preflight on the wire. The
/// callers use two spaces, so two links, to cover links opened for
/// other spaces.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_callers_send_one_preflight() {
    let alpha = GatedLink::new(0x11, 0xbb);
    let beta = GatedLink::new(0x12, 0xbb);
    let fx = fixture(&[("alpha", alpha.clone()), ("beta", beta.clone())]);

    let first = spawn_ensure_link(&fx, "alpha");
    wait_for_started(&alpha, 1).await;

    let mut others = Vec::new();
    for i in 0..6 {
        others.push(spawn_ensure_link(
            &fx,
            if i % 2 == 0 { "alpha" } else { "beta" },
        ));
    }
    // Losers return at once without sending. Once all have returned,
    // every one of them has passed the claim.
    for h in others {
        tokio::time::timeout(Duration::from_secs(2), h)
            .await
            .expect("a caller that lost the claim must not block")
            .unwrap()
            .expect("a caller that lost the claim returns Ok");
    }
    assert_eq!(
        alpha.started() + beta.started(),
        1,
        "only the first caller may start a preflight send"
    );

    alpha.gate.add_permits(16);
    beta.gate.add_permits(16);
    first.await.unwrap().expect("winner's send succeeds");

    assert_eq!(alpha.preflights_sent() + beta.preflights_sent(), 1);
    assert!(
        fx.peer_state
            .preflight_state
            .lock()
            .expect("poison")
            .local_sent
    );
}

fn spawn_wait_ready(
    fx: &Fixture,
    link: &Arc<GatedLink>,
) -> tokio::task::JoinHandle<K2Result<()>> {
    let node = fx.node.clone();
    let handler = fx.handler.clone();
    let state = fx.state.clone();
    let peer_url = fx.peer_url.clone();
    let peer_state = fx.peer_state.clone();
    let link: DynLink = link.clone();
    tokio::spawn(async move {
        crate::routers::wait_for_preflight_ready(
            &peer_url,
            node.local_identity_hash(),
            &link,
            &peer_state,
            &handler,
            node.endpoint(),
            &state,
            Duration::from_secs(5),
        )
        .await
    })
}

/// A caller waiting for readiness while another caller's preflight
/// send is in flight (a loser of the claim) learns promptly that the
/// send failed: it sends the preflight itself, well before the
/// readiness timeout, and returns its own send's error if that fails
/// too. Each failure releases the claim, and a later call sends again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_send_releases_the_claim() {
    let alpha = GatedLink::new(0x11, 0xbb);
    let fx = fixture(&[("alpha", alpha.clone())]);
    alpha.fail.store(true, Ordering::SeqCst);

    let first = spawn_ensure_link(&fx, "alpha");
    wait_for_started(&alpha, 1).await;
    let loser = spawn_wait_ready(&fx, &alpha);

    // The winner's send fails. The loser sends instead.
    alpha.gate.add_permits(1);
    assert!(first.await.unwrap().is_err(), "winner's send fails");
    let failed_at = std::time::Instant::now();
    wait_for_started(&alpha, 2).await;
    assert!(
        failed_at.elapsed() < Duration::from_secs(1),
        "the loser retries at once, not after its readiness timeout"
    );

    // The loser's own send fails too: it returns that error promptly.
    alpha.gate.add_permits(1);
    let res = tokio::time::timeout(Duration::from_secs(1), loser)
        .await
        .expect("the loser returns before its readiness timeout")
        .unwrap();
    assert!(res.is_err(), "the loser reports its send's failure");
    {
        let pf = fx.peer_state.preflight_state.lock().expect("poison");
        assert!(!pf.local_sent && !pf.local_sending, "claim released");
    }

    // The claim is free again: the next waiter sends, and is ready once
    // the peer's preflight is in.
    fx.peer_state
        .preflight_state
        .lock()
        .expect("poison")
        .remote_received = true;
    alpha.fail.store(false, Ordering::SeqCst);
    alpha.gate.add_permits(1);
    spawn_wait_ready(&fx, &alpha)
        .await
        .unwrap()
        .expect("retry sends and the peer is ready");
    assert_eq!(alpha.started(), 3, "retry must send again");
    assert_eq!(alpha.preflights_sent(), 1);
}

/// A preflight send whose future is dropped mid-flight releases the
/// claim, and a later call sends the preflight again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelled_send_releases_the_claim() {
    let alpha = GatedLink::new(0x11, 0xbb);
    let fx = fixture(&[("alpha", alpha.clone())]);

    let first = spawn_ensure_link(&fx, "alpha");
    wait_for_started(&alpha, 1).await;
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());

    alpha.gate.add_permits(1);
    spawn_ensure_link(&fx, "alpha")
        .await
        .unwrap()
        .expect("retry sends");
    assert_eq!(alpha.started(), 2, "retry must send again");
    assert_eq!(alpha.preflights_sent(), 1);
    assert!(
        fx.peer_state
            .preflight_state
            .lock()
            .expect("poison")
            .local_sent
    );
}

/// Our preflight went out on one link but the peer never became ready.
/// Closing that link, while another link to the peer stays open, must
/// let the next use of the other link send the preflight again, or the
/// peer stays not ready until every link to it has closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closing_unready_link_resends_preflight_on_another_link() {
    let alpha = GatedLink::new(0x11, 0xbb);
    let beta = GatedLink::new(0x12, 0xbb);
    let fx = fixture(&[("alpha", alpha.clone()), ("beta", beta.clone())]);
    alpha.gate.add_permits(16);
    beta.gate.add_permits(16);

    spawn_ensure_link(&fx, "alpha").await.unwrap().unwrap();
    assert_eq!(alpha.preflights_sent(), 1);
    // The beta link sees the preflight as sent.
    spawn_ensure_link(&fx, "beta").await.unwrap().unwrap();
    assert_eq!(beta.started(), 0);

    // The exchange does not complete; the alpha link is dropped.
    let alpha_link: DynLink = alpha.clone();
    crate::routers::close_and_remove_link(
        &alpha_link,
        "preflight did not complete".into(),
        &fx.state,
        &fx.handler,
    )
    .await;
    assert_eq!(fx.peer_state.link_count(), 1, "beta link stays");

    spawn_ensure_link(&fx, "beta").await.unwrap().unwrap();
    assert_eq!(beta.preflights_sent(), 1, "preflight resent on beta");
}

/// Closing a link of a ready peer keeps it ready.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closing_link_of_ready_peer_keeps_preflight_state() {
    let alpha = GatedLink::new(0x11, 0xbb);
    let beta = GatedLink::new(0x12, 0xbb);
    let fx = fixture(&[("alpha", alpha.clone()), ("beta", beta.clone())]);
    {
        let mut pf = fx.peer_state.preflight_state.lock().expect("poison");
        pf.local_sent = true;
        pf.remote_received = true;
    }

    let alpha_link: DynLink = alpha.clone();
    crate::routers::close_and_remove_link(
        &alpha_link,
        "closed".into(),
        &fx.state,
        &fx.handler,
    )
    .await;
    assert!(
        fx.peer_state
            .preflight_state
            .lock()
            .expect("poison")
            .is_ready()
    );
    spawn_ensure_link(&fx, "beta").await.unwrap().unwrap();
    assert_eq!(beta.started(), 0, "no preflight for a ready peer");
}

/// The links router registers each new link at once. A preflight send
/// that blocks on one link does not hold up the next link's
/// registration, which the data router's parking grace depends on. The
/// send runs in a task the router owns, so it ends with the router.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn links_router_does_not_wait_for_a_preflight_send() {
    use crate::destination::Endpoint;
    let endpoint = FakeEndpoint::new();
    let (_rec, handler) = mk_handler();
    let state = RouterState::new(1024 * 1024, 5, 30);
    state.register_dest(AddressHash::new([0x77; 16]), space("alpha"));
    let router = crate::routers::spawn_links_router(
        endpoint.recv_links().await.unwrap(),
        state.clone(),
        handler,
        endpoint.clone(),
        AddressHash::new([0xaa; 16]),
    );

    let slow = GatedLink::new(0x11, 0xbb);
    endpoint.inject_link(slow.clone()).await;
    wait_for_started(&slow, 1).await;

    let next = crate::test_utils::harness::FakeLink::new(0x21, 0xcc, 0x77);
    endpoint.inject_link(next.clone()).await;
    let start = std::time::Instant::now();
    while !state
        .link_registry
        .read()
        .expect("poison")
        .contains_key(&next.id())
    {
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "the second link waits for the first link's preflight send"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Stopping the router stops the send it spawned, which releases
    // the claim.
    let slow_url = identity_hash_to_url(&AddressHash::new([0xbb; 16])).unwrap();
    let slow_state = state
        .peer_states
        .read()
        .expect("poison")
        .get(&slow_url)
        .cloned()
        .unwrap();
    router.abort();
    super::routers::wait_until("the spawned send to end", || {
        !slow_state
            .preflight_state
            .lock()
            .expect("poison")
            .local_sending
    })
    .await;
    assert_eq!(slow.preflights_sent(), 0);
}
