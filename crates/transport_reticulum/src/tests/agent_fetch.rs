//! Tests for discovery of agent infos that do not fit in an announce:
//! the announce carries a stub and the receiver fetches the full info
//! over a link.

use super::routers::{
    RecordingSpaceHandler, mk_handler, space_hex, wait_until,
};
use crate::agent_fetch::{AgentInfoFetch, MAX_CONCURRENT_FETCHES};
use crate::announce_wire::{
    AgentInfoStub, AnnouncePayload, MAX_ENCODED_BYTES,
    classify_announce_payload, encode_agent_info_wire, encode_announce_wire,
    encode_stub,
};
use crate::bootstrap::{ReticulumBootstrap, spawn_bootstrap_drain};
use crate::frame::{ReticulumFrame, decode_frame};
use crate::node::ReticulumNode;
use crate::test_utils::{FakeEndpoint, fake_announce, fake_identity};
use crate::types::{AddressHash, DestinationName, Identity};
use crate::url::identity_hash_to_url;
use bytes::Bytes;
use kitsune2_api::{
    AgentId, AgentInfo, AgentInfoSigned, Bootstrap, BoxFut, DhtArc, K2Error,
    K2Result, PeerStore, SpaceId, Timestamp, Url, Verifier,
};
use rand_core::{OsRng, RngCore};
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

// ---------------------------------------------------------------------------
// Signing that a verifier can check, without a crypto dependency.
// ---------------------------------------------------------------------------

/// A 64-byte, high-entropy "signature" of `message`: FNV-1a seeds a
/// splitmix64 stream. High entropy matters: like a real Ed25519
/// signature it does not compress, so the encoded size is realistic.
fn test_signature(message: &[u8]) -> [u8; 64] {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in message {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let mut out = [0u8; 64];
    for chunk in out.chunks_mut(8) {
        h = h.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = h;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        chunk.copy_from_slice(&z.to_be_bytes());
    }
    out
}

/// Signs with [`test_signature`], or with a corrupted one if `bad`.
#[derive(Debug)]
struct TestSigner {
    bad: bool,
}

impl kitsune2_api::Signer for TestSigner {
    fn sign<'a, 'b: 'a, 'c: 'a>(
        &'a self,
        _agent_info: &AgentInfo,
        message: &'c [u8],
    ) -> BoxFut<'a, K2Result<Bytes>> {
        let mut sig = test_signature(message);
        if self.bad {
            sig[0] ^= 0xff;
        }
        Box::pin(async move { Ok(Bytes::copy_from_slice(&sig)) })
    }
}

/// Accepts exactly the signatures [`TestSigner`] makes when not `bad`.
/// Counts its calls.
#[derive(Debug, Default)]
struct CheckingVerifier {
    calls: AtomicUsize,
    rejected: AtomicUsize,
}

impl Verifier for CheckingVerifier {
    fn verify(
        &self,
        _agent_info: &AgentInfo,
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let ok = signature == test_signature(message);
        if !ok {
            self.rejected.fetch_add(1, Ordering::SeqCst);
        }
        ok
    }
}

fn random_bytes() -> Bytes {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    Bytes::copy_from_slice(&b)
}

fn random_space() -> SpaceId {
    SpaceId::from(random_bytes())
}

/// An agent info shaped like Holochain's: random 32-byte agent and
/// space, a full arc, a real `ret://` URL.
async fn holochain_sized_info(
    space: &SpaceId,
    url: Url,
    bad_signature: bool,
) -> Arc<AgentInfoSigned> {
    let info = AgentInfo {
        agent: AgentId::from(random_bytes()),
        space: space.clone(),
        created_at: Timestamp::now(),
        expires_at: Timestamp::now() + Duration::from_secs(20 * 60),
        is_tombstone: false,
        url: Some(url),
        storage_arc: DhtArc::FULL,
    };
    AgentInfoSigned::sign(&TestSigner { bad: bad_signature }, info)
        .await
        .unwrap()
}

/// The small test info the existing announce tests use.
async fn small_info(space: &SpaceId) -> Arc<AgentInfoSigned> {
    let info = AgentInfo {
        agent: AgentId::from(Bytes::from(vec![0x11; 32])),
        space: space.clone(),
        created_at: Timestamp::now(),
        expires_at: Timestamp::now() + Duration::from_secs(3600),
        is_tombstone: false,
        url: Some(
            Url::from_str("ret://reticulum:1/00112233445566778899aabbccddeeff")
                .unwrap(),
        ),
        storage_arc: DhtArc::FULL,
    };
    AgentInfoSigned::sign(&TestSigner { bad: false }, info)
        .await
        .unwrap()
}

fn test_url() -> Url {
    Url::from_str("ret://reticulum:1/00112233445566778899aabbccddeeff").unwrap()
}

// ---------------------------------------------------------------------------
// Peer store and fetch fakes.
// ---------------------------------------------------------------------------

/// In-memory peer store that keeps the latest info per agent.
#[derive(Debug, Default)]
struct MapPeerStore {
    infos: Mutex<Vec<Arc<AgentInfoSigned>>>,
}

impl MapPeerStore {
    fn find(&self, agent: &AgentId) -> Option<Arc<AgentInfoSigned>> {
        self.infos
            .lock()
            .expect("poison")
            .iter()
            .find(|i| &i.agent == agent)
            .cloned()
    }

    fn len(&self) -> usize {
        self.infos.lock().expect("poison").len()
    }
}

impl PeerStore for MapPeerStore {
    fn insert(
        &self,
        agent_list: Vec<Arc<AgentInfoSigned>>,
    ) -> BoxFut<'_, K2Result<()>> {
        let mut infos = self.infos.lock().expect("poison");
        for info in agent_list {
            infos.retain(|i| i.agent != info.agent);
            infos.push(info);
        }
        Box::pin(async move { Ok(()) })
    }
    fn remove(&self, _agent: AgentId) -> BoxFut<'_, K2Result<()>> {
        Box::pin(async move { Ok(()) })
    }
    fn get(
        &self,
        agent: AgentId,
    ) -> BoxFut<'_, K2Result<Option<Arc<AgentInfoSigned>>>> {
        let found = self.find(&agent);
        Box::pin(async move { Ok(found) })
    }
    fn get_all(&self) -> BoxFut<'_, K2Result<Vec<Arc<AgentInfoSigned>>>> {
        let all = self.infos.lock().expect("poison").clone();
        Box::pin(async move { Ok(all) })
    }
    fn get_by_overlapping_storage_arc(
        &self,
        _arc: DhtArc,
    ) -> BoxFut<'_, K2Result<Vec<Arc<AgentInfoSigned>>>> {
        Box::pin(async move { Ok(Vec::new()) })
    }
    fn get_near_location(
        &self,
        _loc: u32,
        _limit: usize,
    ) -> BoxFut<'_, K2Result<Vec<Arc<AgentInfoSigned>>>> {
        Box::pin(async move { Ok(Vec::new()) })
    }
    fn get_by_url(
        &self,
        _url: Url,
    ) -> BoxFut<'_, K2Result<Vec<Arc<AgentInfoSigned>>>> {
        Box::pin(async move { Ok(Vec::new()) })
    }
}

/// Fetcher whose fetches block until released, then fail. Records how
/// many run at once.
struct BlockingFetch {
    active: AtomicUsize,
    max_active: AtomicUsize,
    started: Mutex<Vec<AgentId>>,
    release: tokio::sync::Semaphore,
}

impl Default for BlockingFetch {
    fn default() -> Self {
        Self {
            active: AtomicUsize::new(0),
            max_active: AtomicUsize::new(0),
            started: Mutex::new(Vec::new()),
            release: tokio::sync::Semaphore::new(0),
        }
    }
}

impl AgentInfoFetch for BlockingFetch {
    fn fetch(
        &self,
        _space: SpaceId,
        _peer: Identity,
        agent: AgentId,
    ) -> BoxFut<'_, K2Result<Bytes>> {
        Box::pin(async move {
            self.started.lock().expect("poison").push(agent);
            let now = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_active.fetch_max(now, Ordering::SeqCst);
            self.release.acquire().await.unwrap().forget();
            self.active.fetch_sub(1, Ordering::SeqCst);
            Err(K2Error::other("released"))
        })
    }
}

/// Fetcher that only counts calls.
#[derive(Default)]
struct CountingFetch {
    calls: AtomicUsize,
}

impl AgentInfoFetch for CountingFetch {
    fn fetch(
        &self,
        _space: SpaceId,
        _peer: Identity,
        _agent: AgentId,
    ) -> BoxFut<'_, K2Result<Bytes>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { Err(K2Error::other("counting fetch")) })
    }
}

/// Wait up to `timeout` for `f`, polling every 50 ms.
async fn wait_long(what: &str, timeout: Duration, f: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + timeout;
    while !f() {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn is_stub(app_data: &[u8]) -> bool {
    matches!(
        classify_announce_payload(app_data).unwrap(),
        AnnouncePayload::Stub(_)
    )
}

// ---------------------------------------------------------------------------
// Encoding.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn stub_round_trips_and_old_decoders_reject_it() {
    let info = holochain_sized_info(&random_space(), test_url(), false).await;
    let app = encode_announce_wire(&info).unwrap();
    assert!(app.len() <= MAX_ENCODED_BYTES);
    match classify_announce_payload(&app).unwrap() {
        AnnouncePayload::Stub(stub) => {
            assert_eq!(stub.agent, info.agent);
            assert_eq!(stub.created_at, info.created_at);
        }
        AnnouncePayload::Full(_) => panic!("expected a stub"),
    }
    // The pre-stub decoder inflates first: a stub is not DEFLATE.
    let verifier: kitsune2_api::DynVerifier =
        Arc::new(CheckingVerifier::default());
    assert!(
        crate::announce_wire::decode_announce_wire(&verifier, &app).is_err()
    );

    // A stub of an unknown version, or with no agent, is rejected.
    let mut bad_version = app.to_vec();
    bad_version[1] = 2;
    assert!(classify_announce_payload(&bad_version).is_err());
    assert!(classify_announce_payload(&app[..10]).is_err());
    assert!(
        encode_stub(&AgentInfoStub {
            agent: AgentId::from(Bytes::new()),
            created_at: Timestamp::now(),
        })
        .is_err()
    );
}

// ---------------------------------------------------------------------------
// The required tests.
// ---------------------------------------------------------------------------

/// A Holochain-sized agent info does not fit an announce, so the
/// announce carries a stub. Two nodes on the real stack of the enabled
/// backend, over localhost TCP, each end up with the other's full,
/// verified info, fetched over a link. Nothing is exchanged in-process.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn holochain_sized_agent_info_uses_stub_and_fetch() {
    use crate::ReticulumInterfaceConfig;
    use std::sync::atomic::AtomicU16;

    static PORT: AtomicU16 = AtomicU16::new(19_850);

    let space = random_space();

    // The encoder produces a stub for this info.
    let probe = holochain_sized_info(&space, test_url(), false).await;
    let full_len = encode_agent_info_wire(&probe).unwrap().len();
    assert!(
        full_len > MAX_ENCODED_BYTES,
        "test info should not fit: {full_len} bytes"
    );
    assert!(is_stub(&encode_announce_wire(&probe).unwrap()));

    let config = |iface| crate::ReticulumTransportConfig {
        interfaces: vec![iface],
        connect_timeout_s: 10,
        announce_interval_s: 1,
        ..Default::default()
    };
    let bind = format!("127.0.0.1:{}", PORT.fetch_add(1, Ordering::SeqCst));
    let cfg_a =
        config(ReticulumInterfaceConfig::TcpServer { bind: bind.clone() });
    let cfg_b = config(ReticulumInterfaceConfig::TcpClient { target: bind });

    struct Side {
        node: Arc<ReticulumNode>,
        store: Arc<MapPeerStore>,
        info: Arc<AgentInfoSigned>,
        _tx: kitsune2_api::DynTransport,
        _bs: ReticulumBootstrap,
    }
    async fn side(
        cfg: crate::ReticulumTransportConfig,
        space: &SpaceId,
    ) -> Side {
        let node = ReticulumNode::from_config(cfg.clone()).await.unwrap();
        node.set_fetch_jitter(Duration::ZERO, Duration::ZERO);
        let (rec, _) = mk_handler();
        let tx = crate::create_reticulum_transport(cfg, rec, node.clone())
            .await
            .unwrap();
        tx.register_space_handler(
            space.clone(),
            Arc::new(RecordingSpaceHandler::default()),
        );
        let store = Arc::new(MapPeerStore::default());
        let bs = ReticulumBootstrap::new(
            node.clone(),
            store.clone(),
            Arc::new(CheckingVerifier::default()),
            space.clone(),
        );
        let url = identity_hash_to_url(&node.local_identity_hash()).unwrap();
        let info = holochain_sized_info(space, url, false).await;
        bs.put(info.clone());
        Side {
            node,
            store,
            info,
            _tx: tx,
            _bs: bs,
        }
    }
    let a = side(cfg_a, &space).await;
    let b = side(cfg_b, &space).await;

    // Both announce stubs.
    assert!(is_stub(&a.node.get_my_agent_info(&space).unwrap()));
    assert!(is_stub(&b.node.get_my_agent_info(&space).unwrap()));

    wait_long(
        "each node to fetch the other's info",
        Duration::from_secs(60),
        || {
            a.store.find(&b.info.agent).is_some()
                && b.store.find(&a.info.agent).is_some()
        },
    )
    .await;

    for (store, want) in [(&a.store, &b.info), (&b.store, &a.info)] {
        let got = store.find(&want.agent).unwrap();
        assert_eq!(got.get_encoded(), want.get_encoded());
        assert_eq!(got.get_signature(), want.get_signature());
        assert_eq!(got.url, want.url);
    }
}

/// An agent info that fits still goes out whole in one announce, and
/// the receiver inserts it without a fetch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn small_agent_info_still_one_packet() {
    let endpoint = FakeEndpoint::new();
    let node = ReticulumNode::new(endpoint, AddressHash::new([0; 16]));
    node.set_fetch_jitter(Duration::ZERO, Duration::ZERO);
    let store = Arc::new(MapPeerStore::default());
    let space = SpaceId::from(Bytes::from_static(b"alpha-space"));
    let bs = ReticulumBootstrap::new(
        node.clone(),
        store.clone(),
        Arc::new(CheckingVerifier::default()),
        space.clone(),
    );

    let info = small_info(&space).await;
    bs.put(info.clone());
    let app = node.get_my_agent_info(&space).expect("staged");
    assert!(!is_stub(&app), "a small info must not become a stub");
    assert_eq!(app, encode_agent_info_wire(&info).unwrap());
    assert!(app.len() <= MAX_ENCODED_BYTES);

    let fetch = Arc::new(CountingFetch::default());
    let drain_rx = node.take_peer_discovered_rx().await.unwrap();
    let _drain =
        spawn_bootstrap_drain(drain_rx, node.clone(), Some(fetch.clone()));
    node.peer_discovered_tx()
        .send((space.clone(), fake_identity(), app))
        .await
        .unwrap();

    wait_until("the info in the peer store", || store.len() == 1).await;
    assert_eq!(
        store.find(&info.agent).unwrap().get_encoded(),
        info.get_encoded()
    );
    assert_eq!(fetch.calls.load(Ordering::SeqCst), 0, "no fetch expected");
}

/// Two transports over paired fake endpoints. A puts `a_info`; B hears
/// A's announce and fetches over the fake link. Returns B's peer store
/// and verifier once B's verifier has seen the fetched info, plus the
/// frames B sent on its link.
async fn fetch_over_fake_pair(
    bad_signature: bool,
) -> (
    Arc<MapPeerStore>,
    Arc<CheckingVerifier>,
    Arc<AgentInfoSigned>,
    Vec<Vec<u8>>,
) {
    let ep_a = FakeEndpoint::new();
    let ep_b = FakeEndpoint::new();
    let a_identity = fake_identity();
    let b_identity = fake_identity();
    let a_hash = a_identity.address_hash;
    let b_hash = b_identity.address_hash;
    let node_a = ReticulumNode::new(ep_a.clone(), a_hash);
    let node_b = ReticulumNode::new(ep_b.clone(), b_hash);
    node_b.set_fetch_jitter(Duration::ZERO, Duration::ZERO);
    let config = crate::ReticulumTransportConfig {
        connect_timeout_s: 5,
        ..Default::default()
    };
    let (rec_a, _) = mk_handler();
    let (rec_b, _) = mk_handler();
    let tx_a = crate::create_reticulum_transport(
        config.clone(),
        rec_a,
        node_a.clone(),
    )
    .await
    .unwrap();
    let tx_b = crate::create_reticulum_transport(config, rec_b, node_b.clone())
        .await
        .unwrap();
    FakeEndpoint::pair(&ep_a, a_hash, &ep_b, b_hash);

    let space = random_space();
    tx_a.register_space_handler(
        space.clone(),
        Arc::new(RecordingSpaceHandler::default()),
    );
    tx_b.register_space_handler(
        space.clone(),
        Arc::new(RecordingSpaceHandler::default()),
    );
    wait_until("both space destinations", || {
        ep_a.destinations_added.lock().expect("poison").len() == 1
            && ep_b.destinations_added.lock().expect("poison").len() == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let a_store = Arc::new(MapPeerStore::default());
    let _bs_a = ReticulumBootstrap::new(
        node_a.clone(),
        a_store,
        Arc::new(CheckingVerifier::default()),
        space.clone(),
    );
    let b_store = Arc::new(MapPeerStore::default());
    let b_verifier = Arc::new(CheckingVerifier::default());
    let _bs_b = ReticulumBootstrap::new(
        node_b.clone(),
        b_store.clone(),
        b_verifier.clone(),
        space.clone(),
    );

    let a_url = identity_hash_to_url(&a_hash).unwrap();
    let a_info = holochain_sized_info(&space, a_url, bad_signature).await;
    _bs_a.put(a_info.clone());
    let app = node_a.get_my_agent_info(&space).expect("staged");
    assert!(is_stub(&app));

    // A's announce reaches B.
    let mut announce = fake_announce(
        DestinationName::new("kitsune2", &space_hex(&space)),
        a_identity,
    );
    announce.app_data = app;
    ep_b.inject_announce(announce);

    wait_until("B to verify the fetched info", || {
        b_verifier.calls.load(Ordering::SeqCst) > 0
    })
    .await;
    // Room for the insert, if any.
    tokio::time::sleep(Duration::from_millis(100)).await;

    let sent = ep_b.links_issued.lock().expect("poison")[0]
        .sent
        .lock()
        .expect("poison")
        .clone();
    (b_store, b_verifier, a_info, sent)
}

/// Positive control for `stub_fetch_rejects_bad_signature`: the same
/// flow with a good signature inserts the info.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stub_fetch_over_fake_link_inserts_verified_info() {
    let (store, verifier, a_info, sent) = fetch_over_fake_pair(false).await;
    assert!(sent.iter().any(|f| matches!(
        decode_frame(f).unwrap(),
        ReticulumFrame::AgentInfoRequest { .. }
    )));
    assert_eq!(verifier.rejected.load(Ordering::SeqCst), 0);
    let got = store.find(&a_info.agent).expect("fetched info inserted");
    assert_eq!(got.get_encoded(), a_info.get_encoded());
    assert_eq!(got.get_signature(), a_info.get_signature());
}

/// A fetched info with a bad signature is dropped and never reaches
/// the peer store.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stub_fetch_rejects_bad_signature() {
    let (store, verifier, _a_info, sent) = fetch_over_fake_pair(true).await;
    // B did fetch the info over the link ...
    assert!(sent.iter().any(|f| matches!(
        decode_frame(f).unwrap(),
        ReticulumFrame::AgentInfoRequest { .. }
    )));
    // ... and its verifier rejected it.
    assert!(verifier.rejected.load(Ordering::SeqCst) > 0);
    assert_eq!(store.len(), 0, "a badly signed info must not be inserted");
}

/// Many stubs at once never run more than `MAX_CONCURRENT_FETCHES`
/// fetches, never two for one agent, and an agent whose fetch failed
/// is not fetched again within the backoff.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stub_fetch_is_bounded() {
    let endpoint = FakeEndpoint::new();
    let node = ReticulumNode::new(endpoint, AddressHash::new([0; 16]));
    node.set_fetch_jitter(Duration::ZERO, Duration::ZERO);
    let store = Arc::new(MapPeerStore::default());
    let space = random_space();
    let _bs = ReticulumBootstrap::new(
        node.clone(),
        store,
        Arc::new(CheckingVerifier::default()),
        space.clone(),
    );
    let fetch = Arc::new(BlockingFetch::default());
    let drain_rx = node.take_peer_discovered_rx().await.unwrap();
    let _drain =
        spawn_bootstrap_drain(drain_rx, node.clone(), Some(fetch.clone()));

    let peer = fake_identity();
    let agents: Vec<AgentId> = (0..MAX_CONCURRENT_FETCHES * 3)
        .map(|_| AgentId::from(random_bytes()))
        .collect();
    let send_stubs = |agents: Vec<AgentId>| {
        let node = node.clone();
        let space = space.clone();
        async move {
            for agent in agents {
                let stub = encode_stub(&AgentInfoStub {
                    agent,
                    created_at: Timestamp::now(),
                })
                .unwrap();
                node.peer_discovered_tx()
                    .send((space.clone(), peer, stub))
                    .await
                    .unwrap();
            }
        }
    };

    // Every agent twice, at once.
    send_stubs(agents.clone()).await;
    send_stubs(agents.clone()).await;
    wait_until("the first fetches to start", || {
        fetch.active.load(Ordering::SeqCst) >= MAX_CONCURRENT_FETCHES
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let first: HashSet<AgentId> = fetch
        .started
        .lock()
        .expect("poison")
        .iter()
        .cloned()
        .collect();
    assert_eq!(
        fetch.started.lock().expect("poison").len(),
        MAX_CONCURRENT_FETCHES
    );
    assert_eq!(first.len(), MAX_CONCURRENT_FETCHES, "one fetch per agent");
    assert_eq!(
        fetch.max_active.load(Ordering::SeqCst),
        MAX_CONCURRENT_FETCHES
    );

    // The fetches fail. The same stubs again: the failed agents back
    // off, the others take the freed slots.
    fetch.release.add_permits(MAX_CONCURRENT_FETCHES);
    wait_until("the first fetches to end", || {
        fetch.active.load(Ordering::SeqCst) == 0
    })
    .await;
    // The drain releases a slot after the fetch returns.
    tokio::time::sleep(Duration::from_millis(50)).await;
    send_stubs(agents.clone()).await;
    wait_until("the next fetches to start", || {
        fetch.active.load(Ordering::SeqCst) >= MAX_CONCURRENT_FETCHES
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let started = fetch.started.lock().expect("poison").clone();
    assert_eq!(started.len(), 2 * MAX_CONCURRENT_FETCHES);
    assert!(
        started[MAX_CONCURRENT_FETCHES..]
            .iter()
            .all(|a| !first.contains(a)),
        "an agent whose fetch failed was fetched again within the backoff"
    );
    assert_eq!(
        fetch.max_active.load(Ordering::SeqCst),
        MAX_CONCURRENT_FETCHES
    );
    fetch.release.add_permits(1000);
}

/// A response larger than the link MDU goes through the backend's
/// large-frame path: an rns Resource on LXMF-shaped backends.
#[tokio::test(flavor = "current_thread")]
async fn agent_info_response_over_mdu_uses_resource_path() {
    use crate::agent_fetch::serve_agent_info_request;
    use crate::destination::{DynEndpoint, Endpoint, Link};
    use crate::routers::{RegisteredLink, RouterState};
    use crate::test_utils::harness::FakeLink;

    let endpoint = FakeEndpoint::new().with_resource_transfer();
    let state = RouterState::new(1024 * 1024, 5, 30);
    let space = random_space();
    let agent = AgentId::from(random_bytes());
    let big = Bytes::from(vec![0x5a; endpoint.packet_mdu() + 100]);
    state
        .local_agent_infos
        .write()
        .expect("poison")
        .entry(space.clone())
        .or_default()
        .insert(agent.clone(), big.clone());
    let link = FakeLink::new(0x42, 0x01, 0x02);
    let entry = RegisteredLink {
        peer_url: test_url(),
        space_id: space,
        link: link.clone(),
    };
    let ep: DynEndpoint = endpoint.clone();
    serve_agent_info_request(&entry, 7, Bytes::from(agent), &state, &ep)
        .await
        .unwrap();

    assert!(link.sent.lock().expect("poison").is_empty());
    let sends = endpoint.resource_sends.lock().expect("poison").clone();
    assert_eq!(sends.len(), 1);
    assert_eq!(sends[0].0, link.id());
    assert_eq!(
        decode_frame(&sends[0].1).unwrap(),
        ReticulumFrame::AgentInfoResponse {
            request_id: 7,
            info: Some(big),
        }
    );
}

// ---------------------------------------------------------------------------
// Refetch loops and fetch spreading.
// ---------------------------------------------------------------------------

/// Fetcher that serves fixed wire bytes and counts calls.
#[derive(Default)]
struct ServingFetch {
    wire: Mutex<Bytes>,
    calls: AtomicUsize,
}

impl AgentInfoFetch for ServingFetch {
    fn fetch(
        &self,
        _space: SpaceId,
        _peer: Identity,
        _agent: AgentId,
    ) -> BoxFut<'_, K2Result<Bytes>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let wire = self.wire.lock().expect("poison").clone();
        Box::pin(async move { Ok(wire) })
    }
}

/// Peer store that keeps nothing, like `MemPeerStore` for a blocked
/// agent or an expired info.
#[derive(Debug, Default)]
struct DroppingPeerStore(MapPeerStore);

impl PeerStore for DroppingPeerStore {
    fn insert(
        &self,
        _agent_list: Vec<Arc<AgentInfoSigned>>,
    ) -> BoxFut<'_, K2Result<()>> {
        Box::pin(async move { Ok(()) })
    }
    fn remove(&self, a: AgentId) -> BoxFut<'_, K2Result<()>> {
        self.0.remove(a)
    }
    fn get(
        &self,
        a: AgentId,
    ) -> BoxFut<'_, K2Result<Option<Arc<AgentInfoSigned>>>> {
        self.0.get(a)
    }
    fn get_all(&self) -> BoxFut<'_, K2Result<Vec<Arc<AgentInfoSigned>>>> {
        self.0.get_all()
    }
    fn get_by_overlapping_storage_arc(
        &self,
        arc: DhtArc,
    ) -> BoxFut<'_, K2Result<Vec<Arc<AgentInfoSigned>>>> {
        self.0.get_by_overlapping_storage_arc(arc)
    }
    fn get_near_location(
        &self,
        loc: u32,
        limit: usize,
    ) -> BoxFut<'_, K2Result<Vec<Arc<AgentInfoSigned>>>> {
        self.0.get_near_location(loc, limit)
    }
    fn get_by_url(
        &self,
        url: Url,
    ) -> BoxFut<'_, K2Result<Vec<Arc<AgentInfoSigned>>>> {
        self.0.get_by_url(url)
    }
}

/// A node with a bootstrap binding for a random space and a running
/// drain that fetches with `fetch`.
async fn drain_with(
    store: kitsune2_api::DynPeerStore,
    fetch: Arc<dyn AgentInfoFetch>,
    jitter: (Duration, Duration),
) -> (
    Arc<ReticulumNode>,
    SpaceId,
    ReticulumBootstrap,
    tokio::task::AbortHandle,
) {
    let node =
        ReticulumNode::new(FakeEndpoint::new(), AddressHash::new([0; 16]));
    node.set_fetch_jitter(jitter.0, jitter.1);
    let space = random_space();
    let bs = ReticulumBootstrap::new(
        node.clone(),
        store,
        Arc::new(CheckingVerifier::default()),
        space.clone(),
    );
    let drain_rx = node.take_peer_discovered_rx().await.unwrap();
    let drain = spawn_bootstrap_drain(drain_rx, node.clone(), Some(fetch));
    (node, space, bs, drain)
}

async fn send_stub(
    node: &ReticulumNode,
    space: &SpaceId,
    agent: &AgentId,
    created_at: Timestamp,
) {
    let stub = encode_stub(&AgentInfoStub {
        agent: agent.clone(),
        created_at,
    })
    .unwrap();
    node.peer_discovered_tx()
        .send((space.clone(), fake_identity(), stub))
        .await
        .unwrap();
}

/// The peer store drops a blocked agent's info, so `get` never finds
/// it. Its repeated stubs still cause only one fetch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocked_agent_stubs_fetch_at_most_once() {
    let fetch = Arc::new(ServingFetch::default());
    let store = Arc::new(DroppingPeerStore::default());
    let (node, space, _bs, _drain) =
        drain_with(store, fetch.clone(), (Duration::ZERO, Duration::ZERO))
            .await;
    let info = holochain_sized_info(&space, test_url(), false).await;
    *fetch.wire.lock().expect("poison") =
        encode_agent_info_wire(&info).unwrap();

    for _ in 0..3 {
        send_stub(&node, &space, &info.agent, info.created_at).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(fetch.calls.load(Ordering::SeqCst), 1);
}

/// A peer that serves an info older than its stub is treated as a
/// failed fetch: nothing is inserted and the agent backs off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn served_info_older_than_stub_backs_off() {
    let fetch = Arc::new(ServingFetch::default());
    let store = Arc::new(MapPeerStore::default());
    let (node, space, _bs, _drain) = drain_with(
        store.clone(),
        fetch.clone(),
        (Duration::ZERO, Duration::ZERO),
    )
    .await;
    let info = holochain_sized_info(&space, test_url(), false).await;
    *fetch.wire.lock().expect("poison") =
        encode_agent_info_wire(&info).unwrap();
    let newer = info.created_at + Duration::from_secs(1);

    for _ in 0..3 {
        send_stub(&node, &space, &info.agent, newer).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(fetch.calls.load(Ordering::SeqCst), 1, "should back off");
    assert_eq!(store.len(), 0, "an info older than its stub is dropped");
}

/// A fetch waits its jitter delay before it runs, and skips the fetch
/// if the info reached the peer store during the delay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fetch_waits_jitter_and_skips_info_that_arrived_meanwhile() {
    let delay = Duration::from_millis(400);
    let fetch = Arc::new(ServingFetch::default());
    let store = Arc::new(MapPeerStore::default());
    let (node, space, _bs, _drain) =
        drain_with(store.clone(), fetch.clone(), (delay, delay)).await;
    let wanted = holochain_sized_info(&space, test_url(), false).await;
    let arrives = holochain_sized_info(&space, test_url(), false).await;
    *fetch.wire.lock().expect("poison") =
        encode_agent_info_wire(&wanted).unwrap();

    let start = std::time::Instant::now();
    send_stub(&node, &space, &wanted.agent, wanted.created_at).await;
    send_stub(&node, &space, &arrives.agent, arrives.created_at).await;

    // Within the delay: no fetch yet. `arrives` reaches the store
    // another way.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        fetch.calls.load(Ordering::SeqCst),
        0,
        "fetched before delay"
    );
    store.insert(vec![arrives.clone()]).await.unwrap();

    wait_until("the delayed fetch", || store.find(&wanted.agent).is_some())
        .await;
    assert!(start.elapsed() >= delay);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        fetch.calls.load(Ordering::SeqCst),
        1,
        "only the unsatisfied stub is fetched"
    );
}
