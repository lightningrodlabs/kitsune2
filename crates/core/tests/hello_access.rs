//! Functional tests for the hello access module.
//!
//! These wire real spaces together over the in-memory transport, with
//! bootstrap disabled: every node is given its own mem bootstrap id, so no
//! node can ever learn about another through bootstrap. Anything a node
//! learns about a peer here, it learned from a hello exchange or was handed
//! by the test itself.

use bytes::Bytes;
use kitsune2_api::*;
use kitsune2_core::factories::{
    CoreGossipStub, CoreSpaceSecretConfig, CoreSpaceSecretModConfig,
    MemBootstrapConfig, MemBootstrapModConfig, encode_space_secret,
};
use kitsune2_core::{Ed25519LocalAgent, default_test_builder};
use kitsune2_test_utils::{enable_tracing, iter_check};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const SPACE_A: SpaceId = SpaceId(Id(Bytes::from_static(b"hello-space-a")));
const SPACE_B: SpaceId = SpaceId(Id(Bytes::from_static(b"hello-space-b")));

type Received = Arc<Mutex<Vec<(Url, SpaceId, Bytes)>>>;

#[derive(Debug)]
struct TestSpaceHandler(Received);

impl SpaceHandler for TestSpaceHandler {
    fn recv_notify(
        &self,
        from_peer: Url,
        space_id: SpaceId,
        data: Bytes,
    ) -> K2Result<()> {
        self.0.lock().unwrap().push((from_peer, space_id, data));
        Ok(())
    }
}

#[derive(Debug)]
struct TestKitsuneHandler(Received);

impl KitsuneHandler for TestKitsuneHandler {
    fn create_space(
        &self,
        _space_id: SpaceId,
        _config_override: Option<&Config>,
    ) -> BoxFut<'_, K2Result<DynSpaceHandler>> {
        let received = self.0.clone();
        Box::pin(async move {
            let out: DynSpaceHandler = Arc::new(TestSpaceHandler(received));
            Ok(out)
        })
    }
}

/// The module messages a node sent: destination, space and module id.
type SentModuleMsgs = Arc<Mutex<Vec<(Url, SpaceId, String)>>>;

/// A transport factory that wraps another and records the module messages
/// its transport is asked to send.
#[derive(Debug)]
struct RecordingTransportFactory {
    inner: DynTransportFactory,
    sent: SentModuleMsgs,
}

impl TransportFactory for RecordingTransportFactory {
    fn default_config(&self, config: &mut Config) -> K2Result<()> {
        self.inner.default_config(config)
    }

    fn validate_config(&self, config: &Config) -> K2Result<()> {
        self.inner.validate_config(config)
    }

    fn create(
        &self,
        builder: Arc<Builder>,
        handler: DynTxHandler,
    ) -> BoxFut<'static, K2Result<DynTransport>> {
        let inner = self.inner.clone();
        let sent = self.sent.clone();
        Box::pin(async move {
            let inner = inner.create(builder, handler).await?;
            let out: DynTransport =
                Arc::new(RecordingTransport { inner, sent });
            Ok(out)
        })
    }
}

#[derive(Debug)]
struct RecordingTransport {
    inner: DynTransport,
    sent: SentModuleMsgs,
}

impl Transport for RecordingTransport {
    fn register_space_handler(
        &self,
        space_id: SpaceId,
        handler: DynTxSpaceHandler,
    ) -> Option<Url> {
        self.inner.register_space_handler(space_id, handler)
    }

    fn register_module_handler(
        &self,
        space_id: SpaceId,
        module: String,
        handler: DynTxModuleHandler,
    ) {
        self.inner
            .register_module_handler(space_id, module, handler)
    }

    fn disconnect(&self, peer: Url, reason: Option<String>) -> BoxFut<'_, ()> {
        self.inner.disconnect(peer, reason)
    }

    fn send_space_notify(
        &self,
        peer: Url,
        space_id: SpaceId,
        data: Bytes,
    ) -> BoxFut<'_, K2Result<()>> {
        self.inner.send_space_notify(peer, space_id, data)
    }

    fn send_module(
        &self,
        peer: Url,
        space_id: SpaceId,
        module: String,
        data: Bytes,
    ) -> BoxFut<'_, K2Result<()>> {
        self.sent.lock().unwrap().push((
            peer.clone(),
            space_id.clone(),
            module.clone(),
        ));
        self.inner.send_module(peer, space_id, module, data)
    }

    fn dial(
        &self,
        space_id: SpaceId,
        peer: Url,
    ) -> BoxFut<'_, K2Result<DialOutcome>> {
        self.inner.dial(space_id, peer)
    }

    fn get_connected_peers(&self) -> BoxFut<'_, K2Result<Vec<Url>>> {
        self.inner.get_connected_peers()
    }

    fn unregister_space(&self, space_id: SpaceId) -> BoxFut<'_, ()> {
        self.inner.unregister_space(space_id)
    }

    fn dump_network_stats(&self) -> BoxFut<'_, K2Result<ApiTransportStats>> {
        self.inner.dump_network_stats()
    }

    fn configure_for_space(
        &self,
        space_id: SpaceId,
        config: &Config,
    ) -> BoxFut<'_, K2Result<()>> {
        self.inner.configure_for_space(space_id, config)
    }

    fn unconfigure_for_space(
        &self,
        space_id: SpaceId,
    ) -> BoxFut<'_, K2Result<()>> {
        self.inner.unconfigure_for_space(space_id)
    }
}

struct Node {
    kitsune: DynKitsune,
    received: Received,
}

impl Node {
    /// A node whose bootstrap is shared with nobody, so it can only learn
    /// about peers from a hello exchange or from this test.
    async fn new() -> Self {
        Self::new_with_gossip(None).await
    }

    /// The same, with a gossip module of the test's choosing.
    async fn new_with_gossip(gossip: Option<DynGossipFactory>) -> Self {
        Self::new_with(|builder| {
            if let Some(gossip) = gossip {
                builder.gossip = gossip;
            }
        })
        .await
    }

    /// The same, with a gossip module that reports starvation and a transport
    /// that records every module message this node sends.
    async fn new_recording() -> (Self, SentModuleMsgs) {
        let sent = SentModuleMsgs::default();
        let node = Self::new_with(|builder| {
            builder.gossip = Arc::new(StarvingGossipFactory);
            builder.transport = Arc::new(RecordingTransportFactory {
                inner: builder.transport.clone(),
                sent: sent.clone(),
            });
        })
        .await;
        (node, sent)
    }

    /// The same, with the builder changed by the test.
    async fn new_with(customize: impl FnOnce(&mut Builder)) -> Self {
        static ID: AtomicU64 = AtomicU64::new(0);

        let mut builder = default_test_builder();
        customize(&mut builder);
        let builder = builder.with_default_config().unwrap();
        builder
            .config
            .set_module_config(&MemBootstrapModConfig {
                mem_bootstrap: MemBootstrapConfig {
                    test_id: format!(
                        "hello-access-isolated-{}",
                        ID.fetch_add(1, Ordering::Relaxed)
                    ),
                    poll_freq_ms: 5_000,
                },
            })
            .unwrap();

        let kitsune = builder.build().await.unwrap();
        let received: Received = Arc::new(Mutex::new(Vec::new()));
        kitsune
            .register_handler(Arc::new(TestKitsuneHandler(received.clone())))
            .await
            .unwrap();

        Self { kitsune, received }
    }

    /// Join a space and put a local agent in it, returning the space and the
    /// agent's id once its agent info has been signed and stored.
    async fn join(
        &self,
        space_id: SpaceId,
        config_override: Option<Config>,
    ) -> (DynSpace, AgentId) {
        let space =
            self.kitsune.space(space_id, config_override).await.unwrap();
        let local_agent: DynLocalAgent = Arc::new(Ed25519LocalAgent::default());
        let agent_id = local_agent.agent().clone();
        space.local_agent_join(local_agent).await.unwrap();

        iter_check!(5000, 10, {
            if space
                .peer_store()
                .get(agent_id.clone())
                .await
                .unwrap()
                .is_some()
            {
                break;
            }
        });

        (space, agent_id)
    }

    fn received_in(&self, space_id: &SpaceId, msg: &[u8]) -> bool {
        self.received
            .lock()
            .unwrap()
            .iter()
            .any(|(_, s, d)| s == space_id && &d[..] == msg)
    }
}

/// Hand one space the other's agent info, which is what bootstrap would
/// otherwise do.
///
/// That tells a node where a peer is and nothing about whether it is allowed
/// in — an agent info is self-issued — so the peer is still unknown
/// afterwards. It does give the access module a URL to challenge, which is
/// how the two sides come to grant each other.
async fn introduce(from: &DynSpace, agent: &AgentId, to: &DynSpace) {
    let info = from.peer_store().get(agent.clone()).await.unwrap().unwrap();
    to.peer_store().insert(vec![info]).await.unwrap();
}

/// Introduce two spaces to each other and wait until each has granted the
/// other, which the hello exchange the introduction triggers is what does.
///
/// This is how the tests set up a space that is not the space under test.
async fn introduce_and_await_grants(
    s1: &DynSpace,
    agent_1: &AgentId,
    s2: &DynSpace,
    agent_2: &AgentId,
) {
    let url1 = url_of(s1).await;
    let url2 = url_of(s2).await;

    introduce(s2, agent_2, s1).await;
    introduce(s1, agent_1, s2).await;

    iter_check!(15_000, 10, {
        if is_granted(s1, &url2) && is_granted(s2, &url1) {
            break;
        }
    });
}

/// A per-space config override that gives the space a secret of its own.
fn with_secret(secret: &[u8]) -> Config {
    let config = Config::default();
    config
        .set_module_config(&CoreSpaceSecretModConfig {
            core_space_secret: CoreSpaceSecretConfig {
                secret: Some(encode_space_secret(secret)),
            },
        })
        .unwrap();
    config
}

fn is_granted(space: &DynSpace, peer_url: &Url) -> bool {
    matches!(
        space
            .peer_access_state()
            .get_access_decision(peer_url.clone())
            .unwrap()
            .map(|a| a.decision),
        Some(AccessDecision::Granted)
    )
}

async fn url_of(space: &DynSpace) -> Url {
    let mut url = None;
    iter_check!(5000, 10, {
        url = space.current_url();
        if url.is_some() {
            break;
        }
    });
    url.unwrap()
}

/// Wait for a notify to arrive, then report whether it did.
async fn notify_arrives(
    from: &DynSpace,
    to_url: &Url,
    to: &Node,
    space_id: &SpaceId,
    msg: &'static [u8],
) -> bool {
    from.send_notify(to_url.clone(), Bytes::from_static(msg))
        .await
        .unwrap();

    for _ in 0..100 {
        if to.received_in(space_id, msg) {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    false
}

/// The Moss multi-cell case, and the reason this module exists.
///
/// Two nodes are already connected because they share a space. One joins a
/// second space, then the other joins it too, over the connection that
/// already exists. No preflight runs again. The second node learns of the
/// first the way a joining node does, from its own first bootstrap poll, and
/// the hello exchange that follows is what tells the first node about the
/// second. Without it the second node would be invisible to the first until
/// the first node's next bootstrap poll, which here would never come.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_joining_a_second_space_is_introduced_over_the_existing_connection()
 {
    enable_tracing();

    let n1 = Node::new().await;
    let n2 = Node::new().await;

    // Both nodes are members of space A, and know each other there.
    let (a1, agent_a1) = n1.join(SPACE_A, None).await;
    let (a2, agent_a2) = n2.join(SPACE_A, None).await;
    let url1 = url_of(&a1).await;
    let url2 = url_of(&a2).await;
    introduce_and_await_grants(&a1, &agent_a1, &a2, &agent_a2).await;

    // And they are connected, which is what makes this the multi-cell case:
    // the connection outlives any single space's membership.
    assert!(notify_arrives(&a1, &url2, &n2, &SPACE_A, b"space-a").await);

    // Node 1 joins space B first. Node 2 is connected but has not joined
    // space B, so node 1 has nobody to challenge and says nothing to it.
    let (b1, agent_b1) = n1.join(SPACE_B, None).await;

    // Node 2 joins space B afterwards, and is handed node 1's agent info, as
    // its first bootstrap poll would hand it. Node 1 is told nothing.
    let (b2, agent_b2) = n2.join(SPACE_B, None).await;
    introduce(&b1, &agent_b1, &b2).await;

    // The hello exchange introduces them to each other in space B.
    iter_check!(15_000, 10, {
        if is_granted(&b1, &url2) && is_granted(&b2, &url1) {
            break;
        }
    });

    // Node 1 learned node 2's space B agent info from the exchange itself,
    // not from bootstrap, which is isolated per node here.
    iter_check!(5000, 10, {
        if b1
            .peer_store()
            .get(agent_b2.clone())
            .await
            .unwrap()
            .is_some()
            && b2
                .peer_store()
                .get(agent_b1.clone())
                .await
                .unwrap()
                .is_some()
        {
            break;
        }
    });

    // And traffic flows in space B, in both directions.
    assert!(notify_arrives(&b1, &url2, &n2, &SPACE_B, b"space-b-1").await);
    assert!(notify_arrives(&b2, &url1, &n1, &SPACE_B, b"space-b-2").await);
}

/// A connection is not evidence of membership. Two nodes that share one space
/// are connected, and the transport's connection list is the same for every
/// space, so a node that challenged its connected peers would name every
/// space it is in to peers that are in none of them.
#[tokio::test(flavor = "multi_thread")]
async fn a_connected_peer_is_not_challenged_for_a_space_it_does_not_share() {
    enable_tracing();

    let (n1, sent) = Node::new_recording().await;
    let n2 = Node::new().await;

    // Both nodes are members of space A, granted and connected there.
    let (a1, agent_a1) = n1.join(SPACE_A, None).await;
    let (a2, agent_a2) = n2.join(SPACE_A, None).await;
    let url2 = url_of(&a2).await;
    introduce_and_await_grants(&a1, &agent_a1, &a2, &agent_a2).await;
    assert!(notify_arrives(&a1, &url2, &n2, &SPACE_A, b"space-a").await);

    // Only node 1 joins space B, and the join trigger sweeps. The starvation
    // reports that follow run the same sweep, but the sweep's minimum
    // interval refuses them in this window.
    let (_b1, _agent_b1) = n1.join(SPACE_B, None).await;
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;

    let sent = sent.lock().unwrap().clone();
    assert!(
        sent.iter().any(|(peer, space, module)| peer == &url2
            && space == &SPACE_A
            && module == HELLO_MOD_NAME),
        "the recorder must have seen the space A exchange"
    );
    let unshared: Vec<_> = sent
        .iter()
        .filter(|(_, space, module)| {
            space == &SPACE_B && module == HELLO_MOD_NAME
        })
        .collect();
    assert!(
        unshared.is_empty(),
        "hello messages were sent for a space the peer is not in: {unshared:?}"
    );
}

/// A peer that discovery dials for a space is challenged, with nothing about
/// it in the peer store. This crosses the production wiring: the transport
/// reports the dial to the space, and the space hands it to the hello module.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_dialed_for_a_space_is_challenged_and_granted() {
    enable_tracing();

    let n1 = Node::new().await;
    let n2 = Node::new().await;
    let (a1, _agent_a1) = n1.join(SPACE_A, None).await;
    let (a2, _agent_a2) = n2.join(SPACE_A, None).await;
    let url1 = url_of(&a1).await;
    let url2 = url_of(&a2).await;
    assert!(!is_granted(&a1, &url2) && !is_granted(&a2, &url1));

    let outcome = n1
        .kitsune
        .transport()
        .await
        .unwrap()
        .dial(SPACE_A, url2.clone())
        .await
        .unwrap();
    assert_eq!(outcome, DialOutcome::Connected);

    iter_check!(15_000, 10, {
        if is_granted(&a1, &url2) && is_granted(&a2, &url1) {
            break;
        }
    });
}

/// A peer that cannot prove knowledge of the space secret is never granted,
/// is never told who the members are, and cannot exchange traffic. This is
/// the read protection the access model is for.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_with_the_wrong_secret_is_never_granted_and_learns_nothing() {
    enable_tracing();

    let n1 = Node::new().await;
    let n3 = Node::new().await;

    // The two nodes share an open space, so they are connected and know each
    // other there. Knowing a peer's url in one space is exactly the position
    // an outsider is in.
    let (a1, agent_a1) = n1.join(SPACE_A, None).await;
    let (a3, agent_a3) = n3.join(SPACE_A, None).await;
    let url1 = url_of(&a1).await;
    let url3 = url_of(&a3).await;
    introduce_and_await_grants(&a1, &agent_a1, &a3, &agent_a3).await;
    assert!(notify_arrives(&a1, &url3, &n3, &SPACE_A, b"space-a").await);

    // Space B has a secret, and node 3 does not have it.
    let (b1, agent_b1) = n1
        .join(SPACE_B, Some(with_secret(b"the-real-space-secret")))
        .await;
    let (b3, agent_b3) = n3
        .join(SPACE_B, Some(with_secret(b"a-guess-at-the-secret")))
        .await;

    // The member hears of the outsider, as it would from a bootstrap server
    // that anyone can post a self-issued agent info to, and challenges it.
    introduce(&b3, &agent_b3, &b1).await;

    // Give the exchange every chance to run and fail.
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

    assert!(
        !is_granted(&b1, &url3),
        "a peer that cannot prove knowledge of the secret must not be granted"
    );
    assert!(!is_granted(&b3, &url1));

    // Critically, the member disclosed no space B agent info.
    assert!(
        b3.peer_store()
            .get(agent_b1.clone())
            .await
            .unwrap()
            .is_none(),
        "an ungranted peer must never be told who the members are"
    );

    // And no traffic flows, in either direction. The outsider's dropped
    // message makes it challenge the member in turn, which fails the same
    // way.
    assert!(!notify_arrives(&b3, &url1, &n1, &SPACE_B, b"from-outsider").await);
    assert!(!notify_arrives(&b1, &url3, &n3, &SPACE_B, b"to-outsider").await);

    // The open space they do share is unaffected.
    assert!(notify_arrives(&a1, &url3, &n3, &SPACE_A, b"space-a-again").await);
    assert!(!is_granted(&b1, &url3) && !is_granted(&b3, &url1));
    assert!(
        b3.peer_store()
            .get(agent_b1.clone())
            .await
            .unwrap()
            .is_none()
    );
}

/// Blocking beats proving: a peer that completed a hello exchange stops being
/// talked to the moment one of its agents is blocked.
#[tokio::test(flavor = "multi_thread")]
async fn blocking_a_granted_peer_stops_its_traffic() {
    enable_tracing();

    let n1 = Node::new().await;
    let n2 = Node::new().await;

    let (a1, agent_a1) = n1.join(SPACE_A, None).await;
    let (a2, agent_a2) = n2.join(SPACE_A, None).await;
    let url1 = url_of(&a1).await;
    let url2 = url_of(&a2).await;
    introduce_and_await_grants(&a1, &agent_a1, &a2, &agent_a2).await;
    assert!(notify_arrives(&a1, &url2, &n2, &SPACE_A, b"space-a").await);

    // Both join a second space and grant each other through a hello exchange.
    let (b1, agent_b1) = n1.join(SPACE_B, None).await;
    let (b2, agent_b2) = n2.join(SPACE_B, None).await;
    introduce(&b1, &agent_b1, &b2).await;
    iter_check!(15_000, 10, {
        if is_granted(&b1, &url2) && is_granted(&b2, &url1) {
            break;
        }
    });
    assert!(notify_arrives(&b1, &url2, &n2, &SPACE_B, b"before-block").await);

    // Node 1 blocks node 2's agent in space B. The grant lands a moment
    // before the agent info it is about, which arrives with the last message
    // of the exchange.
    iter_check!(5000, 10, {
        if b1
            .peer_store()
            .get(agent_b2.clone())
            .await
            .unwrap()
            .is_some()
        {
            break;
        }
    });
    b1.blocks()
        .block(BlockTarget::Agent(agent_b2.clone()))
        .await
        .unwrap();
    b1.peer_store().remove(agent_b2).await.unwrap();
    iter_check!(5000, 10, {
        if !is_granted(&b1, &url2) {
            break;
        }
    });

    // Traffic stops in both directions, and the block is not something node 2
    // can prove its way out of.
    assert!(!notify_arrives(&b1, &url2, &n2, &SPACE_B, b"after-block").await);
    assert!(
        !notify_arrives(&b2, &url1, &n1, &SPACE_B, b"after-block-back").await
    );
    assert!(!is_granted(&b1, &url2));
}

/// With no secret configured the secret is the space id, so a space is open
/// to anyone who knows it — today's semantics. An unknown peer's non-hello
/// messages are still dropped until an exchange completes, which under the
/// default it always does.
#[tokio::test(flavor = "multi_thread")]
async fn a_default_secret_space_grants_an_unknown_peer_in_one_exchange() {
    enable_tracing();

    let n1 = Node::new().await;
    let n2 = Node::new().await;

    let (a1, agent_a1) = n1.join(SPACE_A, None).await;
    let (a2, agent_a2) = n2.join(SPACE_A, None).await;
    let url1 = url_of(&a1).await;
    let url2 = url_of(&a2).await;

    // Node 1 has heard of nobody, so node 2 is unknown, and an unknown peer's
    // non-hello traffic is dropped even in a space with no secret at all.
    assert!(!is_granted(&a1, &url2));
    assert!(!notify_arrives(&a1, &url2, &n2, &SPACE_A, b"unknown").await);

    // Node 1 now learns of node 2's url the way bootstrap would tell it.
    // A url with no decision about it is challenged, and with the default
    // secret — the space id — both sides can prove knowledge immediately.
    introduce(&a2, &agent_a2, &a1).await;
    introduce(&a1, &agent_a1, &a2).await;

    iter_check!(15_000, 10, {
        if is_granted(&a1, &url2) && is_granted(&a2, &url1) {
            break;
        }
    });

    assert!(notify_arrives(&a1, &url2, &n2, &SPACE_A, b"known").await);
    assert!(notify_arrives(&a2, &url1, &n1, &SPACE_A, b"known-back").await);
}

/// Grant state is in-memory, hourly pruned and restart lossy — always
/// asymmetrically. A peer that still thinks it is granted heals the pair on
/// its first dropped message, rather than staying silently deaf.
#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_message_from_a_forgotten_peer_heals_the_pair() {
    enable_tracing();

    let n1 = Node::new().await;
    let n2 = Node::new().await;

    let (a1, agent_a1) = n1.join(SPACE_A, None).await;
    let (a2, agent_a2) = n2.join(SPACE_A, None).await;
    let url1 = url_of(&a1).await;
    let url2 = url_of(&a2).await;
    introduce_and_await_grants(&a1, &agent_a1, &a2, &agent_a2).await;
    assert!(notify_arrives(&a1, &url2, &n2, &SPACE_A, b"space-a").await);

    let (b1, agent_b1) = n1.join(SPACE_B, None).await;
    let (b2, _agent_b2) = n2.join(SPACE_B, None).await;
    introduce(&b1, &agent_b1, &b2).await;
    iter_check!(15_000, 10, {
        if is_granted(&b1, &url2) && is_granted(&b2, &url1) {
            break;
        }
    });
    assert!(notify_arrives(&b2, &url1, &n1, &SPACE_B, b"before-loss").await);

    // Node 1 forgets node 2, as pruning or a restart would make it. Node 2
    // still believes it is granted, so it keeps sending.
    b1.peer_access_state()
        .remove_access_decision(url2.clone())
        .unwrap();
    assert!(!is_granted(&b1, &url2));

    // The first message node 2 sends is dropped — but the drop is what
    // triggers the re-challenge, with no join and no peer store insert
    // involved, and bootstrap isolated.
    assert!(!notify_arrives(&b2, &url1, &n1, &SPACE_B, b"during-loss").await);

    iter_check!(15_000, 10, {
        if is_granted(&b1, &url2) {
            break;
        }
    });
    assert!(notify_arrives(&b2, &url1, &n1, &SPACE_B, b"after-heal").await);

    // The negative: a blocked peer's messages must not trigger a challenge,
    // so blocking is not something a peer can talk its way out of by
    // continuing to send. (That no challenge is even attempted is asserted
    // directly in the mem transport and hello module unit tests.)
    let agent_b2_now = b2.peer_store().get_all().await.unwrap();
    let agent_b2_now = agent_b2_now
        .iter()
        .find(|i| i.url == Some(url2.clone()) && !i.is_tombstone)
        .unwrap()
        .agent
        .clone();
    b1.blocks()
        .block(BlockTarget::Agent(agent_b2_now.clone()))
        .await
        .unwrap();
    b1.peer_store().remove(agent_b2_now).await.unwrap();
    iter_check!(5000, 10, {
        if !is_granted(&b1, &url2) {
            break;
        }
    });

    assert!(!notify_arrives(&b2, &url1, &n1, &SPACE_B, b"while-blocked").await);
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(
        !is_granted(&b1, &url2),
        "a blocked peer must not be re-granted by sending us messages"
    );
}

/// A gossip module that reports starvation on a short timer, standing in for
/// the real one.
///
/// `kitsune2_core` cannot depend on the gossip crate, and gossip's own
/// initiate interval is far too long for a test, so this reports "nobody to
/// gossip with" every 200ms. That is the only thing it does differently from
/// the stub gossip module the other tests here run with.
#[derive(Debug)]
struct StarvingGossipFactory;

impl GossipFactory for StarvingGossipFactory {
    fn default_config(&self, _config: &mut Config) -> K2Result<()> {
        Ok(())
    }

    fn validate_config(&self, _config: &Config) -> K2Result<()> {
        Ok(())
    }

    fn create(
        &self,
        _builder: Arc<Builder>,
        _space_id: SpaceId,
        _peer_store: DynPeerStore,
        _local_agent_store: DynLocalAgentStore,
        _peer_meta_store: DynPeerMetaStore,
        _op_store: DynOpStore,
        _transport: DynTransport,
        _fetch: DynFetch,
        hooks: GossipSpaceHooks,
    ) -> BoxFut<'static, K2Result<DynGossip>> {
        Box::pin(async move {
            let task = tokio::task::spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_millis(200))
                        .await;
                    (hooks.on_no_target)();
                }
            })
            .abort_handle();
            let out: DynGossip = Arc::new(StarvingGossip(task));
            Ok(out)
        })
    }
}

#[derive(Debug)]
struct StarvingGossip(tokio::task::AbortHandle);

impl Drop for StarvingGossip {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Gossip for StarvingGossip {
    fn inform_ops_stored(
        &self,
        ops: Vec<StoredOp>,
    ) -> BoxFut<'_, K2Result<()>> {
        CoreGossipStub.inform_ops_stored(ops)
    }

    fn get_state_summary(
        &self,
        request: GossipStateSummaryRequest,
    ) -> BoxFut<'_, K2Result<GossipStateSummary>> {
        CoreGossipStub.get_state_summary(request)
    }
}

/// Symmetric grant loss: both sides forget at once, so no dropped message can
/// heal the pair — neither side sends anything to be dropped. Every other
/// trigger is event-driven and no event happens, which leaves gossip's timer
/// as the only thing still firing. Gossip finding nobody to talk to is the
/// signal, and the access module sweeps on it.
#[tokio::test(flavor = "multi_thread")]
async fn symmetric_grant_loss_is_healed_by_gossip_starvation() {
    enable_tracing();

    // The pair under test, whose gossip reports starvation.
    let starving_1 =
        Node::new_with_gossip(Some(Arc::new(StarvingGossipFactory))).await;
    let starving_2 =
        Node::new_with_gossip(Some(Arc::new(StarvingGossipFactory))).await;
    let (s1, agent_s1) = starving_1.join(SPACE_A, None).await;
    let (s2, agent_s2) = starving_2.join(SPACE_A, None).await;
    let s1_url = url_of(&s1).await;
    let s2_url = url_of(&s2).await;
    introduce_and_await_grants(&s1, &agent_s1, &s2, &agent_s2).await;

    // A control pair, identical but for gossip never reporting anything. It
    // is what shows the healing below is the starvation trigger's doing and
    // not some other trigger firing on its own.
    let quiet_1 = Node::new().await;
    let quiet_2 = Node::new().await;
    let (q1, agent_q1) = quiet_1.join(SPACE_B, None).await;
    let (q2, agent_q2) = quiet_2.join(SPACE_B, None).await;
    let q1_url = url_of(&q1).await;
    let q2_url = url_of(&q2).await;
    introduce_and_await_grants(&q1, &agent_q1, &q2, &agent_q2).await;

    // Both sides of both pairs forget, as an hourly prune on each would make
    // them. No application traffic follows: nothing is sent from here on.
    for (space, peer_url) in [
        (&s1, &s2_url),
        (&s2, &s1_url),
        (&q1, &q2_url),
        (&q2, &q1_url),
    ] {
        space
            .peer_access_state()
            .remove_access_decision(peer_url.clone())
            .unwrap();
    }
    assert!(!is_granted(&s1, &s2_url) && !is_granted(&s2, &s1_url));
    assert!(!is_granted(&q1, &q2_url) && !is_granted(&q2, &q1_url));

    // The starving pair re-grants, driven only by gossip having nobody to
    // gossip with. The budget covers the access module's own sweep interval.
    iter_check!(30_000, 50, {
        if is_granted(&s1, &s2_url) && is_granted(&s2, &s1_url) {
            break;
        }
    });

    // The control pair is still where it was left, so nothing else in the
    // node re-grants a forgotten peer on its own.
    assert!(
        !is_granted(&q1, &q2_url) && !is_granted(&q2, &q1_url),
        "a pair whose gossip reports nothing must stay forgotten"
    );
}
