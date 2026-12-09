//! Three-node Reticulum mesh gossip tests.
//!
//! Each node is a full Kitsune instance built by
//! `kitsune2::reticulum_builder` on top of a `ReticulumNode` created
//! from a `ReticulumTransportConfig` with real interfaces. There is no
//! bootstrap server: peers find each other through Reticulum announces.
//!
//! - `three_node_line_gossip_*`: A and C each have only a `TcpClient`
//!   interface to B, and B has only a `TcpServer` interface with
//!   Reticulum transport mode on. B runs Kitsune but joins no space, so
//!   it holds no ops and cannot gossip. Ops created on A can only reach
//!   C, and ops created on C can only reach A, over a Reticulum link
//!   that B forwards. Only C opens a link, so A sends over C's.
//! - `three_node_multicast_gossip_beechat`: three nodes with only a
//!   `Udp` interface on one multicast group. Ignored by default: it
//!   cannot be kept on loopback (see the test's doc comment).

#![cfg(any(
    feature = "transport-reticulum",
    feature = "transport-reticulum-beechat"
))]

use kitsune2::reticulum_builder;
use kitsune2_api::{
    BoxFut, Config, DhtArc, DynKitsune, DynSpace, DynSpaceHandler, IncomingOp,
    K2Result, KitsuneHandler, LocalAgent, OpId, SpaceHandler, SpaceId,
    Timestamp,
};
use kitsune2_core::{Ed25519LocalAgent, factories::MemoryOp};
use kitsune2_gossip::{K2GossipConfig, K2GossipModConfig};
use kitsune2_test_utils::{
    enable_tracing, iter_check, random_bytes, space::TEST_SPACE_ID,
};
use kitsune2_transport_reticulum::{
    ReticulumInterfaceConfig, ReticulumNode, ReticulumTransportConfig,
    ReticulumTransportModConfig,
};
use std::sync::Arc;

/// Number of ops A creates.
const NUM_OPS: u16 = 10;

#[derive(Debug)]
struct TestKitsuneHandler;
impl KitsuneHandler for TestKitsuneHandler {
    fn create_space(
        &self,
        _space_id: SpaceId,
        _config_override: Option<&Config>,
    ) -> BoxFut<'_, K2Result<DynSpaceHandler>> {
        Box::pin(async { Ok(Arc::new(TestSpaceHandler) as DynSpaceHandler) })
    }
}

#[derive(Debug)]
struct TestSpaceHandler;
impl SpaceHandler for TestSpaceHandler {}

/// A localhost address on a port the OS reports as free.
///
/// The Reticulum TCP server interface binds inside its spawned task
/// and does not report the bound address, so the port is taken from a
/// listener that is closed again before the server binds it.
fn free_local_addr() -> String {
    let listener =
        std::net::TcpListener::bind("127.0.0.1:0").expect("bind port 0");
    let addr = listener.local_addr().expect("local_addr");
    addr.to_string()
}

fn transport_config(
    interfaces: Vec<ReticulumInterfaceConfig>,
    relay: bool,
) -> ReticulumTransportConfig {
    let mut config = ReticulumTransportConfig {
        interfaces,
        // Tight so peers discover each other quickly in-test.
        announce_interval_s: 1,
        connect_timeout_s: 10,
        ..Default::default()
    };
    if relay {
        enable_relay(&mut config);
    }
    config
}

/// Turn on Reticulum transport mode: the stack forwards packets and
/// announces for other nodes. Each backend reads only its own field.
fn enable_relay(config: &mut ReticulumTransportConfig) {
    config.beechat.retransmit = Some(true);
    config.lxmf.transport_enabled = Some(true);
}

/// Build a Kitsune instance whose transport node comes from `config`.
async fn make_kitsune_node(config: ReticulumTransportConfig) -> DynKitsune {
    make_kitsune_node_with_node(config).await.0
}

/// [`make_kitsune_node`], also returning the transport node.
async fn make_kitsune_node_with_node(
    config: ReticulumTransportConfig,
) -> (DynKitsune, Arc<ReticulumNode>) {
    let node = ReticulumNode::from_config(config.clone())
        .await
        .expect("ReticulumNode::from_config");

    let builder = reticulum_builder(node.clone())
        .with_default_config()
        .expect("with_default_config");
    builder
        .config
        .set_module_config(&ReticulumTransportModConfig {
            reticulum_transport: config,
        })
        .unwrap();

    // Make gossip aggressive enough to finish quickly.
    builder
        .config
        .set_module_config(&K2GossipModConfig {
            k2_gossip: K2GossipConfig {
                initiate_interval_ms: 1000,
                min_initiate_interval_ms: 100,
                initiate_jitter_ms: 100,
                round_timeout_ms: 10_000,
                ..Default::default()
            },
        })
        .unwrap();

    let kitsune = builder.build().await.expect("builder.build");
    kitsune
        .register_handler(Arc::new(TestKitsuneHandler))
        .await
        .expect("register_handler");
    (kitsune, node)
}

async fn start_space(kitsune: &DynKitsune) -> DynSpace {
    let space = kitsune.space(TEST_SPACE_ID, None).await.unwrap();
    join_agent(&space).await;
    space
}

/// Join a new local agent with a full arc to `space` and wait until
/// its agent info is in the space's peer store.
async fn join_agent(space: &DynSpace) {
    let local_agent = Arc::new(Ed25519LocalAgent::default());
    local_agent.set_tgt_storage_arc_hint(DhtArc::FULL);
    space.local_agent_join(local_agent.clone()).await.unwrap();

    iter_check!(5000, 100, {
        let agent = local_agent.agent().clone();
        if matches!(space.peer_store().get(agent).await, Ok(Some(_))) {
            break;
        }
    });
}

fn create_op_list(num_ops: u16) -> (Vec<IncomingOp>, Vec<OpId>) {
    let mut ops = Vec::new();
    let mut op_ids = Vec::new();
    for _ in 0..num_ops {
        let op = MemoryOp::new(Timestamp::from_micros(0), random_bytes(256));
        let op_id = op.compute_op_id();
        ops.push(op.into());
        op_ids.push(op_id);
    }
    (ops, op_ids)
}

/// Create `NUM_OPS` ops on `source` and wait until every space in
/// `receivers` stores all of them.
async fn assert_ops_reach(source: &DynSpace, receivers: &[(&str, &DynSpace)]) {
    let (ops, op_ids) = create_op_list(NUM_OPS);
    source
        .op_store()
        .process_incoming_ops(ops)
        .await
        .expect("insert ops");

    // Receivers get 60 seconds to store all of A's ops.
    iter_check!(60_000, 1_000, {
        let mut done = true;
        for (name, space) in receivers {
            let got = space
                .op_store()
                .retrieve_ops(op_ids.clone())
                .await
                .unwrap()
                .len();
            if got != op_ids.len() {
                tracing::info!("{name} has {got}/{} ops", op_ids.len());
                done = false;
            }
        }
        if done {
            break;
        }
    });
}

/// A -- B -- C over TCP. B is a Reticulum relay with no joined space.
async fn three_node_line_gossip() {
    enable_tracing();

    let b_addr = free_local_addr();

    // Kept alive for the whole test: B is the only path from A to C.
    let _kitsune_b = make_kitsune_node(transport_config(
        vec![ReticulumInterfaceConfig::TcpServer {
            bind: b_addr.clone(),
        }],
        true,
    ))
    .await;

    let client_config = || {
        transport_config(
            vec![ReticulumInterfaceConfig::TcpClient {
                target: b_addr.clone(),
            }],
            false,
        )
    };
    let kitsune_a = make_kitsune_node(client_config()).await;
    let (kitsune_c, node_c) =
        make_kitsune_node_with_node(client_config()).await;

    let space_a = start_space(&kitsune_a).await;

    // Make C dial A before A can know C, so the only link between them
    // is C's and A is its responder. C learns A's identity from A's
    // announce (B joins no space and announces nothing). Right after C
    // joins, A and C get each other's agent infos handed over directly,
    // which starts a hello exchange on both sides at once. B forwards
    // C's link request at once but rebroadcasts C's first announce only
    // about a second later, so A cannot open a link to C, and must
    // answer C's hello, and later gossip and fetch, over C's inbound
    // link before it has C's identity from an announce.
    iter_check!(10_000, 100, {
        if !node_c.identity_cache().read().expect("poison").is_empty() {
            break;
        }
    });
    let space_c = kitsune_c.space(TEST_SPACE_ID, None).await.unwrap();
    join_agent(&space_c).await;
    let a_infos = space_a.peer_store().get_all().await.unwrap();
    let c_infos = space_c.peer_store().get_all().await.unwrap();
    space_a.peer_store().insert(c_infos).await.unwrap();
    space_c.peer_store().insert(a_infos).await.unwrap();

    assert_ops_reach(&space_a, &[("C", &space_c)]).await;
    assert_ops_reach(&space_c, &[("A", &space_a)]).await;
}

#[cfg(feature = "transport-reticulum-beechat")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_node_line_gossip_beechat() {
    three_node_line_gossip().await;
}

/// Three nodes on one UDP multicast group.
///
/// This test cannot be kept on loopback. `ReticulumInterfaceConfig::Udp`
/// has no field for the network interface, and the Beechat UDP
/// interface joins the group on the default interface and sends on the
/// default multicast route. It uses loopback only when that join fails
/// (a host with no multicast route). So on a host with a network card,
/// the test sends its multicast packets onto the LAN, and on a host
/// with several network cards the result depends on the route. Pinning
/// the group to loopback needs a change in the Beechat fork.
///
/// An IPv6 interface-local group (`ff01::/16`) does not help: the
/// join fails with `ENODEV` on a host with only loopback.
#[cfg(feature = "transport-reticulum-beechat")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs a multicast route; run with --ignored"]
async fn three_node_multicast_gossip_beechat() {
    enable_tracing();

    // Not used by other tests here or in the Beechat fork
    // (its udp_multicast tests use ports 47311-47315 and 47201).
    let group = "224.0.0.224:47341".to_string();
    let config = || {
        transport_config(
            vec![ReticulumInterfaceConfig::Udp {
                bind: "0.0.0.0:0".to_string(),
                group: Some(group.clone()),
            }],
            false,
        )
    };

    let kitsune_a = make_kitsune_node(config()).await;
    let kitsune_b = make_kitsune_node(config()).await;
    let kitsune_c = make_kitsune_node(config()).await;

    let space_a = start_space(&kitsune_a).await;
    let space_b = start_space(&kitsune_b).await;
    let space_c = start_space(&kitsune_c).await;

    assert_ops_reach(&space_a, &[("B", &space_b), ("C", &space_c)]).await;
}

#[cfg(all(
    feature = "transport-reticulum",
    not(feature = "transport-reticulum-beechat")
))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_node_line_gossip_lxmf() {
    three_node_line_gossip().await;
}
