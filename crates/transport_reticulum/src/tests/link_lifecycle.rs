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
