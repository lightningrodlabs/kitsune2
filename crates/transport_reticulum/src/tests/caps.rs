//! Byte caps on frames held before a peer is ready or a link is
//! registered.

use crate::peer_state::{
    MAX_PENDING_DATA_BYTES_PER_PEER, MAX_PENDING_DATA_BYTES_TOTAL, PeerState,
    PendingBudget,
};
use crate::routers::{
    MAX_PARKED_BYTES_PER_LINK, MAX_PARKED_BYTES_TOTAL, ParkedFrames,
    RegisteredLink, RouterState,
};
use crate::test_utils::harness::FakeLink;
use crate::types::AddressHash;
use bytes::Bytes;
use kitsune2_api::SpaceId;

fn frame(len: usize) -> Bytes {
    Bytes::from(vec![0x5a; len])
}

#[test]
fn pending_data_per_peer_byte_cap() {
    let ps = PeerState::new();
    let half = MAX_PENDING_DATA_BYTES_PER_PEER / 2 + 1;
    assert!(ps.push_pending(frame(half)));
    assert!(!ps.push_pending(frame(half)), "over the per-peer byte cap");
    assert!(ps.push_pending(frame(16)), "a frame that fits is buffered");
    assert_eq!(ps.pending_data.lock().expect("poison").len(), 2);
}

#[test]
fn pending_data_global_byte_cap() {
    let budget = PendingBudget::default();
    // Every peer buffers up to its own cap; one Bytes shared by all.
    let full = frame(MAX_PENDING_DATA_BYTES_PER_PEER);
    let peers = MAX_PENDING_DATA_BYTES_TOTAL / MAX_PENDING_DATA_BYTES_PER_PEER;
    let states: Vec<_> = (0..=peers)
        .map(|_| PeerState::with_pending_budget(budget.clone()))
        .collect();
    for ps in &states[..peers] {
        assert!(ps.push_pending(full.clone()));
    }
    assert_eq!(budget.used(), MAX_PENDING_DATA_BYTES_TOTAL);
    assert!(
        !states[peers].push_pending(frame(1)),
        "over the global byte cap"
    );

    // Draining and dropping give the bytes back.
    states[0].drain_pending();
    assert_eq!(
        budget.used(),
        MAX_PENDING_DATA_BYTES_TOTAL - MAX_PENDING_DATA_BYTES_PER_PEER
    );
    assert!(states[peers].push_pending(frame(1)));
    drop(states);
    assert_eq!(budget.used(), 0);
}

fn registry_with(link_ids: &[AddressHash]) -> crate::routers::LinkRegistry {
    let state = RouterState::new(1024 * 1024, 5, 30);
    for id in link_ids {
        let link = FakeLink::from_hashes(
            *id,
            AddressHash::new([0xbb; 16]),
            AddressHash::new([0x77; 16]),
        );
        state.link_registry.write().expect("poison").insert(
            *id,
            RegisteredLink {
                peer_url: crate::url::identity_hash_to_url(&AddressHash::new(
                    [0xbb; 16],
                ))
                .unwrap(),
                space_id: SpaceId::from(Bytes::from_static(b"alpha")),
                link,
            },
        );
    }
    state.link_registry
}

#[test]
fn parked_frames_per_link_byte_cap() {
    let link = AddressHash::new([0x11; 16]);
    let mut parked = ParkedFrames::default();
    let half = MAX_PARKED_BYTES_PER_LINK / 2 + 1;
    parked.park(link, frame(half));
    parked.park(link, frame(half));
    // Once a frame is dropped, later ones are too, so the parked
    // frames stay a prefix of what arrived.
    parked.park(link, frame(16));

    let ready = parked.take_ready(&registry_with(&[link]));
    assert_eq!(ready.len(), 1, "only the first frame fits");
    assert_eq!(ready[0].1.len(), half);
}

#[test]
fn parked_frames_global_byte_cap() {
    let mut parked = ParkedFrames::default();
    let full = frame(MAX_PARKED_BYTES_PER_LINK);
    let links = MAX_PARKED_BYTES_TOTAL / MAX_PARKED_BYTES_PER_LINK;
    let ids: Vec<_> = (0..=links)
        .map(|i| AddressHash::new([i as u8 + 1; 16]))
        .collect();
    for id in &ids {
        parked.park(*id, full.clone());
    }
    let ready = parked.take_ready(&registry_with(&ids));
    assert_eq!(ready.len(), links, "one link over the global byte cap");

    // Released frames free the budget.
    parked.park(ids[0], full.clone());
    assert_eq!(parked.take_ready(&registry_with(&ids)).len(), 1);
}

/// The links router can register a link between the data router's
/// `take_ready` and its check of the new frame's link. The new frame
/// must then go out after the link's parked frames, not before them.
#[test]
fn frame_for_link_registered_after_take_ready_keeps_order() {
    let link = AddressHash::new([0x11; 16]);
    let mut parked = ParkedFrames::default();
    parked.park(link, Bytes::from_static(b"first"));

    // `take_ready` ran before the registration: nothing released.
    assert!(parked.take_ready(&registry_with(&[])).is_empty());

    // The link is registered now, and its next frame arrives.
    let out = parked.admit(
        link,
        Bytes::from_static(b"second"),
        &registry_with(&[link]),
    );
    let frames: Vec<_> = out.iter().map(|(_, f)| f.clone()).collect();
    assert_eq!(
        frames,
        vec![Bytes::from_static(b"first"), Bytes::from_static(b"second")]
    );
    assert!(parked.is_empty());
}
