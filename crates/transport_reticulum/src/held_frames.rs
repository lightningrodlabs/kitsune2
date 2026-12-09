//! Frames held for inbound links whose peer has not identified yet.
//!
//! Both backends hand an inbound link to kitsune2 only after the RNS
//! identify exchange. Data that arrives on the link before then is held
//! here and released when the link is identified. The initiator
//! identifies before it sends data, so a legitimate peer barely uses
//! this buffer. The caps stop a peer that never identifies from
//! parking data in memory until rns times the link out.

use crate::destination::LinkId;
use bytes::Bytes;
use std::collections::{HashMap, HashSet, VecDeque};
use tracing::debug;

/// Most frames held for one link.
pub(crate) const MAX_HELD_FRAMES_PER_LINK: usize = 16;

/// Most bytes held for one link. When a frame does not fit, it and
/// every later frame for that link are dropped, so the held frames stay
/// a prefix of what the peer sent.
pub(crate) const MAX_HELD_BYTES_PER_LINK: usize = 64 * 1024;

/// Most links that can have held data at the same time. Holding data
/// for one more link evicts the link that started holding first.
pub(crate) const MAX_LINKS_WITH_HELD_DATA: usize = 64;

/// What [`HeldFrames::push`] did with a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PushOutcome {
    /// The frame is held.
    Held,
    /// The frame was dropped: the link is over a cap or was evicted.
    Dropped,
    /// The frame is held, and the held data of the returned link was
    /// dropped to make room. The caller should close that link.
    HeldEvicted(LinkId),
}

#[derive(Default)]
struct Held {
    frames: Vec<Bytes>,
    bytes: usize,
    /// A frame was dropped for this link; drop all later ones too.
    full: bool,
}

/// Per-link held frames with per-link and global caps.
#[derive(Default)]
pub(crate) struct HeldFrames {
    links: HashMap<LinkId, Held>,
    /// Links with held data, oldest first.
    order: VecDeque<LinkId>,
    /// Links whose held data was evicted. Their later frames are dropped.
    evicted: HashSet<LinkId>,
}

impl HeldFrames {
    /// Hold `data` for `link_id`.
    pub(crate) fn push(&mut self, link_id: LinkId, data: Bytes) -> PushOutcome {
        if self.evicted.contains(&link_id) {
            return PushOutcome::Dropped;
        }
        let mut outcome = PushOutcome::Held;
        if !self.links.contains_key(&link_id) {
            if self.order.len() >= MAX_LINKS_WITH_HELD_DATA
                && let Some(oldest) = self.order.pop_front()
            {
                self.links.remove(&oldest);
                self.evicted.insert(oldest);
                outcome = PushOutcome::HeldEvicted(oldest);
            }
            self.order.push_back(link_id);
        }
        let held = self.links.entry(link_id).or_default();
        if held.full
            || held.frames.len() >= MAX_HELD_FRAMES_PER_LINK
            || held.bytes + data.len() > MAX_HELD_BYTES_PER_LINK
        {
            held.full = true;
            return match outcome {
                PushOutcome::HeldEvicted(_) => outcome,
                _ => PushOutcome::Dropped,
            };
        }
        held.bytes += data.len();
        held.frames.push(data);
        outcome
    }

    /// [`Self::push`] with logging. Returns the link whose held data was
    /// evicted, which the caller should close.
    pub(crate) fn hold(
        &mut self,
        link_id: LinkId,
        data: Bytes,
    ) -> Option<LinkId> {
        match self.push(link_id, data) {
            PushOutcome::Held => None,
            PushOutcome::Dropped => {
                debug!(
                    ?link_id,
                    "data on unidentified inbound link -- dropping"
                );
                None
            }
            PushOutcome::HeldEvicted(evicted) => {
                debug!(
                    ?evicted,
                    cap = MAX_LINKS_WITH_HELD_DATA,
                    "too many unidentified inbound links hold data -- \
                     closing the oldest"
                );
                Some(evicted)
            }
        }
    }

    /// Whether `link_id` was evicted and not yet forgotten.
    pub(crate) fn was_evicted(&self, link_id: &LinkId) -> bool {
        self.evicted.contains(link_id)
    }

    /// Take the frames held for `link_id`, oldest first.
    pub(crate) fn release(&mut self, link_id: &LinkId) -> Vec<Bytes> {
        self.order.retain(|id| id != link_id);
        self.links
            .remove(link_id)
            .map(|h| h.frames)
            .unwrap_or_default()
    }

    /// Forget `link_id` entirely (the link closed).
    pub(crate) fn remove(&mut self, link_id: &LinkId) {
        self.release(link_id);
        self.evicted.remove(link_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::AddressHash;

    fn link(n: u16) -> LinkId {
        let mut b = [0u8; 16];
        b[..2].copy_from_slice(&n.to_be_bytes());
        AddressHash::new(b)
    }

    #[test]
    fn byte_cap_drops_further_frames_for_that_link() {
        let mut held = HeldFrames::default();
        let l = link(1);
        let big = Bytes::from(vec![0u8; MAX_HELD_BYTES_PER_LINK - 10]);
        assert_eq!(held.push(l, big.clone()), PushOutcome::Held);
        // Does not fit: dropped.
        assert_eq!(
            held.push(l, Bytes::from(vec![1u8; 11])),
            PushOutcome::Dropped
        );
        // Would fit, but follows a dropped frame: dropped too.
        assert_eq!(
            held.push(l, Bytes::from_static(b"x")),
            PushOutcome::Dropped
        );
        // Another link is unaffected.
        assert_eq!(
            held.push(link(2), Bytes::from_static(b"y")),
            PushOutcome::Held
        );
        assert_eq!(held.release(&l), vec![big]);
    }

    #[test]
    fn frame_cap_drops_further_frames_for_that_link() {
        let mut held = HeldFrames::default();
        let l = link(1);
        for _ in 0..MAX_HELD_FRAMES_PER_LINK {
            assert_eq!(
                held.push(l, Bytes::from_static(b"f")),
                PushOutcome::Held
            );
        }
        assert_eq!(
            held.push(l, Bytes::from_static(b"f")),
            PushOutcome::Dropped
        );
        assert_eq!(held.release(&l).len(), MAX_HELD_FRAMES_PER_LINK);
    }

    #[test]
    fn link_cap_evicts_the_oldest_link() {
        let mut held = HeldFrames::default();
        for n in 0..MAX_LINKS_WITH_HELD_DATA as u16 {
            assert_eq!(
                held.push(link(n), Bytes::from_static(b"d")),
                PushOutcome::Held
            );
        }
        let newcomer = link(MAX_LINKS_WITH_HELD_DATA as u16);
        assert_eq!(
            held.push(newcomer, Bytes::from_static(b"n")),
            PushOutcome::HeldEvicted(link(0))
        );
        assert!(held.was_evicted(&link(0)));
        assert!(held.release(&link(0)).is_empty());
        // Later frames on the evicted link are dropped, not re-held.
        assert_eq!(
            held.push(link(0), Bytes::from_static(b"d")),
            PushOutcome::Dropped
        );
        // The second-oldest link and the newcomer keep their data.
        assert_eq!(held.release(&link(1)), vec![Bytes::from_static(b"d")]);
        assert_eq!(held.release(&newcomer), vec![Bytes::from_static(b"n")]);
        // Once the evicted link closes, it is forgotten.
        held.remove(&link(0));
        assert!(!held.was_evicted(&link(0)));
    }

    #[test]
    fn released_link_frees_its_slot() {
        let mut held = HeldFrames::default();
        for n in 0..MAX_LINKS_WITH_HELD_DATA as u16 {
            held.push(link(n), Bytes::from_static(b"d"));
        }
        held.release(&link(0));
        assert_eq!(
            held.push(link(999), Bytes::from_static(b"d")),
            PushOutcome::Held
        );
    }
}
