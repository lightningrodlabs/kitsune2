//! Two-level connection map: per-peer refcount + per-space LinkContext.
//!
//! This module isolates the complexity of mapping kitsune2's per-peer
//! `TxImp` model onto Reticulum's per-(peer, space) Link model.

use crate::destination::{DynLink, LinkId};
use bytes::Bytes;
use kitsune2_api::SpaceId;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Upper bound on Data frames buffered per peer while waiting for the
/// preflight handshake. Exceeding this is almost certainly a stuck peer
/// (or a buggy remote) — drop excess and log rather than leaking memory.
pub(crate) const MAX_PENDING_DATA_FRAMES: usize = 64;

/// Most bytes of Data frames buffered per peer while waiting for the
/// preflight handshake. A frame of the default `max_frame_bytes`
/// (1 MiB) fits.
pub(crate) const MAX_PENDING_DATA_BYTES_PER_PEER: usize = 1024 * 1024;

/// Most bytes of Data frames buffered across all peers while waiting
/// for the preflight handshake.
pub(crate) const MAX_PENDING_DATA_BYTES_TOTAL: usize = 16 * 1024 * 1024;

/// Bytes buffered in `pending_data` across every peer that shares the
/// budget, held against [`MAX_PENDING_DATA_BYTES_TOTAL`].
#[derive(Debug, Clone, Default)]
pub(crate) struct PendingBudget(Arc<AtomicUsize>);

impl PendingBudget {
    /// Reserve `n` bytes. Returns `false`, reserving nothing, if that
    /// would go over [`MAX_PENDING_DATA_BYTES_TOTAL`].
    fn try_reserve(&self, n: usize) -> bool {
        self.0
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |used| {
                used.checked_add(n)
                    .filter(|&total| total <= MAX_PENDING_DATA_BYTES_TOTAL)
            })
            .is_ok()
    }

    /// Give back `n` reserved bytes.
    fn release(&self, n: usize) {
        let _ =
            self.0
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |used| {
                    Some(used.saturating_sub(n))
                });
    }

    /// Bytes reserved now.
    pub fn used(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

/// Most preflight frames handled per peer within
/// [`PREFLIGHT_RATE_WINDOW`]. A preflight costs a `recv_data`
/// verification and may cost a reply, so a peer that repeats them is
/// cut off here. A legitimate peer sends one per exchange, plus one
/// reply when the two preflights cross, plus one more after a restart
/// or a lost frame.
pub(crate) const MAX_PREFLIGHTS_PER_WINDOW: u32 = 4;

/// Window of [`MAX_PREFLIGHTS_PER_WINDOW`].
pub(crate) const PREFLIGHT_RATE_WINDOW: Duration = Duration::from_secs(10);

/// Result of [`PeerState::insert_link`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LinkInsert {
    /// This is the peer's first link (`peer_connect` and preflight run).
    pub first_link: bool,
    /// Id of the link this one replaced in the space's slot.
    pub replaced: Option<LinkId>,
}

/// Result of [`PeerState::remove_link`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinkRemoval {
    /// The link was in its space's slot and is now removed.
    Removed {
        /// The peer has no links left (`peer_disconnect` is due).
        last_link: bool,
    },
    /// The slot is empty or holds another link. Nothing changed.
    NotInSlot,
}

/// State for a single per-space link to a peer.
#[derive(Debug)]
pub(crate) struct LinkContext {
    /// The Reticulum link for this (peer, space) pair.
    pub link: DynLink,
    /// Space ID this link is associated with.
    pub space_id: SpaceId,
}

/// Per-direction preflight status for a peer.
///
/// The preflight handshake is bidirectional: each side sends one,
/// each side receives one. We track both independently so that the
/// "we already received remote's preflight" case doesn't suppress
/// sending our own (which was the old `None → Ready` path bug —
/// `start_preflight` was gated on `== None`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PreflightState {
    /// We have sent our preflight to the remote.
    pub local_sent: bool,
    /// We have received the remote's preflight.
    pub remote_received: bool,
    /// A caller is sending our preflight now. At most one send per
    /// peer is in flight: a caller that finds this set leaves the send
    /// to the holder. The holder clears it when its send ends, whether
    /// it succeeded or not.
    pub local_sending: bool,
}

impl PreflightState {
    /// Both directions complete — safe to exchange data frames.
    pub fn is_ready(&self) -> bool {
        self.local_sent && self.remote_received
    }
}

/// Per-peer state, containing preflight status and per-space links.
#[derive(Debug)]
pub(crate) struct PeerState {
    /// Preflight state -- per-peer, not per-link.
    pub preflight_state: Mutex<PreflightState>,
    /// Per-space links. Key is the SpaceId.
    pub links: Mutex<HashMap<SpaceId, LinkContext>>,
    /// Data frames received before the preflight handshake completed,
    /// held until both `local_sent` and `remote_received` are set.
    /// The two router tasks run on independent schedulers, so it is
    /// possible for the peer's real `Data` frame to arrive at the data
    /// router before the links router has run `start_preflight` on
    /// this side — see the module docs in [`crate::routers`].
    pub pending_data: Mutex<VecDeque<Bytes>>,
    /// UNIX epoch seconds at which this PeerState was created. Surfaced
    /// via `dump_network_stats` as the connection's `opened_at_s`.
    pub opened_at_s: u64,
    /// Start of the current preflight rate window, and the preflights
    /// handled in it. Taken alone, never with another lock.
    preflight_rate: Mutex<Option<(Instant, u32)>>,
    /// The budget `pending_data` is counted against.
    pending_budget: PendingBudget,
}

impl Drop for PeerState {
    fn drop(&mut self) {
        let held: usize = self
            .pending_data
            .get_mut()
            .map(|q| q.iter().map(Bytes::len).sum())
            .unwrap_or(0);
        self.pending_budget.release(held);
    }
}

impl PeerState {
    /// Create a new PeerState with no links and no preflight, and a
    /// pending-data budget of its own.
    pub fn new() -> Arc<Self> {
        Self::with_pending_budget(PendingBudget::default())
    }

    /// Like [`Self::new`], counting `pending_data` against the shared
    /// `pending_budget`.
    pub fn with_pending_budget(pending_budget: PendingBudget) -> Arc<Self> {
        let opened_at_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Arc::new(Self {
            preflight_state: Mutex::new(PreflightState::default()),
            links: Mutex::new(HashMap::new()),
            pending_data: Mutex::new(VecDeque::new()),
            opened_at_s,
            preflight_rate: Mutex::new(None),
            pending_budget,
        })
    }

    /// Count a preflight frame from the peer received at `now`. Returns
    /// `false` if the peer is over [`MAX_PREFLIGHTS_PER_WINDOW`] in the
    /// current [`PREFLIGHT_RATE_WINDOW`] and the frame must be dropped.
    pub fn admit_preflight(&self, now: Instant) -> bool {
        let mut rate = self.preflight_rate.lock().expect("poison");
        match &mut *rate {
            Some((start, count))
                if now.saturating_duration_since(*start)
                    < PREFLIGHT_RATE_WINDOW =>
            {
                if *count >= MAX_PREFLIGHTS_PER_WINDOW {
                    return false;
                }
                *count += 1;
            }
            _ => *rate = Some((now, 1)),
        }
        true
    }

    /// Buffer a Data frame that arrived before preflight was ready.
    /// Returns `true` if the frame was queued, `false` if a cap
    /// ([`MAX_PENDING_DATA_FRAMES`], [`MAX_PENDING_DATA_BYTES_PER_PEER`],
    /// [`MAX_PENDING_DATA_BYTES_TOTAL`]) was hit and the caller should
    /// drop it.
    pub fn push_pending(&self, data: Bytes) -> bool {
        let mut q = self.pending_data.lock().expect("poison");
        if q.len() >= MAX_PENDING_DATA_FRAMES {
            return false;
        }
        let held: usize = q.iter().map(Bytes::len).sum();
        if held + data.len() > MAX_PENDING_DATA_BYTES_PER_PEER {
            return false;
        }
        if !self.pending_budget.try_reserve(data.len()) {
            return false;
        }
        q.push_back(data);
        true
    }

    /// Drain all pending Data frames. Called once preflight becomes ready.
    pub fn drain_pending(&self) -> VecDeque<Bytes> {
        let q = std::mem::take(&mut *self.pending_data.lock().expect("poison"));
        self.pending_budget.release(q.iter().map(Bytes::len).sum());
        q
    }

    /// Insert a link for a given space. A link already in that space's
    /// slot is replaced; it stays open, but [`Self::remove_link`] for
    /// its id no longer touches the slot.
    pub fn insert_link(&self, space_id: SpaceId, link: DynLink) -> LinkInsert {
        let mut links = self.links.lock().expect("poison");
        let first_link = links.is_empty();
        let replaced = links
            .insert(space_id.clone(), LinkContext { link, space_id })
            .map(|old| old.link.id());
        LinkInsert {
            first_link,
            replaced,
        }
    }

    /// Remove the link `link_id` from the slot of `space_id`. Nothing is
    /// removed if the slot holds a different link (one that replaced
    /// `link_id`).
    pub fn remove_link(
        &self,
        space_id: &SpaceId,
        link_id: &LinkId,
    ) -> LinkRemoval {
        let mut links = self.links.lock().expect("poison");
        match links.get(space_id) {
            Some(ctx) if &ctx.link.id() == link_id => {
                links.remove(space_id);
                LinkRemoval::Removed {
                    last_link: links.is_empty(),
                }
            }
            _ => LinkRemoval::NotInSlot,
        }
    }

    /// Get the link for a specific space, if any.
    pub fn get_link(&self, space_id: &SpaceId) -> Option<DynLink> {
        self.links
            .lock()
            .expect("poison")
            .get(space_id)
            .map(|ctx| ctx.link.clone())
    }

    /// Get any link (used for preflight routing when no specific space is targeted).
    pub fn any_link(&self) -> Option<DynLink> {
        self.links
            .lock()
            .expect("poison")
            .values()
            .next()
            .map(|ctx| ctx.link.clone())
    }

    /// Number of active per-space links.
    pub fn link_count(&self) -> usize {
        self.links.lock().expect("poison").len()
    }

    /// Tear down all links.
    pub fn teardown_all_links(&self) {
        let links = self.links.lock().expect("poison");
        for ctx in links.values() {
            let _ = ctx.link.teardown();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::destination::{LinkId, LinkStatus};
    use crate::types::AddressHash;

    /// A fake link for testing peer_state logic.
    #[derive(Debug)]
    struct FakeLink {
        id: LinkId,
    }

    impl FakeLink {
        fn new(id: u8) -> Arc<Self> {
            Arc::new(Self {
                id: AddressHash::new([id; 16]),
            })
        }
    }

    impl crate::destination::Link for FakeLink {
        fn id(&self) -> LinkId {
            self.id
        }
        fn peer_identity_hash(&self) -> AddressHash {
            AddressHash::new([0u8; 16])
        }
        fn local_destination_hash(&self) -> AddressHash {
            AddressHash::new([0u8; 16])
        }
        fn status(&self) -> LinkStatus {
            LinkStatus::Active
        }
        fn send_small<'a>(
            &'a self,
            _data: &'a [u8],
        ) -> kitsune2_api::BoxFut<'a, kitsune2_api::K2Result<()>> {
            Box::pin(async move { Ok(()) })
        }
        fn teardown(&self) -> Option<Vec<u8>> {
            None
        }
        fn close(
            &self,
        ) -> kitsune2_api::BoxFut<'_, kitsune2_api::K2Result<()>> {
            Box::pin(async move { Ok(()) })
        }
    }

    fn space(s: &str) -> SpaceId {
        SpaceId::from(bytes::Bytes::from(s.to_string()))
    }

    #[test]
    fn first_link_triggers_connect() {
        let state = PeerState::new();
        let is_first =
            state.insert_link(space("s1"), FakeLink::new(1)).first_link;
        assert!(is_first, "first link should trigger peer_connect");
    }

    #[test]
    fn second_link_does_not_trigger_connect() {
        let state = PeerState::new();
        state.insert_link(space("s1"), FakeLink::new(1));
        let is_first =
            state.insert_link(space("s2"), FakeLink::new(2)).first_link;
        assert!(!is_first, "second link should not re-trigger peer_connect");
    }

    #[test]
    fn last_link_removal_triggers_disconnect() {
        let state = PeerState::new();
        state.insert_link(space("s1"), FakeLink::new(1));
        state.insert_link(space("s2"), FakeLink::new(2));

        let removal = state.remove_link(&space("s1"), &FakeLink::new(1).id);
        assert_eq!(
            removal,
            LinkRemoval::Removed { last_link: false },
            "penultimate removal should not trigger disconnect"
        );

        let removal = state.remove_link(&space("s2"), &FakeLink::new(2).id);
        assert_eq!(
            removal,
            LinkRemoval::Removed { last_link: true },
            "last removal should trigger peer_disconnect"
        );
    }

    #[test]
    fn remove_link_ignores_a_replaced_link() {
        let state = PeerState::new();
        state.insert_link(space("s1"), FakeLink::new(1));
        let insert = state.insert_link(space("s1"), FakeLink::new(2));
        assert_eq!(insert.replaced, Some(FakeLink::new(1).id));

        let removal = state.remove_link(&space("s1"), &FakeLink::new(1).id);
        assert_eq!(removal, LinkRemoval::NotInSlot);
        assert_eq!(
            state.get_link(&space("s1")).unwrap().id(),
            FakeLink::new(2).id
        );
    }

    #[test]
    fn preflight_state_transitions() {
        let state = PeerState::new();
        // Fresh: neither direction set.
        let pf = *state.preflight_state.lock().unwrap();
        assert!(!pf.local_sent && !pf.remote_received);
        assert!(!pf.is_ready());

        // After sending ours: half-ready.
        state.preflight_state.lock().unwrap().local_sent = true;
        assert!(!state.preflight_state.lock().unwrap().is_ready());

        // After also receiving theirs: fully ready.
        state.preflight_state.lock().unwrap().remote_received = true;
        assert!(state.preflight_state.lock().unwrap().is_ready());
    }

    #[test]
    fn preflight_rate_limit() {
        let state = PeerState::new();
        let t0 = Instant::now();
        for _ in 0..MAX_PREFLIGHTS_PER_WINDOW {
            assert!(state.admit_preflight(t0));
        }
        assert!(!state.admit_preflight(t0));
        assert!(!state.admit_preflight(
            t0 + PREFLIGHT_RATE_WINDOW - Duration::from_millis(1)
        ));
        // A new window admits again.
        assert!(state.admit_preflight(t0 + PREFLIGHT_RATE_WINDOW));
    }

    #[test]
    fn get_link_by_space() {
        let state = PeerState::new();
        state.insert_link(space("s1"), FakeLink::new(1));
        assert!(state.get_link(&space("s1")).is_some());
        assert!(state.get_link(&space("s2")).is_none());
    }

    #[test]
    fn any_link_returns_something() {
        let state = PeerState::new();
        assert!(state.any_link().is_none());
        state.insert_link(space("s1"), FakeLink::new(1));
        assert!(state.any_link().is_some());
    }
}
