//! Fetch agent infos that do not fit in an announce.
//!
//! An announce for an agent info larger than
//! [`crate::announce_wire::MAX_ENCODED_BYTES`] carries a stub (agent id
//! and `created_at`). A receiver that lacks that info, or has an older
//! one, fetches it from the announcer:
//!
//! 1. The bootstrap drain asks the [`FetchLimiter`] for a slot. At most
//!    one fetch per agent runs at a time, at most
//!    [`MAX_CONCURRENT_FETCHES`] run at all, and an agent whose fetch
//!    failed waits [`FETCH_RETRY_BACKOFF`] before the next one. A stub
//!    whose `created_at` is not newer than the last info fetched for
//!    that agent is skipped, even if the peer store did not keep that
//!    info (blocked agent, expired info). A stub that gets no slot is
//!    dropped; the announcer repeats its announce.
//!
//!    The fetch then waits a random delay between
//!    [`FETCH_JITTER_MIN`] and [`FETCH_JITTER_MAX`], so the neighbours
//!    that hear the same announce do not all fetch at once. After the
//!    delay it checks again whether the peer store has the info.
//! 2. [`LinkAgentInfoFetch`] gets or opens the transport's link to the
//!    announcer in the announce's space, the same link kitsune2 traffic
//!    uses, and sends a `TAG_AGENT_INFO_REQUEST` frame.
//! 3. The announcer's data router answers with a
//!    `TAG_AGENT_INFO_RESPONSE` frame that carries the full wire bytes
//!    of its local agent info (see [`serve_agent_info_request`]).
//!    Frames over the link MDU go through the existing large-frame
//!    path ([`crate::routers::send_over_link`]).
//! 4. The response completes the waiting fetch, which gives up after
//!    [`FETCH_RESPONSE_TIMEOUT`] or when the link closes.
//! 5. The drain verifies the fetched info with the space's verifier,
//!    checks it is for the stub's agent and space, and inserts it into
//!    the peer store.
//!
//! The data router handles requests only on registered links. Inbound
//! links are registered only after the peer identified itself, and
//! their earlier frames are held ([`crate::held_frames`]), so an
//! unidentified link cannot fetch anything. Agent infos are public, so
//! any identified peer may fetch them.

use crate::announce_wire::MAX_INFLATED_AGENT_INFO_BYTES;
use crate::destination::{DynEndpoint, LinkId};
use crate::frame::{ReticulumFrame, encode_frame};
use crate::node::ReticulumNode;
use crate::routers::{
    RegisteredLink, RouterState, ensure_link, send_over_link,
    wait_for_link_active,
};
use crate::types::Identity;
use crate::url::identity_hash_to_url;
use bytes::Bytes;
use kitsune2_api::{
    AgentId, BoxFut, K2Error, K2Result, SpaceId, Timestamp, TxImpHnd,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use tracing::debug;

/// Largest `TAG_AGENT_INFO_RESPONSE` frame the data router accepts:
/// the frame header (tag, request id, status) plus the compressed
/// agent info, which for a valid info is at most
/// [`MAX_INFLATED_AGENT_INFO_BYTES`] plus a few bytes of DEFLATE
/// framing. Larger frames are dropped before they are decoded.
pub(crate) const MAX_AGENT_INFO_RESPONSE_FRAME_BYTES: usize =
    1 + 4 + 1 + MAX_INFLATED_AGENT_INFO_BYTES + 64;

/// Most agent info fetches running at the same time.
pub(crate) const MAX_CONCURRENT_FETCHES: usize = 4;

/// How long an agent whose fetch failed waits before the next fetch.
pub(crate) const FETCH_RETRY_BACKOFF: Duration = Duration::from_secs(60);

/// How long a fetch waits for the response once the request is sent.
pub(crate) const FETCH_RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

/// Shortest random delay before a fetch.
pub(crate) const FETCH_JITTER_MIN: Duration = Duration::ZERO;

/// Longest random delay before a fetch. Spreads the fetches of the
/// neighbours that hear the same announce.
pub(crate) const FETCH_JITTER_MAX: Duration = Duration::from_secs(10);

/// Most agents whose last fetched `created_at` is remembered. Past
/// this, the oldest entry is forgotten.
pub(crate) const MAX_LAST_FETCHED_ENTRIES: usize = 4096;

/// A random delay in `[min, max]`.
pub(crate) fn random_jitter(min: Duration, max: Duration) -> Duration {
    use rand_core::{OsRng, RngCore};
    if max <= min {
        return min;
    }
    let span = (max - min).as_millis() as u64;
    min + Duration::from_millis(OsRng.next_u64() % (span + 1))
}

/// Most agents remembered as backing off. Past this, a failed agent is
/// not remembered, so it may be fetched again at its next announce;
/// [`MAX_CONCURRENT_FETCHES`] still bounds the work.
pub(crate) const MAX_BACKOFF_ENTRIES: usize = 1024;

/// Full wire bytes of this node's own agent infos, by space and agent.
/// Written by `ReticulumBootstrap::put`, served to fetching peers.
pub(crate) type LocalAgentInfos =
    Arc<RwLock<HashMap<SpaceId, HashMap<AgentId, Bytes>>>>;

/// One agent info: the space and the agent.
pub(crate) type FetchKey = (SpaceId, AgentId);

/// What [`FetchLimiter::try_start`] decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FetchDecision {
    /// Start the fetch. Call [`FetchLimiter::finish`] when it ends.
    Start,
    /// A fetch for this agent is already running.
    InFlight,
    /// A fetch for this agent failed recently.
    BackingOff,
    /// [`MAX_CONCURRENT_FETCHES`] fetches are running.
    AtCapacity,
    /// An info at least as new as the stub was fetched already.
    AlreadyFetched,
}

/// Bounds the fetch work. See the module docs.
#[derive(Debug, Default)]
pub(crate) struct FetchLimiter {
    in_flight: HashSet<FetchKey>,
    /// Agents whose fetch failed, with the time they may retry.
    backoff_until: HashMap<FetchKey, Instant>,
    /// `created_at` of the last info fetched for each agent.
    last_fetched: HashMap<FetchKey, Timestamp>,
    /// Keys of `last_fetched`, oldest first.
    last_fetched_order: VecDeque<FetchKey>,
}

impl FetchLimiter {
    /// Decide whether a fetch for `key`, whose stub carries
    /// `created_at`, may start now.
    pub(crate) fn try_start(
        &mut self,
        key: &FetchKey,
        created_at: Timestamp,
        now: Instant,
    ) -> FetchDecision {
        if self.already_fetched(key, created_at) {
            return FetchDecision::AlreadyFetched;
        }
        if self.in_flight.contains(key) {
            return FetchDecision::InFlight;
        }
        if let Some(until) = self.backoff_until.get(key) {
            if now < *until {
                return FetchDecision::BackingOff;
            }
            self.backoff_until.remove(key);
        }
        if self.in_flight.len() >= MAX_CONCURRENT_FETCHES {
            return FetchDecision::AtCapacity;
        }
        self.in_flight.insert(key.clone());
        FetchDecision::Start
    }

    /// Whether an info for `key` at least as new as `created_at` was
    /// fetched.
    pub(crate) fn already_fetched(
        &self,
        key: &FetchKey,
        created_at: Timestamp,
    ) -> bool {
        self.last_fetched.get(key).is_some_and(|t| *t >= created_at)
    }

    /// Record that the fetch for `key` ended: with the `created_at` of
    /// the info it got, or `None` if it failed.
    pub(crate) fn finish(
        &mut self,
        key: &FetchKey,
        fetched: Option<Timestamp>,
        now: Instant,
    ) {
        self.in_flight.remove(key);
        if let Some(created_at) = fetched {
            self.backoff_until.remove(key);
            self.record_fetched(key, created_at);
            return;
        }
        self.backoff_until.retain(|_, until| *until > now);
        if self.backoff_until.len() < MAX_BACKOFF_ENTRIES {
            self.backoff_until
                .insert(key.clone(), now + FETCH_RETRY_BACKOFF);
        }
    }

    fn record_fetched(&mut self, key: &FetchKey, created_at: Timestamp) {
        if let Some(t) = self.last_fetched.get_mut(key) {
            if created_at > *t {
                *t = created_at;
            }
            return;
        }
        if self.last_fetched.len() >= MAX_LAST_FETCHED_ENTRIES
            && let Some(oldest) = self.last_fetched_order.pop_front()
        {
            self.last_fetched.remove(&oldest);
        }
        self.last_fetched.insert(key.clone(), created_at);
        self.last_fetched_order.push_back(key.clone());
    }

    /// Number of fetches running.
    pub(crate) fn in_flight(&self) -> usize {
        self.in_flight.len()
    }
}

/// Fetches the full wire bytes of an agent info from a peer.
pub(crate) trait AgentInfoFetch: Send + Sync + 'static {
    /// Fetch the info of `agent` in `space` from the peer with
    /// identity `peer`. Returns the full announce wire bytes,
    /// unverified.
    fn fetch(
        &self,
        space: SpaceId,
        peer: Identity,
        agent: AgentId,
    ) -> BoxFut<'_, K2Result<Bytes>>;
}

/// Trait-object [`AgentInfoFetch`].
pub(crate) type DynAgentInfoFetch = Arc<dyn AgentInfoFetch>;

/// Fetches waiting for a response, by request id.
#[derive(Clone, Default)]
pub(crate) struct PendingAgentInfoRequests {
    inner: Arc<Mutex<PendingInner>>,
}

#[derive(Default)]
struct PendingInner {
    next_id: u32,
    waiters: HashMap<u32, (LinkId, oneshot::Sender<Option<Bytes>>)>,
}

impl std::fmt::Debug for PendingAgentInfoRequests {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let n = self.inner.lock().expect("poison").waiters.len();
        f.debug_struct("PendingAgentInfoRequests")
            .field("waiting", &n)
            .finish()
    }
}

impl PendingAgentInfoRequests {
    /// Register a request sent on `link_id`. Returns its id and the
    /// receiver for the response.
    pub(crate) fn register(
        &self,
        link_id: LinkId,
    ) -> (u32, oneshot::Receiver<Option<Bytes>>) {
        let (tx, rx) = oneshot::channel();
        let mut inner = self.inner.lock().expect("poison");
        let id = loop {
            let id = inner.next_id;
            inner.next_id = inner.next_id.wrapping_add(1);
            if !inner.waiters.contains_key(&id) {
                break id;
            }
        };
        inner.waiters.insert(id, (link_id, tx));
        (id, rx)
    }

    /// Deliver a response that arrived on `link_id`. Returns false if
    /// no request with that id waits on that link.
    pub(crate) fn complete(
        &self,
        link_id: &LinkId,
        request_id: u32,
        info: Option<Bytes>,
    ) -> bool {
        let mut inner = self.inner.lock().expect("poison");
        match inner.waiters.get(&request_id) {
            Some((l, _)) if l == link_id => {}
            _ => return false,
        }
        let (_, tx) = inner.waiters.remove(&request_id).expect("checked above");
        // The fetch may have timed out meanwhile.
        let _ = tx.send(info);
        true
    }

    /// Forget a request (sending failed, or the fetch timed out).
    pub(crate) fn cancel(&self, request_id: u32) {
        self.inner
            .lock()
            .expect("poison")
            .waiters
            .remove(&request_id);
    }

    /// Fail every request waiting on a link that closed.
    pub(crate) fn drop_link(&self, link_id: &LinkId) {
        self.inner
            .lock()
            .expect("poison")
            .waiters
            .retain(|_, (l, _)| l != link_id);
    }

    /// Number of requests waiting.
    pub(crate) fn len(&self) -> usize {
        self.inner.lock().expect("poison").waiters.len()
    }
}

/// [`AgentInfoFetch`] over the transport's per-space links.
pub(crate) struct LinkAgentInfoFetch {
    node: Arc<ReticulumNode>,
    handler: Arc<TxImpHnd>,
    state: RouterState,
}

impl LinkAgentInfoFetch {
    pub(crate) fn new(
        node: Arc<ReticulumNode>,
        handler: Arc<TxImpHnd>,
        state: RouterState,
    ) -> Self {
        Self {
            node,
            handler,
            state,
        }
    }

    async fn fetch_inner(
        &self,
        space: SpaceId,
        peer: Identity,
        agent: AgentId,
    ) -> K2Result<Bytes> {
        let peer_url = identity_hash_to_url(&peer.address_hash)?;
        let (link, _) = ensure_link(
            &self.node,
            &self.handler,
            &self.state,
            &peer_url,
            &space,
        )
        .await?;
        // The link may be a fresh one another task is still opening.
        wait_for_link_active(
            &link,
            Duration::from_secs(self.state.connect_timeout_s as u64),
        )
        .await?;

        let requests = &self.state.agent_info_requests;
        let (request_id, rx) = requests.register(link.id());
        let frame = ReticulumFrame::AgentInfoRequest {
            request_id,
            agent: Bytes::from(agent.clone()),
        };
        let sent = match encode_frame(&frame, self.state.max_frame_bytes) {
            Ok(encoded) => {
                send_over_link(
                    &link,
                    &encoded,
                    self.node.endpoint(),
                    &self.state,
                )
                .await
            }
            Err(e) => Err(e),
        };
        if let Err(e) = sent {
            requests.cancel(request_id);
            return Err(e);
        }
        debug!(%peer_url, ?space, ?agent, request_id, "agent info request sent");

        match tokio::time::timeout(FETCH_RESPONSE_TIMEOUT, rx).await {
            Ok(Ok(Some(info))) => Ok(info),
            Ok(Ok(None)) => Err(K2Error::other(format!(
                "peer {peer_url} has no agent info for {agent}"
            ))),
            Ok(Err(_)) => Err(K2Error::other(format!(
                "link to {peer_url} closed before the agent info response"
            ))),
            Err(_) => {
                requests.cancel(request_id);
                Err(K2Error::other(format!(
                    "no agent info response from {peer_url} within \
                     {FETCH_RESPONSE_TIMEOUT:?}"
                )))
            }
        }
    }
}

impl AgentInfoFetch for LinkAgentInfoFetch {
    fn fetch(
        &self,
        space: SpaceId,
        peer: Identity,
        agent: AgentId,
    ) -> BoxFut<'_, K2Result<Bytes>> {
        Box::pin(self.fetch_inner(space, peer, agent))
    }
}

/// Answer an agent info request that arrived on a registered (so
/// identified) link, with this node's info for `agent` in the link's
/// space, or "not found".
pub(crate) async fn serve_agent_info_request(
    entry: &RegisteredLink,
    request_id: u32,
    agent: Bytes,
    state: &RouterState,
    endpoint: &DynEndpoint,
) -> K2Result<()> {
    let agent = AgentId::from(agent);
    let info = state
        .local_agent_infos
        .read()
        .expect("poison")
        .get(&entry.space_id)
        .and_then(|agents| agents.get(&agent))
        .cloned();
    debug!(
        peer_url = %entry.peer_url,
        space_id = ?entry.space_id,
        ?agent,
        request_id,
        found = info.is_some(),
        "serving agent info request"
    );
    let frame = ReticulumFrame::AgentInfoResponse { request_id, info };
    let encoded = encode_frame(&frame, state.max_frame_bytes)?;
    send_over_link(&entry.link, &encoded, endpoint, state).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::AddressHash;

    fn key(n: u8) -> FetchKey {
        (
            SpaceId::from(Bytes::from_static(b"space")),
            AgentId::from(Bytes::from(vec![n; 32])),
        )
    }

    fn ts() -> Timestamp {
        Timestamp::from_micros(1_000)
    }

    #[test]
    fn limiter_skips_stubs_not_newer_than_the_last_fetch() {
        let mut l = FetchLimiter::default();
        let now = Instant::now();
        let t = ts();
        assert_eq!(l.try_start(&key(1), t, now), FetchDecision::Start);
        l.finish(&key(1), Some(t), now);
        assert_eq!(l.try_start(&key(1), t, now), FetchDecision::AlreadyFetched);
        let older = Timestamp::from_micros(t.as_micros() - 1);
        assert_eq!(
            l.try_start(&key(1), older, now),
            FetchDecision::AlreadyFetched
        );
        let newer = Timestamp::from_micros(t.as_micros() + 1);
        assert_eq!(l.try_start(&key(1), newer, now), FetchDecision::Start);
    }

    #[test]
    fn limiter_last_fetched_memory_is_bounded() {
        let mut l = FetchLimiter::default();
        let now = Instant::now();
        let k = |n: u32| {
            (
                SpaceId::from(Bytes::from_static(b"space")),
                AgentId::from(Bytes::from(n.to_be_bytes().to_vec())),
            )
        };
        for n in 0..(MAX_LAST_FETCHED_ENTRIES + 1) as u32 {
            assert_eq!(l.try_start(&k(n), ts(), now), FetchDecision::Start);
            l.finish(&k(n), Some(ts()), now);
        }
        assert_eq!(l.last_fetched.len(), MAX_LAST_FETCHED_ENTRIES);
        // The oldest entry was forgotten, the newest kept.
        assert_eq!(l.try_start(&k(0), ts(), now), FetchDecision::Start);
        assert_eq!(
            l.try_start(&k(MAX_LAST_FETCHED_ENTRIES as u32), ts(), now),
            FetchDecision::AlreadyFetched
        );
    }

    #[test]
    fn jitter_stays_in_range() {
        let min = Duration::from_millis(5);
        let max = Duration::from_millis(9);
        for _ in 0..100 {
            let d = random_jitter(min, max);
            assert!(d >= min && d <= max, "{d:?}");
        }
        assert_eq!(random_jitter(max, min), max);
    }

    #[test]
    fn limiter_allows_one_fetch_per_agent() {
        let mut l = FetchLimiter::default();
        let now = Instant::now();
        assert_eq!(l.try_start(&key(1), ts(), now), FetchDecision::Start);
        assert_eq!(l.try_start(&key(1), ts(), now), FetchDecision::InFlight);
        l.finish(&key(1), Some(ts()), now);
        let newer = Timestamp::from_micros(ts().as_micros() + 1);
        assert_eq!(l.try_start(&key(1), newer, now), FetchDecision::Start);
    }

    #[test]
    fn limiter_caps_concurrent_fetches() {
        let mut l = FetchLimiter::default();
        let now = Instant::now();
        for n in 0..MAX_CONCURRENT_FETCHES as u8 {
            assert_eq!(l.try_start(&key(n), ts(), now), FetchDecision::Start);
        }
        assert_eq!(
            l.try_start(&key(200), ts(), now),
            FetchDecision::AtCapacity
        );
        assert_eq!(l.in_flight(), MAX_CONCURRENT_FETCHES);
        l.finish(&key(0), Some(ts()), now);
        assert_eq!(l.try_start(&key(200), ts(), now), FetchDecision::Start);
    }

    #[test]
    fn limiter_backs_off_after_failure() {
        let mut l = FetchLimiter::default();
        let now = Instant::now();
        assert_eq!(l.try_start(&key(1), ts(), now), FetchDecision::Start);
        l.finish(&key(1), None, now);
        assert_eq!(l.try_start(&key(1), ts(), now), FetchDecision::BackingOff);
        let almost = now + FETCH_RETRY_BACKOFF - Duration::from_millis(1);
        assert_eq!(
            l.try_start(&key(1), ts(), almost),
            FetchDecision::BackingOff
        );
        // Other agents are not affected.
        assert_eq!(l.try_start(&key(2), ts(), now), FetchDecision::Start);
        let later = now + FETCH_RETRY_BACKOFF;
        assert_eq!(l.try_start(&key(1), ts(), later), FetchDecision::Start);
    }

    #[test]
    fn limiter_backoff_memory_is_bounded() {
        let mut l = FetchLimiter::default();
        let now = Instant::now();
        for n in 0..(MAX_BACKOFF_ENTRIES + 10) as u32 {
            let k = (
                SpaceId::from(Bytes::from_static(b"space")),
                AgentId::from(Bytes::from(n.to_be_bytes().to_vec())),
            );
            assert_eq!(l.try_start(&k, ts(), now), FetchDecision::Start);
            l.finish(&k, None, now);
        }
        assert_eq!(l.backoff_until.len(), MAX_BACKOFF_ENTRIES);
    }

    #[test]
    fn pending_request_completes_only_on_its_link() {
        let p = PendingAgentInfoRequests::default();
        let link = AddressHash::new([1; 16]);
        let other = AddressHash::new([2; 16]);
        let (id, mut rx) = p.register(link);
        assert!(!p.complete(&other, id, Some(Bytes::from_static(b"x"))));
        assert!(!p.complete(&link, id.wrapping_add(1), None));
        assert!(rx.try_recv().is_err());
        assert!(p.complete(&link, id, Some(Bytes::from_static(b"x"))));
        assert_eq!(rx.try_recv().unwrap(), Some(Bytes::from_static(b"x")));
        assert_eq!(p.len(), 0);
    }

    #[test]
    fn pending_requests_fail_when_their_link_closes() {
        let p = PendingAgentInfoRequests::default();
        let link = AddressHash::new([1; 16]);
        let other = AddressHash::new([2; 16]);
        let (_, mut rx) = p.register(link);
        let (_, mut rx_other) = p.register(other);
        p.drop_link(&link);
        assert!(matches!(
            rx.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));
        assert!(matches!(
            rx_other.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
    }
}
