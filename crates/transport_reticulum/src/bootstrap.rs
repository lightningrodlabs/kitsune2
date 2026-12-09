//! Reticulum bootstrap implementation.
//!
//! Uses Reticulum's announce system for peer discovery instead of
//! an HTTP bootstrap server.
//!
//! # Protocol
//!
//! - **Outbound.** `Bootstrap::put(info)` packs the `AgentInfoSigned`
//!   into the compact announce wire format (see [`crate::announce_wire`])
//!   and stores the bytes on the node as the per-space `app_data` to
//!   include in the next announce. The per-space announce publisher
//!   picks up the latest value on each tick — one announce per interval
//!   carries whatever info was most recently put.
//! - **Inbound.** The transport's bootstrap drain task consumes
//!   discovery events pushed by the announce listener, looks up the
//!   `PeerBinding` for the announcing space, and decodes the app_data
//!   through the registered `Verifier`. On success the
//!   `AgentInfoSigned` is inserted into the space's peer store.
//! - **Too large for an announce.** An info whose wire form exceeds the
//!   announce budget is announced as a stub. The drain fetches the full
//!   info over a link, verifies it the same way, and inserts it (see
//!   [`crate::agent_fetch`]). `put` keeps the full wire bytes of every
//!   local info so the transport can serve them.

use crate::agent_fetch::{DynAgentInfoFetch, FetchDecision, FetchLimiter};
use crate::announce_wire::{
    AgentInfoStub, AnnouncePayload, announce_app_data,
    classify_announce_payload, decode_announce_wire, encode_agent_info_wire,
};
use crate::node::{PeerBinding, ReticulumNode};
use crate::types::Identity;
use kitsune2_api::*;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::task::JoinSet;
use tracing::{debug, info, trace, warn};

/// Bootstrap implementation backed by Reticulum announces.
#[derive(Debug)]
pub struct ReticulumBootstrap {
    node: Arc<ReticulumNode>,
    space_id: SpaceId,
}

impl ReticulumBootstrap {
    /// Create a new bootstrap instance for a specific space.
    ///
    /// Registers the given peer store + verifier with the node under
    /// the space id so the drain task can route inbound discoveries.
    pub fn new(
        node: Arc<ReticulumNode>,
        peer_store: DynPeerStore,
        verifier: DynVerifier,
        space_id: SpaceId,
    ) -> Self {
        node.bind_space(
            space_id.clone(),
            PeerBinding {
                peer_store,
                verifier,
            },
        );
        Self { node, space_id }
    }
}

impl Bootstrap for ReticulumBootstrap {
    fn put(&self, info: Arc<AgentInfoSigned>) {
        let staged = encode_agent_info_wire(&info).and_then(|full| {
            self.node.set_local_agent_info(
                self.space_id.clone(),
                info.agent.clone(),
                full.clone(),
            );
            announce_app_data(&info, &full).map(|app| (full.len(), app))
        });
        match staged {
            Ok((full_size, encoded)) => {
                debug!(
                    agent = ?info.agent,
                    space = ?self.space_id,
                    full_size,
                    encoded_size = encoded.len(),
                    stub = full_size != encoded.len(),
                    "ReticulumBootstrap: staged AgentInfoSigned for next announce"
                );
                self.node.set_my_agent_info(self.space_id.clone(), encoded);
            }
            Err(e) => {
                warn!(
                    ?e,
                    space = ?self.space_id,
                    "ReticulumBootstrap::put: announce wire encode failed",
                );
            }
        }
    }
}

impl Drop for ReticulumBootstrap {
    fn drop(&mut self) {
        self.node.unbind_space(&self.space_id);
    }
}

/// Spawn the bootstrap drain. Consumes `(space_id, identity, app_data)`
/// events and, for each space that has a [`PeerBinding`] registered,
/// decodes the app_data as an `AgentInfoSigned` via the binding's
/// `Verifier` and inserts it into the space's peer store.
///
/// A stub is fetched with `fetcher`, within the bounds of a
/// [`FetchLimiter`]. Without a fetcher, stubs are dropped.
///
/// Events for unbound spaces, or with empty / invalid app_data, are
/// logged and dropped.
pub(crate) fn spawn_bootstrap_drain(
    mut rx: tokio::sync::mpsc::Receiver<crate::node::PeerDiscovery>,
    node: Arc<ReticulumNode>,
    fetcher: Option<DynAgentInfoFetch>,
) -> tokio::task::AbortHandle {
    tokio::spawn(async move {
        let limiter = Arc::new(Mutex::new(FetchLimiter::default()));
        // Owned here so aborting the drain aborts its fetches too.
        let mut fetches = JoinSet::new();
        while let Some((space_id, identity, app_data)) = rx.recv().await {
            while fetches.try_join_next().is_some() {}
            if app_data.is_empty() {
                debug!(
                    ?space_id,
                    identity_hash = ?identity.address_hash,
                    "bootstrap drain: empty app_data, skipping",
                );
                continue;
            }
            let binding = match node.get_space_binding(&space_id) {
                Some(b) => b,
                None => {
                    debug!(
                        ?space_id,
                        "bootstrap drain: no binding for space (yet?)",
                    );
                    continue;
                }
            };

            let full = match classify_announce_payload(&app_data) {
                Ok(AnnouncePayload::Full(full)) => full,
                Ok(AnnouncePayload::Stub(stub)) => {
                    let Some(fetcher) = &fetcher else {
                        debug!(
                            ?space_id,
                            "bootstrap drain: stub, but no fetcher -- dropping",
                        );
                        continue;
                    };
                    if let Some(fetch) = start_stub_fetch(
                        space_id, identity, stub, binding, fetcher, &limiter,
                    )
                    .await
                    {
                        fetches.spawn(fetch);
                    }
                    continue;
                }
                Err(e) => {
                    debug!(
                        ?e,
                        ?space_id,
                        identity_hash = ?identity.address_hash,
                        "bootstrap drain: bad announce stub -- dropping",
                    );
                    continue;
                }
            };

            let signed = match decode_announce_wire(&binding.verifier, full) {
                Ok(s) => s,
                Err(e) => {
                    warn!(
                        ?e,
                        ?space_id,
                        identity_hash = ?identity.address_hash,
                        "bootstrap drain: failed to decode announce app_data",
                    );
                    continue;
                }
            };

            insert_into_peer_store(&binding, signed, &space_id).await;
        }
        debug!("bootstrap drain: channel closed");
    })
    .abort_handle()
}

async fn insert_into_peer_store(
    binding: &PeerBinding,
    signed: Arc<AgentInfoSigned>,
    space_id: &SpaceId,
) {
    if let Err(e) = binding.peer_store.insert(vec![signed]).await {
        warn!(?e, ?space_id, "bootstrap drain: peer_store.insert failed",);
    }
}

/// Decide whether a stub needs a fetch, and if so return the fetch to
/// run. The fetch releases its [`FetchLimiter`] slot when it ends.
async fn start_stub_fetch(
    space_id: SpaceId,
    identity: Identity,
    stub: AgentInfoStub,
    binding: PeerBinding,
    fetcher: &DynAgentInfoFetch,
    limiter: &Arc<Mutex<FetchLimiter>>,
) -> Option<impl std::future::Future<Output = ()> + Send + 'static> {
    // Skip agents whose info we have at least as new as the stub's.
    match binding.peer_store.get(stub.agent.clone()).await {
        Ok(Some(have)) if have.created_at >= stub.created_at => {
            trace!(
                ?space_id,
                agent = ?stub.agent,
                "bootstrap drain: stub for an info we have -- skipping",
            );
            return None;
        }
        Ok(_) => {}
        Err(e) => {
            debug!(?e, ?space_id, "bootstrap drain: peer_store.get failed");
        }
    }

    let key = (space_id.clone(), stub.agent.clone());
    let decision = limiter
        .lock()
        .expect("poison")
        .try_start(&key, Instant::now());
    if decision != FetchDecision::Start {
        debug!(
            ?decision,
            ?space_id,
            agent = ?stub.agent,
            "bootstrap drain: not fetching agent info now",
        );
        return None;
    }

    let fetcher = fetcher.clone();
    let limiter = limiter.clone();
    Some(async move {
        let ok =
            fetch_and_insert(&*fetcher, space_id, identity, stub, &binding)
                .await;
        limiter
            .lock()
            .expect("poison")
            .finish(&key, ok, Instant::now());
    })
}

/// Fetch the info a stub stands for, verify it, and insert it. Returns
/// whether that worked.
async fn fetch_and_insert(
    fetcher: &dyn crate::agent_fetch::AgentInfoFetch,
    space_id: SpaceId,
    identity: Identity,
    stub: AgentInfoStub,
    binding: &PeerBinding,
) -> bool {
    let wire = match fetcher
        .fetch(space_id.clone(), identity, stub.agent.clone())
        .await
    {
        Ok(wire) => wire,
        Err(e) => {
            debug!(
                ?e,
                ?space_id,
                agent = ?stub.agent,
                identity_hash = ?identity.address_hash,
                "bootstrap drain: agent info fetch failed",
            );
            return false;
        }
    };
    let signed = match decode_announce_wire(&binding.verifier, &wire) {
        Ok(s) => s,
        Err(e) => {
            info!(
                ?e,
                ?space_id,
                agent = ?stub.agent,
                identity_hash = ?identity.address_hash,
                "bootstrap drain: fetched agent info failed verification -- dropping",
            );
            return false;
        }
    };
    if signed.agent != stub.agent || signed.space != space_id {
        info!(
            ?space_id,
            agent = ?stub.agent,
            got_agent = ?signed.agent,
            got_space = ?signed.space,
            identity_hash = ?identity.address_hash,
            "bootstrap drain: fetched agent info is for another agent or space -- dropping",
        );
        return false;
    }
    debug!(
        ?space_id,
        agent = ?stub.agent,
        "bootstrap drain: fetched agent info",
    );
    insert_into_peer_store(binding, signed, &space_id).await;
    true
}
