//! In-memory fake backend for unit-testing task management without a
//! real Reticulum network.
//!
//! The fake implements the [`crate::destination::Endpoint`],
//! [`crate::destination::Destination`], and [`crate::destination::Link`]
//! traits with dumb channels so tests can:
//!
//! - Push synthetic `AnnounceInfo` events into
//!   `recv_announces()` via [`FakeEndpoint::inject_announce`].
//! - Push synthetic inbound links into `recv_links()` via
//!   [`FakeEndpoint::inject_link`].
//! - Inspect what was sent: [`FakeLink::sent`], [`FakeDestination::announces_sent`].
//! - Observe every `add_destination` call:
//!   [`FakeEndpoint::destinations_added`].
//! - Wire two endpoints together with [`FakeEndpoint::pair`], so a
//!   `link_to` on one surfaces as an inbound link on the other and
//!   whatever either side sends arrives as data on the other.

use crate::destination::{
    AnnounceInfo, Destination, DynDestination, DynLink, Endpoint, Link, LinkId,
    LinkStatus,
};
use crate::types::{AddressHash, DestinationName, Identity};
use bytes::Bytes;
use kitsune2_api::{BoxFut, K2Result};
use std::sync::{Arc, Mutex, Weak};
use tokio::sync::{broadcast, mpsc};

type AddedDests = Arc<Mutex<Vec<(DestinationName, Arc<FakeDestination>)>>>;
type ResourceSends = Arc<Mutex<Vec<(LinkId, Vec<u8>)>>>;

/// The other side of a [`FakeEndpoint::pair`].
struct Pairing {
    /// This endpoint, so links it issues can route replies back here.
    local: Weak<FakeEndpoint>,
    /// The identity hash of the node owning this endpoint.
    local_identity: AddressHash,
    /// The paired endpoint.
    remote: Weak<FakeEndpoint>,
    /// The identity hash of the node owning the paired endpoint.
    remote_identity: AddressHash,
}

/// Fake endpoint -- push inputs, read outputs.
pub(crate) struct FakeEndpoint {
    announce_tx: broadcast::Sender<AnnounceInfo>,
    links_tx: Mutex<Option<mpsc::Sender<DynLink>>>,
    resource_tx: Mutex<Option<mpsc::Sender<(LinkId, Bytes)>>>,
    close_tx: Mutex<Option<mpsc::Sender<LinkId>>>,
    /// Every destination added (for inspection).
    pub(crate) destinations_added: AddedDests,
    /// Every `send_resource` call (for inspection).
    pub(crate) resource_sends: ResourceSends,
    /// Every `link_to` call's returned link (for inspection).
    pub(crate) links_issued: Arc<Mutex<Vec<Arc<FakeLink>>>>,
    /// Every `link_to` call's `(app_name, aspect)`, in call order.
    pub(crate) link_targets: Arc<Mutex<Vec<(String, String)>>>,
    /// Whether [`Endpoint::supports_resource_transfer`] returns true.
    /// Off by default (matches Beechat-shape backends); flipped on by
    /// [`FakeEndpoint::with_resource_transfer`] to model LXMF-shape.
    supports_resource_transfer: std::sync::atomic::AtomicBool,
    /// Set by [`FakeEndpoint::pair`].
    pairing: Mutex<Option<Pairing>>,
    /// Id source for links issued to a paired endpoint.
    next_link_id: std::sync::atomic::AtomicU8,
}

impl std::fmt::Debug for FakeEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeEndpoint").finish()
    }
}

impl FakeEndpoint {
    /// Create a new fake endpoint.
    pub fn new() -> Arc<Self> {
        let (announce_tx, _) = broadcast::channel(64);
        Arc::new(Self {
            announce_tx,
            links_tx: Mutex::new(None),
            resource_tx: Mutex::new(None),
            close_tx: Mutex::new(None),
            destinations_added: Arc::new(Mutex::new(Vec::new())),
            resource_sends: Arc::new(Mutex::new(Vec::new())),
            links_issued: Arc::new(Mutex::new(Vec::new())),
            link_targets: Arc::new(Mutex::new(Vec::new())),
            supports_resource_transfer: std::sync::atomic::AtomicBool::new(
                false,
            ),
            pairing: Mutex::new(None),
            next_link_id: std::sync::atomic::AtomicU8::new(0x60),
        })
    }

    /// Wire two endpoints together, as if their nodes shared a medium.
    ///
    /// After this, `link_to` on either endpoint for the other node's
    /// identity opens a link pair: the caller gets its end, and the
    /// other end is injected into the paired endpoint's `recv_links()`.
    /// Bytes sent on either end arrive on the other endpoint's
    /// `recv_resource_data()`. Both endpoints must already have had
    /// `recv_links()` and `recv_resource_data()` called.
    pub(crate) fn pair(
        a: &Arc<Self>,
        a_identity: AddressHash,
        b: &Arc<Self>,
        b_identity: AddressHash,
    ) {
        *a.pairing.lock().expect("poison") = Some(Pairing {
            local: Arc::downgrade(a),
            local_identity: a_identity,
            remote: Arc::downgrade(b),
            remote_identity: b_identity,
        });
        *b.pairing.lock().expect("poison") = Some(Pairing {
            local: Arc::downgrade(b),
            local_identity: b_identity,
            remote: Arc::downgrade(a),
            remote_identity: a_identity,
        });
    }

    /// Enable the `supports_resource_transfer` capability, so oversized
    /// frames in [`crate::routers::send_over_link`] route through
    /// `send_resource` rather than the in-tree chunker. Models the
    /// LXMF backend's native Resource path.
    pub fn with_resource_transfer(self: &Arc<Self>) -> Arc<Self> {
        self.supports_resource_transfer
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.clone()
    }

    /// Inject an announce event for listeners to observe.
    pub fn inject_announce(&self, info: AnnounceInfo) {
        let _ = self.announce_tx.send(info);
    }

    /// Inject an inbound link event. `recv_links()` must have been called
    /// at least once beforehand so the sender is initialised.
    pub async fn inject_link(&self, link: DynLink) {
        let tx = { self.links_tx.lock().unwrap().clone() };
        if let Some(tx) = tx {
            let _ = tx.send(link).await;
        }
    }

    /// Inject a resource-data event (simulates inbound data on a link).
    pub async fn inject_data(&self, link_id: LinkId, data: Bytes) {
        let tx = { self.resource_tx.lock().unwrap().clone() };
        if let Some(tx) = tx {
            let _ = tx.send((link_id, data)).await;
        }
    }

    /// Inject a link-close event. `recv_link_closures()` must have been
    /// called at least once beforehand so the sender is initialised.
    pub async fn inject_link_closed(&self, link_id: LinkId) {
        let tx = { self.close_tx.lock().unwrap().clone() };
        if let Some(tx) = tx {
            let _ = tx.send(link_id).await;
        }
    }
}

impl Default for FakeEndpoint {
    fn default() -> Self {
        Arc::try_unwrap(Self::new())
            .unwrap_or_else(|_| unreachable!("single Arc just created"))
    }
}

impl Endpoint for FakeEndpoint {
    fn add_destination(
        &self,
        name: DestinationName,
    ) -> BoxFut<'_, K2Result<DynDestination>> {
        Box::pin(async move {
            let dest = FakeDestination::new(name);
            self.destinations_added
                .lock()
                .unwrap()
                .push((name, dest.clone()));
            Ok(dest as DynDestination)
        })
    }

    fn link_to(
        &self,
        identity: Identity,
        app_name: String,
        aspect: String,
    ) -> BoxFut<'_, K2Result<DynLink>> {
        self.link_targets
            .lock()
            .expect("poison")
            .push((app_name.clone(), aspect.clone()));
        let paired =
            self.pairing.lock().expect("poison").as_ref().and_then(|p| {
                if p.remote_identity != identity.address_hash {
                    return None;
                }
                Some((p.local.clone(), p.local_identity, p.remote.upgrade()?))
            });
        if let Some((local, local_identity, remote)) = paired {
            let id = self
                .next_link_id
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // The remote end is addressed to the destination the remote
            // node registered under the same name.
            let remote_dest =
                FakeDestination::new(DestinationName::new(&app_name, &aspect))
                    .address_hash();
            let link_id = AddressHash::new([id; 16]);
            let ours = FakeLink::from_hashes(
                link_id,
                identity.address_hash,
                AddressHash::new([0x77; 16]),
            );
            *ours.remote.lock().expect("poison") =
                Some((Arc::downgrade(&remote), link_id));
            let theirs =
                FakeLink::from_hashes(link_id, local_identity, remote_dest);
            *theirs.remote.lock().expect("poison") = Some((local, link_id));
            self.links_issued.lock().unwrap().push(ours.clone());
            return Box::pin(async move {
                remote.inject_link(theirs as DynLink).await;
                Ok(ours as DynLink)
            });
        }

        // Synthesise a fake link deterministically from the requested
        // peer identity. Tests can inspect `links_issued` to assert
        // which peers we opened links to.
        let peer_byte = identity.address_hash.as_slice()[0];
        let link = FakeLink::new(0x55, peer_byte, 0x77);
        self.links_issued.lock().unwrap().push(link.clone());
        Box::pin(async move { Ok(link as DynLink) })
    }

    fn send_packet(&self, _packet: &[u8]) -> BoxFut<'_, K2Result<()>> {
        Box::pin(async move { Ok(()) })
    }

    fn send_resource(
        &self,
        link_id: &LinkId,
        data: &[u8],
    ) -> BoxFut<'_, K2Result<()>> {
        let entry = (*link_id, data.to_vec());
        Box::pin(async move {
            self.resource_sends.lock().unwrap().push(entry);
            Ok(())
        })
    }

    fn supports_resource_transfer(&self) -> bool {
        self.supports_resource_transfer
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn packet_mdu(&self) -> usize {
        464
    }

    fn recv_announces(
        &self,
    ) -> BoxFut<'_, K2Result<broadcast::Receiver<AnnounceInfo>>> {
        Box::pin(async move { Ok(self.announce_tx.subscribe()) })
    }

    fn recv_resource_data(
        &self,
    ) -> BoxFut<'_, K2Result<mpsc::Receiver<(LinkId, Bytes)>>> {
        Box::pin(async move {
            let (tx, rx) = mpsc::channel(64);
            *self.resource_tx.lock().unwrap() = Some(tx);
            Ok(rx)
        })
    }

    fn recv_links(&self) -> BoxFut<'_, K2Result<mpsc::Receiver<DynLink>>> {
        Box::pin(async move {
            let (tx, rx) = mpsc::channel(64);
            *self.links_tx.lock().unwrap() = Some(tx);
            Ok(rx)
        })
    }

    fn recv_link_closures(
        &self,
    ) -> BoxFut<'_, K2Result<mpsc::Receiver<LinkId>>> {
        Box::pin(async move {
            let (tx, rx) = mpsc::channel(64);
            *self.close_tx.lock().unwrap() = Some(tx);
            Ok(rx)
        })
    }
}

/// Fake destination — records announce calls.
pub struct FakeDestination {
    name: DestinationName,
    address_hash: AddressHash,
    /// Every call to `announce()` (the app_data that was passed in).
    pub announces_sent: Arc<Mutex<Vec<Option<Vec<u8>>>>>,
}

impl std::fmt::Debug for FakeDestination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeDestination")
            .field("address_hash", &self.address_hash)
            .finish()
    }
}

impl FakeDestination {
    /// Create a fake destination with a deterministic address hash
    /// derived from the name.
    pub fn new(name: DestinationName) -> Arc<Self> {
        let mut seed = [0u8; 16];
        let slice = name.as_name_hash_slice();
        let n = slice.len().min(16);
        seed[..n].copy_from_slice(&slice[..n]);
        Arc::new(Self {
            name,
            address_hash: AddressHash::new(seed),
            announces_sent: Arc::new(Mutex::new(Vec::new())),
        })
    }
}

impl Destination for FakeDestination {
    fn address_hash(&self) -> AddressHash {
        self.address_hash
    }

    fn name(&self) -> DestinationName {
        self.name
    }

    fn announce<'a>(
        &'a self,
        app_data: Option<&'a [u8]>,
    ) -> BoxFut<'a, K2Result<Vec<u8>>> {
        Box::pin(async move {
            self.announces_sent
                .lock()
                .unwrap()
                .push(app_data.map(|s| s.to_vec()));
            Ok(Vec::new())
        })
    }
}

/// Fake link — records sends, exposes a controllable status.
pub(crate) struct FakeLink {
    id: LinkId,
    peer_hash: AddressHash,
    local_dest_hash: AddressHash,
    status: Mutex<LinkStatus>,
    /// Every `data_packet(data)` call's bytes.
    pub(crate) sent: Arc<Mutex<Vec<Vec<u8>>>>,
    /// True if `teardown()` was called.
    pub(crate) torn_down: Arc<Mutex<bool>>,
    /// Value returned by `peer_identity_proven()`.
    proven: bool,
    /// True if `close()` was called.
    pub(crate) closed: Arc<Mutex<bool>>,
    /// For a link issued between paired endpoints: the endpoint holding
    /// the other end, and the link id to deliver sent bytes under.
    remote: Mutex<Option<(Weak<FakeEndpoint>, LinkId)>>,
}

impl std::fmt::Debug for FakeLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeLink")
            .field("id", &self.id)
            .field("peer_hash", &self.peer_hash)
            .finish()
    }
}

impl FakeLink {
    /// Create a fake link with given id / peer / local destination seed bytes.
    pub(crate) fn new(id: u8, peer: u8, local_dest: u8) -> Arc<Self> {
        Self::from_hashes(
            AddressHash::new([id; 16]),
            AddressHash::new([peer; 16]),
            AddressHash::new([local_dest; 16]),
        )
    }

    /// Like [`Self::new`], but the link reports `peer` as a proven
    /// main identity, as the Beechat backend does after the RNS
    /// identify exchange.
    pub(crate) fn new_proven(id: u8, peer: u8, local_dest: u8) -> Arc<Self> {
        Self::build(
            AddressHash::new([id; 16]),
            AddressHash::new([peer; 16]),
            AddressHash::new([local_dest; 16]),
            true,
        )
    }

    /// Like [`Self::new_proven`], with full hashes.
    pub(crate) fn proven_from_hashes(
        id: LinkId,
        peer_hash: AddressHash,
        local_dest_hash: AddressHash,
    ) -> Arc<Self> {
        Self::build(id, peer_hash, local_dest_hash, true)
    }

    fn from_hashes(
        id: LinkId,
        peer_hash: AddressHash,
        local_dest_hash: AddressHash,
    ) -> Arc<Self> {
        Self::build(id, peer_hash, local_dest_hash, false)
    }

    fn build(
        id: LinkId,
        peer_hash: AddressHash,
        local_dest_hash: AddressHash,
        proven: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            id,
            peer_hash,
            local_dest_hash,
            status: Mutex::new(LinkStatus::Active),
            sent: Arc::new(Mutex::new(Vec::new())),
            torn_down: Arc::new(Mutex::new(false)),
            proven,
            closed: Arc::new(Mutex::new(false)),
            remote: Mutex::new(None),
        })
    }

    /// Change the link status (e.g. to simulate a disconnect).
    #[allow(dead_code)]
    pub(crate) fn set_status(&self, status: LinkStatus) {
        *self.status.lock().unwrap() = status;
    }
}

impl Link for FakeLink {
    fn id(&self) -> LinkId {
        self.id
    }

    fn peer_identity_hash(&self) -> AddressHash {
        self.peer_hash
    }

    fn peer_identity_proven(&self) -> bool {
        self.proven
    }

    fn local_destination_hash(&self) -> AddressHash {
        self.local_dest_hash
    }

    fn status(&self) -> LinkStatus {
        *self.status.lock().unwrap()
    }

    fn send_small<'a>(&'a self, data: &'a [u8]) -> BoxFut<'a, K2Result<()>> {
        let bytes = data.to_vec();
        let remote = self
            .remote
            .lock()
            .expect("poison")
            .as_ref()
            .and_then(|(ep, id)| Some((ep.upgrade()?, *id)));
        Box::pin(async move {
            self.sent.lock().unwrap().push(bytes.clone());
            if let Some((ep, id)) = remote {
                ep.inject_data(id, Bytes::from(bytes)).await;
            }
            Ok(())
        })
    }

    fn teardown(&self) -> Option<Vec<u8>> {
        *self.torn_down.lock().unwrap() = true;
        None
    }

    fn close(&self) -> BoxFut<'_, K2Result<()>> {
        *self.closed.lock().expect("poison") = true;
        *self.status.lock().expect("poison") = LinkStatus::Closed;
        Box::pin(async move { Ok(()) })
    }
}

/// Helper: fabricate a test `AnnounceInfo` for a given name and identity seed.
pub fn fake_announce(
    name: DestinationName,
    identity: Identity,
) -> AnnounceInfo {
    let name_hash_slice = name.as_name_hash_slice();
    let mut name_hash = [0u8; 10];
    let n = name_hash_slice.len().min(10);
    name_hash[..n].copy_from_slice(&name_hash_slice[..n]);
    AnnounceInfo {
        identity,
        app_data: Bytes::new(),
        name_hash,
        hops: 0,
    }
}

/// Fabricate a test `Identity`. Uses `OsRng` so each call yields a
/// distinct identity; tests that need cross-call equality should save
/// and reuse the returned value.
pub fn fake_identity() -> Identity {
    use rand_core::OsRng;
    let pi = crate::types::PrivateIdentity::new_from_rand(OsRng);
    *pi.as_identity()
}
