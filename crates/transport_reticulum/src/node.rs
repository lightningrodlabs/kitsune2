//! Shared state for the Reticulum transport and bootstrap factories.
//!
//! `ReticulumNode` owns the `rns_transport::Transport` instance, the
//! identity cache, per-space destination map, and announce queues.
//! Both `ReticulumTransportFactory` and `ReticulumBootstrapFactory`
//! hold an `Arc<ReticulumNode>`.

use crate::agent_fetch::LocalAgentInfos;
use crate::announce::{self, IdentityCache};
use crate::config::ReticulumTransportConfig;
use crate::destination::{DynDestination, DynEndpoint};
use crate::types::{AddressHash, DestinationName, Identity, PrivateIdentity};
use bytes::Bytes;
use kitsune2_api::{
    AgentId, DynPeerStore, DynVerifier, K2Error, K2Result, SpaceId,
};
use rand_core::OsRng;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use tracing::{debug, info};

/// Discovery event pushed from the announce listener to the bootstrap
/// drain task: the space the announce is for, the announcer's
/// Identity, and whatever app_data was attached (expected to be a
/// canonical-JSON `AgentInfoSigned` under the current protocol).
pub(crate) type PeerDiscovery = (SpaceId, Identity, Bytes);

/// Per-space binding registered by a `ReticulumBootstrap` instance:
/// where to `insert` discovered peers, and which `Verifier` to use
/// when decoding the app_data.
#[derive(Clone)]
pub(crate) struct PeerBinding {
    pub peer_store: DynPeerStore,
    pub verifier: DynVerifier,
}

/// Shared state between the transport and bootstrap factories.
pub struct ReticulumNode {
    /// The abstracted Reticulum transport endpoint.
    endpoint: DynEndpoint,
    /// Our local private identity's address hash.
    local_identity_hash: AddressHash,
    /// Cache of peer identities learned from announces.
    identity_cache: IdentityCache,
    /// Map of space ID -> per-space destination.
    space_destinations: RwLock<HashMap<SpaceId, DynDestination>>,
    /// Map of name_hash -> space ID, for announce filtering.
    space_name_hashes: Arc<RwLock<HashMap<[u8; 10], Bytes>>>,
    /// Channel for notifying the bootstrap layer about discovered peers.
    peer_discovered_tx: tokio::sync::mpsc::Sender<PeerDiscovery>,
    /// Receiver side, consumed by the bootstrap drain task.
    peer_discovered_rx:
        tokio::sync::Mutex<Option<tokio::sync::mpsc::Receiver<PeerDiscovery>>>,
    /// Per-space local agent info to include in outbound announces
    /// (canonical-JSON-encoded `AgentInfoSigned` bytes).
    my_agent_infos: RwLock<HashMap<SpaceId, Bytes>>,
    /// Full wire bytes of every local agent info put, by space and
    /// agent. Served to peers that fetch an info whose announce
    /// carried only a stub.
    local_agent_infos: LocalAgentInfos,
    /// Range of the random delay before an agent info fetch. Tests
    /// set it to zero.
    fetch_jitter: RwLock<(std::time::Duration, std::time::Duration)>,
    /// Per-space binding registered by each `ReticulumBootstrap`
    /// instance — where discovered peers get inserted, and the
    /// `Verifier` used to decode announce app_data.
    peer_space_bindings: RwLock<HashMap<SpaceId, PeerBinding>>,
}

impl std::fmt::Debug for ReticulumNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReticulumNode")
            .field("local_identity_hash", &self.local_identity_hash)
            .field(
                "num_spaces",
                &self.space_destinations.read().map(|d| d.len()).unwrap_or(0),
            )
            .finish()
    }
}

impl ReticulumNode {
    /// Create a new ReticulumNode with the given endpoint and local identity hash.
    pub(crate) fn new(
        endpoint: DynEndpoint,
        local_identity_hash: AddressHash,
    ) -> Arc<Self> {
        let (tx, rx) = tokio::sync::mpsc::channel(256);
        Arc::new(Self {
            endpoint,
            local_identity_hash,
            identity_cache: announce::new_identity_cache(),
            space_destinations: RwLock::new(HashMap::new()),
            space_name_hashes: Arc::new(RwLock::new(HashMap::new())),
            peer_discovered_tx: tx,
            peer_discovered_rx: tokio::sync::Mutex::new(Some(rx)),
            my_agent_infos: RwLock::new(HashMap::new()),
            local_agent_infos: Arc::new(RwLock::new(HashMap::new())),
            fetch_jitter: RwLock::new((
                crate::agent_fetch::FETCH_JITTER_MIN,
                crate::agent_fetch::FETCH_JITTER_MAX,
            )),
            peer_space_bindings: RwLock::new(HashMap::new()),
        })
    }

    /// Construct a `ReticulumNode` from a [`ReticulumTransportConfig`].
    ///
    /// This is the normal entry point for applications embedding the
    /// Reticulum transport (e.g. Holochain). It mirrors the iroh
    /// transport's factory flow: identity, runtime, interfaces, and
    /// announce plumbing are all brought up before the Node is handed
    /// to [`crate::ReticulumTransportFactory`] and
    /// [`crate::ReticulumBootstrapFactory`].
    ///
    /// Steps performed:
    /// 1. Validate the config.
    /// 2. Load an existing `PrivateIdentity` from `config.identity_path`,
    ///    or generate a fresh one when the file is absent / no path was
    ///    provided. When a path is supplied and the file does not exist,
    ///    a new identity is written to that path so subsequent runs
    ///    reuse it.
    /// 3. Build and tune a `TransportConfig` (link idle timeout, etc.).
    /// 4. Instantiate `rns_transport::Transport`.
    /// 5. Spawn every configured interface on the Transport's
    ///    `InterfaceManager`.
    /// 6. Wrap the live Transport in a `RealEndpoint` and return a
    ///    shared `ReticulumNode`.
    pub async fn from_config(
        config: ReticulumTransportConfig,
    ) -> K2Result<Arc<Self>> {
        config.validate()?;

        let identity = load_or_generate_identity(&config).await?;
        let identity_hash = identity.as_identity().address_hash;

        // Backend-specific endpoint construction: builds the underlying
        // Reticulum transport, starts configured interfaces, and wraps
        // everything in a `RealEndpoint`.
        let endpoint =
            crate::backend::create_endpoint_from_config(&config, identity)
                .await?;

        info!(
            ?identity_hash,
            num_interfaces = config.interfaces.len(),
            "ReticulumNode ready"
        );

        Ok(Self::new(endpoint, identity_hash))
    }

    /// Build a `ReticulumNode` around a caller-owned
    /// `rns_transport::Transport`.
    ///
    /// This bypasses the interface startup done by
    /// [`Self::from_config`] and is useful when the rns `Transport`
    /// is managed externally — either to share it with other
    /// rns-stack tooling, or to wire a test harness (see the
    /// `tests/` integration tests).
    #[cfg(all(feature = "backend-lxmf", not(feature = "backend-beechat")))]
    pub async fn from_rns_transport(
        transport: Arc<tokio::sync::Mutex<rns_transport::transport::Transport>>,
        identity: PrivateIdentity,
    ) -> K2Result<Arc<Self>> {
        let identity_hash = identity.as_identity().address_hash;
        let endpoint: DynEndpoint = Arc::new(
            crate::backend::RealEndpoint::new(transport, identity).await,
        );
        info!(
            ?identity_hash,
            "ReticulumNode built from caller-owned rns_transport"
        );
        Ok(Self::new(endpoint, identity_hash))
    }

    /// Get our local identity address hash.
    pub fn local_identity_hash(&self) -> AddressHash {
        self.local_identity_hash
    }

    /// Look up a peer's full Identity from the cache.
    pub(crate) fn get_peer_identity(
        &self,
        hash: &AddressHash,
    ) -> Option<Identity> {
        self.identity_cache
            .read()
            .expect("poison")
            .get(hash)
            .copied()
    }

    /// Get the identity cache (shared reference).
    #[doc(hidden)]
    pub fn identity_cache(&self) -> &IdentityCache {
        &self.identity_cache
    }

    /// Get the space name hashes map (for announce filtering).
    #[doc(hidden)]
    pub fn space_name_hashes(&self) -> &Arc<RwLock<HashMap<[u8; 10], Bytes>>> {
        &self.space_name_hashes
    }

    /// Get a sender for peer discovery notifications.
    #[doc(hidden)]
    pub fn peer_discovered_tx(
        &self,
    ) -> &tokio::sync::mpsc::Sender<PeerDiscovery> {
        &self.peer_discovered_tx
    }

    /// Take the peer discovery receiver (can only be called once).
    /// Consumed by the transport's bootstrap drain task.
    #[doc(hidden)]
    pub async fn take_peer_discovered_rx(
        &self,
    ) -> Option<tokio::sync::mpsc::Receiver<PeerDiscovery>> {
        self.peer_discovered_rx.lock().await.take()
    }

    /// Set the `AgentInfoSigned` bytes that the per-space announce
    /// publisher should include as `app_data`.
    ///
    /// Called by `ReticulumBootstrap::put`.
    pub(crate) fn set_my_agent_info(&self, space_id: SpaceId, bytes: Bytes) {
        self.my_agent_infos
            .write()
            .expect("poison")
            .insert(space_id, bytes);
    }

    /// Get the current `AgentInfoSigned` bytes to include as `app_data`
    /// in announces for the given space, if one has been set.
    #[doc(hidden)]
    pub fn get_my_agent_info(&self, space_id: &SpaceId) -> Option<Bytes> {
        self.my_agent_infos
            .read()
            .expect("poison")
            .get(space_id)
            .cloned()
    }

    /// Store the full wire bytes of a local agent info, to serve to
    /// peers that fetch it.
    ///
    /// Called by `ReticulumBootstrap::put`.
    pub(crate) fn set_local_agent_info(
        &self,
        space_id: SpaceId,
        agent: AgentId,
        bytes: Bytes,
    ) {
        self.local_agent_infos
            .write()
            .expect("poison")
            .entry(space_id)
            .or_default()
            .insert(agent, bytes);
    }

    /// Range of the random delay before an agent info fetch.
    pub(crate) fn fetch_jitter(
        &self,
    ) -> (std::time::Duration, std::time::Duration) {
        *self.fetch_jitter.read().expect("poison")
    }

    /// Test hook: set the range of the random delay before an agent
    /// info fetch.
    #[cfg(test)]
    pub(crate) fn set_fetch_jitter(
        &self,
        min: std::time::Duration,
        max: std::time::Duration,
    ) {
        *self.fetch_jitter.write().expect("poison") = (min, max);
    }

    /// The local agent infos served to fetching peers (shared).
    pub(crate) fn local_agent_infos(&self) -> &LocalAgentInfos {
        &self.local_agent_infos
    }

    /// Register a `ReticulumBootstrap` instance's binding for a space.
    /// Called when the bootstrap factory creates a new instance.
    pub(crate) fn bind_space(&self, space_id: SpaceId, binding: PeerBinding) {
        self.peer_space_bindings
            .write()
            .expect("poison")
            .insert(space_id, binding);
    }

    /// Look up the `PeerBinding` registered for a space.
    pub(crate) fn get_space_binding(
        &self,
        space_id: &SpaceId,
    ) -> Option<PeerBinding> {
        self.peer_space_bindings
            .read()
            .expect("poison")
            .get(space_id)
            .cloned()
    }

    /// Unbind a space — drop any stored agent info and peer-store binding.
    pub(crate) fn unbind_space(&self, space_id: &SpaceId) {
        self.my_agent_infos
            .write()
            .expect("poison")
            .remove(space_id);
        self.local_agent_infos
            .write()
            .expect("poison")
            .remove(space_id);
        self.peer_space_bindings
            .write()
            .expect("poison")
            .remove(space_id);
    }

    /// Get a reference to the endpoint.
    pub(crate) fn endpoint(&self) -> &DynEndpoint {
        &self.endpoint
    }

    /// Public: register a space without exposing the internal
    /// `Destination` trait. Returns the destination's `AddressHash`
    /// so the caller can correlate it back to a SpaceId.
    #[doc(hidden)]
    pub async fn register_space_for_test(
        &self,
        space_id: &SpaceId,
    ) -> K2Result<AddressHash> {
        let dest = self.register_space(space_id).await?;
        Ok(dest.address_hash())
    }

    /// Register a space: create a Reticulum destination for it
    /// and register the name hash for announce filtering.
    pub(crate) async fn register_space(
        &self,
        space_id: &SpaceId,
    ) -> K2Result<DynDestination> {
        let space_hash = hex::encode_to_string(space_id);
        let name = DestinationName::new("kitsune2", &space_hash);
        // as_name_hash_slice returns a slice; take first 10 bytes.
        let name_hash_slice = name.as_name_hash_slice();
        let mut name_hash = [0u8; 10];
        name_hash.copy_from_slice(&name_hash_slice[..10]);

        let dest = self.endpoint.add_destination(name).await?;

        // Register in our maps.
        {
            let mut dests = self.space_destinations.write().expect("poison");
            dests.insert(space_id.clone(), dest.clone());
        }
        {
            let mut hashes = self.space_name_hashes.write().expect("poison");
            hashes.insert(name_hash, Bytes::copy_from_slice(space_id));
        }

        info!(
            space_hash = %space_hash,
            dest_hash = ?dest.address_hash(),
            "Registered Reticulum destination for space"
        );

        Ok(dest)
    }

    /// Unregister a space.
    pub(crate) fn unregister_space(&self, space_id: &SpaceId) {
        let mut dests = self.space_destinations.write().expect("poison");
        dests.remove(space_id);
        // Also remove from name hash map.
        let space_bytes = Bytes::copy_from_slice(space_id);
        let mut hashes = self.space_name_hashes.write().expect("poison");
        hashes.retain(|_, v| *v != space_bytes);
        debug!(?space_id, "Unregistered Reticulum destination for space");
    }
}

/// Load a `PrivateIdentity` from the configured path, generating (and
/// persisting) a fresh one when no file is present.
async fn load_or_generate_identity(
    config: &ReticulumTransportConfig,
) -> K2Result<PrivateIdentity> {
    match &config.identity_path {
        Some(path) => {
            if path.exists() {
                let bytes = tokio::fs::read(path).await.map_err(|e| {
                    K2Error::other_src(
                        format!(
                            "Failed to read identity file: {}",
                            path.display()
                        ),
                        e,
                    )
                })?;
                crate::backend::load_identity_bytes(&bytes).map_err(|e| {
                    K2Error::other(format!(
                        "Invalid identity file {}: {e:?}",
                        path.display()
                    ))
                })
            } else {
                let identity = PrivateIdentity::new_from_rand(OsRng);
                let bytes = crate::backend::save_identity_bytes(&identity);
                write_private_file(path, &bytes).await.map_err(|e| {
                    K2Error::other_src(
                        format!(
                            "Failed to write identity file: {}",
                            path.display()
                        ),
                        e,
                    )
                })?;
                info!(path = %path.display(), "Generated and persisted new Reticulum identity");
                Ok(identity)
            }
        }
        None => {
            info!("No identity_path configured; generating ephemeral identity");
            Ok(PrivateIdentity::new_from_rand(OsRng))
        }
    }
}

/// Write `bytes` to a new file at `path` that only the owner can read
/// and write (mode 0600 on unix): it holds a private key.
async fn write_private_file(
    path: &std::path::Path,
    bytes: &[u8],
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let mut opts = tokio::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts.open(path).await?;
    file.write_all(bytes).await?;
    file.flush().await
}

/// Helper to hex-encode a space ID for use as a Reticulum aspect.
mod hex {
    pub fn encode_to_string(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[tokio::test(flavor = "current_thread")]
    async fn generated_identity_file_is_owner_only() {
        let path = std::env::temp_dir().join(format!(
            "k2-retic-identity-mode-{}-{}",
            std::process::id(),
            kitsune2_api::Timestamp::now().as_micros()
        ));
        let config = ReticulumTransportConfig {
            identity_path: Some(path.clone()),
            ..Default::default()
        };
        load_or_generate_identity(&config).await.unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        let _ = std::fs::remove_file(&path);
        assert_eq!(mode & 0o777, 0o600);
    }
}
