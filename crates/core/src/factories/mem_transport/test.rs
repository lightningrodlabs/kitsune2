use kitsune2_api::*;
use kitsune2_test_utils::enable_tracing;
use kitsune2_test_utils::iter_check;
use kitsune2_test_utils::space::TEST_SPACE_ID;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Debug)]
enum Track {
    ThisUrl(Url),
    Connect(Url),
    Disconnect(Url, Option<String>),
    SpaceRecv(Url, SpaceId, bytes::Bytes),
    ModRecv(Url, SpaceId, String, bytes::Bytes),
    PreflightSend,
    PreflightRecv,
    AreBlocked(Url),
    UngrantedDropped(Url),
    Dialed(Url),
}

type G = Box<dyn Fn(Url) -> K2Result<bytes::Bytes> + 'static + Send + Sync>;
type V = Box<dyn Fn(Url, bytes::Bytes) -> K2Result<()> + 'static + Send + Sync>;

struct TrackHnd {
    track: Mutex<Vec<Track>>,
    preflight_gather_outgoing: G,
    preflight_validate_incoming: V,
    /// Whether this handler reports peers as explicitly blocked.
    blocked: AtomicBool,
    /// Whether this handler reports peers as granted access.
    granted: AtomicBool,
}

impl std::fmt::Debug for TrackHnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        (*self.track.lock().unwrap()).fmt(f)
    }
}

impl TxBaseHandler for TrackHnd {
    fn new_listening_address(&self, this_url: Url) -> BoxFut<'static, ()> {
        self.track.lock().unwrap().push(Track::ThisUrl(this_url));
        Box::pin(async move {})
    }

    fn peer_connect(&self, peer: Url) -> K2Result<()> {
        self.track.lock().unwrap().push(Track::Connect(peer));
        Ok(())
    }

    fn peer_disconnect(&self, peer: Url, reason: Option<String>) {
        self.track
            .lock()
            .unwrap()
            .push(Track::Disconnect(peer, reason));
    }
}

impl TxHandler for TrackHnd {
    fn preflight_gather_outgoing(
        &self,
        peer_url: Url,
    ) -> BoxFut<'_, K2Result<bytes::Bytes>> {
        self.track.lock().unwrap().push(Track::PreflightSend);
        Box::pin(async { (self.preflight_gather_outgoing)(peer_url) })
    }

    fn preflight_validate_incoming(
        &self,
        peer_url: Url,
        data: bytes::Bytes,
    ) -> BoxFut<'_, K2Result<()>> {
        self.track.lock().unwrap().push(Track::PreflightRecv);
        Box::pin(async { (self.preflight_validate_incoming)(peer_url, data) })
    }
}

impl TxSpaceHandler for TrackHnd {
    fn recv_space_notify(
        &self,
        peer: Url,
        space_id: SpaceId,
        data: bytes::Bytes,
    ) -> K2Result<()> {
        self.track
            .lock()
            .unwrap()
            .push(Track::SpaceRecv(peer, space_id, data));
        Ok(())
    }

    fn is_any_agent_at_url_blocked(&self, peer_url: &Url) -> K2Result<bool> {
        self.track
            .lock()
            .unwrap()
            .push(Track::AreBlocked(peer_url.clone()));

        Ok(self.blocked.load(Ordering::SeqCst))
    }

    fn is_access_granted(&self, _peer_url: &Url) -> K2Result<bool> {
        Ok(self.granted.load(Ordering::SeqCst))
    }

    fn ungranted_message_dropped(&self, peer: Url) {
        self.track
            .lock()
            .unwrap()
            .push(Track::UngrantedDropped(peer));
    }

    fn peer_dialed(&self, peer: Url) {
        self.track.lock().unwrap().push(Track::Dialed(peer));
    }
}

impl TxModuleHandler for TrackHnd {
    fn recv_module_msg(
        &self,
        peer: Url,
        space_id: SpaceId,
        module: String,
        data: bytes::Bytes,
    ) -> K2Result<()> {
        self.track
            .lock()
            .unwrap()
            .push(Track::ModRecv(peer, space_id, module, data));
        Ok(())
    }
}

impl TrackHnd {
    pub fn new() -> Arc<Self> {
        Self::new_preflight(
            Box::new(|_| Ok(bytes::Bytes::new())),
            Box::new(|_, _| Ok(())),
        )
    }

    pub fn new_preflight(g: G, v: V) -> Arc<Self> {
        Arc::new(Self {
            track: Mutex::new(Vec::new()),
            preflight_gather_outgoing: g,
            preflight_validate_incoming: v,
            blocked: AtomicBool::new(false),
            granted: AtomicBool::new(true),
        })
    }

    /// Stop reporting peers as granted access to the space.
    pub fn ungrant(&self) {
        self.granted.store(false, Ordering::SeqCst);
    }

    /// Start reporting peers as explicitly blocked.
    pub fn block(&self) {
        self.blocked.store(true, Ordering::SeqCst);
    }

    /// Check that no module message with the given module id was received.
    pub fn check_no_mod(&self, module: &str) {
        let track = self.track.lock().unwrap();
        if track
            .iter()
            .any(|t| matches!(t, Track::ModRecv(_, _, m, _) if m == module))
        {
            panic!("unexpected {module} module message, out of {track:#?}");
        }
    }

    /// Check that no space notify was received.
    pub fn check_no_notify(&self) {
        let track = self.track.lock().unwrap();
        if track.iter().any(|t| matches!(t, Track::SpaceRecv(_, _, _))) {
            panic!("unexpected space notify, out of {track:#?}");
        }
    }

    /// Check that the access module was told about a dropped message from an
    /// ungranted peer.
    pub fn check_ungranted_dropped(&self, peer_url: &Url) -> K2Result<()> {
        let track = self.track.lock().unwrap();
        track
            .iter()
            .find(|t| matches!(t, Track::UngrantedDropped(url) if peer_url == url))
            .ok_or(K2Error::other(format!(
                "matching UngrantedDropped not found {peer_url}, out of {track:#?}"
            )))?;
        Ok(())
    }

    /// Check that the access module was *not* told about a dropped message.
    /// The peers this space was told were dialled for it.
    pub fn dialed(&self) -> Vec<Url> {
        self.track
            .lock()
            .unwrap()
            .iter()
            .filter_map(|t| match t {
                Track::Dialed(url) => Some(url.clone()),
                _ => None,
            })
            .collect()
    }

    pub fn check_no_ungranted_dropped(&self) {
        let track = self.track.lock().unwrap();
        if track
            .iter()
            .any(|t| matches!(t, Track::UngrantedDropped(_)))
        {
            panic!("unexpected UngrantedDropped, out of {track:#?}");
        }
    }

    pub fn url(&self) -> Url {
        for t in self.track.lock().unwrap().iter() {
            if let Track::ThisUrl(url) = t {
                return url.clone();
            }
        }
        panic!("no url found");
    }

    /// How many times `peer` connected to this handler.
    pub fn connect_count(&self, peer: &Url) -> usize {
        self.track
            .lock()
            .unwrap()
            .iter()
            .filter(|t| matches!(t, Track::Connect(url) if url == peer))
            .count()
    }

    /// How many preflights this handler has validated.
    pub fn preflight_recv_count(&self) -> usize {
        self.track
            .lock()
            .unwrap()
            .iter()
            .filter(|t| matches!(t, Track::PreflightRecv))
            .count()
    }

    pub fn check_connect(&self, peer: &Url) -> K2Result<()> {
        for t in self.track.lock().unwrap().iter() {
            if let Track::Connect(u) = t
                && u == peer
            {
                return Ok(());
            }
        }
        Err(K2Error::other(format!(
            "matching connect entry not found {peer}, out of {:#?}",
            self.track.lock().unwrap(),
        )))
    }

    pub fn check_disconnect(
        &self,
        peer: &Url,
        reason: Option<&str>,
    ) -> K2Result<()> {
        for t in self.track.lock().unwrap().iter() {
            if let Track::Disconnect(u, r) = t {
                if u != peer {
                    continue;
                }
                if let Some(reason) = reason
                    && let Some(r) = r
                    && r.contains(reason)
                {
                    return Ok(());
                }
            }
        }
        Err(K2Error::other(format!(
            "matching disconnect entry not found {peer} {reason:?}, out of {:#?}",
            self.track.lock().unwrap(),
        )))
    }

    pub fn check_notify(
        &self,
        peer: &Url,
        space_id: &SpaceId,
        msg: &[u8],
    ) -> K2Result<()> {
        for t in self.track.lock().unwrap().iter() {
            if let Track::SpaceRecv(u, s, d) = t
                && u == peer
                && space_id == s
                && &d[..] == msg
            {
                return Ok(());
            }
        }
        Err(K2Error::other(format!(
            "matching notify not found {peer} {space_id} {}, out of {:#?}",
            String::from_utf8_lossy(msg),
            self.track.lock().unwrap(),
        )))
    }

    pub fn check_mod(
        &self,
        peer: &Url,
        space_id: &SpaceId,
        module: &str,
        msg: &[u8],
    ) -> K2Result<()> {
        for t in self.track.lock().unwrap().iter() {
            if let Track::ModRecv(u, s, m, d) = t
                && u == peer
                && space_id == s
                && module == m
                && &d[..] == msg
            {
                return Ok(());
            }
        }
        Err(K2Error::other(format!(
            "matching mod not found {peer} {space_id} {module} {}, out of {:#?}",
            String::from_utf8_lossy(msg),
            self.track.lock().unwrap(),
        )))
    }

    pub fn check_preflight_before_other_messages(&self) {
        let lock = self.track.lock().unwrap();
        let preflight_index = std::cmp::max(
            lock.iter()
                .position(|t| matches!(t, Track::PreflightSend))
                .expect("no preflight send"),
            lock.iter()
                .position(|t| matches!(t, Track::PreflightRecv))
                .expect("no preflight recv"),
        );
        let message_index = std::cmp::min(
            lock.iter()
                .position(|t| matches!(t, Track::SpaceRecv(_, _, _))),
            lock.iter()
                .position(|t| matches!(t, Track::ModRecv(_, _, _, _))),
        )
        .expect("No messages found");

        if preflight_index > message_index {
            panic!(
                "Preflight messages were not sent/received before other messages"
            );
        }
    }

    /// Check that is_any_agent_at_url_blocked() has been called on the
    /// TxSpaceHandler
    pub fn check_checked_for_blocks(&self, peer_url: &Url) -> K2Result<()> {
        let track = self.track.lock().unwrap();
        track
            .iter()
            .find(|t| matches!(t, Track::AreBlocked(url) if peer_url == url))
            .ok_or(K2Error::other(format!(
                "matching AreBlocked not found {peer_url}, out of {track:#?}"
            )))?;
        Ok(())
    }
}

async fn gen_tx(hnd: DynTxHandler) -> DynTransport {
    let builder = Arc::new(crate::default_test_builder());
    builder
        .transport
        .create(builder.clone(), hnd)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn transport_notify() {
    let h1 = TrackHnd::new();
    let t1 = gen_tx(h1.clone()).await;
    t1.register_space_handler(TEST_SPACE_ID, h1.clone());
    let u1 = h1.url();

    let h2 = TrackHnd::new();
    let t2 = gen_tx(h2.clone()).await;
    t2.register_space_handler(TEST_SPACE_ID, h2.clone());
    let u2 = h2.url();

    t1.send_space_notify(
        u2.clone(),
        TEST_SPACE_ID,
        bytes::Bytes::from_static(b"hello"),
    )
    .await
    .unwrap();

    t2.send_space_notify(
        u1.clone(),
        TEST_SPACE_ID,
        bytes::Bytes::from_static(b"world"),
    )
    .await
    .unwrap();

    h1.check_connect(&u2).unwrap();
    h2.check_connect(&u1).unwrap();
    h1.check_notify(&u2, &TEST_SPACE_ID, b"world").unwrap();
    h2.check_notify(&u1, &TEST_SPACE_ID, b"hello").unwrap();
    h1.check_checked_for_blocks(&u2).unwrap();
    h2.check_checked_for_blocks(&u1).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn transport_module() {
    enable_tracing();

    let h1 = TrackHnd::new();
    let t1 = gen_tx(h1.clone()).await;
    t1.register_module_handler(TEST_SPACE_ID, "test".into(), h1.clone());
    t1.register_space_handler(TEST_SPACE_ID, h1.clone());
    let u1 = h1.url();

    let h2 = TrackHnd::new();
    let t2 = gen_tx(h2.clone()).await;
    t2.register_module_handler(TEST_SPACE_ID, "test".into(), h2.clone());
    t2.register_space_handler(TEST_SPACE_ID, h2.clone());
    let u2 = h2.url();

    t1.send_module(
        u2.clone(),
        TEST_SPACE_ID,
        "test".into(),
        bytes::Bytes::from_static(b"hello"),
    )
    .await
    .unwrap();

    t2.send_module(
        u1.clone(),
        TEST_SPACE_ID,
        "test".into(),
        bytes::Bytes::from_static(b"world"),
    )
    .await
    .unwrap();

    h1.check_connect(&u2).unwrap();
    h2.check_connect(&u1).unwrap();
    h1.check_mod(&u2, &TEST_SPACE_ID, "test", b"world").unwrap();
    h2.check_mod(&u1, &TEST_SPACE_ID, "test", b"hello").unwrap();
    h1.check_checked_for_blocks(&u2).unwrap();
    h2.check_checked_for_blocks(&u1).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn transport_disconnect() {
    let h1 = TrackHnd::new();
    let t1 = gen_tx(h1.clone()).await;
    t1.register_space_handler(TEST_SPACE_ID, h1.clone());
    let u1 = h1.url();

    let h2 = TrackHnd::new();
    let t2 = gen_tx(h2.clone()).await;
    t2.register_space_handler(TEST_SPACE_ID, h2.clone());
    let u2 = h2.url();

    t1.send_space_notify(
        u2.clone(),
        TEST_SPACE_ID,
        bytes::Bytes::from_static(b"hello"),
    )
    .await
    .unwrap();

    h2.check_connect(&u1).unwrap();

    let mut s1 = t1.dump_network_stats().await.unwrap();
    println!("before disconnect: {s1:#?}");

    assert_eq!("kitsune2-core-mem", s1.transport_stats.backend);
    assert!(!s1.transport_stats.connections.is_empty());
    let c1 = s1.transport_stats.connections.remove(0);
    assert!(c1.send_message_count > 0);
    assert!(c1.send_bytes > 0);

    t1.disconnect(u2.clone(), Some("test-reason".into())).await;

    h1.check_disconnect(&u2, Some("test-reason")).unwrap();
    h2.check_disconnect(&u1, Some("test-reason")).unwrap();

    let s1 = t1.dump_network_stats().await.unwrap();
    println!("after disconnect: {s1:#?}");

    assert!(s1.transport_stats.connections.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn transport_preflight_happy() {
    use std::sync::atomic::*;
    let count = Arc::new(AtomicUsize::new(0));
    let count2 = count.clone();
    let h = TrackHnd::new_preflight(
        Box::new(|_| Ok(bytes::Bytes::from_static(b"preflight"))),
        Box::new(move |_, v| {
            if &v[..] == b"preflight" {
                count2.fetch_add(1, Ordering::SeqCst);
            }
            Ok(())
        }),
    );

    let t1 = gen_tx(h.clone()).await;
    t1.register_space_handler(TEST_SPACE_ID, h.clone());
    let u = h.url();

    let t2 = gen_tx(h.clone()).await;
    t2.register_space_handler(TEST_SPACE_ID, h.clone());

    t2.send_space_notify(u, TEST_SPACE_ID, bytes::Bytes::from_static(b"hello"))
        .await
        .unwrap();

    // ... this is lame, but whatever
    for _ in 0..5 {
        if count.load(Ordering::SeqCst) == 2 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await
    }

    panic!("Didn't get preflights in both directions");
}

#[tokio::test(flavor = "multi_thread")]
async fn transport_preflight_reject() {
    let h1 = TrackHnd::new_preflight(
        Box::new(|_| Ok(bytes::Bytes::from_static(b"preflight"))),
        Box::new(move |_, _| Err(K2Error::other("test-error"))),
    );
    let h2 = TrackHnd::new_preflight(
        Box::new(|_| Ok(bytes::Bytes::from_static(b"preflight"))),
        Box::new(move |_, _| Err(K2Error::other("test-error"))),
    );

    let t1 = gen_tx(h1.clone()).await;
    t1.register_space_handler(TEST_SPACE_ID, h1.clone());
    let u1 = h1.url();

    let t2 = gen_tx(h2.clone()).await;
    t2.register_space_handler(TEST_SPACE_ID, h2.clone());
    let u2 = h2.url();

    t1.send_space_notify(
        u2,
        TEST_SPACE_ID,
        bytes::Bytes::from_static(b"hello"),
    )
    .await
    .unwrap();

    // ... this is lame, but whatever
    for _ in 0..5 {
        if h2.check_disconnect(&u1, Some("test-error")).is_ok() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await
    }

    panic!("expected disconnect in reasonable time");
}

#[tokio::test(flavor = "multi_thread")]
async fn preflight_before_other() {
    let h1 = TrackHnd::new();
    let t1 = gen_tx(h1.clone()).await;
    t1.register_space_handler(TEST_SPACE_ID, h1.clone());
    t1.register_module_handler(TEST_SPACE_ID, "test".into(), h1.clone());
    let u1 = h1.url();

    let h2 = TrackHnd::new();
    let t2 = gen_tx(h2.clone()).await;
    t2.register_space_handler(TEST_SPACE_ID, h2.clone());
    t2.register_module_handler(TEST_SPACE_ID, "test".into(), h2.clone());
    let u2 = h2.url();

    t1.send_space_notify(
        u2.clone(),
        TEST_SPACE_ID,
        bytes::Bytes::from_static(b"hello"),
    )
    .await
    .unwrap();

    t2.send_space_notify(
        u1.clone(),
        TEST_SPACE_ID,
        bytes::Bytes::from_static(b"world"),
    )
    .await
    .unwrap();

    t1.send_module(
        u2.clone(),
        TEST_SPACE_ID,
        "test".into(),
        bytes::Bytes::from_static(b"hello"),
    )
    .await
    .unwrap();

    t2.send_module(
        u1.clone(),
        TEST_SPACE_ID,
        "test".into(),
        bytes::Bytes::from_static(b"world"),
    )
    .await
    .unwrap();

    h1.check_preflight_before_other_messages();
    h2.check_preflight_before_other_messages();
}

#[tokio::test(flavor = "multi_thread")]
async fn transport_get_connected_peers() {
    let h1 = TrackHnd::new();
    let t1 = gen_tx(h1.clone()).await;
    t1.register_space_handler(TEST_SPACE_ID, h1.clone());
    let u1 = h1.url();

    let h2 = TrackHnd::new();
    let t2 = gen_tx(h2.clone()).await;
    t2.register_space_handler(TEST_SPACE_ID, h2.clone());
    let u2 = h2.url();

    // Nothing has been sent yet, so there are no connections to report.
    assert!(t1.get_connected_peers().await.unwrap().is_empty());

    t1.send_space_notify(
        u2.clone(),
        TEST_SPACE_ID,
        bytes::Bytes::from_static(b"hello"),
    )
    .await
    .unwrap();

    // Both ends of the connection report the other peer.
    assert_eq!(vec![u2.clone()], t1.get_connected_peers().await.unwrap());
    iter_check!({
        if t2.get_connected_peers().await.unwrap() == vec![u1.clone()] {
            break;
        }
    });

    // And the peer is gone again once the connection is closed.
    t1.disconnect(u2.clone(), None).await;
    assert!(t1.get_connected_peers().await.unwrap().is_empty());
}

/// Two nodes wired up as a pair, each registered for the access module and a
/// non-exempt "test" module.
async fn access_pair()
-> (Arc<TrackHnd>, DynTransport, Arc<TrackHnd>, DynTransport) {
    let h1 = TrackHnd::new();
    let t1 = gen_tx(h1.clone()).await;
    t1.register_space_handler(TEST_SPACE_ID, h1.clone());
    t1.register_module_handler(TEST_SPACE_ID, "test".into(), h1.clone());
    t1.register_module_handler(
        TEST_SPACE_ID,
        HELLO_MOD_NAME.into(),
        h1.clone(),
    );

    let h2 = TrackHnd::new();
    let t2 = gen_tx(h2.clone()).await;
    t2.register_space_handler(TEST_SPACE_ID, h2.clone());
    t2.register_module_handler(TEST_SPACE_ID, "test".into(), h2.clone());
    t2.register_module_handler(
        TEST_SPACE_ID,
        HELLO_MOD_NAME.into(),
        h2.clone(),
    );

    (h1, t1, h2, t2)
}

async fn send_all(from: &DynTransport, to: &Url) {
    from.send_module(
        to.clone(),
        TEST_SPACE_ID,
        HELLO_MOD_NAME.into(),
        bytes::Bytes::from_static(b"hello-msg"),
    )
    .await
    .unwrap();
    from.send_module(
        to.clone(),
        TEST_SPACE_ID,
        "test".into(),
        bytes::Bytes::from_static(b"test-msg"),
    )
    .await
    .unwrap();
    from.send_space_notify(
        to.clone(),
        TEST_SPACE_ID,
        bytes::Bytes::from_static(b"notify-msg"),
    )
    .await
    .unwrap();
}

/// An ungranted peer may only reach the access module, which is what lets it
/// stop being ungranted.
#[tokio::test(flavor = "multi_thread")]
async fn ungranted_peer_reaches_only_the_access_module() {
    enable_tracing();

    let (h1, t1, h2, _t2) = access_pair().await;
    let u2 = h2.url();
    h2.ungrant();

    send_all(&t1, &u2).await;

    iter_check!(5000, {
        if h2
            .check_mod(&h1.url(), &TEST_SPACE_ID, HELLO_MOD_NAME, b"hello-msg")
            .is_ok()
        {
            break;
        }
    });
    h2.check_no_mod("test");
    h2.check_no_notify();

    // And the drop told the space, so its access module can challenge us.
    h2.check_ungranted_dropped(&h1.url()).unwrap();
}

/// A granted peer's messages all pass.
#[tokio::test(flavor = "multi_thread")]
async fn granted_peer_messages_all_pass() {
    enable_tracing();

    let (h1, t1, h2, _t2) = access_pair().await;
    let u1 = h1.url();
    let u2 = h2.url();

    send_all(&t1, &u2).await;

    iter_check!(5000, {
        if h2.check_notify(&u1, &TEST_SPACE_ID, b"notify-msg").is_ok() {
            break;
        }
    });
    h2.check_mod(&u1, &TEST_SPACE_ID, HELLO_MOD_NAME, b"hello-msg")
        .unwrap();
    h2.check_mod(&u1, &TEST_SPACE_ID, "test", b"test-msg")
        .unwrap();
    h2.check_no_ungranted_dropped();
}

/// A blocked peer is refused everything but the exempt wire types, even the
/// access module, and even though it is still reported as granted. The
/// denylist wins, and blocking must not be answered with a challenge.
#[tokio::test(flavor = "multi_thread")]
async fn blocked_peer_is_refused_even_when_granted() {
    enable_tracing();

    let (h1, t1, h2, _t2) = access_pair().await;
    let u1 = h1.url();
    let u2 = h2.url();

    // Connect first, so the preflight is out of the way and we can be sure
    // the later drops are the access check's doing.
    t1.send_module(
        u2.clone(),
        TEST_SPACE_ID,
        "test".into(),
        bytes::Bytes::from_static(b"before"),
    )
    .await
    .unwrap();
    iter_check!(5000, {
        if h2.check_mod(&u1, &TEST_SPACE_ID, "test", b"before").is_ok() {
            break;
        }
    });

    h2.block();
    send_all(&t1, &u2).await;

    // Nothing new arrived, in either module or as a notify.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    h2.check_mod(&u1, &TEST_SPACE_ID, HELLO_MOD_NAME, b"hello-msg")
        .unwrap_err();
    h2.check_mod(&u1, &TEST_SPACE_ID, "test", b"test-msg")
        .unwrap_err();
    h2.check_no_notify();
    h2.check_no_ungranted_dropped();
}

/// The sending side applies the same rule, so we do not even put a message on
/// the wire toward a peer we have not granted.
#[tokio::test(flavor = "multi_thread")]
async fn sending_to_an_ungranted_peer_is_dropped_locally() {
    enable_tracing();

    let (h1, t1, h2, _t2) = access_pair().await;
    let u2 = h2.url();
    // The *sender* does not consider the destination granted.
    h1.ungrant();

    send_all(&t1, &u2).await;

    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    h2.check_mod(&h1.url(), &TEST_SPACE_ID, HELLO_MOD_NAME, b"hello-msg")
        .unwrap();
    h2.check_no_mod("test");
    h2.check_no_notify();

    // And the outgoing drop told the space too, so the access module can
    // challenge the peer we have lost the grant for. Without this, a module
    // that keeps sending to a peer we have forgotten would talk into a void
    // with nothing to heal the pair.
    h1.check_ungranted_dropped(&u2).unwrap();
}

/// Sending to a peer we have explicitly blocked drops the message without
/// challenging it. Blocking is not a state a peer may be talked out of, and
/// the challenge is what would talk it out.
#[tokio::test(flavor = "multi_thread")]
async fn sending_to_a_blocked_peer_does_not_trigger_a_challenge() {
    enable_tracing();

    let (h1, t1, h2, _t2) = access_pair().await;
    let u2 = h2.url();
    // The *sender* considers the destination blocked.
    h1.block();

    send_all(&t1, &u2).await;

    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    h2.check_no_mod(HELLO_MOD_NAME);
    h2.check_no_mod("test");
    h2.check_no_notify();
    h1.check_no_ungranted_dropped();
}

/// A dial runs the preflight on the remote and leaves a connection behind
/// that the next send reuses instead of opening a second one.
#[tokio::test(flavor = "multi_thread")]
async fn dial_runs_the_preflight_and_a_following_send_reuses_the_connection() {
    let h1 = TrackHnd::new();
    let t1 = gen_tx(h1.clone()).await;
    t1.register_space_handler(TEST_SPACE_ID, h1.clone());
    let u1 = h1.url();

    let h2 = TrackHnd::new();
    let t2 = gen_tx(h2.clone()).await;
    t2.register_space_handler(TEST_SPACE_ID, h2.clone());
    let u2 = h2.url();

    let outcome = t1.dial(TEST_SPACE_ID, u2.clone()).await.unwrap();
    assert_eq!(outcome, DialOutcome::Connected);

    // The remote saw us connect and validated our preflight, and both ends
    // now report the connection.
    iter_check!({
        if h2.check_connect(&u1).is_ok() && h2.preflight_recv_count() == 1 {
            break;
        }
    });
    assert_eq!(vec![u2.clone()], t1.get_connected_peers().await.unwrap());
    // One connection fans out to every handler registered on the remote,
    // so the count is compared before and after rather than to a constant.
    let connects_after_dial = h2.connect_count(&u1);

    t1.send_space_notify(
        u2.clone(),
        TEST_SPACE_ID,
        bytes::Bytes::from_static(b"hello"),
    )
    .await
    .unwrap();
    iter_check!({
        if h2.check_notify(&u1, &TEST_SPACE_ID, b"hello").is_ok() {
            break;
        }
    });
    assert_eq!(
        h2.connect_count(&u1),
        connects_after_dial,
        "the send must reuse the dialled connection"
    );
    assert_eq!(h2.preflight_recv_count(), 1);
}

/// A dial for a space the transport does not know is an error, not a
/// verdict about the peer: nothing is opened and nothing is counted as
/// blocked.
#[tokio::test(flavor = "multi_thread")]
async fn dial_for_an_unregistered_space_is_an_error() {
    let h1 = TrackHnd::new();
    let t1 = gen_tx(h1.clone()).await;

    let h2 = TrackHnd::new();
    let t2 = gen_tx(h2.clone()).await;
    t2.register_space_handler(TEST_SPACE_ID, h2.clone());
    let u2 = h2.url();

    let err = t1
        .dial(TEST_SPACE_ID, u2.clone())
        .await
        .expect_err("no handler for the space");
    assert!(err.to_string().contains("not registered"), "{err}");

    assert!(t1.get_connected_peers().await.unwrap().is_empty());
    assert!(
        t1.dump_network_stats()
            .await
            .unwrap()
            .blocked_message_counts
            .is_empty()
    );
}

/// A dial toward a peer blocked in the space opens nothing and is counted
/// as a dropped outgoing message.
#[tokio::test(flavor = "multi_thread")]
async fn dial_to_a_blocked_peer_opens_no_connection() {
    let h1 = TrackHnd::new();
    h1.block();
    let t1 = gen_tx(h1.clone()).await;
    t1.register_space_handler(TEST_SPACE_ID, h1.clone());

    let h2 = TrackHnd::new();
    let t2 = gen_tx(h2.clone()).await;
    t2.register_space_handler(TEST_SPACE_ID, h2.clone());
    let u2 = h2.url();

    let outcome = t1.dial(TEST_SPACE_ID, u2.clone()).await.unwrap();
    assert_eq!(outcome, DialOutcome::Blocked);

    assert!(t1.get_connected_peers().await.unwrap().is_empty());
    let counts = t1
        .dump_network_stats()
        .await
        .unwrap()
        .blocked_message_counts;
    assert_eq!(counts[&u2][&TEST_SPACE_ID].outgoing, 1);
    h1.check_no_ungranted_dropped();
    assert!(h1.dialed().is_empty());
}

/// A peer with no grant yet is dialled: the connection is what the access
/// module needs to negotiate one. The dial is not reported as a dropped
/// message. It is reported to the space it was made for as a dialled peer,
/// which is what gives the access module a peer to challenge.
#[tokio::test(flavor = "multi_thread")]
async fn dial_to_an_ungranted_peer_connects() {
    let h1 = TrackHnd::new();
    h1.ungrant();
    let t1 = gen_tx(h1.clone()).await;
    t1.register_space_handler(TEST_SPACE_ID, h1.clone());

    let h2 = TrackHnd::new();
    let t2 = gen_tx(h2.clone()).await;
    t2.register_space_handler(TEST_SPACE_ID, h2.clone());
    let u2 = h2.url();

    let outcome = t1.dial(TEST_SPACE_ID, u2.clone()).await.unwrap();
    assert_eq!(outcome, DialOutcome::Connected);

    assert_eq!(vec![u2.clone()], t1.get_connected_peers().await.unwrap());
    assert!(
        t1.dump_network_stats()
            .await
            .unwrap()
            .blocked_message_counts
            .is_empty()
    );
    h1.check_no_ungranted_dropped();
    assert_eq!(h1.dialed(), vec![u2]);
}
