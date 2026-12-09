//! Compact wire format for `AgentInfoSigned` inside an rns announce
//! packet's `app_data`.
//!
//! # Why not `AgentInfoSigned::encode()` directly?
//!
//! `AgentInfoSigned::encode()` returns canonical JSON of the form
//! `{"agentInfo":"<escaped inner JSON>","signature":"<base64>"}`. Two
//! things in that wrapper are expensive on the wire:
//!
//! - The inner agent_info JSON is embedded as a **JSON string**, so
//!   every `"` in the canonical form is escaped to `\"`. That roughly
//!   doubles the quote count before DEFLATE can compress it back down.
//! - The 64-byte Ed25519 signature is **base64-encoded** (88 bytes
//!   with padding). Signature bytes are high-entropy — DEFLATE cannot
//!   recover the base64 overhead.
//!
//! An rns announce packet's `app_data` budget is `PACKET_MDU` (464)
//! minus the fixed announce overhead: two 32-byte keys, 10-byte name
//! hash, 10-byte rand hash, 64-byte signature — 148 bytes, leaving
//! **316 bytes** of app_data. If the destination ever enables
//! ratchets, subtract a further 32 bytes (→ 284). Kitsune2 does not
//! currently enable ratchets on its destinations, so we size against
//! the no-ratchet budget. Real Holochain `AgentInfoSigned`s after
//! JSON wrapping + DEFLATE were exceeding that, producing
//! `RnsError::OutOfMemory` inside `Destination::announce` when the
//! `PacketDataBuffer` (capacity `PACKET_MDU`) overflowed.
//!
//! # Wire format
//!
//! ```text
//! | u16 BE sig_len | signature bytes | agent_info JSON bytes (rest) |
//! ```
//!
//! The entire envelope is then DEFLATE-compressed. The inner bytes
//! are the verbatim output of [`AgentInfoSigned::get_encoded`] — the
//! exact material the signature was computed over — so verification
//! succeeds after reconstruction.
//!
//! # Stub for agent infos that do not fit
//!
//! A real Holochain agent info encodes to more than
//! [`MAX_ENCODED_BYTES`]: its 32-byte agent and space ids do not
//! compress. For such an info the announce carries a stub instead:
//!
//! ```text
//! | 0xFF marker | 0x01 version | created_at i64 BE micros | agent id (rest) |
//! ```
//!
//! A DEFLATE stream never starts with `0xFF`: its low three bits give
//! block type 3, which is reserved, so an old decoder fails at inflate
//! and drops the stub. A receiver that lacks the agent's info, or has
//! one older than `created_at`, fetches the full info over a link (see
//! [`crate::agent_fetch`]). The fetched bytes use the full wire format
//! above, without the size cap.

use flate2::{Compression, read::DeflateDecoder, write::DeflateEncoder};
use kitsune2_api::{
    AgentId, AgentInfoSigned, DynVerifier, K2Error, K2Result, Timestamp,
};
use std::io::{Read, Write};
use std::sync::Arc;
use tracing::debug;

/// Real ceiling for announce `app_data`: `PACKET_MDU` (464) minus the
/// fixed announce overhead of 148 bytes (pub_key + verifying_key +
/// name_hash + rand_hash + signature). If ratchets are ever enabled
/// on the destination this drops by another 32 bytes to 284. We
/// return a clean `K2Error` before handing an oversize payload to
/// rns, which would otherwise surface as `RnsError::OutOfMemory`
/// from `PacketDataBuffer::write`.
pub(crate) const MAX_ENCODED_BYTES: usize = 316;

/// Largest inflated agent info [`decode_announce_wire`] accepts: the
/// length prefix, the signature and the agent info JSON. A real
/// Holochain agent info inflates to under 1 KiB. The cap stops a small
/// DEFLATE stream (a fetched info can be up to `max_frame_bytes`) from
/// inflating to gigabytes.
pub(crate) const MAX_INFLATED_AGENT_INFO_BYTES: usize = 16 * 1024;

/// First byte of a stub. Never the first byte of a DEFLATE stream.
pub(crate) const STUB_MARKER: u8 = 0xFF;

/// Stub format version.
pub(crate) const STUB_VERSION: u8 = 1;

/// Stub header: marker (1) + version (1) + created_at (8).
const STUB_HEADER_BYTES: usize = 1 + 1 + 8;

/// What an announce for an agent info that did not fit carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AgentInfoStub {
    /// The agent the full info belongs to.
    pub agent: AgentId,
    /// `created_at` of the full info.
    pub created_at: Timestamp,
}

/// Announce `app_data`, classified.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AnnouncePayload<'a> {
    /// A full agent info in the wire format; decode it with
    /// [`decode_announce_wire`].
    Full(&'a [u8]),
    /// A stub: fetch the full info over a link.
    Stub(AgentInfoStub),
}

/// Encode an `AgentInfoSigned` in the full wire format, with no size
/// cap. Used for fetch responses and as the announce `app_data` when
/// it fits [`MAX_ENCODED_BYTES`].
pub(crate) fn encode_agent_info_wire(
    info: &AgentInfoSigned,
) -> K2Result<bytes::Bytes> {
    let agent_info_json = info.get_encoded().as_bytes();
    let signature = info.get_signature();
    let sig_len = signature.len();
    if sig_len > u16::MAX as usize {
        return Err(K2Error::other(format!(
            "announce wire: signature too long ({sig_len} bytes)"
        )));
    }

    let mut raw = Vec::with_capacity(2 + sig_len + agent_info_json.len());
    raw.extend_from_slice(&(sig_len as u16).to_be_bytes());
    raw.extend_from_slice(signature);
    raw.extend_from_slice(agent_info_json);

    let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
    enc.write_all(&raw)
        .map_err(|e| K2Error::other_src("announce wire: deflate write", e))?;
    let compressed = enc
        .finish()
        .map_err(|e| K2Error::other_src("announce wire: deflate finish", e))?;

    debug!(
        encoded_bytes = compressed.len(),
        raw_bytes = raw.len(),
        agent_info_json_bytes = agent_info_json.len(),
        budget = MAX_ENCODED_BYTES,
        "announce wire: encoded AgentInfoSigned"
    );
    Ok(bytes::Bytes::from(compressed))
}

/// Encode the stub for an `AgentInfoSigned`.
pub(crate) fn encode_stub(stub: &AgentInfoStub) -> K2Result<bytes::Bytes> {
    let agent: &[u8] = stub.agent.as_ref();
    if agent.is_empty() {
        return Err(K2Error::other("announce stub: empty agent id"));
    }
    let len = STUB_HEADER_BYTES + agent.len();
    if len > MAX_ENCODED_BYTES {
        return Err(K2Error::other(format!(
            "announce stub: {len} bytes exceeds MAX_ENCODED_BYTES {MAX_ENCODED_BYTES}"
        )));
    }
    let mut out = Vec::with_capacity(len);
    out.push(STUB_MARKER);
    out.push(STUB_VERSION);
    out.extend_from_slice(&stub.created_at.as_micros().to_be_bytes());
    out.extend_from_slice(agent);
    Ok(bytes::Bytes::from(out))
}

/// Encode an `AgentInfoSigned` for rns announce `app_data`.
///
/// Returns the full wire format when it fits the announce budget
/// (`MAX_ENCODED_BYTES`), otherwise a stub (see the module docs). The
/// returned bytes are intended to be stored via `ReticulumNode::set_my_agent_info` and
/// pulled by the announce publisher.
pub fn encode_announce_wire(info: &AgentInfoSigned) -> K2Result<bytes::Bytes> {
    let full = encode_agent_info_wire(info)?;
    announce_app_data(info, &full)
}

/// [`encode_announce_wire`] for an info whose full wire bytes are
/// already encoded.
pub(crate) fn announce_app_data(
    info: &AgentInfoSigned,
    full: &bytes::Bytes,
) -> K2Result<bytes::Bytes> {
    if full.len() <= MAX_ENCODED_BYTES {
        return Ok(full.clone());
    }
    debug!(
        encoded_bytes = full.len(),
        budget = MAX_ENCODED_BYTES,
        "announce wire: agent info does not fit, announcing a stub"
    );
    encode_stub(&AgentInfoStub {
        agent: info.agent.clone(),
        created_at: info.created_at,
    })
}

/// Classify announce `app_data` as a full agent info or a stub.
///
/// Only the stub is parsed here. A full payload is returned as is, for
/// [`decode_announce_wire`] with the space's verifier.
pub(crate) fn classify_announce_payload(
    input: &[u8],
) -> K2Result<AnnouncePayload<'_>> {
    if input.first() != Some(&STUB_MARKER) {
        return Ok(AnnouncePayload::Full(input));
    }
    if input.len() < STUB_HEADER_BYTES + 1 {
        return Err(K2Error::other("announce stub: truncated"));
    }
    if input[1] != STUB_VERSION {
        return Err(K2Error::other(format!(
            "announce stub: unknown version {}",
            input[1]
        )));
    }
    let created_at = i64::from_be_bytes(
        input[2..STUB_HEADER_BYTES]
            .try_into()
            .expect("slice of 8 bytes"),
    );
    Ok(AnnouncePayload::Stub(AgentInfoStub {
        agent: AgentId::from(bytes::Bytes::copy_from_slice(
            &input[STUB_HEADER_BYTES..],
        )),
        created_at: Timestamp::from_micros(created_at),
    }))
}

/// Decode an announce `app_data` blob back into an `AgentInfoSigned`.
///
/// Inflates, splits off the length-prefixed signature, then passes
/// the raw JSON + signature to `AgentInfoSigned::decode_parts` so
/// the verifier sees the exact signed bytes.
pub(crate) fn decode_announce_wire(
    verifier: &DynVerifier,
    input: &[u8],
) -> K2Result<Arc<AgentInfoSigned>> {
    // Read one byte past the cap, so an over-cap input is detected
    // without inflating more of it.
    let mut raw = Vec::new();
    DeflateDecoder::new(input)
        .take(MAX_INFLATED_AGENT_INFO_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|e| K2Error::other_src("announce wire: inflate", e))?;
    if raw.len() > MAX_INFLATED_AGENT_INFO_BYTES {
        return Err(K2Error::other(format!(
            "announce wire: agent info inflates past \
             {MAX_INFLATED_AGENT_INFO_BYTES} bytes"
        )));
    }

    if raw.len() < 2 {
        return Err(K2Error::other("announce wire: truncated (no sig len)"));
    }
    let sig_len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
    let rest = &raw[2..];
    if rest.len() < sig_len {
        return Err(K2Error::other(format!(
            "announce wire: truncated (need {sig_len}-byte sig, have {})",
            rest.len(),
        )));
    }
    let signature = bytes::Bytes::copy_from_slice(&rest[..sig_len]);
    let agent_info_json = std::str::from_utf8(&rest[sig_len..])
        .map_err(|e| K2Error::other_src("announce wire: non-UTF8 JSON", e))?
        .to_string();

    AgentInfoSigned::decode_parts(&**verifier, agent_info_json, signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use kitsune2_api::{
        AgentId, AgentInfo, BoxFut, DhtArc, SpaceId, Timestamp, Url, Verifier,
    };
    use std::time::Duration;

    #[derive(Debug)]
    struct YesVerifier;
    impl Verifier for YesVerifier {
        fn verify(
            &self,
            _agent_info: &AgentInfo,
            _message: &[u8],
            _signature: &[u8],
        ) -> bool {
            true
        }
    }

    #[derive(Debug)]
    struct FakeSigner;
    impl kitsune2_api::Signer for FakeSigner {
        fn sign<'a, 'b: 'a, 'c: 'a>(
            &'a self,
            _agent_info: &AgentInfo,
            _message: &'c [u8],
        ) -> BoxFut<'a, K2Result<Bytes>> {
            // Realistic 64-byte Ed25519-shaped signature.
            Box::pin(async move { Ok(Bytes::from(vec![0xabu8; 64])) })
        }
    }

    async fn mk(url: &str) -> Arc<AgentInfoSigned> {
        let info = AgentInfo {
            agent: AgentId::from(Bytes::from(vec![0x11; 32])),
            space: SpaceId::from(Bytes::from_static(b"alpha-space")),
            created_at: Timestamp::now(),
            expires_at: Timestamp::now() + Duration::from_secs(3600),
            is_tombstone: false,
            url: Some(Url::from_str(url).unwrap()),
            storage_arc: DhtArc::FULL,
        };
        AgentInfoSigned::sign(&FakeSigner, info).await.unwrap()
    }

    #[tokio::test(flavor = "current_thread")]
    async fn round_trip_preserves_fields_and_signature() {
        let signed =
            mk("ret://reticulum:1/00112233445566778899aabbccddeeff").await;
        let verifier: DynVerifier = Arc::new(YesVerifier);
        let wire = encode_announce_wire(&signed).unwrap();
        let decoded = decode_announce_wire(&verifier, &wire).unwrap();

        assert_eq!(decoded.agent, signed.agent);
        assert_eq!(decoded.space, signed.space);
        assert_eq!(decoded.url, signed.url);
        assert_eq!(decoded.get_signature(), signed.get_signature());
        assert_eq!(decoded.get_encoded(), signed.get_encoded());
    }

    /// Holochain-shaped AgentInfoSigned — the real production input —
    /// must fit within the rns announce budget. This is the regression
    /// test for the original `OutOfMemory` failure.
    ///
    /// Budget = `PACKET_MDU` (464) − fixed announce overhead (148:
    /// pub_key + verifying_key + name_hash + rand_hash + signature).
    /// If ratchets are enabled this drops to 284; kitsune2 currently
    /// does not enable them.
    #[tokio::test(flavor = "current_thread")]
    async fn holochain_shaped_payload_fits_budget() {
        const _: () = assert!(
            MAX_ENCODED_BYTES <= 316,
            "MAX_ENCODED_BYTES exceeds no-ratchet announce budget (316)"
        );
        let signed =
            mk("ret://reticulum:1/00112233445566778899aabbccddeeff").await;
        let wire = encode_announce_wire(&signed).unwrap();
        assert!(
            wire.len() <= MAX_ENCODED_BYTES,
            "encoded announce app_data is {} bytes, over budget {}",
            wire.len(),
            MAX_ENCODED_BYTES,
        );
    }

    /// DEFLATE-compress `len` zero bytes.
    fn deflate_zeros(len: usize) -> Vec<u8> {
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
        let chunk = vec![0u8; 64 * 1024];
        let mut left = len;
        while left > 0 {
            let n = left.min(chunk.len());
            enc.write_all(&chunk[..n]).unwrap();
            left -= n;
        }
        enc.finish().unwrap()
    }

    /// Under 128 KiB that inflate to 64 MiB are rejected at the cap instead
    /// of being inflated in full.
    #[test]
    fn decode_rejects_deflate_bomb() {
        let verifier: DynVerifier = Arc::new(YesVerifier);
        let bomb = deflate_zeros(64 * 1024 * 1024);
        assert!(bomb.len() < 128 * 1024, "bomb is {} bytes", bomb.len());
        let err = decode_announce_wire(&verifier, &bomb)
            .expect_err("a deflate bomb must be rejected");
        assert!(
            err.to_string().contains("inflates past"),
            "unexpected error: {err}"
        );
    }

    /// The cap is exact: an input that inflates to the cap passes the
    /// size check, one byte more does not.
    #[test]
    fn decode_inflate_cap_is_exact() {
        let verifier: DynVerifier = Arc::new(YesVerifier);
        let at_cap = deflate_zeros(MAX_INFLATED_AGENT_INFO_BYTES);
        let err = decode_announce_wire(&verifier, &at_cap).unwrap_err();
        assert!(!err.to_string().contains("inflates past"), "{err}");
        let over = deflate_zeros(MAX_INFLATED_AGENT_INFO_BYTES + 1);
        let err = decode_announce_wire(&verifier, &over).unwrap_err();
        assert!(err.to_string().contains("inflates past"), "{err}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn decode_truncated_fails_cleanly() {
        let verifier: DynVerifier = Arc::new(YesVerifier);
        let signed =
            mk("ret://reticulum:1/00112233445566778899aabbccddeeff").await;
        let mut wire = encode_announce_wire(&signed).unwrap().to_vec();
        wire.truncate(wire.len() / 2);
        let err = decode_announce_wire(&verifier, &wire);
        assert!(err.is_err(), "truncated input should fail to decode");
    }
}
