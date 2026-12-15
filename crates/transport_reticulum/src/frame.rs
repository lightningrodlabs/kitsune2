//! Minimal tag-byte framing for Reticulum link payloads.
//!
//! Unlike the Iroh transport, Reticulum already provides message boundaries
//! (each `data_packet()` or Resource transfer is a discrete payload), so we
//! do **not** need length-prefixed framing. We only need a single tag byte
//! to distinguish preflight from data payloads.
//!
//! ```text
//! Preflight Frame:
//! +------+-------+----------------------+------------+
//! | 0x05 | flags | main identity hash   | Preflight  |
//! | 1 B  | 1 B   | 16 B                 | K2Proto    |
//! +------+-------+----------------------+------------+
//! flags bit 0: need reply. Other bits are reserved: sent as 0,
//! ignored on receive.
//!
//! Data Frame:
//! +------+------+
//! | 0x01 | Data |
//! | 1 B  | Var  |
//! +------+------+
//!
//! Chunked Data Fragment (one of N; see `chunking.rs`):
//! +------+---------------+-------------+-------------+-------------------+
//! | 0x02 | sequence_id   | frag_index  | frag_count  | fragment_payload  |
//! | 1 B  | 4 B  (u32 BE) | 2 B  (u16)  | 2 B  (u16)  | Var               |
//! +------+---------------+-------------+-------------+-------------------+
//!
//! Agent Info Request (see `agent_fetch.rs`):
//! +------+---------------+----------+
//! | 0x03 | request_id    | agent id |
//! | 1 B  | 4 B  (u32 BE) | Var      |
//! +------+---------------+----------+
//!
//! Agent Info Response:
//! +------+---------------+--------------------+--------------------+
//! | 0x04 | request_id    | status             | agent info (wire)  |
//! | 1 B  | 4 B  (u32 BE) | 1 B (0 found,      | Var, only if found |
//! |      |               |      1 not found)  |                    |
//! +------+---------------+--------------------+--------------------+
//! ```
//!
//! The preflight frame's "need reply" bit is set when the sender has not
//! received the receiver's preflight yet. The receiver then sends its
//! own preflight again, even if it sent one before: the earlier one may
//! have been lost, or the sender may have restarted. A reply carries the
//! bit only if its sender still lacks the other side's preflight, so two
//! peers cannot keep replying to each other.
//!
//! Tag `0x00` was the preflight frame without the flags byte. It is
//! retired: [`decode_frame`] rejects it with an explicit error, and a
//! decoder that predates `0x05` rejects the new frame as an unknown tag.
//! Peers on the two framings cannot complete a preflight with each
//! other, and each side logs why.
//!
//! The preflight frame carries the sender's **main** identity address
//! hash (the one derived from their `PrivateIdentity`), the identity
//! behind the URL kitsune2's `AgentInfoSigned.url` advertises. The
//! claim is never trusted on its own: every link carries a peer
//! identity proven by the Reticulum stack (link proof outbound, RNS
//! identify packet inbound), the transport keys `PeerState` and
//! `link_registry` by that proof, and the data router rejects a
//! preflight whose claim differs from it.
//!
//! `TAG_CHUNKED` frames fragment one logical Data payload across
//! multiple Link packets when it exceeds the backend's plaintext MDU;
//! reassembly is owned by [`crate::chunking`]. A single-fragment
//! Data payload always uses `TAG_DATA` directly — `TAG_CHUNKED` with
//! `fragment_count = 1` is malformed and rejected on decode.
//!
//! `TAG_AGENT_INFO_REQUEST` asks the peer for the agent info of one of
//! its agents in the link's space; `TAG_AGENT_INFO_RESPONSE` answers
//! it. The agent info uses the full announce wire format
//! ([`crate::announce_wire`]). Both are transport frames, handled by
//! the data router and never passed to kitsune2.

use crate::types::AddressHash;
use bytes::Bytes;
use kitsune2_api::{K2Error, K2Result};

/// Tag byte of the retired preflight frame without a flags byte.
const TAG_PREFLIGHT_V1: u8 = 0x00;
/// Tag byte for preflight frames.
pub(crate) const TAG_PREFLIGHT: u8 = 0x05;
/// Preflight flags bit: the sender has not received the receiver's
/// preflight and asks for it.
const PREFLIGHT_FLAG_NEED_REPLY: u8 = 0x01;
/// Bytes before a preflight frame's payload: tag, flags, identity.
const PREFLIGHT_HEADER_SIZE: usize = 1 + 1 + 16;
/// Tag byte for data frames.
pub(crate) const TAG_DATA: u8 = 0x01;
/// Tag byte for one fragment of a chunked Data payload.
pub(crate) const TAG_CHUNKED: u8 = 0x02;

/// Tag byte for an agent info request.
pub(crate) const TAG_AGENT_INFO_REQUEST: u8 = 0x03;
/// Tag byte for an agent info response.
pub(crate) const TAG_AGENT_INFO_RESPONSE: u8 = 0x04;

/// Response status: the agent info follows.
const AGENT_INFO_FOUND: u8 = 0;
/// Response status: the peer has no agent info for that agent.
const AGENT_INFO_NOT_FOUND: u8 = 1;

/// Fixed header size of a `TAG_CHUNKED` frame: tag (1) + sequence_id
/// (4) + fragment_index (2) + fragment_count (2).
pub(crate) const CHUNKED_HEADER_SIZE: usize = 1 + 4 + 2 + 2;

/// A decoded Reticulum frame.
#[derive(Debug, PartialEq)]
pub(crate) enum ReticulumFrame {
    /// Preflight exchange payload (per-peer, carried on first link).
    /// Carries the sender's *main* identity address hash so the
    /// receiver can key `PeerState` by the same URL that shows up in
    /// the sender's `AgentInfoSigned.url`.
    Preflight {
        sender_main_identity: AddressHash,
        /// The sender has not received our preflight yet: send ours
        /// (again).
        need_reply: bool,
        payload: Bytes,
    },
    /// Application data, sent whole in one packet.
    Data(Bytes),
    /// One fragment of a chunked Data payload — reassembly lives in
    /// [`crate::chunking`]. All fragments of a single logical frame
    /// share the same `sequence_id` and `fragment_count`; individual
    /// fragments are identified by `fragment_index` in `[0, count)`.
    Chunked {
        sequence_id: u32,
        fragment_index: u16,
        fragment_count: u16,
        payload: Bytes,
    },
    /// Ask the peer for the agent info of `agent` in the link's space.
    AgentInfoRequest {
        /// Echoed in the response.
        request_id: u32,
        /// The agent whose info is wanted. Never empty.
        agent: Bytes,
    },
    /// Answer to an [`ReticulumFrame::AgentInfoRequest`].
    AgentInfoResponse {
        /// The request's id.
        request_id: u32,
        /// The agent info in the full announce wire format, or `None`
        /// when the peer has none for that agent.
        info: Option<Bytes>,
    },
}

/// Encode a frame for transmission over a Reticulum link.
pub(crate) fn encode_frame(
    frame: &ReticulumFrame,
    max_frame_bytes: usize,
) -> K2Result<Bytes> {
    match frame {
        ReticulumFrame::Preflight {
            sender_main_identity,
            need_reply,
            payload,
        } => {
            let total = PREFLIGHT_HEADER_SIZE + payload.len();
            if total > max_frame_bytes {
                return Err(K2Error::other(format!(
                    "Reticulum preflight frame too large: {total} > {max_frame_bytes}"
                )));
            }
            let mut buf = Vec::with_capacity(total);
            buf.push(TAG_PREFLIGHT);
            buf.push(if *need_reply {
                PREFLIGHT_FLAG_NEED_REPLY
            } else {
                0
            });
            buf.extend_from_slice(sender_main_identity.as_slice());
            buf.extend_from_slice(payload);
            Ok(Bytes::from(buf))
        }
        ReticulumFrame::Data(data) => {
            let total = 1 + data.len();
            if total > max_frame_bytes {
                return Err(K2Error::other(format!(
                    "Reticulum data frame too large: {total} > {max_frame_bytes}"
                )));
            }
            let mut buf = Vec::with_capacity(total);
            buf.push(TAG_DATA);
            buf.extend_from_slice(data);
            Ok(Bytes::from(buf))
        }
        ReticulumFrame::Chunked {
            sequence_id,
            fragment_index,
            fragment_count,
            payload,
        } => {
            let total = CHUNKED_HEADER_SIZE + payload.len();
            if total > max_frame_bytes {
                return Err(K2Error::other(format!(
                    "Reticulum chunked frame too large: {total} > {max_frame_bytes}"
                )));
            }
            Ok(encode_chunked_fragment(
                *sequence_id,
                *fragment_index,
                *fragment_count,
                payload,
            ))
        }
        ReticulumFrame::AgentInfoRequest { request_id, agent } => {
            if agent.is_empty() {
                return Err(K2Error::other(
                    "Reticulum agent info request with empty agent id",
                ));
            }
            let total = 1 + 4 + agent.len();
            if total > max_frame_bytes {
                return Err(K2Error::other(format!(
                    "Reticulum agent info request too large: {total} > {max_frame_bytes}"
                )));
            }
            let mut buf = Vec::with_capacity(total);
            buf.push(TAG_AGENT_INFO_REQUEST);
            buf.extend_from_slice(&request_id.to_be_bytes());
            buf.extend_from_slice(agent);
            Ok(Bytes::from(buf))
        }
        ReticulumFrame::AgentInfoResponse { request_id, info } => {
            let total = 1 + 4 + 1 + info.as_ref().map_or(0, |i| i.len());
            if total > max_frame_bytes {
                return Err(K2Error::other(format!(
                    "Reticulum agent info response too large: {total} > {max_frame_bytes}"
                )));
            }
            let mut buf = Vec::with_capacity(total);
            buf.push(TAG_AGENT_INFO_RESPONSE);
            buf.extend_from_slice(&request_id.to_be_bytes());
            match info {
                Some(info) => {
                    buf.push(AGENT_INFO_FOUND);
                    buf.extend_from_slice(info);
                }
                None => buf.push(AGENT_INFO_NOT_FOUND),
            }
            Ok(Bytes::from(buf))
        }
    }
}

/// Encode one `TAG_CHUNKED` fragment. Used by the chunking layer on
/// the send side; does **not** enforce `max_frame_bytes` because the
/// chunker's per-fragment payload cap is the plaintext MDU, not the
/// logical-frame limit.
pub(crate) fn encode_chunked_fragment(
    sequence_id: u32,
    fragment_index: u16,
    fragment_count: u16,
    payload: &[u8],
) -> Bytes {
    let mut buf = Vec::with_capacity(CHUNKED_HEADER_SIZE + payload.len());
    buf.push(TAG_CHUNKED);
    buf.extend_from_slice(&sequence_id.to_be_bytes());
    buf.extend_from_slice(&fragment_index.to_be_bytes());
    buf.extend_from_slice(&fragment_count.to_be_bytes());
    buf.extend_from_slice(payload);
    Bytes::from(buf)
}

/// Decode a frame received from a Reticulum link.
pub(crate) fn decode_frame(data: &[u8]) -> K2Result<ReticulumFrame> {
    if data.is_empty() {
        return Err(K2Error::other("Empty Reticulum frame"));
    }
    let tag = data[0];
    match tag {
        TAG_PREFLIGHT => {
            if data.len() < PREFLIGHT_HEADER_SIZE {
                return Err(K2Error::other(
                    "Reticulum preflight frame too short (missing identity)",
                ));
            }
            let mut id_bytes = [0u8; 16];
            id_bytes.copy_from_slice(&data[2..PREFLIGHT_HEADER_SIZE]);
            Ok(ReticulumFrame::Preflight {
                sender_main_identity: AddressHash::new(id_bytes),
                need_reply: data[1] & PREFLIGHT_FLAG_NEED_REPLY != 0,
                payload: Bytes::copy_from_slice(&data[PREFLIGHT_HEADER_SIZE..]),
            })
        }
        TAG_PREFLIGHT_V1 => Err(K2Error::other(
            "Retired Reticulum preflight frame (tag 0x00): the peer runs an \
             older version of this transport",
        )),
        TAG_DATA => {
            Ok(ReticulumFrame::Data(Bytes::copy_from_slice(&data[1..])))
        }
        TAG_CHUNKED => {
            if data.len() < CHUNKED_HEADER_SIZE {
                return Err(K2Error::other(
                    "Reticulum chunked frame too short (missing header)",
                ));
            }
            let sequence_id =
                u32::from_be_bytes(data[1..5].try_into().unwrap());
            let fragment_index =
                u16::from_be_bytes(data[5..7].try_into().unwrap());
            let fragment_count =
                u16::from_be_bytes(data[7..9].try_into().unwrap());
            if fragment_count < 2 {
                // `TAG_CHUNKED` with count 0 or 1 is malformed:
                // single-fragment payloads must go through `TAG_DATA`.
                return Err(K2Error::other(format!(
                    "Reticulum chunked frame with fragment_count={fragment_count} (must be >= 2)"
                )));
            }
            if fragment_index >= fragment_count {
                return Err(K2Error::other(format!(
                    "Reticulum chunked frame fragment_index {fragment_index} >= fragment_count {fragment_count}"
                )));
            }
            Ok(ReticulumFrame::Chunked {
                sequence_id,
                fragment_index,
                fragment_count,
                payload: Bytes::copy_from_slice(&data[CHUNKED_HEADER_SIZE..]),
            })
        }
        TAG_AGENT_INFO_REQUEST => {
            if data.len() < 1 + 4 + 1 {
                return Err(K2Error::other(
                    "Reticulum agent info request too short",
                ));
            }
            Ok(ReticulumFrame::AgentInfoRequest {
                request_id: u32::from_be_bytes(data[1..5].try_into().unwrap()),
                agent: Bytes::copy_from_slice(&data[5..]),
            })
        }
        TAG_AGENT_INFO_RESPONSE => {
            if data.len() < 1 + 4 + 1 {
                return Err(K2Error::other(
                    "Reticulum agent info response too short",
                ));
            }
            let request_id = u32::from_be_bytes(data[1..5].try_into().unwrap());
            let info = match data[5] {
                AGENT_INFO_FOUND if data.len() > 6 => {
                    Some(Bytes::copy_from_slice(&data[6..]))
                }
                AGENT_INFO_NOT_FOUND if data.len() == 6 => None,
                status => {
                    return Err(K2Error::other(format!(
                        "Reticulum agent info response with bad status {status} \
                         or length {}",
                        data.len()
                    )));
                }
            };
            Ok(ReticulumFrame::AgentInfoResponse { request_id, info })
        }
        _ => Err(K2Error::other(format!(
            "Unknown Reticulum frame tag: 0x{tag:02x}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(seed: u8) -> AddressHash {
        AddressHash::new([seed; 16])
    }

    #[test]
    fn round_trip_preflight() {
        for need_reply in [false, true] {
            let original = ReticulumFrame::Preflight {
                sender_main_identity: hash(0xAB),
                need_reply,
                payload: Bytes::from_static(b"hello preflight"),
            };
            let encoded = encode_frame(&original, 1024).unwrap();
            assert_eq!(encoded[0], TAG_PREFLIGHT);
            assert_eq!(encoded[1], u8::from(need_reply));
            let decoded = decode_frame(&encoded).unwrap();
            assert_eq!(original, decoded);
        }
    }

    #[test]
    fn preflight_reserved_flag_bits_are_ignored() {
        let mut encoded = encode_frame(
            &ReticulumFrame::Preflight {
                sender_main_identity: hash(0xAB),
                need_reply: false,
                payload: Bytes::from_static(b"p"),
            },
            1024,
        )
        .unwrap()
        .to_vec();
        encoded[1] = 0xfe;
        assert!(matches!(
            decode_frame(&encoded).unwrap(),
            ReticulumFrame::Preflight {
                need_reply: false,
                ..
            }
        ));
    }

    #[test]
    fn retired_preflight_tag_is_rejected() {
        // The old layout: tag 0x00, identity, payload.
        let mut old = vec![TAG_PREFLIGHT_V1];
        old.extend_from_slice(&[0xAB; 16]);
        old.extend_from_slice(b"payload");
        let err = decode_frame(&old).unwrap_err();
        assert!(err.to_string().contains("Retired"), "{err}");
    }

    #[test]
    fn round_trip_data() {
        let original = ReticulumFrame::Data(Bytes::from_static(b"some data"));
        let encoded = encode_frame(&original, 1024).unwrap();
        let decoded = decode_frame(&encoded).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn frame_too_large() {
        let big = ReticulumFrame::Data(Bytes::from(vec![0u8; 100]));
        assert!(encode_frame(&big, 50).is_err());
    }

    #[test]
    fn empty_frame() {
        assert!(decode_frame(&[]).is_err());
    }

    #[test]
    fn unknown_tag() {
        assert!(decode_frame(&[0xff, 0x01, 0x02]).is_err());
    }

    #[test]
    fn preflight_empty_payload() {
        let frame = ReticulumFrame::Preflight {
            sender_main_identity: hash(0xCD),
            need_reply: true,
            payload: Bytes::new(),
        };
        let encoded = encode_frame(&frame, 1024).unwrap();
        // tag (1) + flags (1) + identity (16) + empty payload.
        assert_eq!(encoded.len(), 18);
        let decoded = decode_frame(&encoded).unwrap();
        assert_eq!(frame, decoded);
    }

    #[test]
    fn preflight_short_frame_missing_identity() {
        // Tag and flags only — no room for the 16-byte identity.
        assert!(decode_frame(&[TAG_PREFLIGHT, 0x01]).is_err());
        let mut short = vec![TAG_PREFLIGHT, 0x00];
        short.extend_from_slice(&[0xAB; 15]);
        assert!(decode_frame(&short).is_err());
    }

    #[test]
    fn round_trip_chunked() {
        let payload = Bytes::from_static(b"fragment body");
        let encoded = encode_chunked_fragment(0x0102_0304, 3, 7, &payload);
        // Header layout: tag | seq (BE u32) | index (BE u16) | count (BE u16).
        assert_eq!(encoded[0], TAG_CHUNKED);
        assert_eq!(&encoded[1..5], &[0x01, 0x02, 0x03, 0x04]);
        assert_eq!(&encoded[5..7], &[0x00, 0x03]);
        assert_eq!(&encoded[7..9], &[0x00, 0x07]);
        let decoded = decode_frame(&encoded).unwrap();
        assert_eq!(
            decoded,
            ReticulumFrame::Chunked {
                sequence_id: 0x0102_0304,
                fragment_index: 3,
                fragment_count: 7,
                payload,
            }
        );
    }

    #[test]
    fn chunked_empty_payload_round_trips() {
        // A zero-byte fragment is structurally valid (the chunking
        // layer doesn't produce them in practice, but the decoder
        // should still round-trip it rather than returning a spurious
        // short-header error).
        let encoded = encode_chunked_fragment(42, 0, 2, &[]);
        assert_eq!(encoded.len(), CHUNKED_HEADER_SIZE);
        let decoded = decode_frame(&encoded).unwrap();
        match decoded {
            ReticulumFrame::Chunked {
                sequence_id,
                fragment_index,
                fragment_count,
                payload,
            } => {
                assert_eq!(sequence_id, 42);
                assert_eq!(fragment_index, 0);
                assert_eq!(fragment_count, 2);
                assert!(payload.is_empty());
            }
            _ => panic!("expected Chunked"),
        }
    }

    #[test]
    fn chunked_short_header_rejected() {
        // Tag byte + 7 bytes of header, needs 9.
        let mut buf = vec![TAG_CHUNKED];
        buf.extend_from_slice(&[0u8; 7]);
        assert!(decode_frame(&buf).is_err());
    }

    #[test]
    fn chunked_count_one_rejected() {
        let encoded = encode_chunked_fragment(1, 0, 1, b"x");
        assert!(decode_frame(&encoded).is_err());
    }

    #[test]
    fn chunked_count_zero_rejected() {
        let encoded = encode_chunked_fragment(1, 0, 0, b"x");
        assert!(decode_frame(&encoded).is_err());
    }

    #[test]
    fn chunked_index_out_of_range_rejected() {
        // index == count is invalid.
        let encoded = encode_chunked_fragment(1, 5, 5, b"x");
        assert!(decode_frame(&encoded).is_err());
        // index > count is also invalid.
        let encoded = encode_chunked_fragment(1, 9, 5, b"x");
        assert!(decode_frame(&encoded).is_err());
    }

    #[test]
    fn round_trip_agent_info_request() {
        let frame = ReticulumFrame::AgentInfoRequest {
            request_id: 0x0a0b_0c0d,
            agent: Bytes::from(vec![7u8; 32]),
        };
        let encoded = encode_frame(&frame, 1024).unwrap();
        assert_eq!(encoded[0], TAG_AGENT_INFO_REQUEST);
        assert_eq!(&encoded[1..5], &[0x0a, 0x0b, 0x0c, 0x0d]);
        assert_eq!(decode_frame(&encoded).unwrap(), frame);
    }

    #[test]
    fn agent_info_request_needs_an_agent() {
        let frame = ReticulumFrame::AgentInfoRequest {
            request_id: 1,
            agent: Bytes::new(),
        };
        assert!(encode_frame(&frame, 1024).is_err());
        assert!(decode_frame(&[TAG_AGENT_INFO_REQUEST, 0, 0, 0, 1]).is_err());
    }

    #[test]
    fn round_trip_agent_info_response() {
        for info in [None, Some(Bytes::from_static(b"wire bytes"))] {
            let frame = ReticulumFrame::AgentInfoResponse {
                request_id: 9,
                info,
            };
            let encoded = encode_frame(&frame, 1024).unwrap();
            assert_eq!(decode_frame(&encoded).unwrap(), frame);
        }
    }

    #[test]
    fn agent_info_response_rejects_bad_status_or_length() {
        let head = [TAG_AGENT_INFO_RESPONSE, 0, 0, 0, 9];
        // Found, but no info.
        assert!(
            decode_frame(&[&head[..], &[AGENT_INFO_FOUND]].concat()).is_err()
        );
        // Not found, with trailing bytes.
        assert!(
            decode_frame(&[&head[..], &[AGENT_INFO_NOT_FOUND, 1]].concat())
                .is_err()
        );
        // Unknown status.
        assert!(decode_frame(&[&head[..], &[7, 1]].concat()).is_err());
        // No status.
        assert!(decode_frame(&head).is_err());
    }

    #[test]
    fn chunked_frame_too_large_on_encode() {
        // `encode_frame` (through `ReticulumFrame::Chunked`) honours
        // `max_frame_bytes`; `encode_chunked_fragment` (used internally)
        // intentionally doesn't.
        let frame = ReticulumFrame::Chunked {
            sequence_id: 1,
            fragment_index: 0,
            fragment_count: 2,
            payload: Bytes::from(vec![0u8; 100]),
        };
        assert!(encode_frame(&frame, 50).is_err());
    }
}
