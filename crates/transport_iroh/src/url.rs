use iroh::{EndpointAddr, EndpointId, RelayUrl, TransportAddr};
use kitsune2_api::{K2Error, K2Result, Url};
use std::str::FromStr;

pub(super) fn get_url_with_first_relay(
    endpoint_addr: &EndpointAddr,
) -> Option<Url> {
    endpoint_addr.relay_urls().find_map(
        |relay_url| match canonicalize_relay_url(relay_url, endpoint_addr.id) {
            Ok(url) => Some(url),
            Err(err) => {
                tracing::error!(
                    ?relay_url,
                    ?err,
                    "could not canonicalize RelayUrl"
                );
                None
            }
        },
    )
}

/// Construct a kitsune2 peer URL from a relay URL and endpoint ID.
///
/// The relay path is preserved in the peer URL so that the full relay
/// URL can be reconstructed later without external lookup maps.
/// For example, relay `https://boot.example.com:443/relay/` with
/// endpoint ID `abc` produces `https://boot.example.com:443/relay/abc`.
pub(super) fn canonicalize_relay_url(
    relay_url: &RelayUrl,
    endpoint_id: EndpointId,
) -> K2Result<Url> {
    let relay_host = relay_url
        .host()
        .ok_or_else(|| K2Error::other("relay url must have host"))?;
    let relay_host = match relay_host {
        ::url::Host::Ipv6(addr) => format!("[{addr}]"),
        other => other.to_string(),
    };

    let relay_port = relay_url.port_or_known_default().ok_or_else(|| {
        K2Error::other("relay url must have known default port")
    })?;

    let relay_path = relay_url.path().trim_end_matches('/');

    let canonical_relay_url = format!(
        "{scheme}://{relay_host}:{relay_port}{relay_path}/{endpoint_id}",
        scheme = relay_url.scheme(),
    );

    Url::from_str(canonical_relay_url)
}

/// Whether two relay URLs name the same relay.
///
/// This is deliberately not `==`. The same relay reaches us written both ways
/// round: a fully qualified host name may carry the DNS root's trailing dot
/// (`relay.example.com.`) or not, depending on what resolved it and when, and
/// the two spellings have been seen alternating between sessions of the same
/// node. String equality would then decide that a peer sharing our relay is on
/// a foreign one, so the comparison normalizes the host before making that
/// call. Host comparison is also case insensitive, which URL parsing already
/// guarantees for these schemes but which costs nothing to state.
///
/// Everything else — scheme, port and path — must match exactly, since those
/// really do select different relays.
pub(super) fn relays_match(a: &RelayUrl, b: &RelayUrl) -> bool {
    fn normalized_host(url: &RelayUrl) -> Option<&str> {
        url.host_str()
            .map(|host| host.strip_suffix('.').unwrap_or(host))
    }

    if a.scheme() != b.scheme()
        || a.port_or_known_default() != b.port_or_known_default()
        || a.path() != b.path()
    {
        return false;
    }

    match (normalized_host(a), normalized_host(b)) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        // Neither has a host to normalize, so there is nothing left that could
        // differ beyond what was compared above.
        (None, None) => true,
        _ => false,
    }
}

/// Parse a relay URL into the form iroh dials.
///
/// iroh treats a relay URL as the relay's root (or a path prefix) and joins
/// `relay` onto it to reach the relay endpoint. Configurations and peer URLs
/// can also name the endpoint itself (`https://host/relay`), so a final
/// `relay` path segment is dropped and both forms reach the same endpoint.
/// Repeated trailing slashes are collapsed to one.
pub(super) fn parse_relay_url(s: &str) -> K2Result<RelayUrl> {
    let mut url = ::url::Url::parse(s)
        .map_err(|err| K2Error::other_src("Invalid relay URL", err))?;
    if !url.cannot_be_a_base() {
        let path = url.path().trim_end_matches('/');
        let prefix = path.strip_suffix("/relay").unwrap_or(path);
        let prefix = format!("{prefix}/");
        url.set_path(&prefix);
    }
    Ok(RelayUrl::from(url))
}

/// Extract the relay URL from a kitsune2 peer URL.
///
/// Everything before the last path segment is the relay URL.
pub(super) fn relay_url_from_peer_url(url: &Url) -> K2Result<RelayUrl> {
    let s = url.as_str();
    let last_slash = s
        .rfind('/')
        .ok_or_else(|| K2Error::other("url has no path"))?;
    parse_relay_url(&format!("{}/", &s[..last_slash]))
}

/// Reconstruct an iroh EndpointAddr from a kitsune2 peer URL.
///
/// The peer URL encodes the full relay path, so the relay URL can be
/// extracted directly: everything before the last path segment is the
/// relay URL, and the last segment is the endpoint ID.
pub(super) fn endpoint_from_url(url: &Url) -> K2Result<EndpointAddr> {
    let peer_id = url
        .peer_id()
        .ok_or_else(|| K2Error::other("url must have peer id"))?;
    let endpoint_id = EndpointId::from_str(peer_id).map_err(|err| {
        K2Error::other_src("failed to convert peer id to endpoint id", err)
    })?;

    let relay_url = relay_url_from_peer_url(url)?;

    tracing::trace!(
        peer_url = %url,
        resolved_relay_url = %relay_url,
        %endpoint_id,
        "endpoint_from_url: resolved peer -> relay"
    );

    Ok(EndpointAddr::from_parts(
        endpoint_id,
        [TransportAddr::Relay(relay_url)],
    ))
}

/// What a space's config asks the transport to do about its relay.
#[derive(Debug, PartialEq)]
pub(super) struct SpaceRelay {
    /// The relay to insert for this space.
    pub url: String,
    /// The auth material to present to it, if the space brought its own.
    pub auth_material_base64: Option<String>,
}

/// What to configure for a space, or `None` to leave the transport's relay
/// alone.
///
/// A relay is the space's own when it differs from the transport's - trailing
/// slashes are not a difference - or when the space brought auth material of its
/// own.
///
/// Auth material only authenticates the relay it was issued for, and a config
/// merge hands a space every field its override did not set. Material equal to
/// the transport's was therefore inherited rather than chosen, and is never
/// carried to a relay the space named itself.
pub(super) fn per_space_relay(
    space_relay_url: Option<&str>,
    space_auth_material: Option<&str>,
    transport_relay_url: Option<&str>,
    transport_auth_material: Option<&str>,
) -> Option<SpaceRelay> {
    let url = space_relay_url?;

    let own_auth_material =
        space_auth_material.filter(|m| Some(*m) != transport_auth_material);

    let ours = is_transport_own_relay(url, transport_relay_url);

    if ours && own_auth_material.is_none() {
        return None;
    }

    Some(SpaceRelay {
        url: url.to_string(),
        auth_material_base64: own_auth_material.map(str::to_string),
    })
}

/// Whether this relay is the one the transport connected to itself.
///
/// A trailing slash is not a difference, and neither is naming the relay
/// endpoint (`.../relay`) instead of the relay root. With no relay of our own,
/// nothing is ours, so anything a space names is its own.
pub(super) fn is_transport_own_relay(
    relay_url: &str,
    transport_relay_url: Option<&str>,
) -> bool {
    transport_relay_url.is_some_and(|transport_relay_url| {
        match (
            parse_relay_url(relay_url),
            parse_relay_url(transport_relay_url),
        ) {
            (Ok(a), Ok(b)) => a == b,
            _ => {
                relay_url.trim_end_matches('/')
                    == transport_relay_url.trim_end_matches('/')
            }
        }
    })
}
