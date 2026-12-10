//! Workload Identifier syntax (draft-ietf-wimse-identifier §3).
//!
//! An identifier is an absolute URI with a trust-domain authority and a
//! non-empty path, and no user info, port, query or fragment. A `.` or `..`
//! path segment is refused, also when it is spelled with percent-encoded
//! unreserved characters.

/// Identifiers longer than this are refused.
pub const MAX_IDENTIFIER_BYTES: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadIdentifier {
    pub scheme: String,
    pub trust_domain: String,
}

pub fn parse(id: &str, schemes: &[String]) -> Result<WorkloadIdentifier, String> {
    if id.len() > MAX_IDENTIFIER_BYTES {
        return Err(format!(
            "workload identifier is longer than {MAX_IDENTIFIER_BYTES} bytes"
        ));
    }
    if !id.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("workload identifier has a character outside printable ASCII".to_owned());
    }
    if id.contains(['?', '#']) {
        return Err("workload identifier has a query or fragment".to_owned());
    }
    let (scheme, rest) = id
        .split_once("://")
        .ok_or_else(|| "workload identifier is not an absolute URI with an authority".to_owned())?;
    let scheme = scheme.to_ascii_lowercase();
    if !schemes.contains(&scheme) {
        return Err(format!(
            "workload identifier scheme '{scheme}' is not accepted"
        ));
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    if authority.contains('@') {
        return Err("workload identifier has user info".to_owned());
    }
    if authority.contains(':') {
        return Err("workload identifier has a port".to_owned());
    }
    let trust_domain = authority.to_ascii_lowercase();
    if !crate::config::is_trust_domain(&trust_domain) {
        return Err("workload identifier has no valid trust domain".to_owned());
    }
    if path.len() <= 1 {
        return Err("workload identifier has an empty path".to_owned());
    }
    for segment in path[1..].split('/') {
        let decoded = decode_unreserved(segment);
        if decoded == "." || decoded == ".." {
            return Err("workload identifier has a dot path segment".to_owned());
        }
    }
    Ok(WorkloadIdentifier {
        scheme,
        trust_domain,
    })
}

/// Decode only the percent-encoded unreserved characters (RFC 3986 §2.3), once.
fn decode_unreserved(segment: &str) -> String {
    let bytes = segment.as_bytes();
    let mut out = String::with_capacity(segment.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Some(b) = hex_pair(bytes[i + 1], bytes[i + 2])
            && (b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        {
            out.push(b as char);
            i += 3;
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn hex_pair(hi: u8, lo: u8) -> Option<u8> {
    let h = (hi as char).to_digit(16)?;
    let l = (lo as char).to_digit(16)?;
    Some((h * 16 + l) as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schemes() -> Vec<String> {
        vec!["wimse".to_owned(), "spiffe".to_owned()]
    }

    #[test]
    fn wimse_and_spiffe_identifiers_parse() {
        let id = parse(
            "wimse://Trust.Corp.Example.com/workload/billing",
            &schemes(),
        )
        .unwrap();
        assert_eq!(id.scheme, "wimse");
        assert_eq!(id.trust_domain, "trust.corp.example.com");
        let id = parse(
            "spiffe://incubation.example.org/ns/experimental/analytics/ingest",
            &schemes(),
        )
        .unwrap();
        assert_eq!(id.trust_domain, "incubation.example.org");
    }

    #[test]
    fn malformed_identifiers_are_refused() {
        for bad in [
            "https://example.com/a",
            "wimse://example.com",
            "wimse://example.com/",
            "wimse://user@example.com/a",
            "wimse://example.com:8443/a",
            "wimse://example.com/a?x=1",
            "wimse://example.com/a#f",
            "wimse://example.com/a/../b",
            "wimse://example.com/a/%2E%2e/b",
            "wimse://example.com/./a",
            "wimse:///a",
            "wimse://exa mple.com/a",
            "example.com/a",
        ] {
            assert!(parse(bad, &schemes()).is_err(), "{bad} must be refused");
        }
    }

    #[test]
    fn an_encoded_slash_is_not_a_dot_segment() {
        assert!(parse("wimse://example.com/a%2F..", &schemes()).is_ok());
    }

    #[test]
    fn a_long_identifier_is_refused() {
        let id = format!("wimse://example.com/{}", "a".repeat(MAX_IDENTIFIER_BYTES));
        assert!(parse(&id, &schemes()).is_err());
    }
}
