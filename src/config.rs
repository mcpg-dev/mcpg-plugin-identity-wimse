//! Operator configuration for `dev.mcpg.identity.wimse`.
//!
//! Trust anchors are configured per trust domain and never taken from a
//! credential (draft-ietf-wimse-workload-creds §5.1.3). The proof audience
//! comes from configuration, never from `Host` (draft-ietf-wimse-wpt §2).
//! All structs reject unknown fields.

use anyhow::{Context, Result, anyhow};
use jsonwebtoken::Algorithm;
use jsonwebtoken::jwk::JwkSet;
use serde::Deserialize;

/// Upper bound on `clock_skew_secs`; past a few minutes the leeway is a replay window.
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;
/// Upper bound on `max_proof_lifetime_secs`; a WPT lives "minutes or seconds".
pub const MAX_PROOF_LIFETIME_SECS: u64 = 3600;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WimseConfig {
    pub trust_domains: Vec<TrustDomainConfig>,
    pub audience: AudienceConfig,
    #[serde(default = "default_identifier_schemes")]
    pub identifier_schemes: Vec<String>,
    #[serde(default = "default_proof_algorithms")]
    pub proof_algorithms: Vec<String>,
    #[serde(default = "default_clock_skew_secs")]
    pub clock_skew_secs: u64,
    #[serde(default = "default_max_proof_lifetime_secs")]
    pub max_proof_lifetime_secs: u64,
    /// Headers that carry end-user tokens: a request that sends one must
    /// cover it in the proof's `oth` claim.
    #[serde(default)]
    pub bound_headers: Vec<String>,
    #[serde(default)]
    pub replay: ReplayConfig,
    #[serde(default)]
    pub resolution: ResolutionConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustDomainConfig {
    /// The authority of the Workload Identifiers this domain issues, e.g. `example.com`.
    pub name: String,
    /// The public keys that sign this domain's Workload Identity Tokens.
    pub jwks: JwkSet,
    #[serde(default = "default_wit_algorithms")]
    pub algorithms: Vec<String>,
    /// When set, a WIT must carry exactly this `iss`.
    #[serde(default)]
    pub issuer: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AudienceConfig {
    /// Public origins of this gateway: the expected `aud` is the origin plus
    /// the request path, without query or fragment.
    #[serde(default)]
    pub base_urls: Vec<String>,
    /// `aud` values accepted on any path.
    #[serde(default)]
    pub values: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayConfig {
    /// Most proof ids remembered at once. When the cache is full of live
    /// entries, new proofs are refused.
    #[serde(default = "default_replay_max_entries")]
    pub max_entries: usize,
}

impl Default for ReplayConfig {
    fn default() -> Self {
        Self {
            max_entries: default_replay_max_entries(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolutionConfig {
    #[serde(default = "default_trust_level")]
    pub trust_level: String,
    #[serde(default = "default_auth_provider_label")]
    pub auth_provider_label: String,
}

impl Default for ResolutionConfig {
    fn default() -> Self {
        Self {
            trust_level: default_trust_level(),
            auth_provider_label: default_auth_provider_label(),
        }
    }
}

impl WimseConfig {
    pub fn parse(s: &str) -> Result<Self> {
        let cfg: Self = serde_json::from_str(s).context("invalid identity.wimse config JSON")?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if self.trust_domains.is_empty() {
            return Err(anyhow!("identity.wimse: `trust_domains` must be non-empty"));
        }
        let mut seen = std::collections::HashSet::new();
        for (i, td) in self.trust_domains.iter().enumerate() {
            td.validate()
                .with_context(|| format!("identity.wimse: trust_domains[{i}]"))?;
            if !seen.insert(td.name.to_ascii_lowercase()) {
                return Err(anyhow!(
                    "identity.wimse: duplicate trust domain '{}'",
                    td.name
                ));
            }
        }
        self.audience.validate()?;
        if self.identifier_schemes.is_empty() {
            return Err(anyhow!(
                "identity.wimse: `identifier_schemes` must be non-empty"
            ));
        }
        for scheme in &self.identifier_schemes {
            if !is_uri_scheme(scheme) {
                return Err(anyhow!(
                    "identity.wimse: '{scheme}' in `identifier_schemes` is not a URI scheme"
                ));
            }
        }
        parse_asymmetric_algorithms(&self.proof_algorithms)
            .context("identity.wimse: `proof_algorithms`")?;
        if self.clock_skew_secs > MAX_CLOCK_SKEW_SECS {
            return Err(anyhow!(
                "identity.wimse: `clock_skew_secs` must be at most {MAX_CLOCK_SKEW_SECS}"
            ));
        }
        if self.max_proof_lifetime_secs == 0
            || self.max_proof_lifetime_secs > MAX_PROOF_LIFETIME_SECS
        {
            return Err(anyhow!(
                "identity.wimse: `max_proof_lifetime_secs` must be 1..={MAX_PROOF_LIFETIME_SECS}"
            ));
        }
        for name in &self.bound_headers {
            if name.is_empty() || !name.bytes().all(is_token_char) {
                return Err(anyhow!(
                    "identity.wimse: '{name}' in `bound_headers` is not a header name"
                ));
            }
        }
        if self.replay.max_entries == 0 {
            return Err(anyhow!(
                "identity.wimse: `replay.max_entries` must be positive"
            ));
        }
        if !matches!(
            self.resolution.trust_level.as_str(),
            "verified" | "header_asserted"
        ) {
            return Err(anyhow!(
                "identity.wimse: resolution.trust_level must be `verified` or `header_asserted`, got '{}'",
                self.resolution.trust_level
            ));
        }
        Ok(())
    }
}

impl TrustDomainConfig {
    fn validate(&self) -> Result<()> {
        if !is_trust_domain(&self.name) {
            return Err(anyhow!(
                "'{}' is not a trust domain: use a host name without scheme, port or path",
                self.name
            ));
        }
        if self.jwks.keys.is_empty() {
            return Err(anyhow!("`jwks.keys` must be non-empty"));
        }
        parse_asymmetric_algorithms(&self.algorithms).context("`algorithms`")?;
        Ok(())
    }
}

impl AudienceConfig {
    fn validate(&self) -> Result<()> {
        if self.base_urls.is_empty() && self.values.is_empty() {
            return Err(anyhow!(
                "identity.wimse: `audience` needs `base_urls` or `values`; the proof audience is never taken from the request"
            ));
        }
        for base in &self.base_urls {
            let rest = base
                .strip_prefix("https://")
                .or_else(|| base.strip_prefix("http://"))
                .ok_or_else(|| {
                    anyhow!("identity.wimse: audience base URL '{base}' must start with https:// or http://")
                })?;
            let authority = rest.trim_end_matches('/');
            if authority.is_empty() || authority.contains(['/', '?', '#', '@']) {
                return Err(anyhow!(
                    "identity.wimse: audience base URL '{base}' must be an origin with no path, query or user info"
                ));
            }
        }
        if self.values.iter().any(String::is_empty) {
            return Err(anyhow!("identity.wimse: an audience value is empty"));
        }
        Ok(())
    }
}

/// Parse algorithm names, refusing `none` and every symmetric algorithm.
pub fn parse_asymmetric_algorithms(names: &[String]) -> Result<Vec<Algorithm>> {
    if names.is_empty() {
        return Err(anyhow!("must be non-empty"));
    }
    names
        .iter()
        .map(|n| parse_asymmetric_algorithm(n))
        .collect()
}

pub fn parse_asymmetric_algorithm(name: &str) -> Result<Algorithm> {
    Ok(match name {
        "RS256" => Algorithm::RS256,
        "RS384" => Algorithm::RS384,
        "RS512" => Algorithm::RS512,
        "PS256" => Algorithm::PS256,
        "PS384" => Algorithm::PS384,
        "PS512" => Algorithm::PS512,
        "ES256" => Algorithm::ES256,
        "ES384" => Algorithm::ES384,
        "EdDSA" => Algorithm::EdDSA,
        other => {
            return Err(anyhow!(
                "'{other}' is not an accepted asymmetric JWS algorithm"
            ));
        }
    })
}

fn is_uri_scheme(s: &str) -> bool {
    let mut bytes = s.bytes();
    matches!(bytes.next(), Some(b) if b.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+-.".contains(&b))
}

pub(crate) fn is_trust_domain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        && !s.starts_with('.')
        && !s.ends_with('.')
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn default_identifier_schemes() -> Vec<String> {
    vec!["wimse".to_owned(), "spiffe".to_owned()]
}
fn default_wit_algorithms() -> Vec<String> {
    vec!["ES256".to_owned(), "ES384".to_owned(), "EdDSA".to_owned()]
}
fn default_proof_algorithms() -> Vec<String> {
    default_wit_algorithms()
}
fn default_clock_skew_secs() -> u64 {
    30
}
fn default_max_proof_lifetime_secs() -> u64 {
    300
}
fn default_replay_max_entries() -> usize {
    100_000
}
fn default_trust_level() -> String {
    "verified".to_owned()
}
fn default_auth_provider_label() -> String {
    "wimse".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn domain() -> serde_json::Value {
        json!({
            "name": "example.com",
            "jwks": { "keys": [{
                "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA",
                "x": "wc1wsSkDFp7IigfObR4ow6b7krN5iM3ApwBql3o5_Ms"
            }]}
        })
    }

    fn parse(v: serde_json::Value) -> Result<WimseConfig> {
        WimseConfig::parse(&v.to_string())
    }

    #[test]
    fn minimal_config_takes_the_defaults() {
        let cfg = parse(json!({
            "trust_domains": [domain()],
            "audience": { "base_urls": ["https://gw.example.com"] }
        }))
        .unwrap();
        assert_eq!(cfg.identifier_schemes, ["wimse", "spiffe"]);
        assert_eq!(cfg.max_proof_lifetime_secs, 300);
        assert_eq!(cfg.resolution.auth_provider_label, "wimse");
        assert_eq!(cfg.resolution.trust_level, "verified");
    }

    #[test]
    fn an_audience_is_required() {
        let err = parse(json!({ "trust_domains": [domain()], "audience": {} })).unwrap_err();
        assert!(format!("{err:#}").contains("base_urls"), "{err:#}");
    }

    #[test]
    fn an_audience_base_url_is_an_origin() {
        for bad in [
            "gw.example.com",
            "https://gw.example.com/mcp",
            "https://u@gw",
        ] {
            let err = parse(json!({
                "trust_domains": [domain()],
                "audience": { "base_urls": [bad] }
            }))
            .unwrap_err();
            assert!(
                format!("{err:#}").contains("audience base URL"),
                "{bad}: {err:#}"
            );
        }
    }

    #[test]
    fn symmetric_and_none_algorithms_are_refused() {
        for alg in ["HS256", "none"] {
            let mut td = domain();
            td["algorithms"] = json!([alg]);
            let err = parse(json!({
                "trust_domains": [td],
                "audience": { "values": ["x"] }
            }))
            .unwrap_err();
            assert!(format!("{err:#}").contains(alg), "{err:#}");
        }
    }

    #[test]
    fn a_trust_domain_is_a_bare_host_name() {
        for bad in [
            "wimse://example.com",
            "example.com:443",
            "example.com/x",
            "",
        ] {
            let mut td = domain();
            td["name"] = json!(bad);
            assert!(
                parse(json!({ "trust_domains": [td], "audience": { "values": ["x"] } })).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn duplicate_trust_domains_and_unknown_fields_are_refused() {
        assert!(
            parse(
                json!({ "trust_domains": [domain(), domain()], "audience": { "values": ["x"] } })
            )
            .is_err()
        );
        assert!(
            parse(json!({ "trust_domains": [domain()], "audience": { "values": ["x"] }, "audiences": [] }))
                .is_err()
        );
    }
}
