//! `dev.mcpg.identity.wimse` — IETF WIMSE workload identity.
//!
//! Resolves the caller from a Workload Identity Token (WIT) in the
//! `Workload-Identity-Token` header (draft-ietf-wimse-workload-creds) and a
//! Workload Proof Token (WPT) in `Authorization: WPT …`
//! (draft-ietf-wimse-wpt). The WIT is signed by a configured trust domain and
//! binds a public key in `cnf.jwk`; the WPT, signed by that key, binds the WIT
//! (`wth`), the audience, a short expiry and a one-time `jti`.
//!
//! Every path is synchronous compute with no network. A request without a WIT
//! passes to the next resolver; a request with one either resolves or is
//! refused.

pub mod config;
pub mod identifier;
mod replay;

use std::collections::BTreeMap;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, KeyAlgorithm};
use jsonwebtoken::{Algorithm, DecodingKey, Header, Validation, decode, decode_header};
use mcpg_plugin_protocol::types::RequestMetadata;
use mcpg_plugin_protocol::{
    IdentityResolution, PluginIdentity, PluginManifest, firstparty_manifest,
};
use mcpg_plugin_sdk::ffi::SyncIdentityResolver;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tracing::{info_span, warn};

pub use config::{AudienceConfig, ResolutionConfig, TrustDomainConfig, WimseConfig};

const PLUGIN_ID: &str = "dev.mcpg.identity.wimse";

pub const WIT_HEADER: &str = "Workload-Identity-Token";
pub const TXN_TOKEN_HEADER: &str = "Txn-Token";
pub const WPT_SCHEME: &str = "WPT";
const WIT_TYP: &str = "wit+jwt";
const WPT_TYP: &str = "wpt+jwt";

struct KeyEntry {
    kid: Option<String>,
    key: DecodingKey,
    algorithm: Option<Algorithm>,
}

struct CompiledTrustDomain {
    name: String,
    keys: Vec<KeyEntry>,
    algorithms: Vec<Algorithm>,
    issuer: Option<String>,
}

pub struct WimseIdentityPlugin {
    inner: Arc<Inner>,
}

struct Inner {
    manifest: PluginManifest,
    trust_domains: Vec<CompiledTrustDomain>,
    audience: AudienceConfig,
    identifier_schemes: Vec<String>,
    proof_algorithms: Vec<Algorithm>,
    clock_skew_secs: u64,
    max_proof_lifetime_secs: u64,
    bound_headers: Vec<String>,
    replay: replay::ReplayCache,
    resolution: ResolutionConfig,
}

impl WimseIdentityPlugin {
    pub fn from_config_json(config_json: &str) -> Self {
        Self::try_from_config_json(config_json).unwrap_or_else(|err| {
            tracing::error!(
                plugin_id = PLUGIN_ID,
                error = %err,
                "identity.wimse: config refused; refusing to register"
            );
            panic!(
                "identity.wimse config refused: {err:#}. A misconfigured identity \
                 resolver is a security hole; refusing to load. Fix operator config and retry."
            )
        })
    }

    pub fn try_from_config_json(config_json: &str) -> anyhow::Result<Self> {
        let cfg = WimseConfig::parse(config_json)?;
        let trust_domains = cfg
            .trust_domains
            .iter()
            .map(compile_trust_domain)
            .collect::<anyhow::Result<Vec<_>>>()?;
        let proof_algorithms = config::parse_asymmetric_algorithms(&cfg.proof_algorithms)?;
        Ok(Self {
            inner: Arc::new(Inner {
                manifest: firstparty_manifest! {
                    id: PLUGIN_ID,
                    name: "WIMSE Workload Identity Resolver",
                    class: IdentityProvider,
                },
                trust_domains,
                audience: cfg.audience,
                identifier_schemes: cfg.identifier_schemes,
                proof_algorithms,
                clock_skew_secs: cfg.clock_skew_secs,
                max_proof_lifetime_secs: cfg.max_proof_lifetime_secs,
                bound_headers: cfg
                    .bound_headers
                    .iter()
                    .map(|h| h.to_ascii_lowercase())
                    .collect(),
                replay: replay::ReplayCache::new(cfg.replay.max_entries),
                resolution: cfg.resolution,
            }),
        })
    }
}

fn compile_trust_domain(td: &TrustDomainConfig) -> anyhow::Result<CompiledTrustDomain> {
    let mut keys = Vec::new();
    for jwk in &td.jwks.keys {
        if matches!(jwk.algorithm, AlgorithmParameters::OctetKey(_)) {
            anyhow::bail!(
                "trust domain '{}': a symmetric key cannot sign workload identity tokens",
                td.name
            );
        }
        let key = DecodingKey::from_jwk(jwk)
            .map_err(|e| anyhow::anyhow!("trust domain '{}': unusable JWKS key: {e}", td.name))?;
        keys.push(KeyEntry {
            kid: jwk.common.key_id.clone(),
            key,
            algorithm: jwk.common.key_algorithm.and_then(map_key_algorithm),
        });
    }
    Ok(CompiledTrustDomain {
        name: td.name.to_ascii_lowercase(),
        keys,
        algorithms: config::parse_asymmetric_algorithms(&td.algorithms)?,
        issuer: td.issuer.clone(),
    })
}

fn map_key_algorithm(ka: KeyAlgorithm) -> Option<Algorithm> {
    Some(match ka {
        KeyAlgorithm::RS256 => Algorithm::RS256,
        KeyAlgorithm::RS384 => Algorithm::RS384,
        KeyAlgorithm::RS512 => Algorithm::RS512,
        KeyAlgorithm::PS256 => Algorithm::PS256,
        KeyAlgorithm::PS384 => Algorithm::PS384,
        KeyAlgorithm::PS512 => Algorithm::PS512,
        KeyAlgorithm::ES256 => Algorithm::ES256,
        KeyAlgorithm::ES384 => Algorithm::ES384,
        KeyAlgorithm::EdDSA => Algorithm::EdDSA,
        _ => return None,
    })
}

/// A refusal; the reason goes to the audit record, never to the caller.
fn refuse(reason: impl Into<String>) -> IdentityResolution {
    IdentityResolution::Invalid {
        reason: reason.into(),
        response_headers: vec![("WWW-Authenticate".to_owned(), WPT_SCHEME.to_owned())],
    }
}

fn header_values<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
        .collect()
}

/// base64url (no padding) of the SHA-256 of `value`.
fn token_hash(value: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(value.as_bytes()))
}

fn has_typ(header: &Header, typ: &str) -> bool {
    header.typ.as_deref().is_some_and(|t| {
        t.eq_ignore_ascii_case(typ)
            || t.get(..12)
                .is_some_and(|p| p.eq_ignore_ascii_case("application/"))
                && t[12..].eq_ignore_ascii_case(typ)
    })
}

/// Read one claim of a JWT before its signature is checked; used only to
/// pick the trust domain whose keys then verify it.
fn unverified_claim(token: &str, claim: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
    claims.get(claim)?.as_str().map(str::to_owned)
}

struct VerifiedWit {
    subject: String,
    trust_domain: String,
    claims: Value,
    proof_key: DecodingKey,
    proof_alg: Algorithm,
    thumbprint: String,
}

fn resolve(
    inner: &Inner,
    headers: &[(String, String)],
    metadata: &RequestMetadata,
    now: u64,
) -> IdentityResolution {
    let wits = header_values(headers, WIT_HEADER);
    let wit = match wits.as_slice() {
        [] => return IdentityResolution::None,
        [one] => one.trim(),
        _ => return refuse("more than one Workload-Identity-Token header"),
    };
    let wit = match verify_wit(inner, wit, now) {
        Ok(v) => v,
        Err(reason) => return refuse(reason),
    };
    let proof = match extract_proof(headers) {
        Ok(p) => p,
        Err(reason) => return refuse(reason),
    };
    if let Err(reason) = verify_proof(inner, &wit, wits[0].trim(), proof, headers, metadata, now) {
        return refuse(reason);
    }
    IdentityResolution::Resolved {
        identity: build_identity(inner, wit),
    }
}

/// draft-ietf-wimse-workload-creds §5.1.3.
fn verify_wit(inner: &Inner, wit: &str, now: u64) -> Result<VerifiedWit, String> {
    if wit.split('.').count() != 3 {
        return Err("the WIT is not a compact JWS".to_owned());
    }
    let header = decode_header(wit).map_err(|e| format!("invalid WIT header: {e}"))?;
    if !has_typ(&header, WIT_TYP) {
        return Err("the WIT `typ` is not wit+jwt".to_owned());
    }
    let subject =
        unverified_claim(wit, "sub").ok_or_else(|| "the WIT has no `sub` claim".to_owned())?;
    let id = identifier::parse(&subject, &inner.identifier_schemes)?;
    let td = inner
        .trust_domains
        .iter()
        .find(|td| td.name == id.trust_domain)
        .ok_or_else(|| format!("trust domain '{}' is not configured", id.trust_domain))?;
    if !td.algorithms.contains(&header.alg) {
        return Err(format!(
            "WIT algorithm {:?} is not accepted for trust domain '{}'",
            header.alg, td.name
        ));
    }
    let candidates: Vec<&KeyEntry> = match &header.kid {
        Some(kid) => td
            .keys
            .iter()
            .filter(|k| k.kid.as_deref() == Some(kid.as_str()))
            .collect(),
        None => td.keys.iter().collect(),
    };
    let mut claims = None;
    for key in candidates {
        if key.algorithm.is_some_and(|alg| alg != header.alg) {
            continue;
        }
        let mut validation = Validation::new(header.alg);
        validation.leeway = inner.clock_skew_secs;
        validation.validate_aud = false;
        let mut required = vec!["exp", "sub"];
        if let Some(iss) = &td.issuer {
            validation.set_issuer(&[iss.as_str()]);
            required.push("iss");
        }
        validation.set_required_spec_claims(&required);
        if let Ok(data) = decode::<Value>(wit, &key.key, &validation) {
            claims = Some(data.claims);
            break;
        }
    }
    let claims = claims.ok_or_else(|| {
        format!(
            "the WIT does not verify under the keys of trust domain '{}'",
            td.name
        )
    })?;
    if claims.get("sub").and_then(Value::as_str) != Some(subject.as_str()) {
        return Err("the WIT `sub` is not a single string".to_owned());
    }
    // `Validation` applies the leeway to `exp`; this check reads the bare claim.
    let exp = claims.get("exp").and_then(Value::as_u64).unwrap_or(0);
    if exp + inner.clock_skew_secs <= now {
        return Err("the WIT has expired".to_owned());
    }
    let jwk_value = claims
        .get("cnf")
        .and_then(|c| c.get("jwk"))
        .ok_or_else(|| "the WIT has no `cnf.jwk`".to_owned())?;
    let jwk: Jwk = serde_json::from_value(jwk_value.clone())
        .map_err(|e| format!("the WIT `cnf.jwk` is not a usable JWK: {e}"))?;
    if matches!(jwk.algorithm, AlgorithmParameters::OctetKey(_)) {
        return Err("the WIT `cnf.jwk` is a symmetric key".to_owned());
    }
    let proof_alg = jwk
        .common
        .key_algorithm
        .and_then(map_key_algorithm)
        .ok_or_else(|| "the WIT `cnf.jwk` has no accepted `alg`".to_owned())?;
    if !inner.proof_algorithms.contains(&proof_alg) {
        return Err(format!("proof algorithm {proof_alg:?} is not accepted"));
    }
    let proof_key = DecodingKey::from_jwk(&jwk)
        .map_err(|e| format!("the WIT `cnf.jwk` is not a usable key: {e}"))?;
    let thumbprint =
        jwk_thumbprint(&jwk).ok_or_else(|| "the WIT `cnf.jwk` has no thumbprint".to_owned())?;
    Ok(VerifiedWit {
        subject,
        trust_domain: td.name.clone(),
        claims,
        proof_key,
        proof_alg,
        thumbprint,
    })
}

/// RFC 7638 thumbprint, SHA-256, base64url.
fn jwk_thumbprint(jwk: &Jwk) -> Option<String> {
    let canonical = match &jwk.algorithm {
        AlgorithmParameters::EllipticCurve(p) => format!(
            r#"{{"crv":{},"kty":"EC","x":"{}","y":"{}"}}"#,
            serde_json::to_string(&p.curve).ok()?,
            p.x,
            p.y
        ),
        AlgorithmParameters::RSA(p) => format!(r#"{{"e":"{}","kty":"RSA","n":"{}"}}"#, p.e, p.n),
        AlgorithmParameters::OctetKeyPair(p) => format!(
            r#"{{"crv":{},"kty":"OKP","x":"{}"}}"#,
            serde_json::to_string(&p.curve).ok()?,
            p.x
        ),
        _ => return None,
    };
    Some(token_hash(&canonical))
}

/// The one `Authorization: WPT <token68>` credential (draft-ietf-wimse-wpt §2).
fn extract_proof(headers: &[(String, String)]) -> Result<&str, String> {
    let values = header_values(headers, "authorization");
    let value = match values.as_slice() {
        [] => return Err("a WIT was presented without a WPT".to_owned()),
        [one] => one.trim(),
        _ => return Err("more than one Authorization header".to_owned()),
    };
    let (scheme, token) = value
        .split_once(' ')
        .ok_or_else(|| "the Authorization header is not a WPT credential".to_owned())?;
    if !scheme.eq_ignore_ascii_case(WPT_SCHEME) {
        return Err("a WIT was presented without a WPT".to_owned());
    }
    let token = token.trim_start_matches(' ');
    if token.split('.').count() != 3 {
        return Err("the WPT is not a compact JWS".to_owned());
    }
    Ok(token)
}

/// draft-ietf-wimse-wpt §2, after the WIT has verified.
fn verify_proof(
    inner: &Inner,
    wit: &VerifiedWit,
    wit_value: &str,
    wpt: &str,
    headers: &[(String, String)],
    metadata: &RequestMetadata,
    now: u64,
) -> Result<(), String> {
    let header = decode_header(wpt).map_err(|e| format!("invalid WPT header: {e}"))?;
    if header.alg != wit.proof_alg {
        return Err("the WPT `alg` differs from the WIT `cnf.jwk.alg`".to_owned());
    }
    let mut validation = Validation::new(wit.proof_alg);
    validation.leeway = inner.clock_skew_secs;
    validation.validate_aud = false;
    validation.set_required_spec_claims(&["exp", "aud"]);
    let claims = decode::<Value>(wpt, &wit.proof_key, &validation)
        .map_err(|e| format!("the WPT does not verify under the WIT key: {e}"))?
        .claims;
    if !has_typ(&header, WPT_TYP) {
        return Err("the WPT `typ` is not wpt+jwt".to_owned());
    }
    if !audience_matches(&inner.audience, claims.get("aud"), metadata) {
        return Err("the WPT `aud` is not this gateway".to_owned());
    }
    let exp = claims.get("exp").and_then(Value::as_u64).unwrap_or(0);
    if exp + inner.clock_skew_secs <= now {
        return Err("the WPT has expired".to_owned());
    }
    if exp > now + inner.max_proof_lifetime_secs + inner.clock_skew_secs {
        return Err("the WPT expires too far in the future".to_owned());
    }
    if claims.get("wth").and_then(Value::as_str) != Some(token_hash(wit_value).as_str()) {
        return Err("the WPT `wth` does not match the WIT".to_owned());
    }
    check_txn_token(&claims, headers)?;
    check_other_tokens(&claims, headers, &inner.bound_headers)?;
    let jti = claims
        .get("jti")
        .and_then(Value::as_str)
        .filter(|j| !j.is_empty())
        .ok_or_else(|| "the WPT has no `jti`".to_owned())?;
    inner
        .replay
        .admit(&wit.subject, jti, exp + inner.clock_skew_secs, now)
}

fn audience_matches(cfg: &AudienceConfig, aud: Option<&Value>, metadata: &RequestMetadata) -> bool {
    let presented: Vec<&str> = match aud {
        Some(Value::String(s)) => vec![s.as_str()],
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).collect(),
        _ => return false,
    };
    let path = metadata.path.as_deref().filter(|p| p.starts_with('/'));
    presented.iter().any(|aud| {
        cfg.values.iter().any(|v| v == aud)
            || path.is_some_and(|path| {
                cfg.base_urls
                    .iter()
                    .any(|base| *aud == format!("{}{path}", base.trim_end_matches('/')))
            })
    })
}

/// `tth` binds a `Txn-Token`: both are present or neither is.
fn check_txn_token(claims: &Value, headers: &[(String, String)]) -> Result<(), String> {
    let tokens = header_values(headers, TXN_TOKEN_HEADER);
    let tth = claims.get("tth");
    match (tokens.as_slice(), tth) {
        ([], None) => Ok(()),
        ([], Some(_)) => Err("the WPT has `tth` but the request has no Txn-Token".to_owned()),
        ([token], Some(Value::String(h))) if *h == token_hash(token.trim()) => Ok(()),
        ([_], _) => Err("the WPT `tth` does not match the Txn-Token".to_owned()),
        _ => Err("more than one Txn-Token header".to_owned()),
    }
}

/// `oth` binds other tokens by lower-case header name. Every entry must
/// match, and every configured bound header that is present must be covered.
fn check_other_tokens(
    claims: &Value,
    headers: &[(String, String)],
    bound_headers: &[String],
) -> Result<(), String> {
    let empty = serde_json::Map::new();
    let oth = match claims.get("oth") {
        None => &empty,
        Some(Value::Object(map)) => map,
        Some(_) => return Err("the WPT `oth` is not an object".to_owned()),
    };
    for (name, hash) in oth {
        let values = header_values(headers, name);
        let [value] = values.as_slice() else {
            return Err(format!(
                "the WPT `oth` names '{name}', which is not sent once"
            ));
        };
        if hash.as_str() != Some(token_hash(value.trim()).as_str()) {
            return Err(format!("the WPT `oth` hash of '{name}' does not match"));
        }
    }
    for name in bound_headers {
        if !header_values(headers, name).is_empty() && !oth.contains_key(name) {
            return Err(format!(
                "the WPT does not cover the '{name}' header in `oth`"
            ));
        }
    }
    Ok(())
}

fn build_identity(inner: &Inner, wit: VerifiedWit) -> PluginIdentity {
    let mut attributes = BTreeMap::new();
    attributes.insert("wimse.trust_domain".to_owned(), wit.trust_domain.clone());
    attributes.insert("wimse.key_thumbprint".to_owned(), wit.thumbprint);
    if let Some(iss) = wit.claims.get("iss").and_then(Value::as_str) {
        attributes.insert("wimse.wit_issuer".to_owned(), iss.to_owned());
    }
    if let Some(jti) = wit.claims.get("jti").and_then(Value::as_str) {
        attributes.insert("wimse.wit_id".to_owned(), jti.to_owned());
    }
    PluginIdentity {
        kind: inner.resolution.trust_level.clone(),
        trust_level: inner.resolution.trust_level.clone(),
        subject_id: Some(wit.subject),
        auth_provider: Some(inner.resolution.auth_provider_label.clone()),
        issuer: Some(wit.trust_domain),
        roles: Vec::new(),
        groups: Vec::new(),
        scopes: Vec::new(),
        attributes,
    }
}

fn record_resolve_outcome(result: &IdentityResolution, elapsed: std::time::Duration) {
    let outcome = match result {
        IdentityResolution::Resolved { .. } => "resolved",
        IdentityResolution::None => "none",
        IdentityResolution::Invalid { .. } => "invalid",
    };
    metrics::counter!("mcpg_identity_wimse_resolutions_total", "outcome" => outcome).increment(1);
    metrics::histogram!("mcpg_identity_wimse_resolve_ms").record(elapsed.as_millis() as f64);
    if let IdentityResolution::Invalid { reason, .. } = result {
        warn!(reason = %reason, "identity.wimse: workload credential refused");
    }
}

impl SyncIdentityResolver for WimseIdentityPlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.inner.manifest
    }

    fn resolve_identity(
        &self,
        headers: &[(String, String)],
        metadata: &RequestMetadata,
        _config: &Value,
    ) -> IdentityResolution {
        let _span = info_span!("identity_wimse_resolve", plugin_id = PLUGIN_ID).entered();
        let started = std::time::Instant::now();
        let result = resolve(
            &self.inner,
            headers,
            metadata,
            jsonwebtoken::get_current_timestamp(),
        );
        record_resolve_outcome(&result, started.elapsed());
        result
    }
}

#[cfg(any(feature = "cdylib-export", feature = "static-firstparty"))]
mcpg_plugin_sdk::declare_plugin! {
    plugin_id: "dev.mcpg.identity.wimse",
    plugin_version: env!("CARGO_PKG_VERSION"),
    descriptor_yaml: include_str!("../plugin.yaml"),
    capabilities: &[],
    entities: [
        identity as id {
            inner_name: "",
            plugin_type: WimseIdentityPlugin,
            factory: |cfg: &str, _host: ::mcpg_plugin_sdk::HostHandle| -> WimseIdentityPlugin {
                WimseIdentityPlugin::from_config_json(cfg)
            },
        }
    ],
}

#[cfg(test)]
mod tests;
