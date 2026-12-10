use jsonwebtoken::{Algorithm, EncodingKey, Header, encode, get_current_timestamp};
use mcpg_plugin_protocol::IdentityResolution;
use mcpg_plugin_protocol::types::RequestMetadata;
use mcpg_plugin_sdk::ffi::SyncIdentityResolver;
use serde_json::{Value, json};

use super::{PLUGIN_ID, WimseIdentityPlugin, token_hash};

const DESCRIPTOR: &str = include_str!("../plugin.yaml");
const TD_PRIV: &str = include_str!("testdata/td_ed25519_priv.pem");
const TD_X: &str = "wc1wsSkDFp7IigfObR4ow6b7krN5iM3ApwBql3o5_Ms";
const WL_P256_PRIV: &str = include_str!("testdata/wl_p256_priv.pem");
const WL_P256_X: &str = "NRHhd9liLTmQkVUO36yuce9I2eqSeMM7rL0kOA59qL0";
const WL_P256_Y: &str = "mGmUM4qqZJAfZKZiONAjkSuARDXcy64PLfFkcOdOGRw";
const WL_ED_PRIV: &str = include_str!("testdata/wl_ed25519_priv.pem");
const WL_ED_X: &str = "CcBvRSeJKSdLw47QJsWXAjskySXCKE0M0l2gtWMwxTE";
const OTHER_P256_PRIV: &str = include_str!("testdata/other_p256_priv.pem");

const SUB: &str = "wimse://example.com/workload/billing";
const AUD: &str = "https://gw.example.com/mcp";

fn config() -> Value {
    json!({
        "trust_domains": [{
            "name": "example.com",
            "jwks": { "keys": [{ "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "td-1", "x": TD_X }] },
            "algorithms": ["EdDSA"]
        }],
        "audience": { "base_urls": ["https://gw.example.com/"], "values": ["urn:gateway"] },
        "bound_headers": ["X-User-Token"]
    })
}

fn plugin() -> WimseIdentityPlugin {
    WimseIdentityPlugin::from_config_json(&config().to_string())
}

fn td_key() -> EncodingKey {
    EncodingKey::from_ed_pem(TD_PRIV.as_bytes()).unwrap()
}
fn p256_key() -> EncodingKey {
    EncodingKey::from_ec_pem(WL_P256_PRIV.as_bytes()).unwrap()
}
fn ed_key() -> EncodingKey {
    EncodingKey::from_ed_pem(WL_ED_PRIV.as_bytes()).unwrap()
}
fn p256_jwk() -> Value {
    json!({ "kty": "EC", "crv": "P-256", "alg": "ES256", "x": WL_P256_X, "y": WL_P256_Y })
}
fn ed_jwk() -> Value {
    json!({ "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "x": WL_ED_X })
}

fn sign(alg: Algorithm, typ: &str, kid: Option<&str>, claims: &Value, key: &EncodingKey) -> String {
    let mut header = Header::new(alg);
    header.typ = Some(typ.to_owned());
    header.kid = kid.map(str::to_owned);
    encode(&header, claims, key).unwrap()
}

fn wit_claims(jwk: Value) -> Value {
    json!({
        "iss": "https://issuer.example.com",
        "sub": SUB,
        "exp": get_current_timestamp() + 3600,
        "jti": "wit-1",
        "cnf": { "jwk": jwk }
    })
}

fn wit_with(jwk: Value) -> String {
    sign(
        Algorithm::EdDSA,
        "wit+jwt",
        Some("td-1"),
        &wit_claims(jwk),
        &td_key(),
    )
}

fn wpt_claims(wit: &str, jti: &str) -> Value {
    json!({
        "aud": AUD,
        "exp": get_current_timestamp() + 60,
        "jti": jti,
        "wth": token_hash(wit)
    })
}

fn wpt_es256(claims: &Value) -> String {
    sign(Algorithm::ES256, "wpt+jwt", None, claims, &p256_key())
}

fn metadata() -> RequestMetadata {
    RequestMetadata {
        transport: "http".into(),
        path: Some("/mcp".into()),
        method: Some("POST".into()),
        query: Some("x=1".into()),
        ..RequestMetadata::default()
    }
}

fn headers(wit: &str, wpt: &str) -> Vec<(String, String)> {
    vec![
        ("workload-identity-token".to_owned(), wit.to_owned()),
        ("authorization".to_owned(), format!("WPT {wpt}")),
    ]
}

fn run(p: &WimseIdentityPlugin, headers: &[(String, String)]) -> IdentityResolution {
    p.resolve_identity(headers, &metadata(), &json!({}))
}

fn assert_refused(result: IdentityResolution, needle: &str) {
    match result {
        IdentityResolution::Invalid {
            reason,
            response_headers,
        } => {
            assert!(
                reason.contains(needle),
                "reason {reason:?} lacks {needle:?}"
            );
            assert!(
                response_headers
                    .iter()
                    .any(|(n, v)| n == "WWW-Authenticate" && v == "WPT"),
                "{response_headers:?}"
            );
        }
        other => panic!("expected a refusal containing {needle:?}, got {other:?}"),
    }
}

/// A valid WIT (P-256 workload key) and a fresh WPT for it.
fn valid_pair(jti: &str) -> (String, String) {
    let wit = wit_with(p256_jwk());
    let wpt = wpt_es256(&wpt_claims(&wit, jti));
    (wit, wpt)
}

#[test]
fn a_request_without_a_wit_passes_to_the_next_resolver() {
    let result = run(
        &plugin(),
        &[("authorization".to_owned(), "Bearer abc".to_owned())],
    );
    assert!(matches!(result, IdentityResolution::None), "{result:?}");
}

#[test]
fn a_valid_wit_and_wpt_resolve_the_workload() {
    let (wit, wpt) = valid_pair("p-1");
    let IdentityResolution::Resolved { identity } = run(&plugin(), &headers(&wit, &wpt)) else {
        panic!("expected a resolved identity");
    };
    assert_eq!(identity.subject_id.as_deref(), Some(SUB));
    assert_eq!(identity.issuer.as_deref(), Some("example.com"));
    assert_eq!(identity.auth_provider.as_deref(), Some("wimse"));
    assert_eq!(identity.trust_level, "verified");
    assert_eq!(identity.attributes["wimse.trust_domain"], "example.com");
    assert_eq!(
        identity.attributes["wimse.wit_issuer"],
        "https://issuer.example.com"
    );
    assert_eq!(identity.attributes["wimse.wit_id"], "wit-1");
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{WL_P256_X}","y":"{WL_P256_Y}"}}"#);
    assert_eq!(
        identity.attributes["wimse.key_thumbprint"],
        token_hash(&canonical)
    );
}

#[test]
fn an_ed25519_workload_key_and_a_configured_audience_value_resolve() {
    let wit = wit_with(ed_jwk());
    let mut claims = wpt_claims(&wit, "p-ed");
    claims["aud"] = json!("urn:gateway");
    let wpt = sign(
        Algorithm::EdDSA,
        "application/wpt+jwt",
        None,
        &claims,
        &ed_key(),
    );
    let result = run(&plugin(), &headers(&wit, &wpt));
    assert!(
        matches!(result, IdentityResolution::Resolved { .. }),
        "{result:?}"
    );
}

#[test]
fn a_wit_without_a_wpt_is_refused() {
    let (wit, _) = valid_pair("p-2");
    let only_wit = vec![("Workload-Identity-Token".to_owned(), wit.clone())];
    assert_refused(run(&plugin(), &only_wit), "without a WPT");
    let with_bearer = vec![
        ("Workload-Identity-Token".to_owned(), wit),
        ("Authorization".to_owned(), "Bearer abc.def.ghi".to_owned()),
    ];
    assert_refused(run(&plugin(), &with_bearer), "without a WPT");
}

#[test]
fn a_wit_signed_outside_the_trust_domain_is_refused() {
    let forged = sign(
        Algorithm::EdDSA,
        "wit+jwt",
        None,
        &wit_claims(p256_jwk()),
        &ed_key(),
    );
    let wpt = wpt_es256(&wpt_claims(&forged, "p-3"));
    assert_refused(run(&plugin(), &headers(&forged, &wpt)), "does not verify");
}

#[test]
fn a_wit_from_an_unconfigured_trust_domain_is_refused() {
    let mut claims = wit_claims(p256_jwk());
    claims["sub"] = json!("wimse://other.example/workload/a");
    let wit = sign(Algorithm::EdDSA, "wit+jwt", None, &claims, &td_key());
    let wpt = wpt_es256(&wpt_claims(&wit, "p-4"));
    assert_refused(run(&plugin(), &headers(&wit, &wpt)), "not configured");
}

#[test]
fn a_wit_with_a_malformed_identifier_is_refused() {
    let mut claims = wit_claims(p256_jwk());
    claims["sub"] = json!("wimse://example.com/a/../b");
    let wit = sign(Algorithm::EdDSA, "wit+jwt", None, &claims, &td_key());
    let wpt = wpt_es256(&wpt_claims(&wit, "p-5"));
    assert_refused(run(&plugin(), &headers(&wit, &wpt)), "dot path segment");
}

#[test]
fn token_types_are_checked() {
    let wit = sign(
        Algorithm::EdDSA,
        "JWT",
        None,
        &wit_claims(p256_jwk()),
        &td_key(),
    );
    let wpt = wpt_es256(&wpt_claims(&wit, "p-6"));
    assert_refused(run(&plugin(), &headers(&wit, &wpt)), "wit+jwt");

    let wit = wit_with(p256_jwk());
    let wpt = sign(
        Algorithm::ES256,
        "JWT",
        None,
        &wpt_claims(&wit, "p-7"),
        &p256_key(),
    );
    assert_refused(run(&plugin(), &headers(&wit, &wpt)), "wpt+jwt");
}

#[test]
fn an_expired_wit_is_refused() {
    let mut claims = wit_claims(p256_jwk());
    claims["exp"] = json!(get_current_timestamp() - 120);
    let wit = sign(Algorithm::EdDSA, "wit+jwt", None, &claims, &td_key());
    let wpt = wpt_es256(&wpt_claims(&wit, "p-8"));
    assert_refused(run(&plugin(), &headers(&wit, &wpt)), "WIT");
}

#[test]
fn a_cnf_key_without_alg_or_a_symmetric_cnf_key_is_refused() {
    let mut jwk = p256_jwk();
    jwk.as_object_mut().unwrap().remove("alg");
    let wit = wit_with(jwk);
    let wpt = wpt_es256(&wpt_claims(&wit, "p-9"));
    assert_refused(run(&plugin(), &headers(&wit, &wpt)), "alg");

    let wit = wit_with(json!({ "kty": "oct", "alg": "HS256", "k": "c2VjcmV0" }));
    let wpt = wpt_es256(&wpt_claims(&wit, "p-10"));
    assert_refused(run(&plugin(), &headers(&wit, &wpt)), "cnf.jwk");
}

#[test]
fn a_wpt_not_signed_by_the_bound_key_is_refused() {
    let wit = wit_with(p256_jwk());
    let other = EncodingKey::from_ec_pem(OTHER_P256_PRIV.as_bytes()).unwrap();
    let wpt = sign(
        Algorithm::ES256,
        "wpt+jwt",
        None,
        &wpt_claims(&wit, "p-11"),
        &other,
    );
    assert_refused(
        run(&plugin(), &headers(&wit, &wpt)),
        "does not verify under the WIT key",
    );
}

#[test]
fn a_wpt_alg_that_differs_from_the_cnf_alg_is_refused() {
    let wit = wit_with(ed_jwk());
    let wpt = wpt_es256(&wpt_claims(&wit, "p-12"));
    assert_refused(run(&plugin(), &headers(&wit, &wpt)), "differs");
}

#[test]
fn the_audience_comes_from_config_and_the_path() {
    let wit = wit_with(p256_jwk());
    for (i, aud) in [
        "https://gw.example.com/other",
        "https://gw.example.com/mcp?x=1",
        "https://evil.example/mcp",
    ]
    .iter()
    .enumerate()
    {
        let mut claims = wpt_claims(&wit, &format!("aud-{i}"));
        claims["aud"] = json!(aud);
        let wpt = wpt_es256(&claims);
        assert_refused(run(&plugin(), &headers(&wit, &wpt)), "aud");
    }
}

#[test]
fn proof_expiry_is_short_and_in_the_future() {
    let wit = wit_with(p256_jwk());
    let mut claims = wpt_claims(&wit, "exp-1");
    claims["exp"] = json!(get_current_timestamp() - 120);
    assert_refused(run(&plugin(), &headers(&wit, &wpt_es256(&claims))), "WPT");

    let mut claims = wpt_claims(&wit, "exp-2");
    claims["exp"] = json!(get_current_timestamp() + 3600);
    assert_refused(
        run(&plugin(), &headers(&wit, &wpt_es256(&claims))),
        "too far",
    );
}

#[test]
fn a_wpt_bound_to_another_wit_is_refused() {
    let wit = wit_with(p256_jwk());
    let other_wit = sign(
        Algorithm::EdDSA,
        "wit+jwt",
        None,
        &wit_claims(p256_jwk()),
        &td_key(),
    );
    let wpt = wpt_es256(&wpt_claims(&other_wit, "p-13"));
    assert_refused(run(&plugin(), &headers(&wit, &wpt)), "wth");
}

#[test]
fn a_replayed_wpt_is_refused() {
    let p = plugin();
    let (wit, wpt) = valid_pair("once");
    assert!(matches!(
        run(&p, &headers(&wit, &wpt)),
        IdentityResolution::Resolved { .. }
    ));
    assert_refused(run(&p, &headers(&wit, &wpt)), "already used");
}

#[test]
fn a_refused_proof_does_not_spend_its_jti() {
    let p = plugin();
    let wit = wit_with(p256_jwk());
    let mut claims = wpt_claims(&wit, "spent?");
    claims["aud"] = json!("https://evil.example/mcp");
    assert_refused(run(&p, &headers(&wit, &wpt_es256(&claims))), "aud");
    let wpt = wpt_es256(&wpt_claims(&wit, "spent?"));
    assert!(matches!(
        run(&p, &headers(&wit, &wpt)),
        IdentityResolution::Resolved { .. }
    ));
}

#[test]
fn a_txn_token_must_be_bound_by_tth() {
    let wit = wit_with(p256_jwk());
    let txn = "txn.token.value";
    let mut with_txn = headers(&wit, &wpt_es256(&wpt_claims(&wit, "t-1")));
    with_txn.push(("Txn-Token".to_owned(), txn.to_owned()));
    assert_refused(run(&plugin(), &with_txn), "tth");

    let mut claims = wpt_claims(&wit, "t-2");
    claims["tth"] = json!(token_hash(txn));
    let mut bound = headers(&wit, &wpt_es256(&claims));
    bound.push(("Txn-Token".to_owned(), txn.to_owned()));
    assert!(matches!(
        run(&plugin(), &bound),
        IdentityResolution::Resolved { .. }
    ));

    let mut claims = wpt_claims(&wit, "t-3");
    claims["tth"] = json!(token_hash(txn));
    assert_refused(
        run(&plugin(), &headers(&wit, &wpt_es256(&claims))),
        "no Txn-Token",
    );
}

#[test]
fn bound_headers_must_be_covered_by_oth() {
    let wit = wit_with(p256_jwk());
    let user_token = "user-token-value";
    let mut uncovered = headers(&wit, &wpt_es256(&wpt_claims(&wit, "o-1")));
    uncovered.push(("X-User-Token".to_owned(), user_token.to_owned()));
    assert_refused(run(&plugin(), &uncovered), "x-user-token");

    let mut claims = wpt_claims(&wit, "o-2");
    claims["oth"] = json!({ "x-user-token": token_hash(user_token) });
    let mut covered = headers(&wit, &wpt_es256(&claims));
    covered.push(("X-User-Token".to_owned(), format!(" {user_token} ")));
    assert!(matches!(
        run(&plugin(), &covered),
        IdentityResolution::Resolved { .. }
    ));

    let mut claims = wpt_claims(&wit, "o-3");
    claims["oth"] = json!({ "x-user-token": token_hash("another") });
    let mut wrong = headers(&wit, &wpt_es256(&claims));
    wrong.push(("X-User-Token".to_owned(), user_token.to_owned()));
    assert_refused(run(&plugin(), &wrong), "does not match");
}

#[test]
fn duplicate_credentials_are_refused() {
    let (wit, wpt) = valid_pair("dup");
    let mut two_wits = headers(&wit, &wpt);
    two_wits.push(("Workload-Identity-Token".to_owned(), wit.clone()));
    assert_refused(
        run(&plugin(), &two_wits),
        "more than one Workload-Identity-Token",
    );
    let mut two_auth = headers(&wit, &wpt);
    two_auth.push(("Authorization".to_owned(), "Bearer x".to_owned()));
    assert_refused(run(&plugin(), &two_auth), "more than one Authorization");
}

#[test]
fn descriptor_yaml_is_well_formed() {
    assert!(DESCRIPTOR.contains(&format!("id: {PLUGIN_ID}")));
    assert!(DESCRIPTOR.contains("class: identity_provider"));
    assert!(DESCRIPTOR.contains("runtime: native-cdylib-v1"));
    assert!(DESCRIPTOR.contains("required_capabilities: []"));
}

#[test]
fn manifest_id_and_class() {
    use mcpg_plugin_protocol::PluginClass;
    let p = plugin();
    let m = SyncIdentityResolver::manifest(&p);
    assert_eq!(m.id, PLUGIN_ID);
    assert_eq!(m.plugin_class, PluginClass::IdentityProvider);
    assert!(m.required_capabilities.is_empty());
}

#[test]
#[should_panic(expected = "refusing to load")]
fn factory_panics_on_a_symmetric_trust_anchor() {
    let mut cfg = config();
    cfg["trust_domains"][0]["jwks"] = json!({ "keys": [{ "kty": "oct", "k": "c2VjcmV0" }] });
    let _ = WimseIdentityPlugin::from_config_json(&cfg.to_string());
}
