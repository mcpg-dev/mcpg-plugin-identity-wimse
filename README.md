# mcpg-plugin-identity-wimse

`dev.mcpg.identity.wimse` resolves a calling **workload** from IETF WIMSE
credentials:

- a **Workload Identity Token** (WIT) in the `Workload-Identity-Token`
  header — a JWT with `typ: wit+jwt`, signed by the workload's trust domain,
  whose `sub` is the Workload Identifier and whose `cnf.jwk` is the
  workload's public key (draft-ietf-wimse-workload-creds);
- a **Workload Proof Token** (WPT) in `Authorization: WPT <jwt>` — a JWT with
  `typ: wpt+jwt`, signed by the `cnf.jwk` key, that binds the WIT, the
  audience, a short expiry and a one-time `jti` (draft-ietf-wimse-wpt).

A request without a `Workload-Identity-Token` header passes to the next
identity plugin. A request with one resolves, or the gateway answers 401
with `WWW-Authenticate: WPT`. The plugin makes no network calls.

## Checks

1. One WIT header holding one compact JWS with `typ` `wit+jwt`.
2. `sub` is a Workload Identifier (draft-ietf-wimse-identifier): an absolute
   URI of an accepted scheme (`wimse`, `spiffe` by default) with a trust
   domain and a path, and no user info, port, query, fragment or dot
   segment; at most 2048 bytes.
3. The trust domain of `sub` is configured. Its keys — never keys named by
   the token — verify the signature, with an algorithm the domain accepts.
   `exp` is required; `iss` is checked when the domain sets `issuer`.
4. `cnf.jwk` is an asymmetric public key with an `alg` from
   `proof_algorithms`.
5. One `Authorization` header with the `WPT` scheme. The WPT `alg` equals
   `cnf.jwk.alg`, the signature verifies with `cnf.jwk`, `typ` is `wpt+jwt`.
6. `aud` is a configured value, or a configured base URL plus the request
   path. The `Host` header is never used.
7. `exp` is in the future and at most `max_proof_lifetime_secs` ahead.
8. `wth` is the base64url SHA-256 of the WIT. A `Txn-Token` header must be
   bound by `tth`; every `oth` entry must match its header, and every
   `bound_headers` header that is present must be in `oth`.
9. The `jti` was not used before by the same workload. The record is kept
   in this process only, so replicas do not share it.

## Identity

| Field | Value |
|---|---|
| `subject_id` | the Workload Identifier (`sub`) |
| `issuer` | the trust domain |
| `auth_provider` | `resolution.auth_provider_label` (`wimse`) |
| trust level | `resolution.trust_level` (`verified`) |
| attributes | `wimse.trust_domain`, `wimse.key_thumbprint` (RFC 7638), `wimse.wit_issuer` and `wimse.wit_id` when the WIT has `iss` / `jti` |

## Configuration

```yaml
plugins:
  - id: dev.mcpg.identity.wimse
    class: identity_provider
    config:
      trust_domains:
        - name: corp.example.com
          jwks:
            keys:
              - { kty: OKP, crv: Ed25519, alg: EdDSA, kid: wit-2026, x: "<base64url>" }
          algorithms: [EdDSA, ES256]        # default ES256, ES384, EdDSA
          issuer: https://wit.corp.example.com  # optional
      audience:
        base_urls: ["https://gateway.corp.example.com"]
        values: []                          # aud values accepted on any path
      identifier_schemes: [wimse, spiffe]   # default
      proof_algorithms: [ES256, ES384, EdDSA]  # default
      clock_skew_secs: 30                   # default, at most 300
      max_proof_lifetime_secs: 300          # default, at most 3600
      bound_headers: []                     # headers whose tokens oth must cover
      replay:
        max_entries: 100000                 # default; a full cache refuses
      resolution:
        trust_level: verified
        auth_provider_label: wimse
```

Configuration errors stop the plugin from loading.

## Not covered

- The HTTP Message Signatures profile (draft-ietf-wimse-http-signature): an
  identity plugin does not see the request body, so it cannot check
  `Content-Digest`.
- Workload Identity Certificates and the mutual-TLS profile
  (draft-ietf-wimse-mutual-tls); `dev.mcpg.identity.mtls` and
  `dev.mcpg.identity.workload` cover X.509 SVIDs.
- Minting a WIT or a WPT for upstream calls.

## Build

```sh
cargo build --release   # builds the plugin cdylib into target/release/
cargo test
```
