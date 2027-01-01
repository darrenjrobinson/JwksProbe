# Changelog

## Unreleased

- `New-JwksPqcReport` and `Test-JwksPublisher` decode each JWKS response once. The report decoded a provider's keys six times and `Test-JwksPublisher` three times, which could hold up a run on a very large key set. Findings and report output are unchanged.
- A document whose top level is not a JSON object (such as an array of keys) is reported as JWKS001. `Test-JwksPublisher` failed with an exception on it, and `New-JwksPqcReport` recorded the provider as failed.

## 0.2.0

- `New-JwksPqcReport`: weekly post-quantum readiness report (HTML for management, JSON for week-over-week comparison) covering identity provider key sets, verifier PQC readiness and an application register. Example register in `Examples/application-register.csv`.
- `Test-JwksOssification -Summary` output has a `Cases` property listing every case that was run.
- `Test-JwksPublisher` reports an `alg` it does not know on an `AKP` key as a JWKS013 Info finding instead of a JWKS006 Error: `AKP` is the key type new post-quantum algorithms (SLH-DSA, FN-DSA) will use. An `alg` that belongs to another key type, such as `RS256`, is still JWKS006. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are no longer listed, following the composite signatures draft.
- Wording: RFC 7517 section 5 says relying parties *should* ignore key types they do not understand. The report and the `Test-JwksPublisher` help said they must.
- README cites the OpenID Foundation's Post-Quantum OpenID Connect guidance and current library fixes, and the new `Accept` header and JWK Set processing drafts.
- README: Microsoft.IdentityModel results re-tested on 8.26.0 (same as 8.25.0).
- New rule JWKS017 (Info): the discovery document advertises a second key set (`keys_uri`, OSKAN draft) that was not checked. `New-JwksPqcReport` records it per provider, is Amber until the URL is also given with `-Uri`, and reports the week it first appears as a change. The second key set is never fetched automatically.
- New rule JWKS018 (Info): clients that send `Accept: application/jwks+json` get different key types from other clients (draft-campbell-accept-jwks). `Test-JwksPublisher` and `New-JwksPqcReport` now request an HTTP `jwks_uri` twice to check this; `Get-JwksKey` does not. The report shows post-quantum keys available only that way and flags their first appearance as a High-impact change.
- `application/jwks+json` is accepted as a JWKS Content-Type (JWKS016).
- `Test-JwksPublisher` checks the length of an `AKP` public key (JWKS004): an Error for ML-DSA-44, ML-DSA-65 and ML-DSA-87, and a Warning for the five composite algorithms in draft-ietf-jose-pq-composite-sigs.
- JWKS and OIDC discovery fetches now have a 30 s timeout (headers and body) and a 1 MB response limit, enforced while streaming: an oversized Content-Length is refused up front and chunked bodies are aborted as soon as they pass the limit.
- Response bodies are always decoded to text before parsing, so discovery documents and JWKS served as `application/octet-stream` (or with a BOM) resolve correctly.
- A key with a number outside the .NET decimal range (such as `1e100`) in any member no longer makes `Get-JwksKey` and `Test-JwksPublisher` fail for the whole key set.
- `Get-JwksTestCase` retries temporary download failures (HTTP 408, 429, 5xx, or no response), up to five attempts per file.
- Discovery `jwks_uri` must be an absolute http(s) URI; a host differing from the issuer's warns.
- `Install-JwksProbeDependency` picks the latest stable version by version order and validates `-Version`.
- Documented that the nuget.org hash check does not defend against a compromised nuget.org.
- Fetches send a `JwksProbe/<version>` User-Agent (HttpClient sends none by default, which some WAF-fronted IdPs refuse).
- A `jwks_uri` on a different host from the issuer is reported as a JWKS016 Info finding instead of a warning on every run (Google's issuer always triggered it).
- Redirects are surfaced: `FinalUri` is recorded, JWKS015 checks the URI the keys were actually served from, and a redirect is a JWKS016 Info finding.
- nuget.org calls in `Install-JwksProbeDependency` have timeouts.
- `Test-JwksPublisher` accepts the HPKE algorithms now in the IANA JOSE registry (`HPKE-0` to `HPKE-7` and the `-KE` variants) on EC and OKP keys. They were reported as a JWKS006 Error.

## 0.1.0 - 2026-12-07

- `Get-JwksKey`, `Test-JwksPublisher` (16 rules), `Get-JwksTestCase`, `Test-JwksOssification`, `Install-JwksProbeDependency`.
- Built-in verifiers: Reference (strict RFC 7515 Appendix D selection) and Microsoft.IdentityModel; bring-your-own via scriptblock or external command.
- Test suite: cjpatton/jwt-ossification-tests @ b4abfe5 (downloaded at runtime, not redistributed).
