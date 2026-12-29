# JwksProbe

**Find the apps that will break when your identity provider adds a post-quantum signing key, before it happens.**

JwksProbe is a PowerShell module that checks JSON Web Key Sets (JWKS) from both sides:

- **Publisher side.** Lint what an identity provider (Entra ID, Okta, Google, GitHub Actions, any OIDC issuer) publishes at its `jwks_uri`, against RFC 7517 and RFC 7518.
- **Relying-party side.** Test whether a JWT verifier ignores keys it doesn't understand, or rejects the entire key set because of one of them.

The second check matters now. Identity providers will start adding post-quantum keys (ML-DSA, key type `AKP`, [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)) to the JWKS they already publish. [RFC 7517 section 5](https://www.rfc-editor.org/rfc/rfc7517#section-5) says relying parties *SHOULD ignore* JWKs with key types they don't understand. A relying party that rejects the whole set instead is **ossified**. The day its IdP adds an ML-DSA key, every sign-in to that app fails, even though the token was signed with the same RSA key as yesterday. JwksProbe tells you which relying parties will break before that happens.

```powershell
Install-Module JwksProbe            # once published; until then: Import-Module ./JwksProbe.psd1

# What does my Entra tenant publish, and what will trip up relying parties?
Test-JwksPublisher -TenantId contoso.onmicrosoft.com

# Does my verifier survive a post-quantum key in the JWKS?
Install-JwksProbeDependency                       # Microsoft.IdentityModel from nuget.org, hash-verified
Test-JwksOssification -Verifier MicrosoftIdentityModel -Summary
```

## Why this matters for Entra ID Enterprise Applications

Every OIDC or OAuth integration in your tenant validates Entra-issued tokens the same way. These include Enterprise Applications (gallery and non-gallery SaaS), your own app registrations, APIs built on Microsoft.Identity.Web or ASP.NET Core JWT bearer, and line-of-business apps written in Java, Node, Python or Go. Each one fetches the tenant's OpenID Connect discovery document, follows `jwks_uri` to `https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys`, and picks the key whose `kid` matches the token.

Microsoft is explicit that this key set will change. From [Signing key rollover in the Microsoft identity platform](https://learn.microsoft.com/entra/identity-platform/signing-key-rollover):

> There's always more than one valid key available in the OpenID Connect discovery document … The number of keys present can change over time based on the internal architecture of the Microsoft identity platform as we support new platforms, new clouds, or new authentication protocols.

Post-quantum cryptography (PQC) is that kind of change. When a new key type appears in the Entra JWKS, an RFC-compliant app skips it and carries on. An ossified app throws on the unfamiliar key, rejects the *whole* set, and can no longer validate any token, including tokens signed with the RSA keys it used yesterday. With a multi-tenant SaaS app, every customer tenant fails at once. Microsoft's own [PQC readiness guidance](https://learn.microsoft.com/security/saf/foundations/post-quantum-cryptography-readiness) tells organisations to prioritise identity and control planes and to track vendor timelines. Your Enterprise App inventory sits right in that blast radius.

This is not hypothetical. The OpenID Foundation's [Post-Quantum OpenID Connect](https://openid.net/post-quantum-openid-connect/) guidance describes the same failure in JWT libraries that meet an `AKP` key:

> The bug is that the library throws an error and fails the entire JWKS.

Libraries are being fixed for it now. As of 29 December 2026, [firebase/php-jwt](https://github.com/googleapis/php-jwt), one of the most widely used PHP JWT libraries, has a fix in [v7.3.1](https://github.com/googleapis/php-jwt/releases/tag/v7.3.1) (16 December), and fixes are open for [cisco/node-jose](https://github.com/cisco/node-jose/pull/446) and the Rust [biscuit](https://github.com/lawliet89/biscuit/pull/332) library. The OpenID working group tracks the wider transition in [openid/connect#2153](https://github.com/openid/connect/issues/2153). An app in your tenant may be running a version from before its library's fix.

What JwksProbe gives an Entra admin or app owner:

- **What Entra publishes today.** `Test-JwksPublisher -TenantId` and `Get-JwksKey -TenantId` show the keys, key types, certificate expiry and extension members of your tenant's JWKS (Global, USGov and China clouds).
- **A free smoke test.** Entra already adds two non-registered members (`issuer`, `cloud_instance_name`) to every key. Any app that signs in successfully today already tolerates *unknown members*. That proves nothing about *unknown key types*, which is the PQC failure mode.
- **Whether a verifier is ossified.** `Test-JwksOssification` runs 60 cases against a verifier, including 10 post-quantum cases (A01–A10) and malformed or unusual key types. You can test the .NET stack directly (`-Verifier MicrosoftIdentityModel`), or any other stack through a script block or an external command.
- **Which apps it applies to.** The integration type decides whether the JWKS matters:

| Enterprise App integration | Uses the Entra JWKS? | What to do |
| --- | --- | --- |
| OIDC / OAuth 2.0 SSO (gallery or non-gallery), app registrations, APIs | **Yes** | In scope. Test the verifier or ask the vendor (below). |
| Apps with custom signing keys (claims mapping) | **Yes**, an app-specific JWKS: `…/discovery/v2.0/keys?appid={appId}` | In scope. Lint that JWKS with `Test-JwksPublisher -Uri '…?appid=…'`. |
| SAML / WS-Fed SSO | No. The app trusts the signing certificate from federation metadata. | Out of scope for JWKS ossification. Its PQC path (certificate and XML signature algorithms) is separate; [rfc9231bis-test-vectors](https://github.com/OR13/rfc9231bis-test-vectors) tracks post-quantum XML signature interoperability across SAML stacks. |
| Password-based or linked SSO, provisioning-only | No | Not affected. |

## Reviewing an Enterprise App integration

1. **Confirm the protocol.** Check the Single sign-on blade of the Enterprise App, or `preferredSingleSignOnMode` on the service principal. Apps that sign users in with OIDC, or call or expose APIs with OAuth 2.0 access tokens, consume the JWKS. A blank mode doesn't rule an app out, because apps registered for OAuth alone often have no SSO mode set.
2. **Lint the JWKS the app actually uses.** Use the tenant JWKS for most apps, or the `?appid=` JWKS if the app has custom signing keys:

   ```powershell
   Test-JwksPublisher -TenantId contoso.onmicrosoft.com
   Test-JwksPublisher -Uri 'https://login.microsoftonline.com/contoso.onmicrosoft.com/discovery/v2.0/keys?appid=00001111-aaaa-2222-bbbb-3333cccc4444'
   ```

3. **Test the verifier, if it's yours.** For .NET apps on Microsoft.IdentityModel, test the version and `TokenValidationParameters` you ship:

   ```powershell
   Install-JwksProbeDependency -Version 8.26.0
   Test-JwksOssification -Verifier MicrosoftIdentityModel -IdentityModelOption @{ TryAllIssuerSigningKeys = $false } -Summary
   ```

   For anything else, wrap the app's own validation code: `-Command node -ArgumentList ./verify.mjs, '{jwksFile}', '{tokenFile}'` (see [Verifiers](#verifiers)).
4. **Ask the vendor, if it's SaaS.** You can't run a SaaS vendor's verifier, so ask:
   - Which JWT library and version validates Entra tokens?
   - Does it skip JWKs with an unknown `kty` such as `AKP` (RFC 7517 section 5), or reject the set?
   - Have you run [jwt-ossification-tests](https://github.com/cjpatton/jwt-ossification-tests) or `Test-JwksOssification -Command` against it? Can you share the summary?
   - Has it been through the OpenID conformance suite's relying-party tests, which now publish unusable keys in the issuer's JWKS?
   - Do you pin keys or thumbprints instead of reading `jwks_uri` (see [MSIdentityTools](https://www.powershellgallery.com/packages/MSIdentityTools) `Update-MsIdApplicationSigningKeyThumbprint`)?
5. **Record the result.** An `OSSIFIED` verdict on the post-quantum or unknown-key-type cases means the app breaks when Entra publishes an ML-DSA key. Track it as a PQC migration dependency with an owner and a date.

## Cmdlets

| Cmdlet | What it does |
| --- | --- |
| `Get-JwksKey` | Fetches a JWKS (`-Uri`, `-Issuer` via OIDC discovery, `-TenantId` for Entra, `-Path`, `-Json`) and decodes each key: type, size, curve, RFC 7638 thumbprint, x5c certificate details, and extension members. It returns unknown keys too, flagged as not understood. |
| `Test-JwksPublisher` | Runs 18 rules over a published JWKS. Findings include leaked private key material, symmetric keys, weak RSA, alg/kty mismatches, duplicate `kid`, x5c/x5t not matching the key, expired certificates, wrong-case `kty`, plain HTTP, and the info-level ossification risks (post-quantum or unknown key types, extension members). |
| `Get-JwksTestCase` | Loads the [jwt-ossification-tests](https://github.com/cjpatton/jwt-ossification-tests) suite: 60 cases, each a JWKS, a JWT, and the expected `verify`/`reject`. |
| `Test-JwksOssification` | Runs the suite against a verifier and classifies each deviation. |
| `Install-JwksProbeDependency` | Downloads Microsoft.IdentityModel.* from nuget.org, checks each package against nuget.org's published SHA-512, and caches it. The hash comes from the same host as the package, so it detects corruption, not a compromised nuget.org. |
| `New-JwksPqcReport` | Builds a post-quantum readiness report for management: an HTML page plus a JSON snapshot. It covers the identity providers you depend on, the verifiers you test and your application register, and shows what changed since the last run. Designed to run weekly. |

### Verifiers

`Test-JwksOssification` can test:

- **`-Verifier Reference`** (default): JwksProbe's own strict verifier, built on plain .NET crypto. It implements RFC 7515 Appendix D key selection (match `kid`, respect the JWK's `alg`/`use`/`key_ops`/`crv`, retry candidates), rejects `alg: none`, HMAC-with-a-public-key, and RSA keys under 2048 bits. It passes all 60 cases and serves as the baseline.
- **`-Verifier MicrosoftIdentityModel`**: `Microsoft.IdentityModel.JsonWebTokens`, the stack under ASP.NET Core JWT bearer auth, Microsoft.Identity.Web, and most Entra-protected .NET APIs. Use `-IdentityModelOption @{ TryAllIssuerSigningKeys = $false }` to test non-default `TokenValidationParameters`.
- **`-ScriptBlock { param($jwks, $token, $case) ... }`**: any PowerShell verifier. Return `$true` or `$false`.
- **`-Command node -ArgumentList ./verify.mjs, '{jwksFile}', '{tokenFile}'`**: any external verifier, in any language. Exit code 0 means verified.

### Result classes

| Result | Meaning |
| --- | --- |
| `Pass` | Same outcome as an RFC-compliant relying party. |
| `Ossified` | Should have verified, but rejected. The verifier choked on something it should have ignored or skipped. |
| `Unsafe` | Should have rejected, but verified. The verifier accepted a token that the RFC key-selection or algorithm policy rules out. Read the case before calling it a vulnerability; some of these are policy laxity rather than forgery. |

## Weekly PQC report for management

`New-JwksPqcReport` turns the checks above into one report you can run on a schedule and send upwards. Each run:

1. **Fetches and lints each identity provider's key set once:** Entra tenants, other OIDC issuers, app-specific JWKS URIs and files. It records whether post-quantum keys are published yet.
2. **Tests verifiers.** It runs built-in verifiers (`-Verifier`) and summarises results you pass in from `Test-JwksOssification -ScriptBlock` / `-Command` (`-OssificationResult`). A verifier is **PQC-ready** when it was run against every post-quantum (A*) case and passed them all. A run that skipped some of them, such as a filtered case list, is reported as **not confirmed** (Amber) and its applications stay unassessed. Failures on other unknown key types (B*) are reported separately as Amber.
3. **Rates each application** in your register as Ready, At risk, Not assessed, Review or Not applicable.
4. **Compares with last week's JSON** and lists what changed. The headline change is the day a provider starts publishing ML-DSA keys.
5. **Sets an overall status:**
   - **Red:** something will fail sign-in when post-quantum keys are published, or a provider leaks key material.
   - **Amber:** needs attention.
   - **Green:** nothing to act on.

```powershell
Install-JwksProbeDependency     # once, for -Verifier MicrosoftIdentityModel
New-JwksPqcReport -TenantId contoso.onmicrosoft.com `
    -Issuer https://token.actions.githubusercontent.com `
    -Verifier MicrosoftIdentityModel `
    -ApplicationRegister ./application-register.csv `
    -OutputPath ./pqc-reports -Organization 'Contoso'
```

```text
GeneratedAt       : 2026-12-07T21:44:44.5721562Z
Status            : Red
Reasons           : [Red] 1 application(s) use a verifier that will fail when post-quantum keys are published: Contoso HR Portal.
                    [Amber] Verifier 'Microsoft.IdentityModel 8.25.0.0' tolerates today's post-quantum keys but rejects whole
                    key sets over 1 other unknown key type case(s). A future key type could still break it.
                    [Amber] Verifier 'Microsoft.IdentityModel 8.25.0.0' rejects valid tokens in 8 key-selection case(s); ...
                    [Amber] Verifier 'Microsoft.IdentityModel 8.25.0.0' accepts 6 token(s) an RFC-compliant verifier would reject ...
                    [Amber] 1 in-scope application(s) have not been assessed. ...
                    [Amber] 1 application(s) tolerate post-quantum keys but need review: ...
PostQuantumKeys   : 0
VerifiersPqcReady : 1 / 1
ApplicationsReady : 1 / 4 (at risk 1, not assessed 1)
Changes           : 0
HtmlPath          : C:\pqc-reports\JwksPqcReport-2026-12-07-214444.html
JsonPath          : C:\pqc-reports\JwksPqcReport-2026-12-07-214444.json
```

That run used the [example register](Examples/application-register.csv). Payroll API names `Microsoft.IdentityModel` as its verifier, so it picked up this week's result: Review (B04). Contoso HR Portal is At risk because the vendor reported an ossified verifier.

The application register is a CSV you maintain (see [Examples/application-register.csv](Examples/application-register.csv)). Only `Name` is required:

| Column | Meaning |
| --- | --- |
| `Name`, `Vendor`, `Owner` | Who to ask. |
| `Protocol` | `OIDC`, `OAuth`, `SAML`, `WSFed`, `Password`, `Linked` or `None`. SAML, WS-Fed, password and linked apps don't use the JWKS and are rated Not applicable. Blank counts as in scope. |
| `Verifier` | A verifier tested in the same run: its exact name, or the start of the name (e.g. `Microsoft.IdentityModel`) when that matches one verifier only. The app inherits that week's result, so your .NET apps are re-checked every run. |
| `VerifierStatus` | `Compliant`, `Ossified`, `Partial` (survives post-quantum keys, fails other unknown types), `Unsafe` or `Unknown`: the vendor's answer or your own `Test-JwksOssification` verdict. |
| `LastReviewed`, `Notes` | Assessments older than `-ReviewMaxAgeDays` (180) are flagged. |

Run it weekly from Task Scheduler, cron, an Azure Automation runbook or a pipeline. Keep `-OutputPath` the same each week so the report can find last week's JSON. A source or verifier that fails is reported in the output; it doesn't stop the run. `-WhatIf` shows what would be written without writing it.

## Example: Microsoft.IdentityModel 8.26.0 (default settings)

Result on PowerShell 7.7 / .NET 11, 2026-12-29: **45 Pass, 9 Ossified, 6 Unsafe.** Version 8.25.0 gave the same result, with the same cases failing.

| Case | Result | What happened |
| --- | --- | --- |
| B04 unknown kty with registered member | Ossified | `JsonWebKeySet` throws IDX11022 and rejects the **whole set**, because a key of unknown type carries `d` as a JSON object. One future key type with a structured member would take down every relying party on this stack. |
| F02, I04, J02, J04, K01, L03–L05 | Ossified | When several keys share the token's `kid`, the verifier tries only the first one (IDX10511). It doesn't skip the key whose `alg`/`kty`/`key_ops` rule it out, and it doesn't retry. |
| C07 1024-bit RSA signer | Unsafe | Verifies with a 1024-bit RSA key. The library's verification minimum is 1024; RFC 7518 section 3.3 requires 2048. |
| H03, H07, I02 | Unsafe | `TryAllIssuerSigningKeys` (default `true`) falls back to any key when the `kid` matches nothing, or when no key is eligible for the algorithm. The signature is still genuine, but key selection is not enforced. |
| H05, L07 | Unsafe | A JWK's declared `alg` and `key_ops: ["encrypt"]` are ignored for signature verification. (`use: "enc"` *is* honoured, which is why L06 passes.) |

The post-quantum cases (A01–A10) all **pass**: Microsoft.IdentityModel skips AKP keys cleanly. So adding an ML-DSA key to an Entra-style JWKS will not break .NET relying parties, provided the new key type carries no object-valued registered members (B04).

## Example: what Entra publishes

```text
PS> Test-JwksPublisher -TenantId common
Severity RuleId  Kid                         Message
-------- ------  ---                         -------
Info     JWKS012 Xqtg30yHerhLh5UO88-4NMblzWA Extension members: cloud_instance_name, issuer. ...
```

Entra already publishes two non-registered members (`issuer`, `cloud_instance_name`) on every key. Strict parsers that fail on unknown members break on Entra today, which is a useful smoke test for any relying party.

## Rules (Test-JwksPublisher)

| Rule | Severity | Check |
| --- | --- | --- |
| JWKS001 | Error | Not a JWK Set (invalid JSON, or no `keys` array) |
| JWKS002 | Critical | Private key members (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `priv`) published |
| JWKS003 | Critical | Symmetric `oct` key published |
| JWKS004 | Error | Required members missing or malformed; wrong EC coordinate length; wrong ML-DSA public key length. Warning for the composite ML-DSA algorithms, which are still a draft |
| JWKS005 | Error | RSA modulus under 2048 bits |
| JWKS006 | Error | `alg` invalid for `kty`, or EC `alg`/`crv` mismatch |
| JWKS007 | Warning | Duplicate `kid` within one key type |
| JWKS008 | Warning | Key without `kid` |
| JWKS009 | Warning | Invalid `use`, invalid or duplicate `key_ops`, or both `use` and `key_ops` present |
| JWKS010 | Error | x5c leaf certificate doesn't match the key, or `x5t`/`x5t#S256` mismatch |
| JWKS011 | Warning | x5c leaf certificate expired or not yet valid |
| JWKS012 | Info | Extension (non-registered) members on the set or a key |
| JWKS013 | Info | Post-quantum (AKP), OKP, uncommon curve, or unknown key types: ossification risk. Also an AKP `alg` that isn't registered yet |
| JWKS014 | Warning | `kty` with the wrong case (case-sensitive, so it's an unknown type) |
| JWKS015 | Error | JWKS fetched over plain HTTP |
| JWKS016 | Info | Unexpected Content-Type, no Cache-Control, a redirected `jwks_uri`, or a `jwks_uri` on a different host from the issuer |
| JWKS017 | Info | The discovery document advertises a second key set (`keys_uri`) that was not checked |
| JWKS018 | Info | Clients that send `Accept: application/jwks+json` get different key types from other clients, those responses lack `Vary: Accept`, or the comparison failed |

## Roadmap

Planned cmdlets to make Entra discovery seamless:

| Cmdlet | Purpose |
| --- | --- |
| `Get-JwksEntraApplication` | Inventory service principals through Microsoft Graph (`Application.Read.All`). Classify each as a JWKS consumer (OIDC/OAuth), SAML, password/linked, or no SSO, and as Microsoft first-party, ISV multi-tenant, or your own app. Flag apps with custom signing keys, and output owner and vendor so you know what to test and whom to ask. |
| `-AppId` on `Get-JwksKey` / `Test-JwksPublisher -TenantId` | Resolve the app-specific JWKS (`?appid=`) for apps with custom signing keys without building the URL by hand. |
| `Get-JwksEntraFederatedIssuer` | List the external issuers Entra itself trusts: federated identity credentials (GitHub Actions, AKS, AWS, GCP) and External ID OIDC identity providers. Pipe the results straight into `Test-JwksPublisher -Issuer`. |
| `Export-JwksSnapshot` / `Compare-JwksSnapshot` | Baseline a JWKS and diff it on a schedule: new key types, new members, `kid` changes, certificate expiry. This is a canary for the day Entra publishes its first `AKP` key. |
| `New-JwksPqcReport`: advertised algorithms | Flag when a provider's discovery document advertises a post-quantum signing algorithm (`id_token_signing_alg_values_supported`, or the OSKAN draft's `id_token_signing_alg_values_sorted`), before any post-quantum key appears at `jwks_uri`. |
| `Get-JwksTestCase`: second suite | Support [jwk-set-processing-tests](https://github.com/laxsharma/jwk-set-processing-tests) (BSD 3-Clause), the cases for draft-laxsharma-jose-jwk-set-processing. It adds malformed AKP keys and key set refetching. |
| `Start-JwksMockIssuer` | A local OIDC issuer that serves a JWKS containing an ML-DSA key and signs test tokens. Point a staging deployment of an app at it to test the whole flow. |

### Standards to watch

Where providers publish post-quantum keys is not settled. Three early, individual proposals would change it:

- [OSKAN](https://dickhardt.github.io/oskan/main.html) (draft 00, December 2026) puts keys for new algorithms in a second key set at a new discovery field (`keys_uri`, a placeholder name) and leaves `jwks_uri` unchanged for existing clients.
- [draft-demedeiros-oidc-crypto-agility](https://datatracker.ietf.org/doc/draft-demedeiros-oidc-crypto-agility/) adds an algorithm parameter to the `jwks_uri` request, so the key set returned depends on what the client asks for.
- [draft-campbell-accept-jwks](https://datatracker.ietf.org/doc/draft-campbell-accept-jwks/) (draft 00, December 2026) keeps one `jwks_uri` but lets a provider leave post-quantum keys out unless the request's `Accept` header names `application/jwks+json`.

A fourth draft covers the relying-party side: [draft-laxsharma-jose-jwk-set-processing](https://datatracker.ietf.org/doc/draft-laxsharma-jose-jwk-set-processing/) (draft 00, December 2026) would update RFC 7517 so that ignoring unusable keys is a MUST, not a SHOULD.

JwksProbe fetches keys from `jwks_uri` only, but it tells you when a provider publishes keys another way.

For a second key set advertised in discovery:

- `Test-JwksPublisher` reports a `keys_uri` in the discovery document as a JWKS017 Info finding.
- `New-JwksPqcReport` shows it against the provider, turns the report Amber while it is unassessed, and lists the week it first appears in the week-on-week changes.

To include the second key set, point `Test-JwksPublisher -Uri` or `New-JwksPqcReport -Uri` at it. Both accept any JWKS URL. `keys_uri` is a placeholder name in the draft, so the name JwksProbe looks for may change in a later version.

For keys that depend on the `Accept` header, `Test-JwksPublisher` and `New-JwksPqcReport` request `jwks_uri` twice: once the way existing apps do, and once naming `application/jwks+json`.

- `Test-JwksPublisher` reports key types found in only one of the two responses as a JWKS018 Info finding. It ignores different keys of the same type, which a key rotation can cause. The other rules check only the key set existing apps receive.
- `New-JwksPqcReport` shows post-quantum keys found only in the second response as "on request", and lists their first appearance as a High-impact change. They don't change the overall status, because existing apps don't receive them.

## About the test suite

The cases come from [cjpatton/jwt-ossification-tests](https://github.com/cjpatton/jwt-ossification-tests). That repository has no licence, so JwksProbe doesn't redistribute it. `Get-JwksTestCase` downloads the files from a pinned commit on first use and caches them under `~/.cache/JwksProbe` (or `%LOCALAPPDATA%\JwksProbe`, or `$env:JWKSPROBE_HOME`). Use `-Commit` to test against a newer revision, or `-Path` for a local checkout.

## Requirements

- PowerShell 7.2 or later (Windows, Linux, macOS)
- Network access to GitHub (test suite) and nuget.org (only for the Microsoft.IdentityModel verifier)

If another module (Az, Microsoft.Graph, ExchangeOnlineManagement) has already loaded Microsoft.IdentityModel into the session, JwksProbe tests that copy and tells you which version it is. .NET can't load two versions side by side. To test a specific version, start a fresh session.

## Development

```powershell
Invoke-Pester ./Tests                                   # Network-tagged tests fetch the suite; LocalHttp ones start a local listener
Invoke-ScriptAnalyzer -Path . -Recurse -Settings ./PSScriptAnalyzerSettings.psd1
```

## Licence

MIT
