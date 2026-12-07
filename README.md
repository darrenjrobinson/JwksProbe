# JwksProbe

A PowerShell module that checks JSON Web Key Sets (JWKS) from both sides:

- **Publisher side.** Lint what an identity provider publishes at its `jwks_uri`, against RFC 7517 and RFC 7518.
- **Relying-party side.** Test whether a JWT verifier ignores keys it doesn't understand, or rejects the entire key set because of one of them.

The second check is the important one right now. Identity providers are about to add post-quantum keys (ML-DSA, [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)) to their JWKS. [RFC 7517 section 5](https://www.rfc-editor.org/rfc/rfc7517#section-5) says relying parties *SHOULD ignore* JWKs with key types they don't understand. A relying party that rejects the whole set instead is **ossified**: the day its IdP adds an ML-DSA key, sign-in breaks. JwksProbe tells you which relying parties will break before that happens.

```powershell
Install-Module JwksProbe            # once published; until then: Import-Module ./JwksProbe.psd1

# What does my IdP publish, and what will trip up relying parties?
Test-JwksPublisher -TenantId contoso.onmicrosoft.com

# Does my verifier survive a post-quantum key in the JWKS?
Install-JwksProbeDependency                       # Microsoft.IdentityModel from nuget.org, hash-verified
Test-JwksOssification -Verifier MicrosoftIdentityModel -Summary
```

## Cmdlets

| Cmdlet | What it does |
| --- | --- |
| `Get-JwksKey` | Fetches a JWKS (`-Uri`, `-Issuer` via OIDC discovery, `-TenantId` for Entra, `-Path`, `-Json`) and decodes each key: type, size, curve, RFC 7638 thumbprint, x5c certificate details, and extension members. It returns unknown keys too, flagged as not understood. |
| `Test-JwksPublisher` | Runs 16 rules over a published JWKS. Findings include leaked private key material, symmetric keys, weak RSA, alg/kty mismatches, duplicate `kid`, x5c/x5t not matching the key, expired certificates, wrong-case `kty`, plain HTTP, and the info-level ossification risks (post-quantum or unknown key types, extension members). |
| `Get-JwksTestCase` | Loads the [jwt-ossification-tests](https://github.com/cjpatton/jwt-ossification-tests) suite: 60 cases, each a JWKS, a JWT, and the expected `verify`/`reject`. |
| `Test-JwksOssification` | Runs the suite against a verifier and classifies each deviation. |
| `Install-JwksProbeDependency` | Downloads Microsoft.IdentityModel.* from nuget.org, checks each package against nuget.org's published SHA-512, and caches it. The hash comes from the same host as the package, so it detects corruption, not a compromised nuget.org. |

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

## Example: Microsoft.IdentityModel 8.25.0 (default settings)

Result on PowerShell 7.7 / .NET 11, 2026-12-07: **45 Pass, 9 Ossified, 6 Unsafe.**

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
| JWKS004 | Error | Required members missing or malformed; wrong EC coordinate length |
| JWKS005 | Error | RSA modulus under 2048 bits |
| JWKS006 | Error | `alg` invalid for `kty`, or EC `alg`/`crv` mismatch |
| JWKS007 | Warning | Duplicate `kid` within one key type |
| JWKS008 | Warning | Key without `kid` |
| JWKS009 | Warning | Invalid `use`, invalid or duplicate `key_ops`, or both `use` and `key_ops` present |
| JWKS010 | Error | x5c leaf certificate doesn't match the key, or `x5t`/`x5t#S256` mismatch |
| JWKS011 | Warning | x5c leaf certificate expired or not yet valid |
| JWKS012 | Info | Extension (non-registered) members on the set or a key |
| JWKS013 | Info | Post-quantum (AKP), OKP, uncommon curve, or unknown key types: ossification risk |
| JWKS014 | Warning | `kty` with the wrong case (case-sensitive, so it's an unknown type) |
| JWKS015 | Error | JWKS fetched over plain HTTP |
| JWKS016 | Info | Unexpected Content-Type, no Cache-Control, a redirected `jwks_uri`, or a `jwks_uri` on a different host from the issuer |

## About the test suite

The cases come from [cjpatton/jwt-ossification-tests](https://github.com/cjpatton/jwt-ossification-tests). That repository has no licence, so JwksProbe doesn't redistribute it. `Get-JwksTestCase` downloads the files from a pinned commit on first use and caches them under `~/.cache/JwksProbe` (or `%LOCALAPPDATA%\JwksProbe`, or `$env:JWKSPROBE_HOME`). Use `-Commit` to test against a newer revision, or `-Path` for a local checkout.

## Requirements

- PowerShell 7.2 or later (Windows, Linux, macOS)
- Network access to GitHub (test suite) and nuget.org (only for the Microsoft.IdentityModel verifier)

If another module (Az, Microsoft.Graph, ExchangeOnlineManagement) has already loaded Microsoft.IdentityModel into the session, JwksProbe tests that copy and tells you which version it is. .NET can't load two versions side by side. To test a specific version, start a fresh session.

## Development

```powershell
Invoke-Pester ./Tests                                   # 18 tests; the Network-tagged ones fetch the suite
Invoke-ScriptAnalyzer -Path . -Recurse -Settings ./PSScriptAnalyzerSettings.psd1
```

## Licence

MIT
