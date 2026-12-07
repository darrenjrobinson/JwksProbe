# Changelog

## Unreleased

- JWKS and OIDC discovery fetches now have a 30 s timeout and a 1 MB response limit.
- Discovery `jwks_uri` must be an absolute http(s) URI; a host differing from the issuer's warns.
- `Install-JwksProbeDependency` picks the latest stable version by version order and validates `-Version`.
- Documented that the nuget.org hash check does not defend against a compromised nuget.org.

## 0.1.0 - 2026-12-07

- `Get-JwksKey`, `Test-JwksPublisher` (16 rules), `Get-JwksTestCase`, `Test-JwksOssification`, `Install-JwksProbeDependency`.
- Built-in verifiers: Reference (strict RFC 7515 Appendix D selection) and Microsoft.IdentityModel; bring-your-own via scriptblock or external command.
- Test suite: cjpatton/jwt-ossification-tests @ b4abfe5 (downloaded at runtime, not redistributed).
