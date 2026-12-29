@{
    RootModule        = 'JwksProbe.psm1'
    ModuleVersion     = '0.2.0'
    GUID              = 'b7d6a0f2-3c1e-4e8a-9a55-0c4f7e2d9b61'
    Author            = 'Darren Robinson'
    CompanyName       = 'Community'
    Copyright         = '(c) Darren Robinson. All rights reserved.'
    Description       = 'Find which OIDC apps and Entra ID Enterprise Application integrations will break when an identity provider adds post-quantum (ML-DSA) keys to its JWKS. Lints published JWK Sets (RFC 7517/7518) and tests JWT verifiers for ossification (rejecting the whole key set over one key they do not understand) using the jwt-ossification-tests suite. Built-in verifiers for a strict reference implementation and Microsoft.IdentityModel.'
    PowerShellVersion = '7.2'
    CompatiblePSEditions = @('Core')
    FunctionsToExport = @('Get-JwksKey', 'Test-JwksPublisher', 'Get-JwksTestCase', 'Test-JwksOssification', 'Install-JwksProbeDependency', 'New-JwksPqcReport')
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
    FormatsToProcess  = @('JwksProbe.Format.ps1xml')
    PrivateData       = @{
        PSData = @{
            Tags         = @('JWT', 'JWKS', 'JWK', 'JOSE', 'OIDC', 'OAuth', 'EntraID', 'Identity', 'PostQuantum', 'PQC', 'MLDSA', 'EnterpriseApplications', 'AzureAD', 'Security', 'RFC7517')
            LicenseUri   = 'https://github.com/darrenjrobinson/JwksProbe/blob/main/LICENSE'
            ProjectUri   = 'https://github.com/darrenjrobinson/JwksProbe'
            ReleaseNotes = 'New-JwksPqcReport: weekly post-quantum readiness report. New rules JWKS017 (second key set advertised in discovery) and JWKS018 (extra key types for clients that send Accept: application/jwks+json). Time and size limits on JWKS fetches. HPKE algorithms accepted; unknown AKP algorithms reported as Info. Full list: https://github.com/darrenjrobinson/JwksProbe/blob/main/CHANGELOG.md'
        }
    }
}
