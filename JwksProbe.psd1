@{
    RootModule        = 'JwksProbe.psm1'
    ModuleVersion     = '0.1.0'
    GUID              = 'b7d6a0f2-3c1e-4e8a-9a55-0c4f7e2d9b61'
    Author            = 'Darren Robinson'
    CompanyName       = 'Community'
    Copyright         = '(c) Darren Robinson. All rights reserved.'
    Description       = 'Probe JSON Web Key Sets from both sides: lint what an identity provider publishes (RFC 7517/7518), and test whether a JWT verifier ignores keys it does not understand instead of rejecting the whole set, using the jwt-ossification-tests suite. Built-in verifiers for a strict reference implementation and Microsoft.IdentityModel.'
    PowerShellVersion = '7.2'
    CompatiblePSEditions = @('Core')
    FunctionsToExport = @('Get-JwksKey', 'Test-JwksPublisher', 'Get-JwksTestCase', 'Test-JwksOssification', 'Install-JwksProbeDependency')
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
    FormatsToProcess  = @('JwksProbe.Format.ps1xml')
    PrivateData       = @{
        PSData = @{
            Tags         = @('JWT', 'JWKS', 'JWK', 'JOSE', 'OIDC', 'OAuth', 'EntraID', 'Identity', 'PostQuantum', 'MLDSA', 'Security', 'RFC7517')
            LicenseUri   = 'https://github.com/darrenjrobinson/JwksProbe/blob/main/LICENSE'
            ProjectUri   = 'https://github.com/darrenjrobinson/JwksProbe'
            ReleaseNotes = 'Initial release.'
        }
    }
}
