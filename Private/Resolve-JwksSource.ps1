function Resolve-JwksSource {
    <#
        Turns the public parameter sets (-Uri, -Issuer, -TenantId, -Path, -Json) into
        the raw JWKS text plus where it came from and, for HTTP sources, response details.
    #>
    [CmdletBinding()]
    param(
        [string]$Uri,
        [string]$Issuer,
        [string]$TenantId,
        [string]$Path,
        [string]$Json,
        [ValidateSet('Global', 'USGov', 'China')][string]$Cloud = 'Global'
    )

    $result = [ordered]@{
        Source      = $null
        JwksUri     = $null
        Json        = $null
        ContentType = $null
        CacheControl = $null
        StatusCode  = $null
        Discovery   = $null
    }

    if ($Json) {
        $result.Source = 'Inline'
        $result.Json = $Json
        return [pscustomobject]$result
    }
    if ($Path) {
        $full = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).ProviderPath
        $result.Source = $full
        $result.Json = [IO.File]::ReadAllText($full)
        return [pscustomobject]$result
    }

    if ($TenantId) {
        $authority = @{ Global = 'https://login.microsoftonline.com'; USGov = 'https://login.microsoftonline.us'; China = 'https://login.partner.microsoftonline.cn' }[$Cloud]
        $Issuer = "$authority/$TenantId/v2.0"
    }

    if ($Issuer) {
        $discoveryUri = $Issuer.TrimEnd('/') + '/.well-known/openid-configuration'
        Write-Verbose "OIDC discovery: $discoveryUri"
        $doc = Invoke-RestMethod -Uri $discoveryUri -Method Get -ErrorAction Stop
        if (-not $doc.jwks_uri) { throw "OpenID configuration at '$discoveryUri' has no jwks_uri." }
        $result.Discovery = $doc
        $Uri = $doc.jwks_uri
    }

    if ($Uri) {
        Write-Verbose "Fetching JWKS: $Uri"
        $resp = Invoke-WebRequest -Uri $Uri -Method Get -ErrorAction Stop
        $result.Source = $Uri
        $result.JwksUri = $Uri
        $result.StatusCode = [int]$resp.StatusCode
        $result.ContentType = ($resp.Headers['Content-Type'] | Select-Object -First 1)
        $result.CacheControl = ($resp.Headers['Cache-Control'] | Select-Object -First 1)
        $content = $resp.Content
        if ($content -is [byte[]]) { $content = [Text.Encoding]::UTF8.GetString($content) }
        $result.Json = $content
        return [pscustomobject]$result
    }

    throw 'Specify one of -Uri, -Issuer, -TenantId, -Path or -Json.'
}
