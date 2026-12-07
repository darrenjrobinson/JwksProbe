function Invoke-JwksWebRequest {
    # Bounded GET: fixed timeout and a response size cap.
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Uri, [int]$TimeoutSec = 30, [int]$MaxBytes = 1MB)

    $resp = Invoke-WebRequest -Uri $Uri -Method Get -TimeoutSec $TimeoutSec -MaximumRedirection 5 -ErrorAction Stop
    $length = if ($resp.RawContentLength) { [long]$resp.RawContentLength } else { [Text.Encoding]::UTF8.GetByteCount([string]$resp.Content) }
    if ($length -gt $MaxBytes) { throw "Response from '$Uri' is $length bytes, over the $MaxBytes byte limit." }
    $resp
}

function Assert-JwksUri {
    # Discovery documents are untrusted input: only follow absolute http(s) URIs.
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$JwksUri, [Parameter(Mandatory)][string]$Issuer)

    $u = $null
    if (-not [Uri]::TryCreate($JwksUri, [UriKind]::Absolute, [ref]$u) -or $u.Scheme -notin 'http', 'https') {
        throw "Discovery document jwks_uri '$JwksUri' is not an absolute http(s) URI."
    }
    $i = $null
    if ([Uri]::TryCreate($Issuer, [UriKind]::Absolute, [ref]$i) -and $i.Host -ne $u.Host) {
        Write-Warning "jwks_uri host '$($u.Host)' differs from issuer host '$($i.Host)'."
    }
}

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
        $doc = (Invoke-JwksWebRequest -Uri $discoveryUri).Content | ConvertFrom-Json -ErrorAction Stop
        if (-not $doc.jwks_uri) { throw "OpenID configuration at '$discoveryUri' has no jwks_uri." }
        Assert-JwksUri -JwksUri $doc.jwks_uri -Issuer $Issuer
        $result.Discovery = $doc
        $Uri = $doc.jwks_uri
    }

    if ($Uri) {
        Write-Verbose "Fetching JWKS: $Uri"
        $resp = Invoke-JwksWebRequest -Uri $Uri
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
