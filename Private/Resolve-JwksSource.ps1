function Invoke-JwksWebRequest {
    <#
        Bounded GET for untrusted endpoints. Streams the body and stops reading as soon as
        MaxBytes is exceeded, so a large or chunked (no Content-Length) response cannot
        exhaust memory. The limit applies to decoded bytes, which also caps gzip/brotli
        expansion. One timeout covers the whole exchange, headers and body.
        Returns the body as a decoded string regardless of the response Content-Type.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Uri,
        [int]$TimeoutSec = 30,
        [long]$MaxBytes = 1MB,
        [string]$Accept = 'application/json, application/jwk-set+json;q=0.9, */*;q=0.1'
    )

    $handler = [System.Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $true
    $handler.MaxAutomaticRedirections = 5
    $handler.AutomaticDecompression = [System.Net.DecompressionMethods]::All
    $client = [System.Net.Http.HttpClient]::new($handler)
    $client.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan   # governed by $cts instead
    $cts = [System.Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds($TimeoutSec))
    $resp = $null; $stream = $null
    try {
        $req = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $Uri)
        $req.Headers.Accept.ParseAdd($Accept)
        # HttpClient sends no User-Agent by default; some WAF/CDN-fronted IdPs refuse such requests.
        $ver = if ($MyInvocation.MyCommand.Module) { $MyInvocation.MyCommand.Module.Version } else { '0.0' }
        $req.Headers.UserAgent.ParseAdd("JwksProbe/$ver")
        try {
            $resp = $client.SendAsync($req, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead, $cts.Token).GetAwaiter().GetResult()
        }
        catch [System.Threading.Tasks.TaskCanceledException] { throw "Request to '$Uri' timed out after $TimeoutSec s." }
        if (-not $resp.IsSuccessStatusCode) { throw "GET '$Uri' returned HTTP $([int]$resp.StatusCode) $($resp.ReasonPhrase)." }

        $declared = $resp.Content.Headers.ContentLength
        if ($null -ne $declared -and $declared -gt $MaxBytes) {
            throw "Response from '$Uri' declares $declared bytes, over the $MaxBytes byte limit."
        }

        $stream = $resp.Content.ReadAsStreamAsync($cts.Token).GetAwaiter().GetResult()
        $buffer = [byte[]]::new(16KB)
        $body = [System.IO.MemoryStream]::new()
        try {
            while (($n = $stream.ReadAsync($buffer, 0, $buffer.Length, $cts.Token).GetAwaiter().GetResult()) -gt 0) {
                if ($body.Length + $n -gt $MaxBytes) { throw "Response from '$Uri' exceeded the $MaxBytes byte limit; download aborted." }
                $body.Write($buffer, 0, $n)
            }
        }
        catch [System.OperationCanceledException] { throw "Reading the response from '$Uri' timed out after $TimeoutSec s." }

        $contentType = if ($resp.Content.Headers.ContentType) { $resp.Content.Headers.ContentType.ToString() }
        [pscustomobject]@{
            StatusCode   = [int]$resp.StatusCode
            FinalUri     = $resp.RequestMessage.RequestUri.AbsoluteUri
            Content      = ConvertFrom-HttpBody -Bytes $body.ToArray() -ContentType $contentType
            ContentType  = $contentType
            CacheControl = if ($resp.Headers.CacheControl) { $resp.Headers.CacheControl.ToString() }
            Vary         = @($resp.Headers.Vary)
            Length       = $body.Length
        }
    }
    finally {
        if ($stream) { $stream.Dispose() }
        if ($resp) { $resp.Dispose() }
        $cts.Dispose(); $client.Dispose()
    }
}

function ConvertFrom-HttpBody {
    <#
        Decodes a response body to text whatever Content-Type it was served with
        (application/octet-stream, text/plain, missing). JSON is UTF-8 (RFC 8259 section 8.1);
        an explicit charset is honoured when .NET knows it, and a BOM is dropped.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Bytes, [string]$ContentType)

    $encoding = [Text.UTF8Encoding]::new($false)
    if ($ContentType -match 'charset\s*=\s*"?([^";\s]+)') {
        try { $encoding = [Text.Encoding]::GetEncoding($Matches[1]) } catch { Write-Verbose "Unknown charset '$($Matches[1])'; using UTF-8." }
    }
    $text = $encoding.GetString($Bytes)
    $text.TrimStart([char]0xFEFF)
}

function Assert-JwksUri {
    # Discovery documents are untrusted input: only follow absolute http(s) URIs.
    # Returns $true when the jwks_uri host differs from the issuer's (common and legitimate,
    # e.g. Google: accounts.google.com -> www.googleapis.com), so callers can report it.
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$JwksUri, [Parameter(Mandatory)][string]$Issuer)

    $u = $null
    if (-not [Uri]::TryCreate($JwksUri, [UriKind]::Absolute, [ref]$u) -or $u.Scheme -notin 'http', 'https') {
        throw "Discovery document jwks_uri '$JwksUri' is not an absolute http(s) URI."
    }
    $i = $null
    if ([Uri]::TryCreate($Issuer, [UriKind]::Absolute, [ref]$i) -and $i.Host -ne $u.Host) {
        Write-Verbose "jwks_uri host '$($u.Host)' differs from issuer host '$($i.Host)'."
        return $true
    }
    $false
}

function Resolve-JwksSource {
    <#
        Turns the public parameter sets (-Uri, -Issuer, -TenantId, -Path, -Json) into
        the raw JWKS text plus where it came from and, for HTTP sources, response details.
        With -IncludeFullSet, an HTTP source is requested a second time with an Accept header that
        names application/jwks+json. A failure there is recorded in FullSetError and never thrown.
    #>
    [CmdletBinding()]
    param(
        [string]$Uri,
        [string]$Issuer,
        [string]$TenantId,
        [string]$Path,
        [string]$Json,
        [ValidateSet('Global', 'USGov', 'China')][string]$Cloud = 'Global',
        [switch]$IncludeFullSet
    )

    $result = [ordered]@{
        Source      = $null
        JwksUri     = $null
        FinalUri    = $null
        JwksUriHostDiffers = $false
        Json        = $null
        ContentType = $null
        CacheControl = $null
        StatusCode  = $null
        Discovery   = $null
        KeysUri     = $null
        Vary        = @()
        FullSetJson = $null
        FullSetVary = @()
        FullSetError = $null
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
        # Content is always a decoded string (see ConvertFrom-HttpBody), even when served as application/octet-stream.
        $doc = (Invoke-JwksWebRequest -Uri $discoveryUri).Content | ConvertFrom-Json -ErrorAction Stop
        if (-not $doc.jwks_uri) { throw "OpenID configuration at '$discoveryUri' has no jwks_uri." }
        $result.JwksUriHostDiffers = Assert-JwksUri -JwksUri $doc.jwks_uri -Issuer $Issuer
        $result.Discovery = $doc
        # A second key set for new algorithms (OSKAN draft). Recorded so callers can report it;
        # it is untrusted input and is never fetched from here.
        $second = $doc.($script:SecondKeySetMember)
        if ($second -is [string] -and $second.Trim()) { $result.KeysUri = $second.Trim() }
        $Uri = $doc.jwks_uri
    }

    if ($Uri) {
        Write-Verbose "Fetching JWKS: $Uri"
        $resp = Invoke-JwksWebRequest -Uri $Uri
        $result.Source = $Uri
        $result.JwksUri = $Uri
        $result.FinalUri = $resp.FinalUri
        $result.StatusCode = $resp.StatusCode
        $result.ContentType = $resp.ContentType
        $result.CacheControl = $resp.CacheControl
        $result.Json = $resp.Content
        $result.Vary = $resp.Vary
        if ($IncludeFullSet) {
            try {
                $full = Invoke-JwksWebRequest -Uri $Uri -Accept $script:FullSetAccept
                $result.FullSetJson = $full.Content
                $result.FullSetVary = $full.Vary
            }
            catch { $result.FullSetError = $_.Exception.Message }
        }
        return [pscustomobject]$result
    }

    throw 'Specify one of -Uri, -Issuer, -TenantId, -Path or -Json.'
}

function Read-JwksKeySet {
    <#
        Parses one JWKS response and decodes each of its keys once (Get-JwkInfo). The lint rules, the
        Accept comparison and the report all read this one result: decoding is the slow part, and a
        1 MB response can hold tens of thousands of keys.
        Invalid JSON and a document without a "keys" array are recorded (ParseError, HasKeysArray),
        not thrown. Elements and Infos have one entry per member of "keys", in the same order: the
        JSON element and what Get-JwkInfo made of it.
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Json, [string]$Source)

    $root = $null; $parseError = $null; $elements = @(); $infos = @()
    try { $root = ConvertFrom-JwksJson $Json } catch { $parseError = $_.Exception.Message }
    $keys = if ($null -ne $root -and $root.ValueKind -eq 'Object') { Get-JsonMember $root 'keys' }
    $hasKeysArray = $null -ne $keys -and $keys.ValueKind -eq 'Array'
    if ($hasKeysArray) {
        $elements = @($keys.EnumerateArray())
        $i = 0
        $infos = @(foreach ($k in $elements) { Get-JwkInfo -Jwk $k -Index $i -Source $Source; $i++ })
    }
    [pscustomobject]@{ Root = $root; ParseError = $parseError; HasKeysArray = $hasKeysArray; Elements = $elements; Infos = $infos }
}

function Compare-JwksFullSet {
    <#
        Finds key types that clients sending Accept: application/jwks+json get and others do not (Added),
        and the reverse (Missing). Returns $null when there was no second request.
        -KeySet is the default response, already decoded (Read-JwksKeySet), so only the second response
        is decoded here.
        Key types are compared, not individual keys: during a rotation, or when a provider's servers
        are briefly out of step, two requests can return different keys of the same type whatever the
        Accept header (seen on Entra, December 2026).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Source, [Parameter(Mandatory)]$KeySet)

    $failed = { param($Message) [pscustomobject]@{ Error = $Message; Added = @(); Missing = @(); VariesOnAccept = $false } }
    if ($Source.FullSetError) { return & $failed $Source.FullSetError }
    if ($null -eq $Source.FullSetJson) { return }

    # Why a decoded response is not a key set. Nothing when it is one.
    $problem = { param($Set) if ($Set.ParseError) { $Set.ParseError } elseif (-not $Set.HasKeysArray) { 'The response has no "keys" array.' } }
    # An AKP key's type is only complete with its alg, and an EC or OKP key's with its crv.
    # Those members mean nothing on other key types, so they are left out there.
    $kind = { param($Info) "$($Info.Kty)|$(if ($Info.Kty -cin 'EC', 'OKP') { $Info.Crv } elseif ($Info.Kty -ceq 'AKP') { $Info.Alg })" }

    # A malformed default set is also reported as JWKS001. It must count as a failed comparison here, or
    # the report would take the absence of extra keys as their removal.
    $why = & $problem $KeySet
    if ($why) { return & $failed "The default response is not a key set: $why" }
    try { $fullSet = Read-JwksKeySet -Json $Source.FullSetJson -Source $Source.Source } catch { return & $failed $_.Exception.Message }
    $why = & $problem $fullSet
    if ($why) { return & $failed $why }
    $default = $KeySet.Infos
    $full = $fullSet.Infos

    # Hash sets, because a 1 MB response can hold tens of thousands of keys.
    $defaultKinds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($i in $default) { $null = $defaultKinds.Add((& $kind $i)) }
    $fullKinds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($i in $full) { $null = $fullKinds.Add((& $kind $i)) }
    $varies = { param($Vary) [bool](@($Vary | Where-Object { $_ -in 'Accept', '*' }).Count) }
    [pscustomobject]@{
        Error          = $null
        Added          = @($full | Where-Object { -not $defaultKinds.Contains((& $kind $_)) })
        Missing        = @($default | Where-Object { -not $fullKinds.Contains((& $kind $_)) })
        VariesOnAccept = (& $varies $Source.Vary) -and (& $varies $Source.FullSetVary)
    }
}
