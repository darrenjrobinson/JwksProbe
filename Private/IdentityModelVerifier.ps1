$script:IdentityModelPackages = @(
    'Microsoft.IdentityModel.Abstractions',
    'Microsoft.IdentityModel.Logging',
    'Microsoft.IdentityModel.Tokens',
    'Microsoft.IdentityModel.JsonWebTokens'
)

function Get-JwksProbeDataPath {
    $base = if ($env:JWKSPROBE_HOME) { $env:JWKSPROBE_HOME }
    elseif ($IsWindows) { Join-Path $env:LOCALAPPDATA 'JwksProbe' }
    else { Join-Path ($env:XDG_CACHE_HOME ? $env:XDG_CACHE_HOME : (Join-Path $HOME '.cache')) 'JwksProbe' }
    if (-not (Test-Path $base)) { $null = New-Item -ItemType Directory -Path $base -Force }
    $base
}

function Get-LoadedIdentityModelVersion {
    $a = [AppDomain]::CurrentDomain.GetAssemblies() | Where-Object { $_.GetName().Name -eq 'Microsoft.IdentityModel.JsonWebTokens' } | Select-Object -First 1
    if ($a) { $a.GetName().Version }
}

function Import-IdentityModel {
    <#
        Loads Microsoft.IdentityModel.* into the session. If another module (Az, Microsoft.Graph,
        ExchangeOnlineManagement) already loaded it, that copy is used: .NET cannot load a second
        version side by side in the default context, and testing what your session actually runs
        is arguably the point.
    #>
    [CmdletBinding()]
    param([string]$Version)

    $loaded = Get-LoadedIdentityModelVersion
    if ($loaded) {
        if ($Version -and -not $loaded.ToString().StartsWith($Version)) {
            Write-Warning "Microsoft.IdentityModel $loaded is already loaded in this session; using it instead of $Version. Start a fresh session to test another version."
        }
        return $loaded
    }

    $root = Join-Path (Get-JwksProbeDataPath) 'lib'
    if (-not $Version) {
        $Version = Get-ChildItem $root -Directory -ErrorAction SilentlyContinue |
            Sort-Object { [version]($_.Name -replace '-.*$', '') } -Descending |
            Select-Object -First 1 -ExpandProperty Name
    }
    if (-not $Version -or -not (Test-Path (Join-Path $root $Version))) {
        throw "Microsoft.IdentityModel is not installed for JwksProbe. Run Install-JwksProbeDependency first."
    }
    foreach ($pkg in $script:IdentityModelPackages) {
        Add-Type -Path (Join-Path $root "$Version/$pkg.dll") -ErrorAction Stop
    }
    Get-LoadedIdentityModelVersion
}

function Invoke-IdentityModelVerifier {
    <#
        Verifies a JWT against a JWKS the way an ASP.NET Core / Microsoft.Identity.Web app does:
        JsonWebKeySet -> GetSigningKeys() -> JsonWebTokenHandler.ValidateTokenAsync with default
        TokenValidationParameters (TryAllIssuerSigningKeys = true).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$JwksJson,
        [Parameter(Mandatory)][string]$Token,
        [string]$Issuer,
        [string]$Audience,
        [switch]$IgnoreLifetime,
        [hashtable]$Option
    )
    $trace = [System.Collections.Generic.List[string]]::new()
    try {
        $set = [Microsoft.IdentityModel.Tokens.JsonWebKeySet]::new($JwksJson)
    }
    catch {
        $inner = $_.Exception; while ($inner.InnerException) { $inner = $inner.InnerException }
        return New-VerifyResult $false "JWKS rejected by JsonWebKeySet: $($inner.Message)" $null @("JsonWebKeySet threw $($inner.GetType().Name)")
    }
    $keys = $set.GetSigningKeys()
    $trace.Add("JsonWebKeySet: $($set.Keys.Count) JWK(s) parsed, $($keys.Count) usable signing key(s)")

    $p = [Microsoft.IdentityModel.Tokens.TokenValidationParameters]::new()
    $p.IssuerSigningKeys = $keys
    if ($Issuer) { $p.ValidIssuer = $Issuer } else { $p.ValidateIssuer = $false }
    if ($Audience) { $p.ValidAudience = $Audience } else { $p.ValidateAudience = $false }
    if ($IgnoreLifetime) { $p.ValidateLifetime = $false }
    if ($Option) { foreach ($k in $Option.Keys) { $p.$k = $Option[$k] } }

    try {
        $r = [Microsoft.IdentityModel.JsonWebTokens.JsonWebTokenHandler]::new().ValidateTokenAsync($Token.Trim(), $p).GetAwaiter().GetResult()
    }
    catch {
        return New-VerifyResult $false "ValidateTokenAsync threw: $($_.Exception.Message)" $null $trace
    }
    if ($r.IsValid) {
        $kid = if ($r.SecurityToken) { $r.SecurityToken.Kid }
        return New-VerifyResult $true 'verified' $kid $trace
    }
    $msg = ($r.Exception.Message -split "`n")[0]
    $code = if ($msg -match '^(IDX\d+)') { $Matches[1] } else { $r.Exception.GetType().Name }
    New-VerifyResult $false "$code $msg" $null $trace
}
