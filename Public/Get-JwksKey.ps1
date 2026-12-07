function Get-JwksKey {
    <#
    .SYNOPSIS
        Fetches a JWK Set and returns one object per key.
    .DESCRIPTION
        Accepts a JWKS URI, an OIDC issuer (resolved through .well-known/openid-configuration),
        an Entra tenant, a file or inline JSON. Each key is decoded into type, size, curve,
        RFC 7638 thumbprint, X.509 details and any extension (non-registered) members.
        Keys the module does not understand are returned too, flagged, never dropped.
    .PARAMETER Uri
        The jwks_uri itself.
    .PARAMETER Issuer
        OIDC issuer; the jwks_uri is read from its discovery document.
    .PARAMETER TenantId
        Entra tenant ID or domain (e.g. contoso.onmicrosoft.com, common, organizations).
    .PARAMETER Cloud
        Entra national cloud for -TenantId.
    .EXAMPLE
        Get-JwksKey -TenantId common | Format-Table Kid, Kty, KeySize, CertNotAfter, ExtensionMembers
    .EXAMPLE
        Get-JwksKey -Issuer https://accounts.google.com
    .EXAMPLE
        Get-JwksKey -Path ./jwks.json
    #>
    [CmdletBinding(DefaultParameterSetName = 'Uri')]
    param(
        [Parameter(ParameterSetName = 'Uri', Mandatory, Position = 0)][string]$Uri,
        [Parameter(ParameterSetName = 'Issuer', Mandatory)][string]$Issuer,
        [Parameter(ParameterSetName = 'Tenant', Mandatory)][string]$TenantId,
        [Parameter(ParameterSetName = 'Tenant')][ValidateSet('Global', 'USGov', 'China')][string]$Cloud = 'Global',
        [Parameter(ParameterSetName = 'Path', Mandatory)][string]$Path,
        [Parameter(ParameterSetName = 'Json', Mandatory, ValueFromPipeline)][string]$Json
    )
    process {
        $src = Resolve-JwksSource -Uri $Uri -Issuer $Issuer -TenantId $TenantId -Cloud $Cloud -Path $Path -Json $Json
        $root = ConvertFrom-JwksJson $src.Json
        $keys = Get-JsonMember $root 'keys'
        if ($root.ValueKind -ne 'Object' -or $null -eq $keys -or $keys.ValueKind -ne 'Array') {
            throw "Not a JWK Set: no top-level 'keys' array (RFC 7517 section 5)."
        }
        $i = 0
        foreach ($k in $keys.EnumerateArray()) {
            Get-JwkInfo -Jwk $k -Index $i -Source $src.Source
            $i++
        }
    }
}

function Get-JwkInfo {
    param([System.Text.Json.JsonElement]$Jwk, [int]$Index, [string]$Source)

    $str = { param($n) try { Get-JsonString $Jwk $n } catch { '<invalid>' } }
    $isObj = $Jwk.ValueKind -eq 'Object'
    $kty = if ($isObj) { & $str 'kty' }
    $info = [ordered]@{
        PSTypeName       = 'JwksProbe.Key'
        Index            = $Index
        Kid              = if ($isObj) { & $str 'kid' }
        Kty              = $kty
        Alg              = if ($isObj) { & $str 'alg' }
        Use              = if ($isObj) { & $str 'use' }
        KeyOps           = $null
        Crv              = if ($isObj) { & $str 'crv' }
        KeySize          = $null
        Thumbprint       = if ($isObj) { Get-JwkThumbprint $Jwk }
        X5t              = if ($isObj) { & $str 'x5t' }
        CertSubject      = $null
        CertIssuer       = $null
        CertNotBefore    = $null
        CertNotAfter     = $null
        HasPrivateMaterial = $false
        Understood       = $false
        ExtensionMembers = @()
        Source           = $Source
        Raw              = if ($isObj) { ConvertTo-PlainObject $Jwk } else { $Jwk.GetRawText() }
    }
    if (-not $isObj) { return [pscustomobject]$info }

    $names = @($Jwk.EnumerateObject() | ForEach-Object Name)
    $info.ExtensionMembers = @($names | Where-Object { $script:RegisteredJwkMembers -cnotcontains $_ })
    $info.HasPrivateMaterial = [bool](@($names | Where-Object { $script:PrivateJwkMembers -ccontains $_ }).Count)
    $info.Understood = $script:KnownKty -ccontains $kty

    $ops = Get-JsonMember $Jwk 'key_ops'
    if ($null -ne $ops -and $ops.ValueKind -eq 'Array') { $info.KeyOps = @($ops.EnumerateArray() | ForEach-Object { $_.ToString() }) }

    try {
        switch -CaseSensitive ($kty) {
            'RSA' {
                $n = ConvertFrom-Base64Url (Get-JsonString $Jwk 'n')
                $i = 0; while ($i -lt $n.Length - 1 -and $n[$i] -eq 0) { $i++ }
                $bits = ($n.Length - $i) * 8; $b = $n[$i]; while ($bits -gt 0 -and $b -ne 0 -and ($b -band 0x80) -eq 0) { $b = $b -shl 1; $bits-- }
                $info.KeySize = $bits
            }
            'EC' { $info.KeySize = @{ 'P-256' = 256; 'P-384' = 384; 'P-521' = 521; 'secp256k1' = 256 }[$info.Crv] }
            'OKP' { $info.KeySize = @{ Ed25519 = 256; Ed448 = 456; X25519 = 256; X448 = 448 }[$info.Crv] }
            'oct' { $info.KeySize = (ConvertFrom-Base64Url (Get-JsonString $Jwk 'k')).Length * 8 }
            'AKP' { $info.KeySize = (ConvertFrom-Base64Url (Get-JsonString $Jwk 'pub')).Length * 8 }
        }
    }
    catch { Write-Verbose $_.Exception.Message }

    $x5c = Get-JsonMember $Jwk 'x5c'
    if ($null -ne $x5c -and $x5c.ValueKind -eq 'Array' -and $x5c.GetArrayLength() -gt 0) {
        try {
            $cert = ConvertTo-X509Certificate ([Convert]::FromBase64String($x5c[0].GetString()))
            $info.CertSubject = $cert.Subject
            $info.CertIssuer = $cert.Issuer
            $info.CertNotBefore = $cert.NotBefore.ToUniversalTime()
            $info.CertNotAfter = $cert.NotAfter.ToUniversalTime()
        }
        catch { Write-Verbose $_.Exception.Message }
    }
    [pscustomobject]$info
}
