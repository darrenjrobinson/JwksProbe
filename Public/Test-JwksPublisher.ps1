function Test-JwksPublisher {
    <#
    .SYNOPSIS
        Lints a published JWK Set for RFC 7517/7518 problems and relying-party ossification risk.
    .DESCRIPTION
        The publisher-side half of JwksProbe. Checks a JWKS (from a URI, OIDC issuer, Entra tenant,
        file or JSON) and returns one finding per problem:

          JWKS001 Error     Not a JWK Set (no "keys" array)
          JWKS002 Critical  Private key material published
          JWKS003 Critical  Symmetric (oct) key published
          JWKS004 Error     Required members missing or malformed for the key type, or an EC coordinate
                            or AKP public key of the wrong length (Warning for composite algorithms,
                            which are still a draft)
          JWKS005 Error     RSA modulus under 2048 bits
          JWKS006 Error     alg inconsistent with kty / crv
          JWKS007 Warning   Duplicate kid within the same key type
          JWKS008 Warning   Key has no kid
          JWKS009 Warning   use / key_ops invalid, duplicated, or both present
          JWKS010 Error     x5c leaf certificate does not match the key, or x5t / x5t#S256 mismatch
          JWKS011 Warning   x5c leaf certificate expired or not yet valid
          JWKS012 Info      Extension (non-registered) members present
          JWKS013 Info      Key types relying parties may not understand (AKP, OKP, unknown), and
                            AKP algorithms that are not registered yet
          JWKS014 Warning   kty uses wrong case
          JWKS015 Error     JWKS fetched over plain HTTP
          JWKS016 Info      Unexpected Content-Type, no Cache-Control, redirect, or jwks_uri on another host
          JWKS017 Info      Discovery document advertises a second key set (keys_uri) that was not checked
          JWKS018 Info      Clients that send Accept: application/jwks+json get different key types,
                            or that could not be checked (draft-campbell-accept-jwks)

        For an HTTP source the JWKS is requested twice: once as existing apps request it, which every
        other rule checks, and once naming application/jwks+json, for JWKS018 only.

        Info findings JWKS012/013 are not errors: RFC 7517 says relying parties must ignore members
        they do not understand (section 4) and should ignore key types they do not understand
        (section 5). They mark exactly where a relying party that does neither would break; pair them with
        Test-JwksOssification to find out whether yours does.
    .PARAMETER MinimumSeverity
        Drop findings below this severity.
    .EXAMPLE
        Test-JwksPublisher -TenantId contoso.onmicrosoft.com
    .EXAMPLE
        Test-JwksPublisher -Issuer https://accounts.google.com -MinimumSeverity Warning
    #>
    [CmdletBinding(DefaultParameterSetName = 'Uri')]
    param(
        [Parameter(ParameterSetName = 'Uri', Mandatory, Position = 0)][string]$Uri,
        [Parameter(ParameterSetName = 'Issuer', Mandatory)][string]$Issuer,
        [Parameter(ParameterSetName = 'Tenant', Mandatory)][string]$TenantId,
        [Parameter(ParameterSetName = 'Tenant')][ValidateSet('Global', 'USGov', 'China')][string]$Cloud = 'Global',
        [Parameter(ParameterSetName = 'Path', Mandatory)][string]$Path,
        [Parameter(ParameterSetName = 'Json', Mandatory, ValueFromPipeline)][string]$Json,
        [ValidateSet('Info', 'Warning', 'Error', 'Critical')][string]$MinimumSeverity = 'Info'
    )
    process {
        $src = Resolve-JwksSource -Uri $Uri -Issuer $Issuer -TenantId $TenantId -Cloud $Cloud -Path $Path -Json $Json -IncludeFullSet
        $rank = @{ Info = 0; Warning = 1; Error = 2; Critical = 3 }
        Get-JwksLintFinding -Source $src | Where-Object { $rank[$_.Severity] -ge $rank[$MinimumSeverity] } |
            Sort-Object { - $rank[$_.Severity] }, RuleId
    }
}

function Get-JwksLintFinding {
    # Runs every rule over an already-resolved source (Resolve-JwksSource output), so callers
    # that also decode the keys (New-JwksPqcReport) lint exactly the copy they decoded.
    # Such a caller passes what it already has, so nothing is decoded twice: -KeySet (Read-JwksKeySet
    # output for the source) and -FullSetComparison (Compare-JwksFullSet output, which may be $null).
    param([Parameter(Mandatory)]$Source, $KeySet, $FullSetComparison)
    $src = $Source
    $set = if ($KeySet) { $KeySet } else { Read-JwksKeySet -Json $src.Json -Source $src.Source }
    $findings = [System.Collections.Generic.List[psobject]]::new()
    $add = {
        param($Id, $Severity, $Kid, $Message, $Reference)
        $findings.Add([pscustomobject]@{
                PSTypeName = 'JwksProbe.Finding'
                RuleId     = $Id
                Severity   = $Severity
                Kid        = $Kid
                Message    = $Message
                Reference  = $Reference
                Source     = $src.Source
            })
    }

    if ($src.JwksUri) {
        $served = if ($src.FinalUri) { $src.FinalUri } else { $src.JwksUri }
        if (([uri]$served).Scheme -ne 'https') { & $add 'JWKS015' 'Error' $null "JWKS is served over plain HTTP ($served); keys can be substituted in transit." 'RFC 7517 section 9.3' }
        if ($src.FinalUri -and $src.FinalUri -ne ([uri]$src.JwksUri).AbsoluteUri) { & $add 'JWKS016' 'Info' $null "jwks_uri redirects to '$($src.FinalUri)'; relying parties that do not follow redirects will fail to fetch keys." 'RFC 7517 section 8.5' }
        if ($src.JwksUriHostDiffers) { & $add 'JWKS016' 'Info' $null "jwks_uri host '$(([uri]$src.JwksUri).Host)' differs from the issuer host. Common and legitimate, but confirm the host is controlled by the issuer." 'OpenID Connect Discovery section 3' }
        $ct = ($src.ContentType -split ';')[0].Trim()
        if ($ct -notin 'application/json', 'application/jwk-set+json', $script:FullSetMediaType) { & $add 'JWKS016' 'Info' $null "Content-Type is '$($src.ContentType)'; expected application/json or application/jwk-set+json." 'RFC 7517 section 8.5.1' }
        if (-not $src.CacheControl) { & $add 'JWKS016' 'Info' $null 'No Cache-Control header; relying parties cannot tell how long to cache keys, which affects rotation.' 'OpenID Connect Core section 10.1.1' }
    }
    if ($src.KeysUri) {
        & $add 'JWKS017' 'Info' $null "Discovery document advertises a second key set: $($script:SecondKeySetMember) '$($src.KeysUri)'. It was not checked. Keys for new algorithms, including post-quantum keys, may be published there and not at jwks_uri; check it with -Uri." 'OpenID OSKAN draft 00 section 3.1'
    }
    $diff = if ($PSBoundParameters.ContainsKey('FullSetComparison')) { $FullSetComparison } else { Compare-JwksFullSet -Source $src -KeySet $set }
    $draft = 'draft-campbell-accept-jwks-00 section 3.3'
    if ($diff.Error) { & $add 'JWKS018' 'Info' $null "Could not check whether clients that send Accept: $($script:FullSetMediaType) get extra key types: $($diff.Error)" $draft }
    elseif ($diff.Added.Count -or $diff.Missing.Count) {
        $list = { param($Keys) @($Keys | ForEach-Object { "$(if ($_.Kid) { $_.Kid } else { '(no kid)' }) ($(Get-PqcKeyLabel $_))" }) -join ', ' }
        if ($diff.Added.Count) { & $add 'JWKS018' 'Info' $null "Clients that send Accept: $($script:FullSetMediaType) get extra key types: $(& $list $diff.Added). Apps that do not send it are unaffected. These keys were not checked by the other rules." $draft }
        if ($diff.Missing.Count) { & $add 'JWKS018' 'Info' $null "There are key types that clients sending Accept: $($script:FullSetMediaType) do not get: $(& $list $diff.Missing). The draft expects them to receive the complete key set." $draft }
        if (-not $diff.VariesOnAccept) { & $add 'JWKS018' 'Info' $null 'The key set differs by Accept header but the responses do not both include Vary: Accept, so a shared cache could give one kind of client the other kind''s keys.' $draft }
    }

    if ($set.ParseError) { & $add 'JWKS001' 'Error' $null "Not valid JSON: $($set.ParseError)" 'RFC 7517 section 5' }
    elseif (-not $set.HasKeysArray) { & $add 'JWKS001' 'Error' $null 'Top-level object has no "keys" array.' 'RFC 7517 section 5' }
    else {
        $topExt = @($set.Root.EnumerateObject() | Where-Object Name -cne 'keys' | ForEach-Object Name)
        if ($topExt) { & $add 'JWKS012' 'Info' $null "JWK Set has extension members: $($topExt -join ', ')." 'RFC 7517 section 5' }

        $seen = @{}
        for ($idx = 0; $idx -lt $set.Infos.Count; $idx++) {
            $k = $set.Elements[$idx]
            $info = $set.Infos[$idx]
            $id = if ($info.Kid) { $info.Kid } else { "keys[$idx]" }
            if ($k.ValueKind -ne 'Object') { & $add 'JWKS004' 'Error' $id "Entry is $($k.ValueKind), not a JWK object." 'RFC 7517 section 5'; continue }

            $kty = $info.Kty
            if ($null -eq $kty -or $kty -eq '<invalid>') { & $add 'JWKS004' 'Error' $id 'Missing or non-string "kty".' 'RFC 7517 section 4.1'; continue }

            $ci = $script:KnownKty | Where-Object { $_ -eq $kty -and $_ -cne $kty }
            if ($ci) { & $add 'JWKS014' 'Warning' $id "kty '$kty' should be '$ci'; kty values are case-sensitive, so relying parties treat this as an unknown key type." 'RFC 7517 section 4.1' }

            if ($info.HasPrivateMaterial) {
                $priv = @($k.EnumerateObject() | Where-Object { $script:PrivateJwkMembers -ccontains $_.Name } | ForEach-Object Name)
                if ($script:KnownKty -ccontains $kty -and $kty -cne 'oct') { & $add 'JWKS002' 'Critical' $id "Private key members published: $($priv -join ', '). Rotate this key now." 'RFC 7517 section 9.2' }
                elseif ($script:KnownKty -cnotcontains $kty) { & $add 'JWKS002' 'Warning' $id "Unknown key type uses member name(s) registered for private key material: $($priv -join ', '). Check nothing secret is published." 'RFC 7517 section 9.2' }
            }
            if ($kty -ceq 'oct') { & $add 'JWKS003' 'Critical' $id 'Symmetric key in a public JWKS. Anyone can forge tokens with it.' 'RFC 7518 section 6.4' }

            if ($script:KnownKty -cnotcontains $kty) {
                if (-not $ci) { & $add 'JWKS013' 'Info' $id "Unknown kty '$kty'. Compliant relying parties ignore it; ossified ones reject the whole set." 'RFC 7517 section 5' }
            }
            elseif ($kty -cin 'AKP', 'OKP') {
                & $add 'JWKS013' 'Info' $id "kty '$kty' ($($info.Alg ?? $info.Crv)) is not supported by many relying parties. Compliant ones ignore it; ossified ones reject the whole set." 'RFC 7517 section 5'
            }

            if ($script:RequiredJwkMembers.ContainsKey($kty) -and $script:KnownKty -ccontains $kty) {
                foreach ($m in $script:RequiredJwkMembers[$kty]) {
                    try { $v = Get-JsonString $k $m; if ($null -eq $v) { & $add 'JWKS004' 'Error' $id "$kty key is missing required member '$m'." 'RFC 7518 section 6' } elseif ($m -cin 'n', 'e', 'x', 'y', 'k', 'pub') { $null = ConvertFrom-Base64Url $v } }
                    catch { & $add 'JWKS004' 'Error' $id "Member '$m' is malformed: $($_.Exception.Message)" 'RFC 7518 section 6' }
                }
            }
            if ($kty -ceq 'AKP' -and $script:AkpPubLen.Keys -ccontains $info.Alg) {
                $need = $script:AkpPubLen[$info.Alg]
                $len = $null
                # A missing or malformed pub is already reported above.
                try { $pub = Get-JsonString $k 'pub'; if ($null -ne $pub) { $len = (ConvertFrom-Base64Url $pub).Length } } catch { Write-Verbose $_.Exception.Message }
                if ($null -ne $len -and $len -ne $need) {
                    if ($script:RegisteredAkpAlg -ccontains $info.Alg) { & $add 'JWKS004' 'Error' $id "AKP 'pub' is $len bytes; $($info.Alg) needs $need." 'RFC 9964; FIPS 204 table 2' }
                    else { & $add 'JWKS004' 'Warning' $id "AKP 'pub' is $len bytes; $($info.Alg) needs $need. The algorithm is still a draft, so the key may follow another version of it." 'draft-ietf-jose-pq-composite-sigs-07 section 4.1' }
                }
            }
            if ($kty -ceq 'EC' -and $info.Crv -and $script:EcCoordLen.ContainsKey($info.Crv)) {
                foreach ($m in 'x', 'y') {
                    try { $len = (ConvertFrom-Base64Url (Get-JsonString $k $m)).Length; if ($len -ne $script:EcCoordLen[$info.Crv]) { & $add 'JWKS004' 'Error' $id "EC '$m' is $len bytes; $($info.Crv) needs $($script:EcCoordLen[$info.Crv])." 'RFC 7518 section 6.2.1.2' } } catch { Write-Verbose $_.Exception.Message }
                }
            }
            elseif ($kty -ceq 'EC' -and $info.Crv) { & $add 'JWKS013' 'Info' $id "EC curve '$($info.Crv)' is not widely supported." 'RFC 7518 section 6.2.1.1' }

            if ($kty -ceq 'RSA' -and $info.KeySize -and $info.KeySize -lt 2048) { & $add 'JWKS005' 'Error' $id "RSA modulus is $($info.KeySize) bits; at least 2048 required." 'RFC 7518 section 3.3' }

            if ($info.Alg -and $info.Alg -ne '<invalid>' -and $script:AlgByKty.ContainsKey($kty) -and $script:KnownKty -ccontains $kty) {
                if ($script:AlgByKty[$kty] -cnotcontains $info.Alg) {
                    # AKP exists to take new algorithms (SLH-DSA and FN-DSA are still drafts), so an alg this
                    # version does not know is expected there, not a publisher mistake. An alg that belongs to
                    # another key type (RS256 on an AKP key) still is one.
                    $otherKty = @($script:AlgByKty.Keys | Where-Object { $script:AlgByKty[$_] -ccontains $info.Alg })
                    if ($kty -ceq 'AKP' -and -not $otherKty.Count) { & $add 'JWKS013' 'Info' $id "alg '$($info.Alg)' is not an AKP algorithm this version knows. Only ML-DSA-44, ML-DSA-65 and ML-DSA-87 are registered so far; it may come from a draft." 'RFC 9964' }
                    else { & $add 'JWKS006' 'Error' $id "alg '$($info.Alg)' is not valid for kty '$kty'." 'RFC 7518 section 3.1' }
                }
                elseif ($kty -ceq 'EC' -and $script:EcCurveForAlg.ContainsKey($info.Alg) -and $info.Crv -cne $script:EcCurveForAlg[$info.Alg]) { & $add 'JWKS006' 'Error' $id "alg '$($info.Alg)' requires crv '$($script:EcCurveForAlg[$info.Alg])', key declares '$($info.Crv)'." 'RFC 7518 section 3.4' }
            }

            if ($info.Kid) {
                $dupKey = "$kty|$($info.Kid)"
                if ($seen.ContainsKey($dupKey)) { & $add 'JWKS007' 'Warning' $id "kid '$($info.Kid)' is used by more than one $kty key; relying parties must fall back to alg/use to pick one." 'RFC 7517 section 4.5' }
                $seen[$dupKey] = $true
            }
            else { & $add 'JWKS008' 'Warning' $id 'No kid. Relying parties receiving tokens with a kid header cannot select this key.' 'RFC 7517 section 4.5' }

            $hasUse = Test-JsonMember $k 'use'; $hasOps = Test-JsonMember $k 'key_ops'
            if ($info.Use -and $info.Use -cnotin 'sig', 'enc') { & $add 'JWKS009' 'Warning' $id "use '$($info.Use)' is not 'sig' or 'enc'." 'RFC 7517 section 4.2' }
            if ($hasOps) {
                $ops = Get-JsonMember $k 'key_ops'
                if ($ops.ValueKind -ne 'Array') { & $add 'JWKS009' 'Warning' $id 'key_ops is not an array.' 'RFC 7517 section 4.3' }
                else {
                    $list = @($ops.EnumerateArray() | ForEach-Object { $_.ToString() })
                    if (@($list | Sort-Object -Unique -CaseSensitive).Count -ne $list.Count) { & $add 'JWKS009' 'Warning' $id 'key_ops contains duplicate values.' 'RFC 7517 section 4.3' }
                }
            }
            if ($hasUse -and $hasOps) { & $add 'JWKS009' 'Warning' $id 'Both use and key_ops are present; RFC 7517 says they SHOULD NOT be used together.' 'RFC 7517 section 4.3' }

            if ($info.ExtensionMembers.Count) { & $add 'JWKS012' 'Info' $id "Extension members: $($info.ExtensionMembers -join ', '). Must be ignored by relying parties; strict parsers may not." 'RFC 7517 section 4' }

            Test-JwkCertificate -Jwk $k -Info $info -Id $id -Add $add
        }
    }

    $findings
}

function Test-JwkCertificate {
    param([System.Text.Json.JsonElement]$Jwk, $Info, [string]$Id, [scriptblock]$Add)
    $x5c = Get-JsonMember $Jwk 'x5c'
    if ($null -eq $x5c) { return }
    if ($x5c.ValueKind -ne 'Array' -or $x5c.GetArrayLength() -eq 0) { & $Add 'JWKS010' 'Error' $Id 'x5c is not a non-empty array.' 'RFC 7517 section 4.7'; return }
    try {
        $der = [Convert]::FromBase64String($x5c[0].GetString())  # x5c is standard base64, not base64url
        $cert = ConvertTo-X509Certificate $der
    }
    catch { & $Add 'JWKS010' 'Error' $Id "x5c[0] is not a valid base64 DER certificate: $($_.Exception.Message)" 'RFC 7517 section 4.7'; return }

    $now = [datetime]::UtcNow
    if ($cert.NotAfter.ToUniversalTime() -lt $now) { & $Add 'JWKS011' 'Warning' $Id "x5c leaf certificate expired $($cert.NotAfter.ToUniversalTime().ToString('u'))." 'RFC 7517 section 4.7' }
    elseif ($cert.NotBefore.ToUniversalTime() -gt $now) { & $Add 'JWKS011' 'Warning' $Id "x5c leaf certificate not valid until $($cert.NotBefore.ToUniversalTime().ToString('u'))." 'RFC 7517 section 4.7' }

    $sha1 = ConvertTo-Base64Url ([System.Security.Cryptography.SHA1]::HashData($der))
    $sha256 = ConvertTo-Base64Url ([System.Security.Cryptography.SHA256]::HashData($der))
    try { $x5t = Get-JsonString $Jwk 'x5t'; if ($x5t -and $x5t -cne $sha1) { & $Add 'JWKS010' 'Error' $Id "x5t '$x5t' does not match the x5c leaf SHA-1 thumbprint '$sha1'." 'RFC 7517 section 4.8' } } catch { Write-Verbose $_.Exception.Message }
    try { $x5t256 = Get-JsonString $Jwk 'x5t#S256'; if ($x5t256 -and $x5t256 -cne $sha256) { & $Add 'JWKS010' 'Error' $Id "x5t#S256 does not match the x5c leaf SHA-256 thumbprint." 'RFC 7517 section 4.9' } } catch { Write-Verbose $_.Exception.Message }

    try {
        if ($Info.Kty -ceq 'RSA') {
            $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert)
            if (-not $rsa) { & $Add 'JWKS010' 'Error' $Id 'x5c leaf certificate does not hold an RSA key but the JWK is RSA.' 'RFC 7517 section 4.7'; return }
            $p = $rsa.ExportParameters($false)
            $n = ConvertTo-Base64Url $p.Modulus; $e = ConvertTo-Base64Url $p.Exponent
            if ($n -cne (Get-JsonString $Jwk 'n') -or $e -cne (Get-JsonString $Jwk 'e')) {
                & $Add 'JWKS010' 'Error' $Id 'x5c leaf certificate public key does not match n/e.' 'RFC 7517 section 4.7'
            }
        }
        elseif ($Info.Kty -ceq 'EC') {
            $ec = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($cert)
            if (-not $ec) { & $Add 'JWKS010' 'Error' $Id 'x5c leaf certificate does not hold an EC key but the JWK is EC.' 'RFC 7517 section 4.7'; return }
            $q = $ec.ExportParameters($false).Q
            if ((ConvertTo-Base64Url $q.X) -cne (Get-JsonString $Jwk 'x') -or (ConvertTo-Base64Url $q.Y) -cne (Get-JsonString $Jwk 'y')) {
                & $Add 'JWKS010' 'Error' $Id 'x5c leaf certificate public key does not match x/y.' 'RFC 7517 section 4.7'
            }
        }
    }
    catch { & $Add 'JWKS010' 'Warning' $Id "Could not compare the x5c certificate with the key: $($_.Exception.Message)" 'RFC 7517 section 4.7' }
}
