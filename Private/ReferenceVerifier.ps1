function New-VerifyResult {
    param([bool]$Verified, [string]$Reason, [string]$Kid, [string[]]$Trace)
    [pscustomobject]@{ Verified = $Verified; Reason = $Reason; Kid = $Kid; Trace = $Trace }
}

function Test-JwkEligible {
    <#
        Key selection per RFC 7515 Appendix D, as profiled by the jwt-ossification-tests suite:
        match the JWT kid when present, require a key type compatible with the JWS alg,
        and respect any declared alg, use, key_ops and crv. Returns $null when eligible,
        otherwise a short reason string. Never throws: malformed keys are simply ineligible.
    #>
    # TokenKid is [object] on purpose: a [string] parameter turns $null into '' and loses "no kid".
    param([System.Text.Json.JsonElement]$Jwk, [string]$Alg, [AllowNull()][object]$TokenKid)
    try {
        if ($Jwk.ValueKind -ne 'Object') { return 'not a JSON object' }
        $spec = $script:JwsAlgorithms[$Alg]
        $kty = Get-JsonString $Jwk 'kty'
        if ($null -eq $kty) { return 'missing kty' }
        if ($kty -cne $spec.Kty) { return "kty '$kty' incompatible with $Alg" }

        if ($null -ne $TokenKid) {
            $kid = Get-JsonString $Jwk 'kid'
            if ($kid -cne $TokenKid) { return 'kid does not match' }
        }

        $kAlg = Get-JsonString $Jwk 'alg'
        if ($null -ne $kAlg -and $kAlg -cne $Alg) { return "declares alg '$kAlg'" }

        $use = Get-JsonString $Jwk 'use'
        if ($null -ne $use -and $use -cne 'sig') { return "declares use '$use'" }

        $ops = Get-JsonMember $Jwk 'key_ops'
        if ($null -ne $ops) {
            if ($ops.ValueKind -ne 'Array') { return 'key_ops is not an array' }
            $items = @($ops.EnumerateArray())
            if (@($items | Where-Object { $_.ValueKind -ne 'String' }).Count) { return 'key_ops contains a non-string' }
            $list = @($items | ForEach-Object { $_.GetString() })
            $distinct = [System.Collections.Generic.HashSet[string]]::new([string[]]$list, [StringComparer]::Ordinal)
            if ($distinct.Count -ne $list.Count) { return 'key_ops contains duplicates' }
            if (-not $distinct.Contains('verify')) { return 'key_ops does not include verify' }
        }

        if ($spec.Kty -ceq 'EC') {
            $crv = Get-JsonString $Jwk 'crv'
            if ($crv -cne $spec.Crv) { return "crv '$crv' does not match $Alg" }
        }
        return $null
    }
    catch { return "malformed: $($_.Exception.Message)" }
}

function Import-JwkPublicKey {
    # Imports an eligible JWK into a .NET key. Throws on any problem (missing/invalid members, weak RSA).
    param([System.Text.Json.JsonElement]$Jwk, [string]$Alg, [int]$MinimumRsaBits = 2048)
    $spec = $script:JwsAlgorithms[$Alg]
    if ($spec.Kty -ceq 'RSA') {
        $nS = Get-JsonString $Jwk 'n'; $eS = Get-JsonString $Jwk 'e'
        if (-not $nS -or -not $eS) { throw 'RSA key missing n or e' }
        $n = ConvertFrom-Base64Url $nS; $e = ConvertFrom-Base64Url $eS
        $i = 0; while ($i -lt $n.Length - 1 -and $n[$i] -eq 0) { $i++ }
        if ($i -gt 0) { $n = $n[$i..($n.Length - 1)] }
        $bits = $n.Length * 8; $b = $n[0]; while ($bits -gt 0 -and ($b -band 0x80) -eq 0 -and $b -ne 0) { $b = $b -shl 1; $bits-- }
        if ($bits -lt $MinimumRsaBits) { throw "RSA modulus is $bits bits; RFC 7518 section 3.3 requires at least $MinimumRsaBits" }
        $p = [System.Security.Cryptography.RSAParameters]::new()
        $p.Modulus = $n; $p.Exponent = $e
        $rsa = [System.Security.Cryptography.RSA]::Create()
        $rsa.ImportParameters($p)
        return $rsa
    }
    $x = ConvertFrom-Base64Url (Get-JsonString $Jwk 'x')
    $y = ConvertFrom-Base64Url (Get-JsonString $Jwk 'y')
    if ($x.Length -ne $spec.CoordLen -or $y.Length -ne $spec.CoordLen) { throw "EC coordinates must be $($spec.CoordLen) bytes" }
    $curve = switch ($spec.Crv) {
        'P-256' { [System.Security.Cryptography.ECCurve+NamedCurves]::nistP256 }
        'P-384' { [System.Security.Cryptography.ECCurve+NamedCurves]::nistP384 }
        'P-521' { [System.Security.Cryptography.ECCurve+NamedCurves]::nistP521 }
    }
    $ep = [System.Security.Cryptography.ECParameters]::new()
    $ep.Curve = $curve
    $pt = [System.Security.Cryptography.ECPoint]::new(); $pt.X = $x; $pt.Y = $y
    $ep.Q = $pt
    $ec = [System.Security.Cryptography.ECDsa]::Create($ep)
    $ec
}

function Invoke-ReferenceVerifier {
    <#
        A strict, RFC-following JWS/JWT verifier used as the baseline in Test-JwksOssification.
        It deliberately tolerates anything RFC 7517 section 5 says to ignore, and rejects what
        RFC 7515/7518/7519 say to reject (alg "none", HMAC against a public JWKS, weak RSA).
        Candidate retry is always on: import failures and signature mismatches move to the next
        eligible key.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$JwksJson,
        [Parameter(Mandatory)][string]$Token,
        [string]$Issuer,
        [string]$Audience,
        [switch]$IgnoreLifetime
    )
    $trace = [System.Collections.Generic.List[string]]::new()
    $parts = $Token.Trim().Split('.')
    if ($parts.Count -ne 3) { return New-VerifyResult $false 'malformed JWT (expected 3 segments)' $null $trace }

    try { $header = ConvertFrom-JwksJson ([Text.Encoding]::UTF8.GetString((ConvertFrom-Base64Url $parts[0]))) }
    catch { return New-VerifyResult $false "malformed JWT header: $($_.Exception.Message)" $null $trace }

    try { $alg = Get-JsonString $header 'alg'; $tokenKid = Get-JsonString $header 'kid' }
    catch { return New-VerifyResult $false "malformed JWT header: $($_.Exception.Message)" $null $trace }

    if ($script:JwsAlgorithms.Keys -cnotcontains $alg) {
        return New-VerifyResult $false "alg '$alg' is not an accepted public-key signature algorithm" $null $trace
    }
    if ($parts[2].Length -eq 0) { return New-VerifyResult $false 'empty signature' $null $trace }

    try { $jwks = ConvertFrom-JwksJson $JwksJson }
    catch { return New-VerifyResult $false "JWKS is not valid JSON: $($_.Exception.Message)" $null $trace }
    $keys = Get-JsonMember $jwks 'keys'
    if ($jwks.ValueKind -ne 'Object' -or $null -eq $keys -or $keys.ValueKind -ne 'Array') {
        return New-VerifyResult $false 'JWKS has no "keys" array' $null $trace
    }

    $signingInput = [Text.Encoding]::ASCII.GetBytes($parts[0] + '.' + $parts[1])
    try { $sig = ConvertFrom-Base64Url $parts[2] } catch { return New-VerifyResult $false 'signature is not base64url' $null $trace }
    $spec = $script:JwsAlgorithms[$alg]
    $hash = [System.Security.Cryptography.HashAlgorithmName]::new($spec.Hash)

    $index = -1; $verifiedKid = $null; $verified = $false; $eligibleCount = 0
    foreach ($jwk in $keys.EnumerateArray()) {
        $index++
        $label = "keys[$index]"
        $why = Test-JwkEligible -Jwk $jwk -Alg $alg -TokenKid $tokenKid
        if ($why) { $trace.Add("$label skipped: $why"); continue }
        $eligibleCount++
        try { $key = Import-JwkPublicKey -Jwk $jwk -Alg $alg }
        catch { $trace.Add("$label import failed: $($_.Exception.Message)"); continue }
        try {
            $ok = if ($spec.Kty -ceq 'RSA') {
                $pad = if ($spec.Padding -eq 'Pss') { [System.Security.Cryptography.RSASignaturePadding]::Pss } else { [System.Security.Cryptography.RSASignaturePadding]::Pkcs1 }
                $key.VerifyData($signingInput, $sig, $hash, $pad)
            }
            else {
                ($sig.Length -eq 2 * $spec.CoordLen) -and $key.VerifyData($signingInput, $sig, $hash)
            }
        }
        catch { $ok = $false }
        finally { $key.Dispose() }
        if ($ok) {
            $trace.Add("$label verified signature")
            $verified = $true
            try { $verifiedKid = Get-JsonString $jwk 'kid' } catch { Write-Verbose $_.Exception.Message }
            break
        }
        $trace.Add("$label signature mismatch")
    }

    if (-not $verified) {
        $reason = if ($eligibleCount -eq 0) { 'no-eligible-key' } else { 'signature verification failed for all eligible keys' }
        return New-VerifyResult $false $reason $null $trace
    }

    # Claims (RFC 7519)
    try {
        $claims = ConvertFrom-JwksJson ([Text.Encoding]::UTF8.GetString((ConvertFrom-Base64Url $parts[1])))
        if ($Issuer -and (Get-JsonString $claims 'iss') -cne $Issuer) { return New-VerifyResult $false 'issuer mismatch' $verifiedKid $trace }
        if ($Audience) {
            $aud = Get-JsonMember $claims 'aud'
            $auds = if ($null -eq $aud) { @() } elseif ($aud.ValueKind -eq 'Array') { @($aud.EnumerateArray() | ForEach-Object { $_.GetString() }) } else { @($aud.GetString()) }
            if ($auds -cnotcontains $Audience) { return New-VerifyResult $false 'audience mismatch' $verifiedKid $trace }
        }
        if (-not $IgnoreLifetime) {
            $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
            $exp = Get-JsonMember $claims 'exp'; $nbf = Get-JsonMember $claims 'nbf'
            if ($null -ne $exp -and $exp.GetInt64() -le $now) { return New-VerifyResult $false 'token expired' $verifiedKid $trace }
            if ($null -ne $nbf -and $nbf.GetInt64() -gt $now + 300) { return New-VerifyResult $false 'token not yet valid' $verifiedKid $trace }
        }
    }
    catch { return New-VerifyResult $false "malformed claims: $($_.Exception.Message)" $verifiedKid $trace }

    New-VerifyResult $true 'verified' $verifiedKid $trace
}
