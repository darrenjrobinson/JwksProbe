#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }
# The test HTTP server receives $base through -ArgumentList/param(); $using: is not needed.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseUsingScopeModifierInNewRunspaces', '')]
param()

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'JwksProbe.psd1') -Force

    function New-TestJwk {
        param([int]$Bits = 2048, [string]$Kid = 'k1', [switch]$WithCert, [switch]$MismatchCert)
        $rsa = [System.Security.Cryptography.RSA]::Create($Bits)
        $p = $rsa.ExportParameters($false)
        $b64u = { param($b) [Convert]::ToBase64String($b).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
        $jwk = [ordered]@{ kty = 'RSA'; kid = $Kid; use = 'sig'; alg = 'RS256'; n = (& $b64u $p.Modulus); e = (& $b64u $p.Exponent) }
        if ($WithCert) {
            $certKey = if ($MismatchCert) { [System.Security.Cryptography.RSA]::Create(2048) } else { $rsa }
            $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=JwksProbe Test', $certKey, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $cert = $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(30))
            $der = $cert.RawData
            $jwk.x5c = @([Convert]::ToBase64String($der))
            $jwk.x5t = & $b64u ([System.Security.Cryptography.SHA1]::HashData($der))
        }
        [pscustomobject]@{ Jwk = $jwk; Rsa = $rsa }
    }

    function New-TestToken {
        param($Rsa, [string]$Kid = 'k1', [string]$Alg = 'RS256')
        $b64u = { param($s) [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($s)).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
        $h = if ($Kid) { @{ alg = $Alg; typ = 'JWT'; kid = $Kid } } else { @{ alg = $Alg; typ = 'JWT' } }
        $c = @{ iss = 'https://issuer.example'; aud = 'jwks-tolerance-test'; exp = 4102444800 }
        $si = (& $b64u ($h | ConvertTo-Json -Compress)) + '.' + (& $b64u ($c | ConvertTo-Json -Compress))
        $sig = $Rsa.SignData([Text.Encoding]::ASCII.GetBytes($si), [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $si + '.' + [Convert]::ToBase64String($sig).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    }

    function Invoke-Ref {
        param([string]$Jwks, [string]$Token)
        & (Get-Module JwksProbe) { param($j, $t) Invoke-ReferenceVerifier -JwksJson $j -Token $t -Issuer 'https://issuer.example' -Audience 'jwks-tolerance-test' } $Jwks $Token
    }

    # The real key decoder. Tests that count how often keys are decoded mock Get-JwkInfo and pass each call on to it.
    $script:realGetJwkInfo = & (Get-Module JwksProbe) { Get-Command Get-JwkInfo }
}

Describe 'Get-JwksKey' {
    It 'computes the RFC 7638 section 3.1 example thumbprint' {
        $json = '{"keys":[{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}]}'
        $k = Get-JwksKey -Json $json
        $k.Thumbprint | Should -BeExactly 'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs'
        $k.KeySize | Should -Be 2048
    }
    It 'returns unknown keys flagged rather than dropping them' {
        $json = '{"keys":[{"kty":"GREASE-0a0a","kid":"g","grease-a":"AAAA"},{"kty":"RSA","kid":"r","n":"AQAB","e":"AQAB"}]}'
        $k = @(Get-JwksKey -Json $json)
        $k.Count | Should -Be 2
        $k[0].Understood | Should -BeFalse
        $k[0].ExtensionMembers | Should -Contain 'grease-a'
    }
    It 'decodes a key set in which one key has a number outside the decimal range (<_>)' -ForEach '1e100', '-1e100', '1e400' {
        $k = @(Get-JwksKey -Json ('{"keys":[{"kty":"RSA","kid":"r","n":"AQAB","e":"AQAB"},{"kty":"AKP","kid":"pq","alg":"ML-DSA-65","pub":"AAAA","x":' + $_ + '}]}'))
        $k.Kid | Should -Be 'r', 'pq'
        $k[1].Raw.x | Should -Not -BeNullOrEmpty
        (Test-JwksPublisher -Json '{"keys":[{"kty":"AKP","kid":"pq","alg":"ML-DSA-65","pub":"AAAA","x":1e100}]}').RuleId | Should -Contain 'JWKS013'
    }
    It 'rejects a document without a keys array' {
        { Get-JwksKey -Json '{"key":[]}' } | Should -Throw '*keys*'
    }
}

Describe 'Test-JwksPublisher' {
    It 'reports nothing for a clean key with a matching certificate' {
        $t = New-TestJwk -WithCert
        $json = @{ keys = @($t.Jwk) } | ConvertTo-Json -Depth 5
        @(Test-JwksPublisher -Json $json -MinimumSeverity Warning) | Should -HaveCount 0
    }
    It 'flags a certificate that does not match the key (JWKS010)' {
        $t = New-TestJwk -WithCert -MismatchCert
        $json = @{ keys = @($t.Jwk) } | ConvertTo-Json -Depth 5
        (Test-JwksPublisher -Json $json).RuleId | Should -Contain 'JWKS010'
    }
    It 'flags published private key material as Critical (JWKS002)' {
        $json = '{"keys":[{"kty":"EC","kid":"e","crv":"P-256","x":"' + ('A' * 43) + '","y":"' + ('A' * 43) + '","d":"' + ('A' * 43) + '"}]}'
        $f = Test-JwksPublisher -Json $json | Where-Object RuleId -eq 'JWKS002'
        $f.Severity | Should -Be 'Critical'
    }
    It 'flags symmetric keys (JWKS003)' {
        (Test-JwksPublisher -Json '{"keys":[{"kty":"oct","kid":"s","k":"c2VjcmV0"}]}').RuleId | Should -Contain 'JWKS003'
    }
    It 'flags weak RSA (JWKS005), wrong-case kty (JWKS014) and alg/kty mismatch (JWKS006)' {
        $weak = New-TestJwk -Bits 1024
        $j = $weak.Jwk; $bad = [ordered]@{ kty = 'rsa'; kid = 'lc'; n = $j.n; e = $j.e }; $mis = [ordered]@{ kty = 'RSA'; kid = 'm'; alg = 'ES256'; n = $j.n; e = $j.e }
        $ids = (Test-JwksPublisher -Json (@{ keys = @($j, $bad, $mis) } | ConvertTo-Json -Depth 5)).RuleId
        $ids | Should -Contain 'JWKS005'
        $ids | Should -Contain 'JWKS014'
        $ids | Should -Contain 'JWKS006'
    }
    It 'treats post-quantum and unknown key types as Info, not errors' {
        $json = '{"keys":[{"kty":"AKP","kid":"pq","alg":"ML-DSA-44","pub":"AAAA"},{"kty":"FUTURE","kid":"f"}]}'
        $f = @(Test-JwksPublisher -Json $json | Where-Object RuleId -eq 'JWKS013')
        $f | Should -HaveCount 2
        $f.Severity | Sort-Object -Unique | Should -Be 'Info'
    }
    It 'accepts registered HPKE algorithms on the key type their KEM uses (JWKS006)' {
        $c = 'A' * 43
        $ec = [ordered]@{ kty = 'EC'; kid = 'enc-ec'; use = 'enc'; alg = 'HPKE-0'; crv = 'P-256'; x = $c; y = $c }
        $ecKe = [ordered]@{ kty = 'EC'; kid = 'enc-ec-ke'; use = 'enc'; alg = 'HPKE-7-KE'; crv = 'P-256'; x = $c; y = $c }
        $okp = [ordered]@{ kty = 'OKP'; kid = 'enc-okp'; use = 'enc'; alg = 'HPKE-4'; crv = 'X25519'; x = $c }
        $ok = @(Test-JwksPublisher -Json (@{ keys = @($ec, $ecKe, $okp) } | ConvertTo-Json -Depth 5))
        $ok.RuleId | Should -Not -Contain 'JWKS006'

        # X25519 HPKE on an EC key, P-256 HPKE on an OKP key, and a suite the registry does not define.
        $wrongEc = [ordered]@{ kty = 'EC'; kid = 'w1'; use = 'enc'; alg = 'HPKE-3'; crv = 'P-256'; x = $c; y = $c }
        $wrongOkp = [ordered]@{ kty = 'OKP'; kid = 'w2'; use = 'enc'; alg = 'HPKE-0'; crv = 'X25519'; x = $c }
        $unknown = [ordered]@{ kty = 'OKP'; kid = 'w3'; use = 'enc'; alg = 'HPKE-4-KE'; crv = 'X25519'; x = $c }
        $bad = @(Test-JwksPublisher -Json (@{ keys = @($wrongEc, $wrongOkp, $unknown) } | ConvertTo-Json -Depth 5) | Where-Object RuleId -eq 'JWKS006')
        $bad.Kid | Sort-Object | Should -Be 'w1', 'w2', 'w3'
    }
    It 'reports an unfamiliar alg on an AKP key as Info, not as an alg/kty error' {
        $slh = [ordered]@{ kty = 'AKP'; kid = 'slh'; alg = 'SLH-DSA-SHA2-128s'; use = 'sig'; pub = 'AAAA' }
        $dropped = [ordered]@{ kty = 'AKP'; kid = 'old'; alg = 'ML-DSA-87-Ed448'; use = 'sig'; pub = 'AAAA' }   # removed from the composite draft
        $known = [ordered]@{ kty = 'AKP'; kid = 'ml'; alg = 'ML-DSA-65'; use = 'sig'; pub = 'A' * 2603 }   # 1952 bytes
        $f = @(Test-JwksPublisher -Json (@{ keys = @($slh, $dropped, $known) } | ConvertTo-Json -Depth 5))
        $f.RuleId | Should -Not -Contain 'JWKS006'
        $f.Severity | Sort-Object -Unique | Should -Be 'Info'
        @($f | Where-Object { $_.RuleId -eq 'JWKS013' -and $_.Message -like '*is not an AKP algorithm this version knows*' }).Kid | Sort-Object | Should -Be 'old', 'slh'
    }
    It 'checks the public key length of <Alg> (<Bytes> bytes, <Severity>)' -ForEach @(
        @{ Alg = 'ML-DSA-44'; Bytes = 1312; Severity = 'Error' }
        @{ Alg = 'ML-DSA-65'; Bytes = 1952; Severity = 'Error' }
        @{ Alg = 'ML-DSA-87'; Bytes = 2592; Severity = 'Error' }
        @{ Alg = 'ML-DSA-44-ES256'; Bytes = 1377; Severity = 'Warning' }
        @{ Alg = 'ML-DSA-65-ES256'; Bytes = 2017; Severity = 'Warning' }
        @{ Alg = 'ML-DSA-65-ES384'; Bytes = 2049; Severity = 'Warning' }
        @{ Alg = 'ML-DSA-87-ES384'; Bytes = 2689; Severity = 'Warning' }
        @{ Alg = 'ML-DSA-44-Ed25519'; Bytes = 1344; Severity = 'Warning' }
    ) {
        $key = { param($Length) [ordered]@{ kty = 'AKP'; kid = "$Length"; alg = $Alg; use = 'sig'; pub = [Convert]::ToBase64String([byte[]]::new($Length)).TrimEnd('=') } }
        $sizes = $Bytes, ($Bytes - 1), ($Bytes + 1), 0
        $f = @(Test-JwksPublisher -Json (@{ keys = @($sizes | ForEach-Object { & $key $_ }) } | ConvertTo-Json -Depth 5) | Where-Object RuleId -eq 'JWKS004')
        $f.Kid | Sort-Object | Should -Be (@($sizes | Select-Object -Skip 1 | ForEach-Object { "$_" }) | Sort-Object)
        $f.Severity | Sort-Object -Unique | Should -Be $Severity
        $f[0].Message | Should -BeLike "*$Alg needs $Bytes*"
    }
    It 'reports an AKP pub that is missing or not base64url once, without a length finding' {
        $none = [ordered]@{ kty = 'AKP'; kid = 'none'; alg = 'ML-DSA-65' }
        $junk = [ordered]@{ kty = 'AKP'; kid = 'junk'; alg = 'ML-DSA-65'; pub = '!!!' }
        $f = @(Test-JwksPublisher -Json (@{ keys = @($none, $junk) } | ConvertTo-Json -Depth 5) | Where-Object RuleId -eq 'JWKS004')
        $f.Kid | Sort-Object | Should -Be 'junk', 'none'
        @($f | Where-Object Message -like '*needs*') | Should -HaveCount 0
    }
    It 'still reports an AKP key whose alg belongs to another key type as JWKS006 (<_>)' -ForEach 'RS256', 'ES256', 'EdDSA', 'HS256' {
        $f = @(Test-JwksPublisher -Json (@{ keys = @([ordered]@{ kty = 'AKP'; kid = 'bad'; alg = $_; use = 'sig'; pub = 'AAAA' }) } | ConvertTo-Json -Depth 5))
        @($f | Where-Object { $_.RuleId -eq 'JWKS006' -and $_.Severity -eq 'Error' }) | Should -HaveCount 1
        @($f | Where-Object Message -like '*not an AKP algorithm this version knows*') | Should -HaveCount 0
    }
    It 'reports a document whose top level is not an object as JWKS001 (<_>)' -ForEach '[{"kty":"RSA"}]', '"x"', '5', 'null' {
        $f = @(Test-JwksPublisher -Json $_)
        $f | Should -HaveCount 1
        $f[0].RuleId | Should -Be 'JWKS001'
        $f[0].Message | Should -BeLike '*no "keys" array*'
    }
    It 'flags duplicate kids and use+key_ops together' {
        $a = (New-TestJwk -Kid 'dup').Jwk; $b = (New-TestJwk -Kid 'dup').Jwk; $b.key_ops = @('verify')
        $ids = (Test-JwksPublisher -Json (@{ keys = @($a, $b) } | ConvertTo-Json -Depth 5)).RuleId
        $ids | Should -Contain 'JWKS007'
        $ids | Should -Contain 'JWKS009'
    }
}

Describe 'Reference verifier' {
    BeforeAll {
        $script:signer = New-TestJwk -Kid 'k1'
        $script:token = New-TestToken -Rsa $signer.Rsa -Kid 'k1'
    }
    It 'verifies with the signing key' {
        (Invoke-Ref (@{ keys = @($signer.Jwk) } | ConvertTo-Json -Depth 5) $token).Verified | Should -BeTrue
    }
    It 'ignores an unknown key type next to the signer' {
        $json = '{"keys":[{"kty":"FUTURE","kid":"k1","d":{"x":1}},' + ($signer.Jwk | ConvertTo-Json -Compress) + ']}'
        (Invoke-Ref $json $token).Verified | Should -BeTrue
    }
    It 'rejects alg none' {
        $none = ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('{"alg":"none"}')).TrimEnd('=')) + '.' + $token.Split('.')[1] + '.'
        (Invoke-Ref (@{ keys = @($signer.Jwk) } | ConvertTo-Json -Depth 5) $none).Verified | Should -BeFalse
    }
    It 'rejects a kid that matches no key, even when another key would verify' {
        $other = [ordered]@{}; foreach ($kv in $signer.Jwk.GetEnumerator()) { $other[$kv.Key] = $kv.Value }; $other.kid = 'k2'
        (Invoke-Ref (@{ keys = @($other) } | ConvertTo-Json -Depth 5) $token).Reason | Should -Be 'no-eligible-key'
    }
    It 'rejects a 1024-bit RSA signer' {
        $weak = New-TestJwk -Bits 1024
        $t = New-TestToken -Rsa $weak.Rsa
        (Invoke-Ref (@{ keys = @($weak.Jwk) } | ConvertTo-Json -Depth 5) $t).Verified | Should -BeFalse
    }
    It 'selects a key for a token without kid' {
        $t = New-TestToken -Rsa $signer.Rsa -Kid $null
        (Invoke-Ref (@{ keys = @($signer.Jwk) } | ConvertTo-Json -Depth 5) $t).Verified | Should -BeTrue
    }
}

Describe 'Test-JwksOssification' -Tag 'Network' {
    It 'Reference verifier passes the whole jwt-ossification-tests suite' {
        $s = Test-JwksOssification -Verifier Reference -Summary
        $s.Total | Should -BeGreaterThan 50
        $s.Verdict | Should -Be 'COMPLIANT'
    }
    It 'classifies deviations from a scriptblock verifier' {
        $s = Get-JwksTestCase -Name 'B*' | Test-JwksOssification -Verifier Reference -Summary
        @($s.Cases | Where-Object { $_ -notlike 'B*' }) | Should -HaveCount 0      # a summary records the cases it ran
        $s.Cases.Count | Should -Be $s.Total
        @(& (Get-Module JwksProbe) { Get-PqcExpectedCase }).Count | Should -BeGreaterThan 5
        $r = Get-JwksTestCase -Name '00-baseline', 'M01*' | Test-JwksOssification -ScriptBlock { $true }
        ($r | Where-Object Name -eq '00-baseline').Result | Should -Be 'Pass'
        ($r | Where-Object Name -like 'M01*').Result | Should -Be 'Unsafe'
        $r2 = Get-JwksTestCase -Name '00-baseline' | Test-JwksOssification -ScriptBlock { $false }
        $r2.Result | Should -Be 'Ossified'
    }
}

Describe 'Test suite download' {
    BeforeAll {
        function Invoke-Save { & (Get-Module JwksProbe) { Save-JwksSuiteFile -Uri 'https://suite.example/f' -OutFile 'unused' } }
        Mock -ModuleName JwksProbe Start-Sleep { }
    }
    It 'retries a temporary failure (<_>)' -ForEach 503, 429 {
        $script:calls = 0; $script:code = $_
        Mock -ModuleName JwksProbe Invoke-WebRequest {
            $script:calls++
            if ($script:calls -le 2) { throw [Microsoft.PowerShell.Commands.HttpResponseException]::new('busy', [System.Net.Http.HttpResponseMessage]::new($script:code)) }
        }
        { Invoke-Save } | Should -Not -Throw
        Should -Invoke -ModuleName JwksProbe Invoke-WebRequest -Exactly 3
    }
    It 'gives up after five attempts' {
        Mock -ModuleName JwksProbe Invoke-WebRequest { throw [Microsoft.PowerShell.Commands.HttpResponseException]::new('busy', [System.Net.Http.HttpResponseMessage]::new(503)) }
        { Invoke-Save } | Should -Throw '*busy*'
        Should -Invoke -ModuleName JwksProbe Invoke-WebRequest -Exactly 5
    }
    It 'does not retry a permanent failure' {
        Mock -ModuleName JwksProbe Invoke-WebRequest { throw [Microsoft.PowerShell.Commands.HttpResponseException]::new('gone', [System.Net.Http.HttpResponseMessage]::new(404)) }
        { Invoke-Save } | Should -Throw '*gone*'
        Should -Invoke -ModuleName JwksProbe Invoke-WebRequest -Exactly 1
    }
}

Describe 'Fetch hardening' {
    It 'rejects a non-http(s) jwks_uri from discovery' {
        { & (Get-Module JwksProbe) { Assert-JwksUri -JwksUri 'file:///etc/passwd' -Issuer 'https://idp.example' } } | Should -Throw '*not an absolute http(s) URI*'
    }
    It 'reports, without warning, when jwks_uri host differs from the issuer' {
        $out = @(& (Get-Module JwksProbe) { Assert-JwksUri -JwksUri 'https://other.example/keys' -Issuer 'https://idp.example' } 3>&1)
        $out | Should -HaveCount 1
        $out[0] | Should -BeTrue
        & (Get-Module JwksProbe) { Assert-JwksUri -JwksUri 'https://idp.example/keys' -Issuer 'https://idp.example' } | Should -BeFalse
    }
    It 'picks the latest stable version by version order' {
        & (Get-Module JwksProbe) { Get-LatestStableVersion -Versions '8.9.0', '8.10.0', '8.25.0', '9.0.0-preview.1', '8.3.1' } | Should -Be '8.25.0'
    }
    It 'rejects a malformed -Version' {
        { Install-JwksProbeDependency -Version '../x' -WhatIf } | Should -Throw
    }
}

Describe 'Bounded HTTP fetch' -Tag 'LocalHttp' {
    BeforeAll {
        function Get-FreePort { $l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0); $l.Start(); $p = $l.LocalEndpoint.Port; $l.Stop(); $p }
        $script:port = Get-FreePort
        $script:base = "http://127.0.0.1:$port"
        # The listener is single-threaded, so the slow routes each get their own instance
        # (slowBase, stallBase); a sleeping request must not queue the others.
        $script:slowBase = "http://127.0.0.1:$(Get-FreePort)"
        $script:stallBase = "http://127.0.0.1:$(Get-FreePort)"
        $serverScript = {
            param($base)
            $jwks = '{"keys":[{"kty":"RSA","kid":"k","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB"}]}'
            $h = [System.Net.HttpListener]::new(); $h.Prefixes.Add("$base/"); $h.Prefixes.Add("$($base.Replace('127.0.0.1', 'localhost'))/"); $h.Start()
            $fullHits = 0
            while ($h.IsListening) {
                $ctx = $h.GetContext(); $res = $ctx.Response
                try {
                    switch ($ctx.Request.Url.AbsolutePath) {
                        '/stop' { $res.Close(); $h.Stop(); return }
                        '/idp/.well-known/openid-configuration' {
                            $b = [Text.Encoding]::UTF8.GetBytes("{`"issuer`":`"$base/idp`",`"jwks_uri`":`"$base/keys`"}")
                            $res.ContentType = 'application/octet-stream'; $res.OutputStream.Write($b, 0, $b.Length)
                        }
                        '/redirect-keys' { $res.Redirect("$base/keys") }
                        '/ua' {
                            $b = [Text.Encoding]::UTF8.GetBytes([string]$ctx.Request.UserAgent)
                            $res.ContentType = 'text/plain'; $res.OutputStream.Write($b, 0, $b.Length)
                        }
                        '/other/.well-known/openid-configuration' {
                            $b = [Text.Encoding]::UTF8.GetBytes("{`"issuer`":`"$base/other`",`"jwks_uri`":`"$($base.Replace('127.0.0.1','localhost'))/keys`"}")
                            $res.ContentType = 'application/json'; $res.OutputStream.Write($b, 0, $b.Length)
                        }
                        '/oskan/.well-known/openid-configuration' {
                            # Advertises a second key set (OSKAN draft keys_uri); '/keys' also serves it.
                            $b = [Text.Encoding]::UTF8.GetBytes("{`"issuer`":`"$base/oskan`",`"jwks_uri`":`"$base/keys`",`"keys_uri`":`"$base/keys?set=2`"}")
                            $res.ContentType = 'application/json'; $res.OutputStream.Write($b, 0, $b.Length)
                        }
                        { $_ -match '^/oskan-to/([a-z-]+)/\.well-known/openid-configuration$' } {
                            # keys_uri points at the route named in the path.
                            $route = $_.Split('/')[2]
                            $b = [Text.Encoding]::UTF8.GetBytes("{`"issuer`":`"$base/oskan-to/$route`",`"jwks_uri`":`"$base/keys`",`"keys_uri`":`"$base/$route`"}")
                            $res.ContentType = 'application/json'; $res.OutputStream.Write($b, 0, $b.Length)
                        }
                        '/oskan-bad/.well-known/openid-configuration' {
                            $b = [Text.Encoding]::UTF8.GetBytes("{`"issuer`":`"$base/oskan-bad`",`"jwks_uri`":`"$base/keys`",`"keys_uri`":{`"not`":`"a string`"}}")
                            $res.ContentType = 'application/json'; $res.OutputStream.Write($b, 0, $b.Length)
                        }
                        '/keys' {
                            $b = [Text.Encoding]::UTF8.GetBytes($jwks)
                            $res.ContentType = 'application/octet-stream'; $res.OutputStream.Write($b, 0, $b.Length)
                        }
                        { $_ -like '/accept/*' } {
                            # Content varies with Accept: application/jwks+json (draft-campbell-accept-jwks).
                            $full = [string]$ctx.Request.Headers['Accept'] -like '*application/jwks+json*'
                            if ($full) { $fullHits++ }
                            $akp = '{"kty":"AKP","kid":"pq1","alg":"ML-DSA-65","pub":"AAAA"}'
                            $odd = '{"kty":"NEW","kid":"odd","a":1,"b":"x"}'
                            $text = $jwks
                            switch ($_) {
                                '/accept/differs' { $res.AddHeader('Vary', 'Accept-Encoding, accept'); if ($full) { $text = $jwks.Replace(']}', ",$akp]}") } }
                                '/accept/no-vary' { if ($full) { $text = $jwks.Replace(']}', ",$akp]}") } }
                                '/accept/same' { $text = if ($full) { $jwks.Replace('"keys":[', '"keys": [ {"b":"x", "a": 1, "kid":"odd","kty":"NEW"}, ') } else { $jwks.Replace(']}', ",$odd]}") } }
                                '/accept/rotating' { if ($full) { $text = $jwks.Replace('"kid":"k"', '"kid":"k2"').Replace('0vx7', '1vx7') } }
                                '/accept/big-number' { $res.AddHeader('Vary', 'Accept'); if ($full) { $text = $jwks.Replace(']}', ',{"kty":"AKP","kid":"pq1","alg":"ML-DSA-65","pub":"AAAA","x":1e100}]}') } }
                                '/accept/rsa-crv' { if ($full) { $text = $jwks.Replace('"kty":"RSA"', '"kty":"RSA","crv":"P-256"') } }
                                '/accept/fewer' { if (-not $full) { $text = $jwks.Replace(']}', ',{"kty":"EC","kid":"ec1","crv":"P-256","x":"AA","y":"AA"}]}') } }
                                '/accept/default-broken' { $text = if ($full) { $jwks.Replace(']}', ",$akp]}") } else { '<html>' } }
                                '/accept/refuses' { if ($full) { $res.StatusCode = 406 } }
                                '/accept/broken' { if ($full) { $text = '<html>' } }
                            }
                            $b = [Text.Encoding]::UTF8.GetBytes($text)
                            $res.ContentType = if ($full) { 'application/jwks+json' } else { 'application/json' }
                            $res.OutputStream.Write($b, 0, $b.Length)
                        }
                        '/full-hits' { $b = [Text.Encoding]::UTF8.GetBytes([string]$fullHits); $res.ContentType = 'text/plain'; $res.OutputStream.Write($b, 0, $b.Length) }
                        '/chunked-huge' {
                            # No Content-Length; would be 256 MB if the client kept reading.
                            $res.SendChunked = $true; $res.ContentType = 'application/json'
                            $chunk = [byte[]]::new(64KB); [Array]::Fill($chunk, [byte]0x20)
                            for ($i = 0; $i -lt 4096; $i++) { $res.OutputStream.Write($chunk, 0, $chunk.Length) }
                        }
                        '/declared-huge' {
                            $res.ContentLength64 = 5MB; $res.ContentType = 'application/json'
                            $chunk = [byte[]]::new(64KB); for ($i = 0; $i -lt 80; $i++) { $res.OutputStream.Write($chunk, 0, $chunk.Length) }
                        }
                        '/slow-headers' {
                            # Nothing is sent until well after the client's timeout.
                            Start-Sleep -Seconds 6
                            $b = [Text.Encoding]::UTF8.GetBytes('{"keys":[]}'); $res.OutputStream.Write($b, 0, $b.Length)
                        }
                        '/stall-body' {
                            # Headers and the first bytes arrive at once, then the body stalls.
                            $res.ContentLength64 = 1000; $res.ContentType = 'application/json'
                            $b = [Text.Encoding]::UTF8.GetBytes('{"keys":['); $res.OutputStream.Write($b, 0, $b.Length); $res.OutputStream.Flush()
                            Start-Sleep -Seconds 6
                        }
                        default { $res.StatusCode = 404 }
                    }
                }
                catch { Write-Verbose "client aborted mid-body (expected for oversized routes): $_" }
                finally { try { $res.Close() } catch { Write-Verbose $_ } }
            }
        }
        $script:servers = foreach ($b in $base, $slowBase, $stallBase) { Start-ThreadJob -ArgumentList $b -ScriptBlock $serverScript }
        # wait for the listener
        foreach ($b in $base, $slowBase, $stallBase) {
            $p = ([uri]$b).Port; $deadline = (Get-Date).AddSeconds(10)
            while ((Get-Date) -lt $deadline) { try { $null = [System.Net.Sockets.TcpClient]::new('127.0.0.1', $p); break } catch { Start-Sleep -Milliseconds 100 } }
        }
    }
    AfterAll {
        foreach ($b in $base, $slowBase, $stallBase) { try { $null = Invoke-WebRequest "$b/stop" -TimeoutSec 8 } catch { Write-Verbose $_ } }
        $servers | Stop-Job -PassThru | Remove-Job -Force
    }

    It 'resolves an issuer whose discovery document and JWKS are served as application/octet-stream' {
        $k = @(Get-JwksKey -Issuer "$base/idp")
        $k | Should -HaveCount 1
        $k[0].Kid | Should -Be 'k'
    }
    It 'aborts a chunked response without Content-Length once the limit is passed' {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        { & (Get-Module JwksProbe) { param($u) Invoke-JwksWebRequest -Uri $u -MaxBytes 1MB } "$base/chunked-huge" } | Should -Throw '*exceeded the 1048576 byte limit*'
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 20
    }
    It 'rejects an oversized declared Content-Length before reading the body' {
        { & (Get-Module JwksProbe) { param($u) Invoke-JwksWebRequest -Uri $u -MaxBytes 1MB } "$base/declared-huge" } | Should -Throw '*declares 5242880 bytes*'
    }
    It 'times out when the server delays the response headers' {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        { & (Get-Module JwksProbe) { param($u) Invoke-JwksWebRequest -Uri $u -TimeoutSec 1 } "$slowBase/slow-headers" } | Should -Throw '*timed out after 1 s*'
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 4
    }
    It 'times out when the response body stalls after the headers' {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        { & (Get-Module JwksProbe) { param($u) Invoke-JwksWebRequest -Uri $u -TimeoutSec 1 } "$stallBase/stall-body" } | Should -Throw '*Reading the response*timed out after 1 s*'
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 4
    }
    It 'sends a JwksProbe User-Agent' {
        $r = & (Get-Module JwksProbe) { param($u) Invoke-JwksWebRequest -Uri $u } "$base/ua"
        $r.Content | Should -Match '^JwksProbe/\d'
    }
    It 'records the final URI after a redirect and reports it as JWKS016' {
        $r = & (Get-Module JwksProbe) { param($u) Invoke-JwksWebRequest -Uri $u } "$base/redirect-keys"
        $r.FinalUri | Should -Be "$base/keys"
        $f = @(Test-JwksPublisher -Uri "$base/redirect-keys")
        @($f | Where-Object { $_.RuleId -eq 'JWKS016' -and $_.Message -like '*redirects to*' }) | Should -HaveCount 1
        @($f | Where-Object { $_.RuleId -eq 'JWKS015' -and $_.Message -like "*$base/keys*" }) | Should -HaveCount 1
    }
    It 'reports a jwks_uri on another host as JWKS016 without a warning' {
        $f = @(Test-JwksPublisher -Issuer "$base/other" -WarningVariable w)
        $w | Should -BeNullOrEmpty
        @($f | Where-Object { $_.RuleId -eq 'JWKS016' -and $_.Message -like '*differs from the issuer host*' }) | Should -HaveCount 1
    }
    It 'reports a second key set advertised in discovery (keys_uri) as JWKS017' {
        $f = @(Test-JwksPublisher -Issuer "$base/oskan" | Where-Object RuleId -eq 'JWKS017')
        $f | Should -HaveCount 1
        $f[0].Severity | Should -Be 'Info'
        $f[0].Message | Should -BeLike "*$base/keys?set=2*"
        (Test-JwksPublisher -Issuer "$base/idp").RuleId | Should -Not -Contain 'JWKS017'          # no keys_uri
        (Test-JwksPublisher -Issuer "$base/oskan-bad").RuleId | Should -Not -Contain 'JWKS017'    # keys_uri is not a string
        (Test-JwksPublisher -Uri "$base/keys").RuleId | Should -Not -Contain 'JWKS017'            # no discovery document
    }
    It 'flags an unassessed second key set in the PQC report until it is given with -Uri' {
        $out = Join-Path ([IO.Path]::GetTempPath()) "jwksprobe-keysuri-$([guid]::NewGuid().ToString('N'))"
        try {
            $r = New-JwksPqcReport -Issuer "$base/oskan" -OutputPath $out -NoCompare
            $r.IdentityProviders[0].KeysUri | Should -Be "$base/keys?set=2"
            $r.IdentityProviders[0].KeysUriAssessed | Should -BeFalse
            @($r.Reasons | Where-Object { $_.Level -eq 'Amber' -and $_.Text -like '*second key set (keys_uri) that this report did not assess*' }) | Should -HaveCount 1
            (Get-Content -LiteralPath $r.HtmlPath -Raw) | Should -Match 'Second key set \(keys_uri\)'

            $r2 = New-JwksPqcReport -Issuer "$base/oskan" -Uri "$base/keys?set=2" -OutputPath $out -NoCompare
            ($r2.IdentityProviders | Where-Object Kind -eq 'Issuer').KeysUriAssessed | Should -BeTrue
            @($r2.Reasons | Where-Object Text -like '*did not assess*') | Should -HaveCount 0

            # The JWKS017 finding must agree with the assessment, in both the unassessed and assessed runs.
            ($r.IdentityProviders[0].Findings | Where-Object RuleId -eq 'JWKS017').Message | Should -BeLike '*was not checked*'
            $f = @(($r2.IdentityProviders | Where-Object Kind -eq 'Issuer').Findings | Where-Object RuleId -eq 'JWKS017')
            $f | Should -HaveCount 1
            $f[0].Message | Should -BeLike '*assessed separately in this report*'
            foreach ($file in $r2.HtmlPath, $r2.JsonPath) { Get-Content -LiteralPath $file -Raw | Should -Not -Match 'was not checked' }
        }
        finally { Remove-Item -LiteralPath $out -Recurse -Force -ErrorAction SilentlyContinue }
    }
    It 'reports keys served only to clients that send Accept: application/jwks+json as JWKS018' {
        $all = @(Test-JwksPublisher -Uri "$base/accept/differs")
        $f = @($all | Where-Object RuleId -eq 'JWKS018')
        $f | Should -HaveCount 1
        $f[0].Severity | Should -Be 'Info'
        $f[0].Message | Should -BeLike '*extra key types: pq1 (AKP ML-DSA-65).*'
        $all.RuleId | Should -Not -Contain 'JWKS013'   # the default key set, which the other rules check, has no AKP key
    }
    It 'also reports a missing Vary: Accept when the key sets differ' {
        $f = @(Test-JwksPublisher -Uri "$base/accept/no-vary" | Where-Object RuleId -eq 'JWKS018')
        $f | Should -HaveCount 2
        @($f | Where-Object Message -like '*Vary: Accept*') | Should -HaveCount 1
    }
    It 'reports key types missing from the application/jwks+json response, and the missing Vary: Accept' {
        $f = @(Test-JwksPublisher -Uri "$base/accept/fewer" | Where-Object RuleId -eq 'JWKS018')
        $f | Should -HaveCount 2
        @($f | Where-Object Message -like '*do not get: ec1 (EC P-256).*') | Should -HaveCount 1
        @($f | Where-Object Message -like '*Vary: Accept*') | Should -HaveCount 1
    }
    It 'finds an extra key that has a number outside the decimal range' {
        $f = @(Test-JwksPublisher -Uri "$base/accept/big-number" | Where-Object RuleId -eq 'JWKS018')
        $f | Should -HaveCount 1
        $f[0].Message | Should -BeLike '*extra key types: pq1 (AKP ML-DSA-65).*'
    }
    It 'does not treat an irrelevant crv on an RSA key as a different key type' {
        (Test-JwksPublisher -Uri "$base/accept/rsa-crv").RuleId | Should -Not -Contain 'JWKS018'
    }
    It 'records a failed comparison when the default response is not a key set' {
        $f = @(Test-JwksPublisher -Uri "$base/accept/default-broken")
        @($f | Where-Object RuleId -eq 'JWKS001') | Should -HaveCount 1
        @($f | Where-Object { $_.RuleId -eq 'JWKS018' -and $_.Message -like 'Could not check*' }) | Should -HaveCount 1
        $r = New-JwksPqcReport -Uri "$base/accept/default-broken" -OutputPath ([IO.Path]::GetTempPath()) -NoCompare -WhatIf
        $r.IdentityProviders[0].FullSetError | Should -Not -BeNullOrEmpty
    }
    It 'ignores key order, member order and whitespace when comparing the two key sets' {
        (Test-JwksPublisher -Uri "$base/accept/same").RuleId | Should -Not -Contain 'JWKS018'
    }
    It 'does not mistake a key rotation between the two requests for an Accept difference' {
        (Test-JwksPublisher -Uri "$base/accept/rotating").RuleId | Should -Not -Contain 'JWKS018'
    }
    It 'keeps the main result when the second request fails (<_>)' -ForEach 'refuses', 'broken' {
        $f = @(Test-JwksPublisher -Uri "$base/accept/$_")
        @($f | Where-Object { $_.RuleId -eq 'JWKS018' -and $_.Message -like 'Could not check*' }) | Should -HaveCount 1
        $f.RuleId | Should -Not -Contain 'JWKS001'
    }
    It 'makes no second request for Get-JwksKey' {
        $before = [int](Invoke-RestMethod "$base/full-hits")
        @(Get-JwksKey -Uri "$base/accept/differs") | Should -HaveCount 1
        [int](Invoke-RestMethod "$base/full-hits") | Should -Be $before
        $null = Test-JwksPublisher -Uri "$base/accept/differs"
        [int](Invoke-RestMethod "$base/full-hits") | Should -Be ($before + 1)
    }
    It 'decodes each response once, however many checks read it (<_>)' -ForEach 'Test-JwksPublisher', 'New-JwksPqcReport' {
        # '/accept/differs' gives 1 key by default and 2 to clients that send application/jwks+json,
        # so there are 3 keys to decode. The mock counts the calls and passes them on.
        Mock -ModuleName JwksProbe Get-JwkInfo { & $realGetJwkInfo -Jwk $Jwk -Index $Index -Source $Source }
        if ($_ -eq 'Test-JwksPublisher') {
            (Test-JwksPublisher -Uri "$base/accept/differs").RuleId | Should -Contain 'JWKS018'
        }
        else {
            $idp = (New-JwksPqcReport -Uri "$base/accept/differs" -OutputPath ([IO.Path]::GetTempPath()) -NoCompare -WhatIf).IdentityProviders[0]
            $idp.PublishedKeys.Kid | Should -Be 'k'
            $idp.FullSetAddedKeys.Kid | Should -Be 'pq1'
            $idp.Findings.RuleId | Should -Contain 'JWKS018'
        }
        Should -Invoke -ModuleName JwksProbe Get-JwkInfo -Exactly 3
    }
    It 'shows post-quantum keys available on request in the PQC report without counting them as published' {
        $out = Join-Path ([IO.Path]::GetTempPath()) "jwksprobe-accept-$([guid]::NewGuid().ToString('N'))"
        try {
            $r = New-JwksPqcReport -Uri "$base/accept/differs" -OutputPath $out -NoCompare
            $r.IdentityProviders[0].FullSetPostQuantumKeys | Should -Be 1
            $r.IdentityProviders[0].PostQuantumKeys | Should -Be 0
            $r.Metrics.PostQuantumKeysOnRequest | Should -Be 1
            @($r.Reasons | Where-Object Text -like '*post-quantum*') | Should -HaveCount 0
            $html = Get-Content -LiteralPath $r.HtmlPath -Raw
            $html | Should -Match '1 on request'
            $html | Should -Match '1 more, only for clients that send'
        }
        finally { Remove-Item -LiteralPath $out -Recurse -Force -ErrorAction SilentlyContinue }
    }
    It 'does not count a second key set as assessed when <Why>' -ForEach @(
        @{ Route = 'missing'; Why = 'its URL returns 404' }
        @{ Route = 'ua'; Why = 'its URL returns something that is not a key set' }
    ) {
        $r = New-JwksPqcReport -Issuer "$base/oskan-to/$Route" -Uri "$base/$Route" -OutputPath ([IO.Path]::GetTempPath()) -NoCompare -WhatIf
        $idp = $r.IdentityProviders | Where-Object Kind -eq 'Issuer'
        $idp.KeysUriAssessed | Should -BeFalse
        ($idp.Findings | Where-Object RuleId -eq 'JWKS017').Message | Should -BeLike '*was not checked*'
        @($r.Reasons | Where-Object Text -like '*did not assess*could not be read as a key set*') | Should -HaveCount 1
    }
    It 'matches a second key set given with -Uri that redirects' {
        $r = New-JwksPqcReport -Issuer "$base/oskan-to/redirect-keys" -Uri "$base/redirect-keys" -OutputPath ([IO.Path]::GetTempPath()) -NoCompare -WhatIf
        ($r.IdentityProviders | Where-Object Kind -eq 'Issuer').KeysUriAssessed | Should -BeTrue
    }
    It 'decodes binary content and drops a UTF-8 BOM' {
        $bytes = [byte[]](0xEF, 0xBB, 0xBF) + [Text.Encoding]::UTF8.GetBytes('{"keys":[]}')
        & (Get-Module JwksProbe) { param($b) ConvertFrom-HttpBody -Bytes $b -ContentType 'application/octet-stream' } $bytes | Should -BeExactly '{"keys":[]}'
    }
}

Describe 'New-JwksPqcReport' {
    BeforeAll {
        $script:dir = Join-Path ([IO.Path]::GetTempPath()) "jwksprobe-report-$([guid]::NewGuid().ToString('N'))"
        $null = New-Item -ItemType Directory -Path $dir
        $rsa = (New-TestJwk -Kid 'rsa1').Jwk
        $pub = [Convert]::ToBase64String([byte[]]::new(1312)).TrimEnd('=').Replace('+', '-').Replace('/', '_')
        $akp = [ordered]@{ kty = 'AKP'; kid = 'pq1'; alg = 'ML-DSA-44'; use = 'sig'; pub = $pub }
        $script:classic = Join-Path $dir 'classic.jwks'
        $script:withPq = Join-Path $dir 'pq.jwks'
        @{ keys = @($rsa) } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $classic
        @{ keys = @($rsa, $akp) } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $withPq

        function New-CaseResult { param($Verifier, $Name, $Result) [pscustomobject]@{ PSTypeName = 'JwksProbe.OssificationResult'; Name = $Name; Result = $Result; Verifier = $Verifier } }
        $script:ready = @('A01-x', 'A02-x', 'B01-x', 'C01-x') | ForEach-Object { New-CaseResult 'GoodLib 1.0' $_ 'Pass' }
        $script:ossified = @((New-CaseResult 'BadLib 2.0' 'A01-x' 'Ossified'), (New-CaseResult 'BadLib 2.0' 'B01-x' 'Pass'), (New-CaseResult 'BadLib 2.0' 'H03-x' 'Unsafe'))
        $script:apps = @(
            [pscustomobject]@{ Name = 'Linked to GoodLib'; Protocol = 'OIDC'; Verifier = 'GoodLib' }
            [pscustomobject]@{ Name = 'Linked to BadLib'; Protocol = 'OAuth'; Verifier = 'BadLib' }
            @{ Name = 'Saml <b>app</b>'; Protocol = 'SAML' }
            [pscustomobject]@{ Name = 'Unassessed'; Protocol = 'OIDC' }
        )
        # The suite's post-quantum cases, without downloading it: the fixtures above cover A01-x and A02-x.
        Mock -ModuleName JwksProbe Get-PqcExpectedCase { 'A01-x', 'A02-x' }
    }
    AfterAll { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }

    It 'rates PQC readiness of keys, verifiers and applications and writes HTML and JSON' {
        $out = Join-Path $dir 'run1'
        $r = New-JwksPqcReport -Path $classic -OssificationResult ($ready + $ossified) -ApplicationRegister $apps -OutputPath $out
        $r.Status | Should -Be 'Red'
        $r.Metrics.PostQuantumKeys | Should -Be 0
        $r.Metrics.VerifiersPqcReady | Should -Be 1
        $r.Metrics.VerifiersTested | Should -Be 2
        ($r.Verifiers | Where-Object Name -eq 'BadLib 2.0').PqcReady | Should -BeFalse
        ($r.Applications | Where-Object Name -eq 'Linked to GoodLib').Readiness | Should -Be 'Ready'
        ($r.Applications | Where-Object Name -eq 'Linked to BadLib').Readiness | Should -Be 'AtRisk'
        ($r.Applications | Where-Object Name -eq 'Unassessed').Readiness | Should -Be 'Unknown'
        ($r.Applications | Where-Object Name -like 'Saml*').Readiness | Should -Be 'NotApplicable'
        $r.HtmlPath | Should -Exist
        $r.JsonPath | Should -Exist
        $html = Get-Content -LiteralPath $r.HtmlPath -Raw
        $html | Should -Not -Match '<b>app</b>'
        $html | Should -Match 'Saml &lt;b&gt;app&lt;/b&gt;'
        (Get-Content -LiteralPath $r.JsonPath -Raw | ConvertFrom-Json).SchemaVersion | Should -Be 1
    }
    It 'reports a newly published post-quantum key as a high-impact change against the previous run' {
        $out = Join-Path $dir 'run2'
        $live = Join-Path $dir 'live.jwks'   # same source both weeks; its content gains an ML-DSA key
        Copy-Item -LiteralPath $classic -Destination $live
        $null = New-JwksPqcReport -Path $live -OutputPath $out
        Start-Sleep -Milliseconds 1100   # distinct timestamped file name
        Copy-Item -LiteralPath $withPq -Destination $live -Force
        $r = New-JwksPqcReport -Path $live -OutputPath $out
        $r.PreviousReport | Should -Not -BeNullOrEmpty
        $r.Metrics.PostQuantumKeys | Should -Be 1
        @($r.Changes | Where-Object { $_.Impact -eq 'High' -and $_.Change -like '*post-quantum keys (AKP ML-DSA-44)*' }) | Should -HaveCount 1
    }
    It 'is Green when everything is PQC-ready' {
        $r = New-JwksPqcReport -Path $withPq -OssificationResult $ready -OutputPath (Join-Path $dir 'run3') -NoCompare
        $r.Status | Should -Be 'Green'
    }
    It 'decodes the keys of a file source once' {
        Mock -ModuleName JwksProbe Get-JwkInfo { & $realGetJwkInfo -Jwk $Jwk -Index $Index -Source $Source }
        $idp = (New-JwksPqcReport -Path $withPq -OutputPath $dir -NoCompare -WhatIf).IdentityProviders[0]
        $idp.PublishedKeys.Kid | Should -Be 'rsa1', 'pq1'
        $idp.Findings.RuleId | Should -Contain 'JWKS013'
        Should -Invoke -ModuleName JwksProbe Get-JwkInfo -Exactly 2
    }
    It 'records a source whose top level is not an object as a JWKS001 finding, not as a failure' {
        $array = Join-Path $dir 'array.jwks'
        Set-Content -LiteralPath $array -Value '[{"kty":"RSA"}]'
        $r = New-JwksPqcReport -Path $array -OutputPath $dir -NoCompare -WhatIf
        $r.IdentityProviders[0].Status | Should -Be 'OK'
        $r.IdentityProviders[0].Findings.RuleId | Should -Be 'JWKS001'
        $r.IdentityProviders[0].KeyCount | Should -Be 0
        $r.Status | Should -Be 'Amber'
    }
    It 'records a source that fails instead of stopping the run' {
        $r = New-JwksPqcReport -Path (Join-Path $dir 'missing.jwks') -OutputPath (Join-Path $dir 'run4') -NoCompare
        $r.IdentityProviders[0].Status | Should -Be 'Failed'
        $r.Status | Should -Be 'Amber'
    }
    It 'accepts Test-JwksOssification -Summary objects' {
        $sum = [pscustomobject]@{ PSTypeName = 'JwksProbe.OssificationSummary'; Verifier = 'node jose'; Total = 4; Passed = 3; Ossified = 1; Unsafe = 0; Verdict = 'OSSIFIED'; Failures = @('Ossified: B04-x'); Cases = @('A01-x', 'A02-x', 'B04-x', 'C01-x') }
        $r = New-JwksPqcReport -OssificationResult $sum -OutputPath (Join-Path $dir 'run5') -NoCompare
        $r.Verifiers[0].PqcReady | Should -BeTrue      # B04 is an unknown key type, not a post-quantum case
        $r.Verifiers[0].UnknownKtyFailures | Should -Be 1
        $r.Status | Should -Be 'Amber'
    }
    It 'does not call a verifier PQC-ready unless every post-quantum case was run' {
        $bOnly = @('B01-x', 'B02-x') | ForEach-Object { New-CaseResult 'FilteredLib' $_ 'Pass' }
        $partial = @('A01-x', 'B01-x') | ForEach-Object { New-CaseResult 'PartialLib' $_ 'Pass' }
        $oldSummary = [pscustomobject]@{ PSTypeName = 'JwksProbe.OssificationSummary'; Verifier = 'OldSummary'; Total = 60; Passed = 60; Ossified = 0; Unsafe = 0; Verdict = 'COMPLIANT'; Failures = @() }
        $failing = [pscustomobject]@{ PSTypeName = 'JwksProbe.OssificationSummary'; Verifier = 'FailingSummary'; Total = 60; Passed = 59; Ossified = 1; Unsafe = 0; Verdict = 'OSSIFIED'; Failures = @('Ossified: A02-x') }
        $register = 'FilteredLib', 'PartialLib', 'OldSummary', 'FailingSummary' | ForEach-Object { [pscustomobject]@{ Name = "App on $_"; Protocol = 'OIDC'; Verifier = $_ } }
        $r = New-JwksPqcReport -OssificationResult ($bOnly + $partial + $oldSummary) -ApplicationRegister ($register | Select-Object -First 3) -OutputPath (Join-Path $dir 'run8') -NoCompare
        $r.Status | Should -Be 'Amber'                     # no confirmed blocker, so not Red
        $r.Metrics.VerifiersPqcReady | Should -Be 0
        $r.Verifiers.PqcStatus | Sort-Object -Unique | Should -Be 'NotConfirmed'
        ($r.Verifiers | Where-Object Name -eq 'PartialLib').PqcMissing | Should -Be 'A02-x'
        $r.Applications.Readiness | Sort-Object -Unique | Should -Be 'Unknown'
        (Get-Content -LiteralPath $r.HtmlPath -Raw) | Should -Match 'Not confirmed'

        # A failed post-quantum case is a confirmed blocker whatever the coverage.
        $r2 = New-JwksPqcReport -OssificationResult $failing -ApplicationRegister ($register | Select-Object -Last 1) -OutputPath (Join-Path $dir 'run9') -NoCompare
        $r2.Status | Should -Be 'Red'
        $r2.Verifiers[0].PqcStatus | Should -Be 'NotReady'
        $r2.Applications[0].Readiness | Should -Be 'AtRisk'
    }
    It 'links an application to a verifier by exact name, or by a prefix that matches only one' {
        $good2 = @('A01-x', 'A02-x') | ForEach-Object { New-CaseResult 'GoodLib 2.0' $_ 'Ossified' }
        $register = @(
            [pscustomobject]@{ Name = 'Ambiguous'; Protocol = 'OIDC'; Verifier = 'GoodLib' }
            [pscustomobject]@{ Name = 'Exact v1'; Protocol = 'OIDC'; Verifier = 'GoodLib 1.0' }
            [pscustomobject]@{ Name = 'Exact v2'; Protocol = 'OIDC'; Verifier = 'GoodLib 2.0' }
            [pscustomobject]@{ Name = 'Unique prefix'; Protocol = 'OIDC'; Verifier = 'BadLib' }
        )
        foreach ($results in @(($ready + $good2 + $ossified), ($good2 + $ready + $ossified))) {   # either input order
            $r = New-JwksPqcReport -OssificationResult $results -ApplicationRegister $register -OutputPath (Join-Path $dir 'run10') -NoCompare
            $ambiguous = $r.Applications | Where-Object Name -eq 'Ambiguous'
            $ambiguous.Readiness | Should -Be 'Unknown'
            $ambiguous.StatusSource | Should -Match 'matches 2 tested verifiers'
            ($r.Applications | Where-Object Name -eq 'Exact v1').Readiness | Should -Be 'Ready'
            ($r.Applications | Where-Object Name -eq 'Exact v2').Readiness | Should -Be 'AtRisk'
            ($r.Applications | Where-Object Name -eq 'Unique prefix').Readiness | Should -Be 'AtRisk'
        }
    }
    It 'reports a key whose kid changes only in case as a rotation' {
        $out = Join-Path $dir 'run11'
        $live = Join-Path $dir 'kid-case.jwks'
        @{ keys = @((New-TestJwk -Kid 'AbC').Jwk) } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $live
        $null = New-JwksPqcReport -Path $live -OutputPath $out
        Start-Sleep -Milliseconds 1100   # distinct timestamped file name
        @{ keys = @((New-TestJwk -Kid 'abc').Jwk) } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $live
        $r = New-JwksPqcReport -Path $live -OutputPath $out
        @($r.Changes | Where-Object Change -like 'Key rotation: 1 key(s) added, 1 removed*') | Should -HaveCount 1
    }
    It 'reports a provider that starts advertising a second key set as a change' {
        $snapshot = {
            param($KeysUri)
            [pscustomobject]@{
                Status = 'Green'; Verifiers = @(); Applications = @()
                IdentityProviders = @([pscustomobject]@{ Name = 'idp'; Status = 'OK'; KeysUri = $KeysUri; KeyCount = 1; KeyTypes = @(); PublishedKeys = @(); Findings = @() })
            }
        }
        $compare = { param($p, $c) & (Get-Module JwksProbe) { param($p, $c) Compare-PqcReport -Previous $p -Current $c } $p $c }
        $started = @(& $compare (& $snapshot $null) (& $snapshot 'https://idp.example/keys2'))
        $started | Should -HaveCount 1
        $started[0].Impact | Should -Be 'Medium'
        $started[0].Change | Should -BeLike 'Started advertising a second key set (keys_uri: https://idp.example/keys2)*'
        @(& $compare (& $snapshot 'https://idp.example/keys2') (& $snapshot 'https://idp.example/keys2')) | Should -HaveCount 0
        @(& $compare (& $snapshot 'https://idp.example/keys2') (& $snapshot $null))[0].Change | Should -BeLike 'No longer advertises*'
    }
    It 'reports post-quantum keys that first appear for application/jwks+json clients as a high-impact change' {
        $snapshot = {
            param([hashtable]$Extra)
            $idp = @{ Name = 'idp'; Status = 'OK'; KeyCount = 1; KeyTypes = @(); PublishedKeys = @(); Findings = @() }
            foreach ($k in $Extra.Keys) { $idp[$k] = $Extra[$k] }
            [pscustomobject]@{ Status = 'Green'; Verifiers = @(); Applications = @(); IdentityProviders = @([pscustomobject]$idp) }
        }
        $compare = { param($p, $c) & (Get-Module JwksProbe) { param($p, $c) Compare-PqcReport -Previous $p -Current $c } $p $c }
        $old = & $snapshot @{}   # written before the field existed
        $none = & $snapshot @{ FullSetPostQuantumKeys = 0; FullSetAddedKeys = @(); FullSetError = $null }
        $some = & $snapshot @{ FullSetPostQuantumKeys = 1; FullSetError = $null; FullSetAddedKeys = @([pscustomobject]@{ Kid = 'pq1'; Label = 'AKP ML-DSA-65'; PostQuantum = $true }) }
        $failed = & $snapshot @{ FullSetPostQuantumKeys = 0; FullSetAddedKeys = @(); FullSetError = 'HTTP 406' }
        @(& $compare $old $none) | Should -HaveCount 0
        $x = @(& $compare $none $some)
        $x | Should -HaveCount 1
        $x[0].Impact | Should -Be 'High'
        $x[0].Change | Should -BeLike 'Now gives post-quantum keys (AKP ML-DSA-65)*'

        # Another type joining the first is news too; the type already known is not repeated.
        $key = { param($Label) [pscustomobject]@{ Kid = $Label; Label = $Label; PostQuantum = $true } }
        $both = & $snapshot @{ FullSetPostQuantumKeys = 2; FullSetError = $null; FullSetAddedKeys = @((& $key 'AKP ML-DSA-65'), (& $key 'AKP ML-DSA-87')) }
        $x = @(& $compare $some $both)
        $x | Should -HaveCount 1
        $x[0].Impact | Should -Be 'High'
        $x[0].Change | Should -BeLike 'Now gives post-quantum keys (AKP ML-DSA-87)*'
        @(& $compare $both $some)[0].Change | Should -BeLike 'No longer gives extra post-quantum keys (AKP ML-DSA-87)*'

        # Nothing to compare with last time: report the keys, but do not claim they are new.
        foreach ($case in @{ Previous = $old; Impact = 'High' }, @{ Previous = $failed; Impact = 'Medium' }) {
            $x = @(& $compare $case.Previous $some)
            $x | Should -HaveCount 1
            $x[0].Impact | Should -Be $case.Impact
            $x[0].Change | Should -BeLike 'Gives post-quantum keys (AKP ML-DSA-65)*may not be new*'
        }

        # Keys that move into the default set are published to everyone, not withdrawn.
        $published = & $snapshot @{ FullSetPostQuantumKeys = 0; FullSetAddedKeys = @(); FullSetError = $null; KeyTypes = @([pscustomobject]@{ Label = 'AKP ML-DSA-65'; Total = 1 }) }
        $x = @(& $compare $some $published)
        @($x | Where-Object Change -like 'Started publishing post-quantum keys*') | Should -HaveCount 1
        @($x | Where-Object Change -like 'No longer gives*') | Should -HaveCount 0

        # The reverse: application/jwks+json clients already had them, so they are not new.
        $x = @(& $compare $published $some)
        @($x | Where-Object Change -like '*ives post-quantum keys*') | Should -HaveCount 0
        @($x | Where-Object Change -like 'No longer publishes key type AKP ML-DSA-65*only to clients that send Accept*') | Should -HaveCount 1
        @(& $compare $some $some) | Should -HaveCount 0
        @(& $compare $some $none)[0].Change | Should -BeLike 'No longer gives extra*'
        @(& $compare $some $failed) | Should -HaveCount 0   # a failed check is not evidence of removal
    }
    It 'resolves a relative -OutputPath against the PowerShell location, not the process directory' {
        $work = Join-Path $dir 'work'; $elsewhere = Join-Path $dir 'elsewhere'
        $null = New-Item -ItemType Directory -Path $work, $elsewhere
        $processDir = [Environment]::CurrentDirectory
        Push-Location -LiteralPath $work
        try {
            [Environment]::CurrentDirectory = $elsewhere
            $r = New-JwksPqcReport -Path $classic -OutputPath ./pqc-reports -NoCompare
        }
        finally { [Environment]::CurrentDirectory = $processDir; Pop-Location }
        Split-Path -Parent $r.JsonPath | Should -Be (Join-Path (Resolve-Path -LiteralPath $work).ProviderPath 'pqc-reports')
        $r.HtmlPath | Should -Exist
        Test-Path -LiteralPath (Join-Path $elsewhere 'pqc-reports') | Should -BeFalse
    }
    It 'writes nothing with -WhatIf' {
        $out = Join-Path $dir 'run6'
        $r = New-JwksPqcReport -Path $classic -OutputPath $out -WhatIf
        $r.HtmlPath | Should -BeNullOrEmpty
        Test-Path -LiteralPath $out | Should -BeFalse
    }
    It 'reads the sample application register' {
        $r = New-JwksPqcReport -ApplicationRegister (Join-Path $PSScriptRoot '..' 'Examples' 'application-register.csv') -OutputPath (Join-Path $dir 'run7') -NoCompare
        $r.Metrics.ApplicationsTotal | Should -Be 5
        $r.Metrics.ApplicationsAtRisk | Should -Be 1
    }
}
