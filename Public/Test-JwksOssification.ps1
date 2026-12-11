function Test-JwksOssification {
    <#
    .SYNOPSIS
        Runs the jwt-ossification-tests suite against a JWT verifier and reports where it deviates.
    .DESCRIPTION
        Each case is a JWKS, a JWT and the outcome an RFC-compliant relying party should reach.
        A deviation is classified as:

          Ossified  expected verify, verifier rejected. The verifier choked on a key or member it
                    should have ignored (RFC 7517 section 5). An IdP adding a post-quantum key to
                    its JWKS would take this relying party down.
          Unsafe    expected reject, verifier accepted. A security problem (alg none, HMAC/RSA
                    key confusion, weak RSA, key intent ignored).

        Built-in verifiers:
          Reference              JwksProbe's own strict verifier (pure .NET crypto, no dependencies).
          MicrosoftIdentityModel Microsoft.IdentityModel.JsonWebTokens, as used by ASP.NET Core,
                                 Microsoft.Identity.Web and most Entra-protected .NET APIs.
                                 Run Install-JwksProbeDependency first.

        Bring your own verifier with -ScriptBlock or -Command.
    .PARAMETER Verifier
        Reference (default) or MicrosoftIdentityModel.
    .PARAMETER ScriptBlock
        Called as & $ScriptBlock $Jwks $Token $Case. Return $true / $false, or an object with a
        boolean Verified property and optional Reason. Throwing counts as reject.
    .PARAMETER Command
        External executable. Exit code 0 = verified, anything else = rejected; the first line of
        output is reported as the reason. Use -ArgumentList with the placeholders {jwksFile},
        {tokenFile}, {jwks}, {token}.
    .PARAMETER IdentityModelOption
        TokenValidationParameters properties to override for the MicrosoftIdentityModel verifier,
        e.g. @{ TryAllIssuerSigningKeys = $false }.
    .PARAMETER Case
        Test cases from Get-JwksTestCase (pipeline). Defaults to the whole suite.
    .PARAMETER Summary
        Emit one summary object instead of per-case results. Its Cases property lists every case
        that was run, which New-JwksPqcReport uses to confirm the post-quantum cases were covered.
    .EXAMPLE
        Test-JwksOssification -Verifier Reference
    .EXAMPLE
        Install-JwksProbeDependency; Test-JwksOssification -Verifier MicrosoftIdentityModel | Where-Object Result -ne 'Pass'
    .EXAMPLE
        Test-JwksOssification -Command node -ArgumentList ./verify.mjs, '{jwksFile}', '{tokenFile}' -Summary
    .EXAMPLE
        Get-JwksTestCase -Name 'A*' | Test-JwksOssification -ScriptBlock { param($jwks, $token) My-Verify $jwks $token }
    #>
    [CmdletBinding(DefaultParameterSetName = 'BuiltIn')]
    param(
        [Parameter(ParameterSetName = 'BuiltIn')][ValidateSet('Reference', 'MicrosoftIdentityModel')][string]$Verifier = 'Reference',
        [Parameter(ParameterSetName = 'BuiltIn')][string]$IdentityModelVersion,
        [Parameter(ParameterSetName = 'BuiltIn')][hashtable]$IdentityModelOption,
        [Parameter(ParameterSetName = 'ScriptBlock', Mandatory)][scriptblock]$ScriptBlock,
        [Parameter(ParameterSetName = 'Command', Mandatory)][string]$Command,
        [Parameter(ParameterSetName = 'Command')][string[]]$ArgumentList = @('{jwksFile}', '{tokenFile}'),
        [Parameter(ValueFromPipeline)][psobject[]]$Case,
        [string]$Issuer = 'https://issuer.example',
        [string]$Audience = 'jwks-tolerance-test',
        [switch]$Summary
    )
    begin {
        $cases = [System.Collections.Generic.List[psobject]]::new()
        $label = switch ($PSCmdlet.ParameterSetName) {
            'BuiltIn' { $Verifier }
            'ScriptBlock' { 'ScriptBlock' }
            'Command' { "Command: $Command" }
        }
        if ($PSCmdlet.ParameterSetName -eq 'BuiltIn' -and $Verifier -eq 'MicrosoftIdentityModel') {
            $v = Import-IdentityModel -Version $IdentityModelVersion
            $label = "Microsoft.IdentityModel $v"
            if ($IdentityModelOption) { $label += ' (' + (($IdentityModelOption.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ', ') + ')' }
        }
    }
    process { foreach ($c in $Case) { $cases.Add($c) } }
    end {
        if ($cases.Count -eq 0) { Get-JwksTestCase | ForEach-Object { $cases.Add($_) } }
        $results = foreach ($c in $cases) {
            $r = $null
            try {
                $r = switch ($PSCmdlet.ParameterSetName) {
                    'BuiltIn' {
                        if ($Verifier -eq 'Reference') { Invoke-ReferenceVerifier -JwksJson $c.Jwks -Token $c.Token -Issuer $Issuer -Audience $Audience }
                        else { Invoke-IdentityModelVerifier -JwksJson $c.Jwks -Token $c.Token -Issuer $Issuer -Audience $Audience -Option $IdentityModelOption }
                    }
                    'ScriptBlock' {
                        $out = & $ScriptBlock $c.Jwks $c.Token $c | Select-Object -Last 1
                        if ($out -is [bool]) { New-VerifyResult $out ($out ? 'verified' : 'rejected') $null @() }
                        elseif ($null -ne $out -and $null -ne $out.Verified) { New-VerifyResult ([bool]$out.Verified) ([string]$out.Reason) $null @() }
                        else { New-VerifyResult $false "scriptblock returned no boolean" $null @() }
                    }
                    'Command' {
                        $cmdArgs = foreach ($a in $ArgumentList) {
                            $a.Replace('{jwksFile}', $c.JwksFile).Replace('{tokenFile}', $c.TokenFile).Replace('{jwks}', $c.Jwks).Replace('{token}', $c.Token)
                        }
                        $output = & $Command @cmdArgs 2>&1
                        $code = $LASTEXITCODE
                        $first = ($output | Select-Object -First 1) -as [string]
                        New-VerifyResult ($code -eq 0) ($first ? $first : "exit $code") $null @()
                    }
                }
            }
            catch { $r = New-VerifyResult $false "verifier threw: $($_.Exception.Message)" $null @() }

            $actual = if ($r.Verified) { 'verify' } else { 'reject' }
            $result = if ($actual -eq $c.Expected) { 'Pass' } elseif ($c.Expected -eq 'verify') { 'Ossified' } else { 'Unsafe' }
            [pscustomobject]@{
                PSTypeName = 'JwksProbe.OssificationResult'
                Name       = $c.Name
                Category   = $c.Category
                Expected   = $c.Expected
                Actual     = $actual
                Result     = $result
                Reason     = $r.Reason
                ExpectedFailure = $c.Failure
                Verifier   = $label
                Trace      = $r.Trace
            }
        }

        if (-not $Summary) { return $results }
        $results = @($results)
        $fail = @($results | Where-Object Result -ne 'Pass')
        [pscustomobject]@{
            PSTypeName = 'JwksProbe.OssificationSummary'
            Verifier   = $label
            Suite      = ($cases | Select-Object -First 1).Suite
            Total      = $results.Count
            Passed     = @($results | Where-Object Result -eq 'Pass').Count
            Ossified   = @($results | Where-Object Result -eq 'Ossified').Count
            Unsafe     = @($results | Where-Object Result -eq 'Unsafe').Count
            Verdict    = if (@($fail | Where-Object Result -eq 'Unsafe').Count) { 'UNSAFE' } elseif ($fail.Count) { 'OSSIFIED' } else { 'COMPLIANT' }
            Failures   = $fail | ForEach-Object { "$($_.Result): $($_.Name)" }
            Cases      = @($results | ForEach-Object Name)
        }
    }
}
