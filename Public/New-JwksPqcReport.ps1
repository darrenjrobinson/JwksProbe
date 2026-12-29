function New-JwksPqcReport {
    <#
    .SYNOPSIS
        Builds a post-quantum readiness report (HTML for management, JSON for trending) from
        the identity providers you depend on, the token verifiers you use, and your application register.
    .DESCRIPTION
        Designed to run on a schedule (weekly). Each run:

          1. Fetches the JWKS of every identity provider given (-TenantId, -Issuer, -Uri, -Path) once,
             decodes the keys and lints them. It records whether post-quantum (AKP / ML-DSA) keys are
             published yet, and any key types relying parties may not understand. If a provider's
             discovery document advertises a second key set (keys_uri, OSKAN draft), the report says
             so and is Amber until that URL is also given with -Uri: post-quantum keys may be
             published there and not at jwks_uri. It also asks each provider for the key set it gives
             clients that send Accept: application/jwks+json, and shows any post-quantum keys found
             only there. Those do not affect the overall status: existing apps do not receive them.
          2. Runs the jwt-ossification-tests suite against each -Verifier, and/or summarises results you
             pass in with -OssificationResult (from Test-JwksOssification -ScriptBlock / -Command).
             A verifier is PQC-ready when it was run against every post-quantum (A*) case in the suite
             and passed them all. A run that skipped some of them (a filtered case list, or a -Summary
             from an older module version, which does not list the cases run) is reported as not
             confirmed (Amber), and applications linked to it stay unassessed.
             Failing an unknown key type (B*) case is reported separately: it survives today's ML-DSA
             keys but not every future type.
          3. Rates each application in -ApplicationRegister (CSV path or objects).
          4. Compares with the previous report's JSON (newest JwksPqcReport-*.json in -OutputPath,
             or -PreviousReport) and lists what changed.
          5. Writes JwksPqcReport-<timestamp>.html and .json to -OutputPath and returns the report.

        Overall status:
          Red    A verifier or application would fail when post-quantum keys are published, or an
                 identity provider publishes private or symmetric key material.
          Amber  No confirmed blocker, but something needs attention (unassessed applications, other
                 verifier deviations, publisher errors, unreachable sources).
          Green  Nothing to act on.

        A source or verifier that fails is recorded in the report instead of stopping the run.

        Application register columns (CSV header names; only Name is required):
          Name            Application name.
          Vendor          Publisher (Microsoft, ISV name, Internal).
          Owner           Accountable person or team.
          Protocol        OIDC, OAuth, SAML, WSFed, Password, Linked or None. SAML, WS-Fed, password and
                          linked apps do not consume a JWKS and are rated NotApplicable. Blank is treated
                          as in scope.
          Verifier        Optional. A tested verifier this app uses, matched against verifier names in the
                          report: the exact name, or the start of a name (e.g. 'Microsoft.IdentityModel')
                          when that identifies one verifier only. The app takes that verifier's result
                          when VerifierStatus is blank.
          VerifierStatus  Compliant, Ossified, Partial, Unsafe or Unknown: the app's own assessment, e.g. vendor
                          answer or Test-JwksOssification verdict.
          LastReviewed    Date of the last assessment.
          Notes           Free text.
    .PARAMETER TenantId
        Entra tenants (ID or domain) whose JWKS to assess.
    .PARAMETER Issuer
        Other OIDC issuers (resolved through .well-known/openid-configuration).
    .PARAMETER Uri
        JWKS URIs, e.g. an Entra app-specific JWKS ('.../discovery/v2.0/keys?appid=...').
    .PARAMETER Path
        JWKS files.
    .PARAMETER Verifier
        Built-in verifiers to run: Reference, MicrosoftIdentityModel (run Install-JwksProbeDependency first).
    .PARAMETER OssificationResult
        Output of Test-JwksOssification (per-case results or -Summary objects) for other verifiers.
    .PARAMETER ApplicationRegister
        Path to a CSV, or objects with the columns described above.
    .PARAMETER OutputPath
        Folder for the HTML and JSON files. Created if missing. Defaults to the current folder.
    .PARAMETER PreviousReport
        JSON from an earlier run to compare with. Defaults to the newest JwksPqcReport-*.json in OutputPath.
    .PARAMETER NoCompare
        Do not compare with a previous report.
    .PARAMETER ReviewMaxAgeDays
        Applications whose LastReviewed is older than this are flagged. Default 180.
    .EXAMPLE
        New-JwksPqcReport -TenantId contoso.onmicrosoft.com -Verifier MicrosoftIdentityModel -ApplicationRegister ./apps.csv -OutputPath ./reports
    .EXAMPLE
        $node = Test-JwksOssification -Command node -ArgumentList ./verify.mjs, '{jwksFile}', '{tokenFile}'
        New-JwksPqcReport -TenantId contoso.onmicrosoft.com -Issuer https://token.actions.githubusercontent.com -OssificationResult $node -OutputPath ./reports
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType('JwksProbe.PqcReport')]
    param(
        [string[]]$TenantId,
        [ValidateSet('Global', 'USGov', 'China')][string]$Cloud = 'Global',
        [string[]]$Issuer,
        [string[]]$Uri,
        [string[]]$Path,
        [ValidateSet('Reference', 'MicrosoftIdentityModel')][string[]]$Verifier,
        [string]$IdentityModelVersion,
        [psobject[]]$OssificationResult,
        [object]$ApplicationRegister,
        [string]$OutputPath = (Get-Location).Path,
        [string]$PreviousReport,
        [switch]$NoCompare,
        [ValidateRange(1, 3650)][int]$ReviewMaxAgeDays = 180,
        [string]$Title = 'Post-Quantum Readiness: Token Signing Keys and Validation',
        [string]$Organization
    )

    if (-not ($TenantId -or $Issuer -or $Uri -or $Path -or $Verifier -or $OssificationResult -or $ApplicationRegister)) {
        throw 'Nothing to report on. Specify at least one of -TenantId, -Issuer, -Uri, -Path, -Verifier, -OssificationResult or -ApplicationRegister.'
    }
    $now = [datetime]::UtcNow
    # -WhatIf applies to writing the report files only (checked through ShouldProcess below), not to
    # the cmdlets used while assessing, some of which honour $WhatIfPreference.
    $WhatIfPreference = $false
    $moduleVersion = if ($MyInvocation.MyCommand.Module) { [string]$MyInvocation.MyCommand.Module.Version } else { '0.0' }
    # .NET file APIs resolve a relative path against the process working directory, which Set-Location
    # does not change. Resolve once through the PowerShell provider so every step uses the same folder.
    $OutputPath = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($OutputPath)

    # 1. Identity providers
    $sources = [System.Collections.Generic.List[hashtable]]::new()
    foreach ($t in $TenantId) { $sources.Add(@{ Name = "Entra ID: $t" + $(if ($Cloud -ne 'Global') { " ($Cloud)" }); Kind = 'EntraTenant'; Params = @{ TenantId = $t; Cloud = $Cloud } }) }
    foreach ($i in $Issuer) { $sources.Add(@{ Name = $i; Kind = 'Issuer'; Params = @{ Issuer = $i } }) }
    foreach ($u in $Uri) { $sources.Add(@{ Name = $u; Kind = 'JwksUri'; Params = @{ Uri = $u } }) }
    foreach ($p in $Path) { $sources.Add(@{ Name = $p; Kind = 'File'; Params = @{ Path = $p } }) }

    $issuers = foreach ($s in $sources) {
        Write-Verbose "Assessing $($s.Name)"
        $params = $s.Params
        Get-PqcIssuerAssessment -Name $s.Name -Kind $s.Kind -Params $params
    }
    # A provider may advertise a second key set for new algorithms (keys_uri, OSKAN draft). It counts
    # as assessed only when that URL is itself one of the sources in this run (given with -Uri) and
    # returned a key set. A redirected source matches by the URL given and by the one it ended at.
    $normalizeUri = { param($u) $x = $null; if ([Uri]::TryCreate([string]$u, [UriKind]::Absolute, [ref]$x)) { $x.AbsoluteUri } else { [string]$u } }
    $assessedUris = @(foreach ($i in $issuers) {
            if ($i.Status -ne 'OK' -or @($i.Findings | Where-Object RuleId -eq 'JWKS001').Count) { continue }
            if ($i.JwksUri) { & $normalizeUri $i.JwksUri }
            if ($i.Kind -eq 'JwksUri') { & $normalizeUri $i.Name }
        })
    $givenUris = @(foreach ($u in $Uri) { & $normalizeUri $u })
    foreach ($i in $issuers) {
        if (-not $i.KeysUri) { continue }
        $i.KeysUriAssessed = $assessedUris -ccontains (& $normalizeUri $i.KeysUri)
        if ($i.KeysUriAssessed) {
            # The rule checks one source at a time, so its message says the second key set was not checked.
            foreach ($f in $i.Findings | Where-Object RuleId -eq 'JWKS017') { $f.Message = "Discovery document advertises a second key set: $($script:SecondKeySetMember) '$($i.KeysUri)'. It is assessed separately in this report." }
        }
    }

    # 2. Verifiers
    $verifiers = [System.Collections.Generic.List[psobject]]::new()
    $expectedPqc = @(if ($Verifier -or $OssificationResult) { Get-PqcExpectedCase })
    foreach ($v in $Verifier) {
        Write-Verbose "Running ossification suite against $v"
        $run = @{ Verifier = $v }
        if ($v -eq 'MicrosoftIdentityModel' -and $IdentityModelVersion) { $run.IdentityModelVersion = $IdentityModelVersion }
        try { $verifiers.Add((ConvertTo-PqcVerifierSummary -Result @(Test-JwksOssification @run -ErrorAction Stop) -ExpectedPqcCase $expectedPqc)) }
        catch { $verifiers.Add((New-PqcVerifierError -Name $v -Message $_.Exception.Message)) }
    }
    if ($OssificationResult) {
        $summaries = @($OssificationResult | Where-Object { $_.PSObject.TypeNames -contains 'JwksProbe.OssificationSummary' -or ($null -ne $_.Verdict -and $null -ne $_.Failures) })
        $perCase = @($OssificationResult | Where-Object { $summaries -notcontains $_ -and $null -ne $_.Result -and $null -ne $_.Name })
        foreach ($sm in $summaries) { $verifiers.Add((ConvertTo-PqcVerifierSummary -Summary $sm -ExpectedPqcCase $expectedPqc)) }
        foreach ($g in ($perCase | Group-Object Verifier)) { $verifiers.Add((ConvertTo-PqcVerifierSummary -Result $g.Group -ExpectedPqcCase $expectedPqc)) }
    }

    # 3. Applications
    $apps = @()
    if ($ApplicationRegister) {
        $rows = if ($ApplicationRegister -is [string]) { Import-Csv -LiteralPath $ApplicationRegister -ErrorAction Stop } else { @($ApplicationRegister) }
        $apps = @(foreach ($row in $rows) { ConvertTo-PqcApplication -Row $row -Verifiers $verifiers -Now $now -ReviewMaxAgeDays $ReviewMaxAgeDays })
    }

    # 4. Status and reasons
    $reasons = [System.Collections.Generic.List[psobject]]::new()
    $addReason = { param($Level, $Text) $reasons.Add([pscustomobject]@{ Level = $Level; Text = $Text }) }
    foreach ($v in $verifiers) {
        if ($v.Error) { & $addReason 'Amber' "Verifier '$($v.Name)' could not be tested: $($v.Error)"; continue }
        if ($v.PqcFailures) { & $addReason 'Red' "Verifier '$($v.Name)' rejects whole key sets that contain post-quantum keys ($($v.PqcFailures) case(s)). Applications using it will fail sign-in when the identity provider publishes an ML-DSA key." }
        elseif (-not $v.PqcReady) { & $addReason 'Amber' "Verifier '$($v.Name)' is not confirmed PQC-ready. $($v.PqcCoverageNote)" }
        if ($v.UnknownKtyFailures) { & $addReason 'Amber' "Verifier '$($v.Name)' tolerates today's post-quantum keys but rejects whole key sets over $($v.UnknownKtyFailures) other unknown key type case(s). A future key type could still break it." }
        if ($v.OtherOssified) { & $addReason 'Amber' "Verifier '$($v.Name)' rejects valid tokens in $($v.OtherOssified) key-selection case(s); these can break sign-in during key rotation or key-set changes." }
        if ($v.Unsafe) { & $addReason 'Amber' "Verifier '$($v.Name)' accepts $($v.Unsafe) token(s) an RFC-compliant verifier would reject (key-selection or algorithm policy). Not a PQC blocker; review with the application owner." }
    }
    $inScope = @($apps | Where-Object Readiness -ne 'NotApplicable')
    $atRisk = @($apps | Where-Object Readiness -eq 'AtRisk')
    $unknown = @($apps | Where-Object Readiness -eq 'Unknown')
    $review = @($apps | Where-Object Readiness -eq 'Review')
    $overdue = @($inScope | Where-Object ReviewOverdue)
    if ($atRisk) { & $addReason 'Red' "$($atRisk.Count) application(s) use a verifier that will fail when post-quantum keys are published: $(($atRisk | Select-Object -First 10 | ForEach-Object Name) -join ', ')." }
    if ($unknown) { & $addReason 'Amber' "$($unknown.Count) in-scope application(s) have not been assessed. Ask the owner or vendor whether their token validation ignores unknown key types." }
    if ($review) { & $addReason 'Amber' "$($review.Count) application(s) tolerate post-quantum keys but need review: their verifier rejects some other unknown key types, or accepts tokens a strict verifier would reject." }
    if ($overdue) { & $addReason 'Amber' "$($overdue.Count) application assessment(s) are older than $ReviewMaxAgeDays days." }
    foreach ($i in $issuers) {
        if ($i.Status -ne 'OK') { & $addReason 'Amber' "Could not assess '$($i.Name)': $($i.Error)"; continue }
        if ($i.FindingCounts.Critical) { & $addReason 'Red' "'$($i.Name)' publishes private or symmetric key material ($($i.FindingCounts.Critical) critical finding(s)). Treat as a security incident." }
        if ($i.FindingCounts.Error) { & $addReason 'Amber' "'$($i.Name)' has $($i.FindingCounts.Error) JWKS error finding(s)." }
        if ($i.KeysUri -and -not $i.KeysUriAssessed) { & $addReason 'Amber' "'$($i.Name)' advertises a second key set (keys_uri) that this report did not assess: $($i.KeysUri). Keys for new algorithms, including post-quantum keys, may be published there and not at jwks_uri. $(if ($givenUris -ccontains (& $normalizeUri $i.KeysUri)) { 'It was given with -Uri but could not be read as a key set.' } else { 'Add it with -Uri.' })" }
    }
    $status = if ($reasons | Where-Object Level -eq 'Red') { 'Red' } elseif ($reasons.Count) { 'Amber' } else { 'Green' }

    $pqIssuers = @($issuers | Where-Object { $_.PostQuantumKeys -gt 0 })
    $testedVerifiers = @($verifiers | Where-Object { -not $_.Error })
    $report = [ordered]@{
        SchemaVersion   = 1
        Title           = $Title
        Organization    = $Organization
        GeneratedAt     = $now.ToString('o')
        ModuleVersion   = $moduleVersion
        Status          = $status
        Reasons         = @($reasons | Sort-Object { if ($_.Level -eq 'Red') { 0 } else { 1 } })
        Metrics         = [ordered]@{
            IdentityProviders        = @($issuers).Count
            IdentityProvidersFailed  = @($issuers | Where-Object Status -ne 'OK').Count
            PostQuantumKeys          = [int](($issuers | Measure-Object PostQuantumKeys -Sum).Sum)
            PostQuantumKeysOnRequest = [int](($issuers | Measure-Object FullSetPostQuantumKeys -Sum).Sum)
            IdentityProvidersWithPqc = $pqIssuers.Count
            VerifiersTested          = $testedVerifiers.Count
            VerifiersPqcReady        = @($testedVerifiers | Where-Object PqcReady).Count
            ApplicationsTotal        = @($apps).Count
            ApplicationsInScope      = $inScope.Count
            ApplicationsReady        = @($apps | Where-Object Readiness -eq 'Ready').Count
            ApplicationsAtRisk       = $atRisk.Count
            ApplicationsUnknown      = $unknown.Count
            ApplicationsReview       = $review.Count
        }
        PreviousReport  = $null
        Changes         = @()
        IdentityProviders = @($issuers)
        Verifiers       = @($verifiers)
        Applications    = @($apps | Sort-Object { @{ AtRisk = 0; Unknown = 1; Review = 2; Ready = 3; NotApplicable = 4 }[$_.Readiness] }, Name)
    }

    # 5. Compare with the previous run
    if (-not $NoCompare) {
        if (-not $PreviousReport -and (Test-Path -LiteralPath $OutputPath -PathType Container)) {
            $PreviousReport = Get-ChildItem -LiteralPath $OutputPath -Filter 'JwksPqcReport-*.json' -File -ErrorAction SilentlyContinue |
                Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1 -ExpandProperty FullName
        }
        if ($PreviousReport) {
            try {
                $prev = Get-Content -LiteralPath $PreviousReport -Raw -ErrorAction Stop | ConvertFrom-Json -Depth 20
                if ($prev.SchemaVersion -ne 1) { throw "unsupported SchemaVersion '$($prev.SchemaVersion)'" }
                $report.PreviousReport = [ordered]@{ Path = (Split-Path -Leaf $PreviousReport); GeneratedAt = $prev.GeneratedAt; Status = $prev.Status }
                $report.Changes = @(Compare-PqcReport -Previous $prev -Current $report)
            }
            catch { Write-Warning "Could not compare with previous report '$PreviousReport': $($_.Exception.Message)" }
        }
    }

    # 6. Write files
    $stamp = $now.ToString('yyyy-MM-dd-HHmmss')
    $htmlPath = Join-Path $OutputPath "JwksPqcReport-$stamp.html"
    $jsonPath = Join-Path $OutputPath "JwksPqcReport-$stamp.json"
    $written = $false
    if ($PSCmdlet.ShouldProcess($OutputPath, "Write JwksPqcReport-$stamp.html and .json")) {
        if (-not (Test-Path -LiteralPath $OutputPath)) { $null = New-Item -ItemType Directory -Path $OutputPath -Force }
        $json = $report | ConvertTo-Json -Depth 20
        [IO.File]::WriteAllText($jsonPath, $json, [Text.UTF8Encoding]::new($false))
        [IO.File]::WriteAllText($htmlPath, (ConvertTo-PqcReportHtml -Report $report), [Text.UTF8Encoding]::new($false))
        $written = $true
    }

    $out = [pscustomobject]$report
    $out.PSObject.TypeNames.Insert(0, 'JwksProbe.PqcReport')
    $out | Add-Member -NotePropertyName HtmlPath -NotePropertyValue $(if ($written) { (Resolve-Path -LiteralPath $htmlPath).ProviderPath })
    $out | Add-Member -NotePropertyName JsonPath -NotePropertyValue $(if ($written) { (Resolve-Path -LiteralPath $jsonPath).ProviderPath })
    $out
}

function Get-PqcIssuerAssessment {
    param([string]$Name, [string]$Kind, [hashtable]$Params)
    $a = [ordered]@{
        Name               = $Name
        Kind               = $Kind
        JwksUri            = $null
        KeysUri            = $null
        KeysUriAssessed    = $false
        Status             = 'OK'
        Error              = $null
        KeyCount           = 0
        KeyTypes           = @()
        PostQuantumKeys    = 0
        FullSetPostQuantumKeys = 0
        FullSetAddedKeys   = @()
        FullSetError       = $null
        UnknownKeyTypes    = 0
        EarliestCertExpiry = $null
        FindingCounts      = [ordered]@{ Critical = 0; Error = 0; Warning = 0; Info = 0 }
        PublishedKeys      = @()
        Findings           = @()
    }
    try {
        $src = Resolve-JwksSource @Params -IncludeFullSet -ErrorAction Stop
        $a.JwksUri = if ($src.FinalUri) { $src.FinalUri } elseif ($src.JwksUri) { $src.JwksUri } else { $src.Source }
        $a.KeysUri = $src.KeysUri
        $diff = Compare-JwksFullSet -Source $src
        if ($diff) {
            $a.FullSetError = $diff.Error
            $a.FullSetAddedKeys = @($diff.Added | ForEach-Object { [pscustomobject][ordered]@{ Kid = $_.Kid; Label = Get-PqcKeyLabel $_; PostQuantum = Test-PqcKey $_ } })
            $a.FullSetPostQuantumKeys = @($a.FullSetAddedKeys | Where-Object PostQuantum).Count
        }
        $rank = @{ Info = 0; Warning = 1; Error = 2; Critical = 3 }
        $findings = @(Get-JwksLintFinding -Source $src | Sort-Object { - $rank[$_.Severity] }, RuleId)
        $a.Findings = @($findings | ForEach-Object { [pscustomobject][ordered]@{ RuleId = $_.RuleId; Severity = $_.Severity; Kid = $_.Kid; Message = $_.Message } })
        foreach ($sev in 'Critical', 'Error', 'Warning', 'Info') { $a.FindingCounts[$sev] = @($findings | Where-Object Severity -eq $sev).Count }

        $infos = @()
        try {
            $root = ConvertFrom-JwksJson $src.Json
            $keys = Get-JsonMember $root 'keys'
            if ($null -ne $keys -and $keys.ValueKind -eq 'Array') {
                $idx = 0
                $infos = @(foreach ($k in $keys.EnumerateArray()) { Get-JwkInfo -Jwk $k -Index $idx -Source $src.Source; $idx++ })
            }
        }
        catch { Write-Verbose "Keys not decoded for '$Name': $($_.Exception.Message)" }

        $a.PublishedKeys = @($infos | ForEach-Object {
                [pscustomobject][ordered]@{
                    Kid          = $_.Kid
                    Kty          = $_.Kty
                    Alg          = $_.Alg
                    Crv          = $_.Crv
                    KeySize      = $_.KeySize
                    Label        = Get-PqcKeyLabel $_
                    PostQuantum  = Test-PqcKey $_
                    Understood   = [bool]$_.Understood
                    CertNotAfter = if ($_.CertNotAfter) { ([datetime]$_.CertNotAfter).ToUniversalTime().ToString('o') }
                }
            })
        $a.KeyCount = $a.PublishedKeys.Count
        $a.KeyTypes = @($a.PublishedKeys | Group-Object { $_.Label } | Sort-Object Name | ForEach-Object { [pscustomobject][ordered]@{ Label = $_.Name; Total = $_.Count } })
        $a.PostQuantumKeys = @($a.PublishedKeys | Where-Object { $_.PostQuantum }).Count
        $a.UnknownKeyTypes = @($a.PublishedKeys | Where-Object { -not $_.Understood }).Count
        $a.EarliestCertExpiry = $a.PublishedKeys | Where-Object { $_.CertNotAfter } | ForEach-Object { $_.CertNotAfter } | Sort-Object | Select-Object -First 1
    }
    catch {
        $a.Status = 'Failed'
        $a.Error = $_.Exception.Message
    }
    [pscustomobject]$a
}

function Get-PqcKeyLabel {
    param($Info)
    switch -CaseSensitive ($Info.Kty) {
        'AKP' { return "AKP $($Info.Alg)".Trim() }
        { $_ -in 'EC', 'OKP' } { return "$($Info.Kty) $($Info.Crv)".Trim() }
        'RSA' { return $(if ($Info.KeySize) { "RSA $($Info.KeySize)" } else { 'RSA' }) }
        default { return $(if ($Info.Kty) { [string]$Info.Kty } else { '(none)' }) }
    }
}

function Test-PqcKey {
    param($Info)
    ($Info.Kty -ceq 'AKP') -or ([string]$Info.Alg -match '^(ML-DSA|SLH-DSA)')
}

function Get-PqcExpectedCase {
    # Names of the post-quantum (A*) cases in the suite this module version is pinned to. A verifier is
    # only called PQC-ready when its results cover all of them. Emits nothing when the suite is unavailable.
    try { Get-JwksTestCase -Name 'A*' -ErrorAction Stop | ForEach-Object Name }
    catch { Write-Verbose "Could not load the test suite to check post-quantum case coverage: $($_.Exception.Message)" }
}

function ConvertTo-PqcVerifierSummary {
    # From per-case Test-JwksOssification results (-Result) or a -Summary object (-Summary).
    # -ExpectedPqcCase is the suite's post-quantum case names (Get-PqcExpectedCase). Readiness is only
    # claimed when every one of them was run: passing a subset says nothing about the rest.
    param([psobject[]]$Result, [psobject]$Summary, [string[]]$ExpectedPqcCase)
    $ran = $null   # names of every case run, when the input records them
    if ($Summary) {
        $fails = @($Summary.Failures | Where-Object { $_ })
        $names = @($fails | ForEach-Object { [pscustomobject]@{ Result = ($_ -split ':\s*', 2)[0]; Name = ($_ -split ':\s*', 2)[1] } })
        if ($null -ne $Summary.Cases) { $ran = @($Summary.Cases | ForEach-Object { [string]$_ }) }
        $s = [ordered]@{ Name = [string]$Summary.Verifier; Suite = $Summary.Suite; Total = [int]$Summary.Total; Passed = [int]$Summary.Passed; Ossified = [int]$Summary.Ossified; Unsafe = [int]$Summary.Unsafe }
    }
    else {
        $names = @($Result | Where-Object Result -ne 'Pass' | ForEach-Object { [pscustomobject]@{ Result = $_.Result; Name = $_.Name } })
        $ran = @($Result | ForEach-Object { [string]$_.Name })
        $s = [ordered]@{
            Name     = [string]($Result | Select-Object -First 1).Verifier
            Suite    = $null
            Total    = $Result.Count
            Passed   = @($Result | Where-Object Result -eq 'Pass').Count
            Ossified = @($Result | Where-Object Result -eq 'Ossified').Count
            Unsafe   = @($Result | Where-Object Result -eq 'Unsafe').Count
        }
        if (-not $s.Name) { $s.Name = 'Unnamed verifier' }
    }
    $s.PqcTotal = if ($null -ne $ran) { @($ran | Where-Object { $_ -match '^A\d' }).Count }
    $s.UnknownKtyTotal = if ($null -ne $ran) { @($ran | Where-Object { $_ -match '^B\d' }).Count }
    $s.PqcFailures = @($names | Where-Object Name -match '^A\d').Count
    $s.UnknownKtyFailures = @($names | Where-Object Name -match '^B\d').Count
    $s.OtherOssified = @($names | Where-Object { $_.Result -eq 'Ossified' -and $_.Name -notmatch '^[AB]\d' }).Count

    # Coverage of the post-quantum cases. Case names are compared case-sensitively.
    $s.PqcExpected = if ($ExpectedPqcCase) { $ExpectedPqcCase.Count }
    $s.PqcMissing = @()
    $note = $null
    if (-not $ExpectedPqcCase) { $note = 'The test suite could not be loaded to check which post-quantum cases were run.' }
    elseif ($null -eq $ran) { $note = 'Its summary does not list the cases that were run. Pass per-case results, or a -Summary produced by this module version.' }
    else {
        $s.PqcMissing = @($ExpectedPqcCase | Where-Object { $ran -cnotcontains $_ })
        if ($s.PqcMissing.Count) {
            $howMany = if ($s.PqcMissing.Count -eq $ExpectedPqcCase.Count) { "None of the $($ExpectedPqcCase.Count) post-quantum cases were run." } else { "$($s.PqcMissing.Count) of the $($ExpectedPqcCase.Count) post-quantum cases were not run." }
            $note = "$howMany Run the whole suite, without a case filter."
        }
    }
    $s.PqcStatus = if ($s.PqcFailures) { 'NotReady' } elseif ($note) { 'NotConfirmed' } else { 'Ready' }
    $s.PqcCoverageNote = if ($s.PqcStatus -eq 'NotConfirmed') { $note }
    $s.PqcReady = $s.PqcStatus -eq 'Ready'
    $s.Verdict = if ($s.Unsafe) { 'UNSAFE' } elseif ($s.Ossified) { 'OSSIFIED' } else { 'COMPLIANT' }
    $s.Failures = @($names | ForEach-Object { "$($_.Result): $($_.Name)" })
    $s.Error = $null
    [pscustomobject]$s
}

function New-PqcVerifierError {
    param([string]$Name, [string]$Message)
    [pscustomobject][ordered]@{
        Name = $Name; Suite = $null; Total = 0; Passed = 0; Ossified = 0; Unsafe = 0; PqcTotal = $null; UnknownKtyTotal = $null
        PqcFailures = 0; UnknownKtyFailures = 0; OtherOssified = 0
        PqcExpected = $null; PqcMissing = @(); PqcStatus = 'NotTested'; PqcCoverageNote = $null; PqcReady = $false
        Verdict = 'ERROR'; Failures = @(); Error = $Message
    }
}

function ConvertTo-PqcApplication {
    param($Row, $Verifiers, [datetime]$Now, [int]$ReviewMaxAgeDays)
    $cells = @{}   # case-insensitive column lookup for CSV rows, objects and hashtables
    if ($Row -is [System.Collections.IDictionary]) { foreach ($k in $Row.Keys) { $cells[[string]$k] = $Row[$k] } }
    else { foreach ($p in $Row.PSObject.Properties) { $cells[$p.Name] = $p.Value } }
    $get = { param($n) $v = $cells[$n]; if ($null -ne $v) { ([string]$v).Trim() } else { '' } }
    $name = & $get 'Name'
    if (-not $name) { $name = '(unnamed)' }
    $protocol = & $get 'Protocol'
    $verifierName = & $get 'Verifier'
    $status = & $get 'VerifierStatus'
    $source = 'Register'

    if (-not $status -and $verifierName) {
        # An exact name wins. A shortened name is accepted only when it identifies one verifier:
        # taking the first of several would make the rating depend on input order.
        $tested = @($Verifiers | Where-Object { -not $_.Error })
        $match = @($tested | Where-Object { $_.Name -eq $verifierName })
        if (-not $match.Count) {
            $prefix = [System.Management.Automation.WildcardPattern]::Escape($verifierName) + '*'
            $match = @($tested | Where-Object { $_.Name -like $prefix })
        }
        if ($match.Count -eq 1) {
            $m = $match[0]
            if ($m.PqcFailures) { $status = 'Ossified'; $source = "Tested: $($m.Name)" }
            elseif (-not $m.PqcReady) { $source = "Tested: $($m.Name), but not against every post-quantum case" }   # stays unassessed
            else {
                $status = if ($m.UnknownKtyFailures) { 'Partial' } elseif ($m.Unsafe) { 'Unsafe' } else { 'Compliant' }
                $source = "Tested: $($m.Name)"
            }
        }
        elseif ($match.Count -gt 1) { $source = "'$verifierName' matches $($match.Count) tested verifiers; name one exactly" }
    }
    $notApplicable = $protocol -match '^(SAML|WS-?Fed|Password|Linked|None|N/?A)$'
    $readiness = if ($notApplicable) { 'NotApplicable' } else {
        switch -Regex ($status) {
            '^(Compliant|Pass|Ready)$' { 'Ready' }
            '^(Ossified|Fail|AtRisk)$' { 'AtRisk' }
            '^(Unsafe|Partial)$' { 'Review' }
            default { 'Unknown' }
        }
    }
    $reviewed = $null
    $lr = & $get 'LastReviewed'
    if ($lr) {
        $d = [datetime]::MinValue
        if ([datetime]::TryParse($lr, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d) -or [datetime]::TryParse($lr, [ref]$d)) { $reviewed = $d.ToUniversalTime() }
    }
    [pscustomobject][ordered]@{
        Name           = $name
        Vendor         = & $get 'Vendor'
        Owner          = & $get 'Owner'
        Protocol       = $protocol
        Verifier       = $verifierName
        VerifierStatus = if ($status) { $status } else { 'Unknown' }
        StatusSource   = $source
        Readiness      = $readiness
        LastReviewed   = if ($reviewed) { $reviewed.ToString('yyyy-MM-dd') }
        ReviewOverdue  = (-not $notApplicable) -and $null -ne $reviewed -and ($Now - $reviewed).TotalDays -gt $ReviewMaxAgeDays
        Notes          = & $get 'Notes'
    }
}

function Compare-PqcReport {
    param($Previous, $Current)
    # Key IDs, key types and finding keys are compared case-sensitively (-cnotcontains): JWK "kid" and
    # "kty" values are case-sensitive, so 'AbC' replaced by 'abc' is a rotation.
    $change = { param($Impact, $Area, $Subject, $Text) [pscustomobject][ordered]@{ Impact = $Impact; Area = $Area; Subject = $Subject; Change = $Text } }
    $byName = { param($list) $h = @{}; foreach ($x in @($list)) { if ($null -ne $x) { $h[[string]$x.Name] = $x } }; $h }

    if ($Previous.Status -ne $Current.Status) {
        $impact = if ($Current.Status -eq 'Red') { 'High' } else { 'Medium' }
        & $change $impact 'Overall' 'Status' "Overall status changed from $($Previous.Status) to $($Current.Status)."
    }

    $prevI = & $byName $Previous.IdentityProviders
    $curI = & $byName $Current.IdentityProviders
    foreach ($n in @($curI.PSBase.Keys)) {
        $c = $curI[$n]
        if (-not $prevI.ContainsKey($n)) { & $change 'Low' 'Identity provider' $n 'Added to the report.'; continue }
        $p = $prevI[$n]
        if ($p.Status -ne $c.Status) { & $change 'Medium' 'Identity provider' $n "Status changed from $($p.Status) to $($c.Status)." }
        if ($c.Status -ne 'OK' -or $p.Status -ne 'OK') { continue }
        if ($c.KeysUri -and -not $p.KeysUri) { & $change 'Medium' 'Identity provider' $n "Started advertising a second key set (keys_uri: $($c.KeysUri)). Keys for new algorithms, including post-quantum keys, may now be published there." }
        elseif ($p.KeysUri -and -not $c.KeysUri) { & $change 'Low' 'Identity provider' $n 'No longer advertises a second key set (keys_uri).' }
        elseif ($c.KeysUri -and $p.KeysUri -cne $c.KeysUri) { & $change 'Low' 'Identity provider' $n "Second key set (keys_uri) moved to $($c.KeysUri)." }
        # Post-quantum key types given only to clients that send application/jwks+json. A failed check says
        # nothing about removal, and without a previous check the keys may not be new.
        $onRequest = { param($x) @($x.FullSetAddedKeys | Where-Object PostQuantum | ForEach-Object { $_.Label } | Sort-Object -Unique -CaseSensitive) }
        $pReq = @(& $onRequest $p)
        $cReq = @(& $onRequest $c)
        # Types published to everyone last time were already available to these clients, so are not new.
        $pLabels = @($p.KeyTypes | ForEach-Object { $_.Label })
        $cLabels = @($c.KeyTypes | ForEach-Object { $_.Label })
        $newReq = @($cReq | Where-Object { $pReq -cnotcontains $_ -and $pLabels -cnotcontains $_ }) -join ', '
        $checkedBefore = $p.PSObject.Properties['FullSetError'] -and -not $p.FullSetError
        if ($newReq) {
            $tail = "to clients that send Accept: $($script:FullSetMediaType). Apps that do not send it still get a key set without them."
            if ($checkedBefore) { & $change 'High' 'Identity provider' $n "Now gives post-quantum keys ($newReq) $tail" }
            else { & $change $(if ($p.FullSetError) { 'Medium' } else { 'High' }) 'Identity provider' $n "Gives post-quantum keys ($newReq) $tail The previous report could not check this, so they may not be new." }
        }
        $goneReq = @($pReq | Where-Object { $cReq -cnotcontains $_ -and $cLabels -cnotcontains $_ }) -join ', '
        if ($goneReq -and -not $c.FullSetError) { & $change 'Low' 'Identity provider' $n "No longer gives extra post-quantum keys ($goneReq) to clients that send Accept: $($script:FullSetMediaType)." }
        foreach ($l in $cLabels | Where-Object { $pLabels -cnotcontains $_ }) {
            $pq = $l -match '^AKP|ML-DSA|SLH-DSA'
            $text = if ($pq) { "Started publishing post-quantum keys ($l). Relying parties that are not PQC-ready will now fail." } else { "Started publishing a new key type: $l." }
            & $change $(if ($pq) { 'High' } else { 'Medium' }) 'Identity provider' $n $text
        }
        foreach ($l in $pLabels | Where-Object { $cLabels -cnotcontains $_ }) { & $change 'Low' 'Identity provider' $n "No longer publishes key type $l$(if ($cReq -ccontains $l) { " to everyone; it now goes only to clients that send Accept: $($script:FullSetMediaType)" })." }
        $pKids = @($p.PublishedKeys | ForEach-Object { $_.Kid })
        $cKids = @($c.PublishedKeys | ForEach-Object { $_.Kid })
        $added = @($cKids | Where-Object { $pKids -cnotcontains $_ }).Count
        $removed = @($pKids | Where-Object { $cKids -cnotcontains $_ }).Count
        if ($added -or $removed) { & $change 'Low' 'Identity provider' $n "Key rotation: $added key(s) added, $removed removed ($($c.KeyCount) published)." }
        $fKey = { param($f) "$($f.RuleId)|$($f.Severity)|$($f.Kid)" }
        $pF = @($p.Findings | Where-Object { $_.Severity -ne 'Info' } | ForEach-Object { & $fKey $_ })
        $cF = @($c.Findings | Where-Object { $_.Severity -ne 'Info' })
        foreach ($f in $cF | Where-Object { $pF -cnotcontains (& $fKey $_) }) {
            & $change $(if ($f.Severity -eq 'Critical') { 'High' } else { 'Medium' }) 'Identity provider' $n "New $($f.Severity) finding $($f.RuleId): $($f.Message)"
        }
        $cFk = @($cF | ForEach-Object { & $fKey $_ })
        $resolved = @($p.Findings | Where-Object { $_.Severity -ne 'Info' -and $cFk -cnotcontains (& $fKey $_) }).Count
        if ($resolved) { & $change 'Low' 'Identity provider' $n "$resolved finding(s) resolved." }
    }
    foreach ($n in @($prevI.PSBase.Keys) | Where-Object { -not $curI.ContainsKey($_) }) { & $change 'Low' 'Identity provider' $n 'Removed from the report.' }

    $prevV = & $byName $Previous.Verifiers
    $curV = & $byName $Current.Verifiers
    foreach ($n in @($curV.PSBase.Keys)) {
        $c = $curV[$n]
        if (-not $prevV.ContainsKey($n)) { & $change 'Low' 'Verifier' $n "Added to the report (verdict $($c.Verdict))."; continue }
        $p = $prevV[$n]
        if ([bool]$p.PqcReady -ne [bool]$c.PqcReady) {
            if ($c.PqcReady) { & $change 'Medium' 'Verifier' $n 'Now PQC-ready.' }
            elseif ($c.PqcFailures) { & $change 'High' 'Verifier' $n 'No longer PQC-ready.' }
            else { & $change 'Medium' 'Verifier' $n 'PQC readiness is no longer confirmed: not every post-quantum case was run.' }
        }
        if ($p.Verdict -ne $c.Verdict) { & $change 'Low' 'Verifier' $n "Verdict changed from $($p.Verdict) to $($c.Verdict)." }
    }
    foreach ($n in @($prevV.PSBase.Keys) | Where-Object { -not $curV.ContainsKey($_) }) { & $change 'Low' 'Verifier' $n 'Removed from the report. Versions are part of the name, so an upgrade appears as removed plus added.' }

    $prevA = & $byName $Previous.Applications
    $curA = & $byName $Current.Applications
    foreach ($n in @($curA.PSBase.Keys)) {
        $c = $curA[$n]
        if (-not $prevA.ContainsKey($n)) { & $change 'Low' 'Application' $n "Added to the register ($($c.Readiness))."; continue }
        $p = $prevA[$n]
        if ($p.Readiness -ne $c.Readiness) {
            $impact = if ($c.Readiness -eq 'AtRisk') { 'High' } elseif ($c.Readiness -eq 'Ready') { 'Medium' } else { 'Low' }
            & $change $impact 'Application' $n "Readiness changed from $($p.Readiness) to $($c.Readiness)."
        }
    }
    foreach ($n in @($prevA.PSBase.Keys) | Where-Object { -not $curA.ContainsKey($_) }) { & $change 'Low' 'Application' $n 'Removed from the register.' }
}

function ConvertTo-PqcReportHtml {
    param([System.Collections.IDictionary]$Report)
    $e = { param($v) [System.Net.WebUtility]::HtmlEncode([string]$v) }
    $date = { param($v) if ($v) { ([datetime]$v).ToUniversalTime().ToString('yyyy-MM-dd') } else { '' } }
    $pill = { param($text, $cls) "<span class=`"pill $cls`">$(& $e $text)</span>" }
    $m = $Report.Metrics
    $sb = [System.Text.StringBuilder]::new()
    $w = { param($s) $null = $sb.AppendLine($s) }

    $headline = switch ($Report.Status) {
        'Red' { 'Action required. At least one application or token verifier will fail sign-in when post-quantum keys are published, or an identity provider has a critical key-publishing problem.' }
        'Amber' { 'No confirmed blockers, but some items need attention before identity providers publish post-quantum keys.' }
        default { 'No post-quantum readiness issues found in the assessed scope.' }
    }

    & $w @"
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>$(& $e $Report.Title)</title>
<style>
:root { --red:#b42318; --red-bg:#fef3f2; --amber:#b54708; --amber-bg:#fffaeb; --green:#067647; --green-bg:#ecfdf3; --ink:#101828; --muted:#475467; --line:#e4e7ec; --bg:#f9fafb; }
* { box-sizing:border-box; }
body { margin:0; font:14px/1.5 "Segoe UI", system-ui, -apple-system, sans-serif; color:var(--ink); background:var(--bg); }
main { max-width:1100px; margin:0 auto; padding:32px 24px 48px; }
h1 { font-size:24px; margin:0 0 4px; } h2 { font-size:18px; margin:32px 0 12px; } h3 { font-size:15px; margin:16px 0 8px; }
.meta { color:var(--muted); margin:0 0 24px; }
.banner { border-radius:10px; padding:18px 20px; border:1px solid; display:flex; gap:16px; align-items:center; }
.banner.Red { background:var(--red-bg); border-color:var(--red); } .banner.Amber { background:var(--amber-bg); border-color:var(--amber); } .banner.Green { background:var(--green-bg); border-color:var(--green); }
.banner .big { font-size:22px; font-weight:700; min-width:90px; }
.Red .big, .pill.Red { color:var(--red); } .Amber .big, .pill.Amber { color:var(--amber); } .Green .big, .pill.Green { color:var(--green); }
.tiles { display:grid; grid-template-columns:repeat(auto-fit, minmax(200px, 1fr)); gap:12px; margin-top:16px; }
.tile { background:#fff; border:1px solid var(--line); border-radius:10px; padding:14px 16px; }
.tile .v { font-size:26px; font-weight:700; } .tile .l { color:var(--muted); font-size:13px; }
table { width:100%; border-collapse:collapse; background:#fff; border:1px solid var(--line); border-radius:8px; overflow:hidden; }
th, td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--line); vertical-align:top; }
th { background:#f2f4f7; font-weight:600; font-size:13px; } tr:last-child td { border-bottom:none; }
.pill { display:inline-block; padding:1px 8px; border-radius:999px; font-size:12px; font-weight:600; border:1px solid currentColor; white-space:nowrap; flex-shrink:0; }
.pill.Red { background:var(--red-bg); } .pill.Amber { background:var(--amber-bg); } .pill.Green { background:var(--green-bg); } .pill.Grey { color:var(--muted); background:#f2f4f7; }
ul.reasons { margin:0; padding:0; list-style:none; } ul.reasons li { background:#fff; border:1px solid var(--line); border-radius:8px; padding:10px 12px; margin-bottom:8px; display:flex; gap:10px; align-items:flex-start; }
details { margin:8px 0; } summary { cursor:pointer; color:var(--muted); }
code { font-family:Consolas, "SFMono-Regular", monospace; font-size:12px; word-break:break-all; }
.muted { color:var(--muted); } .nowrap { white-space:nowrap; } footer { margin-top:40px; color:var(--muted); font-size:12px; border-top:1px solid var(--line); padding-top:16px; }
@media print { body { background:#fff; } main { padding:0; } details { display:block; } }
</style></head><body><main>
"@
    & $w "<h1>$(& $e $Report.Title)</h1>"
    $metaParts = @()
    if ($Report.Organization) { $metaParts += (& $e $Report.Organization) }
    $metaParts += "Generated $(& $e (([datetime]$Report.GeneratedAt).ToUniversalTime().ToString('yyyy-MM-dd HH:mm'))) UTC"
    if ($Report.PreviousReport) { $metaParts += "compared with $(& $e (& $date $Report.PreviousReport.GeneratedAt))" }
    & $w "<p class=`"meta`">$($metaParts -join ' &middot; ')</p>"

    & $w "<div class=`"banner $($Report.Status)`"><div class=`"big`">$(& $e $Report.Status.ToUpper())</div><div>$(& $e $headline)</div></div>"

    $pqText = if ($m.IdentityProviders -eq 0) { 'n/a' } elseif ($m.PostQuantumKeys) { [string]$m.PostQuantumKeys } elseif ($m.PostQuantumKeysOnRequest) { "$($m.PostQuantumKeysOnRequest) on request" } else { 'None yet' }
    & $w '<div class="tiles">'
    & $w "<div class=`"tile`"><div class=`"v`">$($m.IdentityProviders)</div><div class=`"l`">Identity providers assessed$(if ($m.IdentityProvidersFailed) { " ($($m.IdentityProvidersFailed) failed)" })</div></div>"
    & $w "<div class=`"tile`"><div class=`"v`">$(& $e $pqText)</div><div class=`"l`">Post-quantum signing keys published$(if ($m.IdentityProvidersWithPqc) { " by $($m.IdentityProvidersWithPqc) provider(s)" })</div></div>"
    & $w "<div class=`"tile`"><div class=`"v`">$(if ($m.VerifiersTested) { "$($m.VerifiersPqcReady) / $($m.VerifiersTested)" } else { 'n/a' })</div><div class=`"l`">Token verifiers PQC-ready</div></div>"
    & $w "<div class=`"tile`"><div class=`"v`">$(if ($m.ApplicationsInScope) { "$($m.ApplicationsReady) / $($m.ApplicationsInScope)" } else { 'n/a' })</div><div class=`"l`">In-scope applications ready$(if ($m.ApplicationsAtRisk) { "; <strong>$($m.ApplicationsAtRisk) at risk</strong>" })$(if ($m.ApplicationsUnknown) { "; $($m.ApplicationsUnknown) not assessed" })</div></div>"
    & $w '</div>'

    & $w '<h2>What needs attention</h2>'
    if ($Report.Reasons.Count) {
        & $w '<ul class="reasons">'
        foreach ($r in $Report.Reasons) { & $w "<li>$(& $pill $r.Level $r.Level)<span>$(& $e $r.Text)</span></li>" }
        & $w '</ul>'
    }
    else { & $w '<p class="muted">Nothing to act on.</p>' }

    & $w '<h2>Changes since the last report</h2>'
    if (-not $Report.PreviousReport) { & $w '<p class="muted">No previous report found. This report is the baseline for future comparisons.</p>' }
    elseif (-not $Report.Changes.Count) { & $w '<p class="muted">No changes.</p>' }
    else {
        & $w '<table><tr><th>Impact</th><th>Area</th><th>Subject</th><th>Change</th></tr>'
        $order = @{ High = 0; Medium = 1; Low = 2 }
        foreach ($c in ($Report.Changes | Sort-Object { $order[$_.Impact] })) {
            $cls = @{ High = 'Red'; Medium = 'Amber'; Low = 'Grey' }[$c.Impact]
            & $w "<tr><td>$(& $pill $c.Impact $cls)</td><td>$(& $e $c.Area)</td><td>$(& $e $c.Subject)</td><td>$(& $e $c.Change)</td></tr>"
        }
        & $w '</table>'
    }

    if ($Report.IdentityProviders.Count) {
        & $w '<h2>Identity providers</h2>'
        & $w '<p class="muted">The signing keys each provider publishes. When a provider adds a post-quantum (AKP / ML-DSA) key, relying parties that are not PQC-ready stop accepting <em>all</em> its tokens.</p>'
        & $w '<table><tr><th>Provider</th><th>Status</th><th>Keys</th><th>Key types</th><th>Post-quantum</th><th>Findings</th><th>Earliest cert expiry</th></tr>'
        foreach ($i in $Report.IdentityProviders) {
            $st = if ($i.Status -eq 'OK') { & $pill 'OK' 'Green' } else { & $pill $i.Status 'Amber' }
            $types = ($i.KeyTypes | ForEach-Object { "$(& $e $_.Label) &times; $($_.Total)" }) -join '<br>'
            $pq = if ($i.Status -ne 'OK') { '' } elseif ($i.PostQuantumKeys) { & $pill "$($i.PostQuantumKeys) published" 'Amber' } else { '<span class="muted">Not yet</span>' }
            if ($i.FullSetPostQuantumKeys) { $pq += "<br><span class=`"muted`">$($i.FullSetPostQuantumKeys) more, only for clients that send <code>Accept: $($script:FullSetMediaType)</code></span>" }
            $fc = $i.FindingCounts
            $fText = @(foreach ($sev in 'Critical', 'Error', 'Warning', 'Info') { if ($fc[$sev]) { "$($fc[$sev]) $sev" } }) -join ', '
            $err = if ($i.Error) { '<br>' + (& $pill $i.Error 'Amber') }
            $second = ''
            if ($i.KeysUri) {
                $assessed = if ($i.KeysUriAssessed) { '<span class="muted">assessed in this report</span>' } else { & $pill 'Not assessed' 'Amber' }
                $second = '<br><span class="muted">Second key set (keys_uri):</span> <code>' + (& $e $i.KeysUri) + '</code> ' + $assessed
            }
            & $w "<tr><td><strong>$(& $e $i.Name)</strong><br><code>$(& $e $i.JwksUri)</code>$second$err</td><td>$st</td><td>$($i.KeyCount)</td><td>$types</td><td>$pq</td><td>$(& $e $fText)</td><td class=`"nowrap`">$(& $e (& $date $i.EarliestCertExpiry))</td></tr>"
        }
        & $w '</table>'
        foreach ($i in $Report.IdentityProviders | Where-Object { $_.Findings.Count }) {
            & $w "<details><summary>Findings for $(& $e $i.Name) ($($i.Findings.Count))</summary><table><tr><th>Severity</th><th>Rule</th><th>Key</th><th>Message</th></tr>"
            foreach ($f in $i.Findings) {
                $cls = @{ Critical = 'Red'; Error = 'Red'; Warning = 'Amber'; Info = 'Grey' }[$f.Severity]
                & $w "<tr><td>$(& $pill $f.Severity $cls)</td><td>$(& $e $f.RuleId)</td><td><code>$(& $e $f.Kid)</code></td><td>$(& $e $f.Message)</td></tr>"
            }
            & $w '</table></details>'
        }
    }

    if ($Report.Verifiers.Count) {
        & $w '<h2>Token verifiers</h2>'
        & $w '<p class="muted">Each verifier was run against the jwt-ossification-tests suite. <strong>PQC-ready</strong> means it was run against every post-quantum case and ignored those keys instead of rejecting the whole key set (RFC 7517 section 5). <strong>Not confirmed</strong> means some post-quantum cases were not run. Unknown key type failures mean a future key type could still break it.</p>'
        & $w '<table><tr><th>Verifier</th><th>PQC-ready</th><th>Post-quantum cases</th><th>Unknown key types</th><th>Passed</th><th>Ossified</th><th>Unsafe</th></tr>'
        foreach ($v in $Report.Verifiers) {
            if ($v.Error) {
                & $w "<tr><td><strong>$(& $e $v.Name)</strong></td><td>$(& $pill 'Not tested' 'Amber')</td><td colspan=`"5`">$(& $e $v.Error)</td></tr>"
                continue
            }
            $ready = if ($v.PqcReady) { & $pill 'Yes' 'Green' } elseif ($v.PqcFailures) { & $pill 'No' 'Red' } else { & $pill 'Not confirmed' 'Amber' }
            $pqCases = if ($null -eq $v.PqcTotal) { if ($v.PqcFailures) { "$($v.PqcFailures) failed" } else { 'Cases run not recorded' } }
            elseif ($v.PqcExpected) { "$($v.PqcTotal - $v.PqcFailures) / $($v.PqcExpected) passed" + $(if (@($v.PqcMissing).Count) { ", $(@($v.PqcMissing).Count) not run" }) }
            else { "$($v.PqcTotal - $v.PqcFailures) / $($v.PqcTotal) run passed" }
            $frac = { param($fail, $total) if ($null -ne $total -and $total -gt 0) { "$($total - $fail) / $total passed" } elseif ($fail) { "$fail failed" } else { 'All passed' } }
            & $w "<tr><td><strong>$(& $e $v.Name)</strong></td><td>$ready</td><td>$(& $e $pqCases)</td><td>$(& $e (& $frac $v.UnknownKtyFailures $v.UnknownKtyTotal))</td><td>$($v.Passed) / $($v.Total)</td><td>$($v.Ossified)</td><td>$($v.Unsafe)</td></tr>"
        }
        & $w '</table>'
        foreach ($v in $Report.Verifiers | Where-Object { $_.Failures.Count }) {
            & $w "<details><summary>Deviations for $(& $e $v.Name) ($($v.Failures.Count))</summary><p>$(($v.Failures | ForEach-Object { "<code>$(& $e $_)</code>" }) -join '<br>')</p></details>"
        }
    }

    if ($Report.Applications.Count) {
        & $w '<h2>Applications</h2>'
        & $w '<p class="muted">OIDC and OAuth applications validate tokens against the identity provider''s key set and are in scope. SAML, WS-Fed, password and linked SSO applications do not use it.</p>'
        & $w '<table><tr><th>Application</th><th>Readiness</th><th>Vendor</th><th>Owner</th><th>Protocol</th><th>Verifier status</th><th>Last reviewed</th><th>Notes</th></tr>'
        foreach ($a in $Report.Applications) {
            $cls = @{ AtRisk = 'Red'; Unknown = 'Amber'; Review = 'Amber'; Ready = 'Green'; NotApplicable = 'Grey' }[$a.Readiness]
            $label = @{ AtRisk = 'At risk'; Unknown = 'Not assessed'; Review = 'Review'; Ready = 'Ready'; NotApplicable = 'Not applicable' }[$a.Readiness]
            $vs = & $e $a.VerifierStatus
            if ($a.StatusSource -ne 'Register') { $vs += '<br><span class="muted">' + (& $e $a.StatusSource) + '</span>' }
            $lr = "$(& $e $a.LastReviewed)$(if ($a.ReviewOverdue) { ' ' + (& $pill 'Overdue' 'Amber') })"
            & $w "<tr><td><strong>$(& $e $a.Name)</strong></td><td>$(& $pill $label $cls)</td><td>$(& $e $a.Vendor)</td><td>$(& $e $a.Owner)</td><td>$(& $e $a.Protocol)</td><td>$vs</td><td class=`"nowrap`">$lr</td><td>$(& $e $a.Notes)</td></tr>"
        }
        & $w '</table>'
    }

    & $w @"
<h2>About this report</h2>
<p>Post-quantum signature keys (ML-DSA, JOSE key type <code>AKP</code>, RFC 9964) will be added to the key sets that identity providers already publish. RFC 7517 section 5 says relying parties should ignore keys of a type they do not understand. A relying party that instead rejects the whole key set is <strong>ossified</strong>: when its identity provider publishes a post-quantum key, every sign-in fails, even though tokens are still signed with the same classical keys.</p>
<ul>
<li><strong>Ossified</strong>: the verifier rejected a token it should have accepted.</li>
<li><strong>Unsafe</strong>: the verifier accepted a token an RFC-compliant verifier rejects. These are often policy laxity rather than forgery; review each case.</li>
<li><strong>PQC-ready</strong>: passes every post-quantum (A) test case. Unknown key type (B) failures are reported separately.</li>
</ul>
<footer>Generated by JwksProbe $(& $e $Report.ModuleVersion). Test cases: jwt-ossification-tests (github.com/cjpatton/jwt-ossification-tests).</footer>
</main></body></html>
"@
    $sb.ToString()
}
