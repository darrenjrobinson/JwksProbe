$script:DefaultSuiteRepo = 'cjpatton/jwt-ossification-tests'
$script:DefaultSuiteCommit = 'b4abfe580495aa276c04366b6705f208a08ea936'

function Get-JwksTestCase {
    <#
    .SYNOPSIS
        Returns the jwt-ossification-tests cases (JWKS + JWT + expected outcome).
    .DESCRIPTION
        The suite (https://github.com/cjpatton/jwt-ossification-tests) checks that a relying
        party ignores JWKs it does not understand instead of rejecting the whole JWK Set, as
        RFC 7517 section 5 recommends, and that it still rejects what it must (alg none, HMAC
        against a public key, weak RSA, wrong kid).

        The suite carries no licence, so JwksProbe does not ship it. Cases are downloaded from a
        pinned commit on first use and cached. Use -Path to point at a local checkout instead.
    .PARAMETER Path
        A local checkout of the suite (folder containing cases.json).
    .PARAMETER Commit
        Commit to download. Defaults to the commit this module version was tested against.
    .PARAMETER Name
        Wildcard filter on case name, e.g. 'A*' or 'B0[1-4]*'.
    .EXAMPLE
        Get-JwksTestCase | Group-Object Category | Select-Object Name, Count
    #>
    [CmdletBinding(DefaultParameterSetName = 'Download')]
    param(
        [Parameter(ParameterSetName = 'Local', Mandatory)][string]$Path,
        [Parameter(ParameterSetName = 'Download')][string]$Repository = $script:DefaultSuiteRepo,
        [Parameter(ParameterSetName = 'Download')][ValidatePattern('^[0-9a-f]{7,40}$')][string]$Commit = $script:DefaultSuiteCommit,
        [Parameter(ParameterSetName = 'Download')][switch]$Refresh,
        [string[]]$Name = '*'
    )

    if ($PSCmdlet.ParameterSetName -eq 'Download') {
        $root = Join-Path (Get-JwksProbeDataPath) ("suite/{0}/{1}" -f ($Repository -replace '/', '_'), $Commit)
        $raw = "https://raw.githubusercontent.com/$Repository/$Commit"
        $index = Join-Path $root 'cases.json'
        if ($Refresh -or -not (Test-Path $index)) {
            Write-Verbose "Downloading test suite $Repository@$Commit"
            $null = New-Item -ItemType Directory -Path $root -Force
            $tmpIndex = "$index.tmp"
            Save-JwksSuiteFile -Uri "$raw/cases.json" -OutFile $tmpIndex
            $files = (Get-Content $tmpIndex -Raw | ConvertFrom-Json) | ForEach-Object { $_.jwks; $_.token } | Sort-Object -Unique
            foreach ($f in $files) {
                if ($f -notmatch '^(jwks|tokens)/[A-Za-z0-9._-]+$') { throw "Unexpected path '$f' in cases.json" }
                $out = Join-Path $root $f
                $null = New-Item -ItemType Directory -Path (Split-Path $out) -Force
                Save-JwksSuiteFile -Uri "$raw/$f" -OutFile $out
            }
            Move-Item $tmpIndex $index -Force
        }
        $Path = $root
    }

    $index = Join-Path $Path 'cases.json'
    if (-not (Test-Path $index)) { throw "No cases.json in '$Path'." }
    $source = if ($PSCmdlet.ParameterSetName -eq 'Download') { "$Repository@$($Commit.Substring(0,7))" } else { (Resolve-Path $Path).ProviderPath }

    foreach ($c in (Get-Content $index -Raw | ConvertFrom-Json)) {
        $match = $false
        foreach ($n in $Name) { if ($c.name -like $n) { $match = $true; break } }
        if (-not $match) { continue }
        $prefix = ($c.name -split '-')[0]
        [pscustomobject]@{
            PSTypeName = 'JwksProbe.TestCase'
            Name       = $c.name
            Category   = Get-JwksCaseCategory $prefix
            Expected   = $c.expected
            Selection  = $c.selection
            Failure    = $c.failure
            Jwks       = [IO.File]::ReadAllText((Join-Path $Path $c.jwks))
            Token      = ([IO.File]::ReadAllText((Join-Path $Path $c.token))).Trim()
            JwksFile   = Join-Path $Path $c.jwks
            TokenFile  = Join-Path $Path $c.token
            Suite      = $source
        }
    }
}

function Save-JwksSuiteFile {
    # The suite is over 100 small files, and raw.githubusercontent.com sometimes answers 503 under
    # load. Retry what can clear on its own (no response, 408, 429, 5xx); fail at once on the rest.
    param([Parameter(Mandatory)][string]$Uri, [Parameter(Mandatory)][string]$OutFile, [int]$MaxAttempts = 5)
    for ($attempt = 1; ; $attempt++) {
        try { Invoke-WebRequest $Uri -OutFile $OutFile -TimeoutSec 30 -ErrorAction Stop; return }
        catch [System.Net.Http.HttpRequestException], [System.OperationCanceledException] {
            $status = if ($_.Exception -is [Microsoft.PowerShell.Commands.HttpResponseException]) { [int]$_.Exception.Response.StatusCode }
            if ($attempt -ge $MaxAttempts -or ($status -and $status -notin 408, 429 -and $status -lt 500)) { throw }
            $delay = [math]::Pow(2, $attempt - 1)
            Write-Verbose "Download of '$Uri' failed ($($_.Exception.Message)); retrying in $delay s."
            Start-Sleep -Seconds $delay
        }
    }
}

function Get-JwksCaseCategory {
    param([string]$Prefix)
    switch -Regex ($Prefix) {
        '^00$' { 'Baseline' }
        '^A' { 'Post-quantum keys (ML-DSA / composite)' }
        '^B' { 'Unknown key types' }
        '^C' { 'Unsupported curve, alg or key material' }
        '^D' { 'Missing required members' }
        '^E' { 'Unknown use / key_ops' }
        '^F' { 'Curves with shared kid' }
        '^G' { 'Extension members' }
        '^H' { 'Basic key selection' }
        '^I' { 'Mixed-set selection and retry' }
        '^J' { 'Shared key IDs' }
        '^K' { 'Algorithm intent' }
        '^L' { 'Key intent (use / key_ops)' }
        '^M' { 'Algorithm acceptance (none / HMAC confusion)' }
        default { 'Other' }
    }
}
