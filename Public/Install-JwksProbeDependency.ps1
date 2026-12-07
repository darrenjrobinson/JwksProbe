function Install-JwksProbeDependency {
    <#
    .SYNOPSIS
        Downloads Microsoft.IdentityModel from nuget.org so Test-JwksOssification can test it.
    .DESCRIPTION
        Fetches Microsoft.IdentityModel.Abstractions, .Logging, .Tokens and .JsonWebTokens at the
        requested version, checks each package against the SHA-512 hash nuget.org publishes in its
        catalog, and extracts the best-matching target framework DLL into the JwksProbe cache
        (JWKSPROBE_HOME, or ~/.cache/JwksProbe, or %LOCALAPPDATA%\JwksProbe).
        The hash and the package both come from nuget.org, so the check detects corruption or
        a mismatched download, not a compromised nuget.org.
    .PARAMETER Version
        Package version. Defaults to the latest stable release on nuget.org.
    .EXAMPLE
        Install-JwksProbeDependency
    .EXAMPLE
        Install-JwksProbeDependency -Version 7.7.1
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([ValidatePattern('^\d+\.\d+\.\d+(\.\d+)?(-[0-9A-Za-z.-]+)?$')][string]$Version, [switch]$Force)

    $idLower = 'microsoft.identitymodel.jsonwebtokens'
    if (-not $Version) {
        $all = (Invoke-RestMethod "https://api.nuget.org/v3-flatcontainer/$idLower/index.json" -TimeoutSec 30).versions
        $Version = Get-LatestStableVersion -Versions $all
    }
    $dest = Join-Path (Get-JwksProbeDataPath) "lib/$Version"
    if ((Test-Path $dest) -and -not $Force) {
        Write-Verbose "Already installed: $dest"
        return [pscustomobject]@{ Version = $Version; Path = $dest; Installed = $false }
    }
    if (-not $PSCmdlet.ShouldProcess("Microsoft.IdentityModel $Version", "Download to $dest")) { return }

    $runtime = [Environment]::Version.Major
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("jwksprobe-" + [guid]::NewGuid())
    $null = New-Item -ItemType Directory -Path $tmp, $dest -Force
    try {
        foreach ($pkg in $script:IdentityModelPackages) {
            $id = $pkg.ToLowerInvariant()
            $nupkg = Join-Path $tmp "$id.nupkg"
            Invoke-WebRequest "https://api.nuget.org/v3-flatcontainer/$id/$Version/$id.$Version.nupkg" -OutFile $nupkg -TimeoutSec 120 -ErrorAction Stop

            $leaf = Invoke-RestMethod "https://api.nuget.org/v3/registration5-semver1/$id/$Version.json" -TimeoutSec 30 -ErrorAction Stop
            $entry = Invoke-RestMethod $leaf.catalogEntry -TimeoutSec 30 -ErrorAction Stop
            if ($entry.packageHashAlgorithm -ne 'SHA512') { throw "Unexpected hash algorithm '$($entry.packageHashAlgorithm)' for $pkg" }
            $actual = [Convert]::ToBase64String([System.Security.Cryptography.SHA512]::HashData([IO.File]::ReadAllBytes($nupkg)))
            if ($actual -ne $entry.packageHash) { throw "SHA-512 mismatch for $pkg $Version; refusing to load it." }
            Write-Verbose "$pkg $Version hash verified"

            $x = Join-Path $tmp $id
            Expand-Archive -Path $nupkg -DestinationPath $x -Force
            $tfms = Get-ChildItem (Join-Path $x 'lib') -Directory | ForEach-Object {
                if ($_.Name -match '^net(\d+)\.\d+$' -and [int]$Matches[1] -le $runtime) { [pscustomobject]@{ Name = $_.Name; Rank = [int]$Matches[1] } }
                elseif ($_.Name -eq 'netstandard2.0') { [pscustomobject]@{ Name = $_.Name; Rank = 0 } }
            } | Sort-Object Rank -Descending
            if (-not $tfms) { throw "No compatible target framework in $pkg for .NET $runtime" }
            Copy-Item (Join-Path $x "lib/$($tfms[0].Name)/$pkg.dll") $dest -Force
        }
    }
    catch {
        Remove-Item $dest -Recurse -Force -ErrorAction SilentlyContinue
        throw
    }
    finally { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue }

    [pscustomobject]@{ Version = $Version; Path = $dest; Installed = $true }
}
