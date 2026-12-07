function Get-LatestStableVersion {
    param([Parameter(Mandatory)][string[]]$Versions)
    $stable = $Versions | Where-Object { $_ -match '^\d+(\.\d+){1,3}$' } | Sort-Object { [version]$_ }
    if (-not $stable) { throw 'No stable version found on nuget.org.' }
    @($stable)[-1]
}
