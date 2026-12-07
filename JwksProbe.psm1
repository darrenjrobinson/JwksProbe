#Requires -Version 7.2

foreach ($folder in 'Private', 'Public') {
    foreach ($file in Get-ChildItem -Path (Join-Path $PSScriptRoot $folder) -Filter '*.ps1' -ErrorAction SilentlyContinue) {
        . $file.FullName
    }
}

Export-ModuleMember -Function @(
    'Get-JwksKey',
    'Test-JwksPublisher',
    'Get-JwksTestCase',
    'Test-JwksOssification',
    'Install-JwksProbeDependency',
    'New-JwksPqcReport'
)
