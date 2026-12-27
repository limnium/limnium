# Chocolatey installer for Limnium (#213): installs the release MSI.
# `__VERSION__` / `__SHA256__` are filled per release by
# scripts/update-distribution-manifests.py.
$ErrorActionPreference = 'Stop'

$packageArgs = @{
    packageName   = 'limnium'
    fileType      = 'msi'
    url           = 'https://github.com/limnium/limnium/releases/download/v__VERSION__/limnium-__VERSION__-x86_64.msi'
    checksum      = '__SHA256__'
    checksumType  = 'sha256'
    silentArgs    = '/qn /norestart'
    validExitCodes = @(0, 3010, 1641)
}

Install-ChocolateyPackage @packageArgs
