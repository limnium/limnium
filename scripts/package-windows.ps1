#Requires -Version 7.0
<#
.SYNOPSIS
    Build and package a Windows release of Limnium (CLI + daemon).

.DESCRIPTION
    Builds limnium.exe and limniumd.exe (limnium-cli) and writes a
    deterministic zip with README.md and SHA256SUMS:

        <OutputDir>/limnium-<Version>-<Arch>-windows.zip
            limnium-<Version>-<Arch>-windows/limnium.exe
            limnium-<Version>-<Arch>-windows/limniumd.exe
            limnium-<Version>-<Arch>-windows/README.md
            limnium-<Version>-<Arch>-windows/SHA256SUMS
        <OutputDir>/<ChecksumsName>      (default SHA256SUMS)

    The GPUI desktop app is not available for Windows under the pinned
    GPUI 0.2.2; CLI and daemon work over named-pipe IPC and the Windows
    service installer (`limnium.exe daemon install`).

.PARAMETER Version
    Release version (x.y.z). Defaults to the workspace Cargo.toml version.

.PARAMETER Arch
    Artifact architecture label (default x86_64).

.PARAMETER OutputDir
    Output directory (default <repo>/dist).

.PARAMETER BinDir
    Directory containing prebuilt limnium.exe/limniumd.exe (requires
    -SkipBuild; default target/release).

.PARAMETER ChecksumsName
    File name for the outer checksum file (default SHA256SUMS).

.PARAMETER SkipBuild
    Reuse existing release binaries (no cargo build).

.PARAMETER DryRun
    Print the plan and exit without writing files or building.

.EXAMPLE
    pwsh ./scripts/package-windows.ps1 -OutputDir dist -ChecksumsName SHA256SUMS-windows
#>
[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$Arch = "x86_64",
    [string]$OutputDir = "",
    [string]$BinDir = "",
    [string]$ChecksumsName = "SHA256SUMS",
    [switch]$SkipBuild,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$Utf8NoBom = [System.Text.UTF8Encoding]::new($false)

function Get-WorkspaceVersion {
    $inSection = $false
    foreach ($line in Get-Content -Path (Join-Path $RepoRoot "Cargo.toml")) {
        if ($line -match '^\s*\[workspace\.package\]') {
            $inSection = $true
            continue
        }
        if ($line -match '^\s*\[') {
            $inSection = $false
        }
        if ($inSection -and $line -match '^\s*version\s*=\s*"([^"]+)"') {
            return $Matches[1]
        }
    }
    throw "workspace version not found in Cargo.toml"
}

function Get-EpochSeconds {
    if ($env:SOURCE_DATE_EPOCH -and ($env:SOURCE_DATE_EPOCH -match '^[0-9]+$')) {
        return [int64]$env:SOURCE_DATE_EPOCH
    }
    try {
        $out = (& git -C $RepoRoot log -1 --format=%ct 2>$null | Out-String).Trim()
        if ($out -match '^[0-9]+$') {
            return [int64]$out
        }
    } catch {
        # git unavailable; fall through
    }
    return [int64]0
}

$workspaceVersion = Get-WorkspaceVersion
if (-not $Version) {
    $Version = $workspaceVersion
}
if ($Version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$') {
    throw "version '$Version' is not x.y.z SemVer"
}
if (($Version -ne $workspaceVersion) -and
    (-not $Version.StartsWith("$workspaceVersion-")) -and
    (-not $Version.StartsWith("$workspaceVersion+"))) {
    throw "version mismatch: workspace Cargo.toml is $workspaceVersion, requested $Version (version numbers are owner-gated)"
}
if ($Arch -notmatch '^[A-Za-z0-9_]+$') {
    throw "invalid -Arch '$Arch'"
}
if ($ChecksumsName -notmatch '^[A-Za-z0-9._-]+$') {
    throw "invalid -ChecksumsName '$ChecksumsName'"
}

if (-not $OutputDir) {
    $OutputDir = Join-Path $RepoRoot "dist"
} elseif (-not [System.IO.Path]::IsPathRooted($OutputDir)) {
    $OutputDir = [System.IO.Path]::GetFullPath($OutputDir)
}

if (-not $BinDir) {
    $targetDir = $env:CARGO_TARGET_DIR
    if (-not $targetDir) {
        $targetDir = Join-Path $RepoRoot "target"
    } elseif (-not [System.IO.Path]::IsPathRooted($targetDir)) {
        $targetDir = Join-Path $RepoRoot $targetDir
    }
    $BinDir = Join-Path $targetDir "release"
} elseif (-not [System.IO.Path]::IsPathRooted($BinDir)) {
    $BinDir = [System.IO.Path]::GetFullPath($BinDir)
}

$rootName = "limnium-$Version-$Arch-windows"
$zipName = "$rootName.zip"
$zipPath = Join-Path $OutputDir $zipName
$checksumsPath = Join-Path $OutputDir $ChecksumsName
$templatePath = Join-Path $RepoRoot "packaging/windows/README.md.in"

if ($DryRun) {
    Write-Host "DRY-RUN: Limnium Windows release plan"
    Write-Host "  version:    $Version"
    Write-Host "  arch:       $Arch"
    Write-Host "  output:     $OutputDir"
    Write-Host "  bin dir:    $BinDir"
    if ($SkipBuild) {
        Write-Host "  build:      skipped (-SkipBuild)"
    } else {
        Write-Host "  build:      cargo build --release --locked -p limnium-cli --bins"
    }
    Write-Host "Planned artifacts:"
    Write-Host "  $zipPath"
    Write-Host "    $rootName/limnium.exe"
    Write-Host "    $rootName/limniumd.exe"
    Write-Host "    $rootName/README.md"
    Write-Host "    $rootName/SHA256SUMS"
    Write-Host "  $checksumsPath"
    Write-Host "DRY-RUN: complete (no files written)"
    exit 0
}

if (-not (Test-Path -Path $templatePath -PathType Leaf)) {
    throw "missing required packaging file: $templatePath"
}

if (-not $SkipBuild) {
    $cargo = if ($env:CARGO) { $env:CARGO } else { "cargo" }
    $env:CARGO_INCREMENTAL = "0"
    $remap = "--remap-path-prefix=$RepoRoot=/limnium"
    if ($env:USERPROFILE) {
        $remap += " --remap-path-prefix=$($env:USERPROFILE)\.cargo=/cargo"
    }
    if ($env:RUSTFLAGS) {
        $env:RUSTFLAGS = "$($env:RUSTFLAGS) $remap"
    } else {
        $env:RUSTFLAGS = $remap
    }
    Write-Host "=== Building Windows release binaries (limnium, limniumd) ==="
    & $cargo build --release --locked --manifest-path (Join-Path $RepoRoot "Cargo.toml") -p limnium-cli --bins
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build failed with exit code $LASTEXITCODE"
    }
}

$limniumExe = Join-Path $BinDir "limnium.exe"
$limniumdExe = Join-Path $BinDir "limniumd.exe"
foreach ($exe in @($limniumExe, $limniumdExe)) {
    if (-not (Test-Path -Path $exe -PathType Leaf)) {
        throw "missing Windows binary: $exe"
    }
}

$epoch = Get-EpochSeconds
$epochDate = [System.DateTimeOffset]::FromUnixTimeSeconds($epoch).UtcDateTime
# Zip timestamps cannot represent dates before 1980-01-01.
$zipDate = if ($epoch -lt 315532800) {
    [System.DateTimeOffset]::FromUnixTimeSeconds(315532800).UtcDateTime
} else {
    $epochDate
}

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$work = Join-Path ([System.IO.Path]::GetTempPath()) ("limnium-win-pkg-" + [System.Guid]::NewGuid().ToString("N"))
$stage = Join-Path $work $rootName
$zipTmp = "$zipPath.tmp"
try {
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    Copy-Item -Path $limniumExe -Destination (Join-Path $stage "limnium.exe") -Force
    Copy-Item -Path $limniumdExe -Destination (Join-Path $stage "limniumd.exe") -Force

    $readme = [System.IO.File]::ReadAllText($templatePath, [System.Text.Encoding]::UTF8)
    $readme = $readme.Replace("@VERSION@", $Version).Replace("@ARCH@", $Arch)
    if ($readme.Contains("@VERSION@") -or $readme.Contains("@ARCH@")) {
        throw "unsubstituted README token(s)"
    }
    [System.IO.File]::WriteAllText((Join-Path $stage "README.md"), $readme, $Utf8NoBom)

    $innerNames = @("README.md", "limnium.exe", "limniumd.exe")
    $innerLines = foreach ($name in $innerNames) {
        $path = Join-Path $stage $name
        $hash = (Get-FileHash -Algorithm SHA256 -Path $path).Hash.ToLowerInvariant()
        "$hash  $name"
    }
    [System.IO.File]::WriteAllText(
        (Join-Path $stage "SHA256SUMS"),
        (($innerLines -join "`n") + "`n"),
        $Utf8NoBom
    )

    Get-ChildItem -Path $stage -File | ForEach-Object {
        $_.LastWriteTimeUtc = $epochDate
    }

    Add-Type -AssemblyName System.IO.Compression
    $entryNames = @("README.md", "SHA256SUMS", "limnium.exe", "limniumd.exe")
    $fs = [System.IO.File]::Open($zipTmp, [System.IO.FileMode]::Create)
    try {
        $zip = [System.IO.Compression.ZipArchive]::new($fs, [System.IO.Compression.ZipArchiveMode]::Create, $true)
        try {
            foreach ($name in $entryNames) {
                $src = Join-Path $stage $name
                $entry = $zip.CreateEntry(
                    "$rootName/$name",
                    [System.IO.Compression.CompressionLevel]::Optimal
                )
                $entry.LastWriteTime = [System.DateTimeOffset]::new($zipDate)
                $outStream = $entry.Open()
                try {
                    $inStream = [System.IO.File]::OpenRead($src)
                    try {
                        $inStream.CopyTo($outStream)
                    } finally {
                        $inStream.Dispose()
                    }
                } finally {
                    $outStream.Dispose()
                }
            }
        } finally {
            $zip.Dispose()
        }
    } finally {
        $fs.Dispose()
    }
    Move-Item -Path $zipTmp -Destination $zipPath -Force

    $outerHash = (Get-FileHash -Algorithm SHA256 -Path $zipPath).Hash.ToLowerInvariant()
    [System.IO.File]::WriteAllText(
        $checksumsPath,
        "$outerHash  $zipName`n",
        $Utf8NoBom
    )
} finally {
    if (Test-Path -Path $work) {
        Remove-Item -Recurse -Force -Path $work
    }
    if (Test-Path -Path $zipTmp) {
        Remove-Item -Force -Path $zipTmp
    }
}

Write-Host "=== Windows package complete ==="
Write-Host "  zip:       $zipPath"
Write-Host "  checksums: $checksumsPath"
Write-Host "  contents:  $rootName/{limnium.exe,limniumd.exe,README.md,SHA256SUMS}"
