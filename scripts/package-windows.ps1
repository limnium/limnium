#Requires -Version 7.0
<#
.SYNOPSIS
    Build and package a Windows release of Limnium (CLI + daemon, plus
    the GPUI desktop app when built/present).

.DESCRIPTION
    Builds limnium.exe and limniumd.exe (limnium-cli), optionally builds
    limnium-app.exe (limnium-app), and writes a deterministic zip with
    README.md and SHA256SUMS:

        <OutputDir>/limnium-<Version>-<Arch>-windows.zip
            limnium-<Version>-<Arch>-windows/limnium.exe
            limnium-<Version>-<Arch>-windows/limniumd.exe
            limnium-<Version>-<Arch>-windows/limnium-app.exe  (when included)
            limnium-<Version>-<Arch>-windows/README.md
            limnium-<Version>-<Arch>-windows/SHA256SUMS
        <OutputDir>/<ChecksumsName>      (default SHA256SUMS)
        <OutputDir>/limnium-<Version>-<Arch>.msi  (optional, WiX v3)

    The MSI is built only when WiX `candle.exe` and `light.exe` are on
    PATH; otherwise the script warns and skips it (the zip is complete).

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

.PARAMETER WithApp
    Also build limnium-app (cargo build -p limnium-app) and require
    limnium-app.exe in the package.

.PARAMETER NoApp
    Never include limnium-app.exe even if it is present in -BinDir.

.PARAMETER NoMsi
    Skip the optional WiX MSI build.

.PARAMETER DryRun
    Print the plan and exit without writing files or building.

.EXAMPLE
    pwsh ./scripts/package-windows.ps1 -WithApp -OutputDir dist -ChecksumsName SHA256SUMS-windows
#>
[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$Arch = "x86_64",
    [string]$OutputDir = "",
    [string]$BinDir = "",
    [string]$ChecksumsName = "SHA256SUMS",
    [switch]$SkipBuild,
    [switch]$WithApp,
    [switch]$NoApp,
    [switch]$NoMsi,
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
if ($WithApp -and $NoApp) {
    throw "-WithApp conflicts with -NoApp"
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
$msiTemplatePath = Join-Path $RepoRoot "packaging/windows/limnium.wxs"
$msiName = "limnium-$Version-$Arch.msi"
$msiPath = Join-Path $OutputDir $msiName
$appExe = Join-Path $BinDir "limnium-app.exe"
$appIncluded = (-not $NoApp) -and (Test-Path -Path $appExe -PathType Leaf)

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
        if ($WithApp) {
            Write-Host "  app build:  cargo build --release --locked -p limnium-app"
        }
    }
    if ($NoApp) {
        Write-Host "  app:        excluded (-NoApp)"
    } elseif ($appIncluded) {
        Write-Host "  app:        $appExe (included)"
    } elseif ($WithApp) {
        Write-Host "  app:        built by -WithApp and included"
    } else {
        Write-Host "  app:        not built; CLI + daemon only"
    }
    if ($NoMsi) {
        Write-Host "  msi:        skipped (-NoMsi)"
    } elseif ((Get-Command candle.exe -ErrorAction SilentlyContinue) -and
        (Get-Command light.exe -ErrorAction SilentlyContinue)) {
        Write-Host "  msi:        $msiPath (WiX candle/light)"
    } else {
        Write-Host "  msi:        WiX candle/light not found; skipped gracefully"
    }
    Write-Host "Planned artifacts:"
    Write-Host "  $zipPath"
    Write-Host "    $rootName/limnium.exe"
    Write-Host "    $rootName/limniumd.exe"
    if ($appIncluded -or ($WithApp -and -not $NoApp)) {
        Write-Host "    $rootName/limnium-app.exe"
    }
    Write-Host "    $rootName/README.md"
    Write-Host "    $rootName/SHA256SUMS"
    if (-not $NoMsi) {
        Write-Host "  $msiPath (when candle.exe/light.exe are available)"
    }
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
    if ($WithApp) {
        Write-Host "=== Building Windows desktop app (limnium-app) ==="
        & $cargo build --release --locked --manifest-path (Join-Path $RepoRoot "Cargo.toml") -p limnium-app
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build failed with exit code $LASTEXITCODE"
        }
    }
}

$limniumExe = Join-Path $BinDir "limnium.exe"
$limniumdExe = Join-Path $BinDir "limniumd.exe"
foreach ($exe in @($limniumExe, $limniumdExe)) {
    if (-not (Test-Path -Path $exe -PathType Leaf)) {
        throw "missing Windows binary: $exe"
    }
}
if ($WithApp -and -not (Test-Path -Path $appExe -PathType Leaf)) {
    throw "missing Windows app binary: $appExe"
}
$appIncluded = (-not $NoApp) -and (Test-Path -Path $appExe -PathType Leaf)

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
$builtMsi = $false
try {
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    Copy-Item -Path $limniumExe -Destination (Join-Path $stage "limnium.exe") -Force
    Copy-Item -Path $limniumdExe -Destination (Join-Path $stage "limniumd.exe") -Force
    if ($appIncluded) {
        Copy-Item -Path $appExe -Destination (Join-Path $stage "limnium-app.exe") -Force
    }

    $appContent = if ($appIncluded) {
        "    limnium-app.exe  GPUI desktop app (notification-area tray; client of limniumd)"
    } else {
        ""
    }
    $appStatus = if ($appIncluded) {
        'This archive includes the GPUI desktop app (`limnium-app.exe`): a client of `limniumd` over the same JSON-RPC named pipe as the CLI. It shows the in-app status bar and adds a Windows notification-area tray (status tooltip, Open Limnium, Back Up Now, Pause/Resume) when the Explorer shell is present; without a shell it starts normally and the CLI pause/resume stays available. Native OS notifications are macOS-only in this build; alerts stay in the in-app history and webhooks.'
    } else {
        'The GPUI desktop app is not included in this build. The CLI and daemon are fully supported and speak the same JSON-RPC protocol over a named pipe (`\\.\pipe\limnium-<vault-hash>`); the macOS and Linux apps are clients of the same daemon and vault format.'
    }
    $appCommands = if ($appIncluded) {
        "    .\limnium-app.exe --version`n    .\limnium-app.exe --self-test"
    } else {
        ""
    }
    $appVerify = if ($appIncluded) {
        "    certutil -hashfile .\limnium-app.exe SHA256"
    } else {
        ""
    }

    $readme = [System.IO.File]::ReadAllText($templatePath, [System.Text.Encoding]::UTF8)
    $readme = $readme.Replace("@VERSION@", $Version).Replace("@ARCH@", $Arch)
    $readme = $readme.Replace("@APP_CONTENT@", $appContent).Replace("@APP_STATUS@", $appStatus)
    $readme = $readme.Replace("@APP_COMMANDS@", $appCommands).Replace("@APP_VERIFY@", $appVerify)
    foreach ($token in @("@VERSION@", "@ARCH@", "@APP_CONTENT@", "@APP_STATUS@", "@APP_COMMANDS@", "@APP_VERIFY@")) {
        if ($readme.Contains($token)) {
            throw "unsubstituted README token: $token"
        }
    }
    [System.IO.File]::WriteAllText((Join-Path $stage "README.md"), $readme, $Utf8NoBom)

    $innerNames = @("README.md", "limnium.exe", "limniumd.exe")
    if ($appIncluded) { $innerNames += "limnium-app.exe" }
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
    if ($appIncluded) { $entryNames += "limnium-app.exe" }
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

    if (-not $NoMsi) {
        $candle = Get-Command candle.exe -ErrorAction SilentlyContinue
        $light = Get-Command light.exe -ErrorAction SilentlyContinue
        if (-not $candle -or -not $light) {
            Write-Warning "WiX candle.exe/light.exe not found; skipping MSI (zip is complete)"
        } elseif (-not (Test-Path -Path $msiTemplatePath -PathType Leaf)) {
            Write-Warning "missing $msiTemplatePath; skipping MSI (zip is complete)"
        } else {
            Write-Host "=== Building Windows MSI (WiX) ==="
            $wxs = [System.IO.File]::ReadAllText($msiTemplatePath, [System.Text.Encoding]::UTF8)
            $wxs = $wxs.Replace("@VERSION@", $Version)
            if ($appIncluded) {
                $appComponent = @'
          <Component Id="AppComponent" Guid="*" Win64="yes">
            <File Id="LimniumAppExe" Source="$(var.SourceDir)\limnium-app.exe" KeyPath="yes" />
          </Component>
'@
                $appComponentRef = '      <ComponentRef Id="AppComponent" />'
            } else {
                $appComponent = ""
                $appComponentRef = ""
            }
            $wxs = $wxs.Replace("@APP_COMPONENT@", $appComponent).Replace("@APP_COMPONENT_REF@", $appComponentRef)
            if ($wxs.Contains("@VERSION@") -or $wxs.Contains("@APP_COMPONENT@") -or $wxs.Contains("@APP_COMPONENT_REF@")) {
                throw "unsubstituted WiX token(s)"
            }
            $wxsPath = Join-Path $work "limnium.wxs"
            $wixobj = Join-Path $work "limnium.wixobj"
            $msiTmp = Join-Path $work $msiName
            [System.IO.File]::WriteAllText($wxsPath, $wxs, $Utf8NoBom)
            $wixArch = if ($Arch -eq "x86_64") { "x64" } else { "x86" }
            & $candle.Source -nologo -arch $wixArch "-dSourceDir=$stage" -out $wixobj $wxsPath
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "candle.exe failed with exit code $LASTEXITCODE; skipping MSI (zip is complete)"
            } else {
                & $light.Source -nologo -out $msiTmp $wixobj
                if ($LASTEXITCODE -ne 0 -or -not (Test-Path -Path $msiTmp -PathType Leaf)) {
                    Write-Warning "light.exe failed with exit code $LASTEXITCODE; skipping MSI (zip is complete)"
                } else {
                    Move-Item -Path $msiTmp -Destination $msiPath -Force
                    $builtMsi = $true
                    Write-Host "built .msi: $msiName"
                }
            }
        }
    }

    $outerHash = (Get-FileHash -Algorithm SHA256 -Path $zipPath).Hash.ToLowerInvariant()
    $outerLines = @("$outerHash  $zipName")
    if ($builtMsi) {
        $msiHash = (Get-FileHash -Algorithm SHA256 -Path $msiPath).Hash.ToLowerInvariant()
        $outerLines += "$msiHash  $msiName"
    }
    [System.IO.File]::WriteAllText(
        $checksumsPath,
        (($outerLines -join "`n") + "`n"),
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
if ($builtMsi) {
    Write-Host "  msi:       $msiPath"
}
Write-Host "  checksums: $checksumsPath"
$contents = if ($appIncluded) {
    "limnium.exe,limniumd.exe,limnium-app.exe,README.md,SHA256SUMS"
} else {
    "limnium.exe,limniumd.exe,README.md,SHA256SUMS"
}
Write-Host "  contents:  $rootName/{$contents}"

# A graceful MSI skip must not leak light.exe's non-zero exit code
# through $LASTEXITCODE into the Actions pwsh wrapper; every real
# failure above throws.
exit 0
