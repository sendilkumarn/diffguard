# Installs diffguard on Windows from a GitHub release, verifying SHA256SUMS.
#
# Usage:
#   irm https://raw.githubusercontent.com/sendilkumarn/diffguard/main/install.ps1 | iex
#   .\install.ps1 -Version 0.5.0 -Dir "$env:LOCALAPPDATA\diffguard\bin"

param(
    [string]$Version = $(if ($env:DIFFGUARD_VERSION) { $env:DIFFGUARD_VERSION } else { "latest" }),
    [string]$Dir = $(if ($env:DIFFGUARD_DIR) { $env:DIFFGUARD_DIR } else { Join-Path $env:LOCALAPPDATA "diffguard\bin" })
)

$ErrorActionPreference = "Stop"

$Repo = "sendilkumarn/diffguard"
$Arch = switch ($env:PROCESSOR_ARCHITECTURE) {
    "AMD64" { "x86_64" }
    "ARM64" { "aarch64" }
    default { throw "install.ps1: unsupported processor architecture $($env:PROCESSOR_ARCHITECTURE)." }
}

$Target = "$Arch-pc-windows-msvc"
$Archive = "diffguard-$Target.zip"
$Base = if ($Version -eq "latest") {
    "https://github.com/$Repo/releases/latest/download"
} else {
    $CleanVersion = $Version.TrimStart("v")
    "https://github.com/$Repo/releases/download/v$CleanVersion"
}

$Tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("diffguard-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $Tmp | Out-Null

try {
    $ArchivePath = Join-Path $Tmp $Archive
    $SumsPath = Join-Path $Tmp "SHA256SUMS"

    Write-Host "Downloading $Archive"
    Invoke-WebRequest -Uri "$Base/$Archive" -OutFile $ArchivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$Base/SHA256SUMS" -OutFile $SumsPath -UseBasicParsing

    $Expected = $null
    foreach ($Line in Get-Content $SumsPath) {
        if ($Line -match "^([0-9a-fA-F]{64})\s+\./$([regex]::Escape($Archive))$") {
            $Expected = $Matches[1].ToLowerInvariant()
            break
        }
    }
    if (-not $Expected) {
        throw "install.ps1: SHA256SUMS has no entry for $Archive. Refusing to install."
    }

    $Actual = (Get-FileHash -Algorithm SHA256 -Path $ArchivePath).Hash.ToLowerInvariant()
    if ($Actual -ne $Expected) {
        throw "install.ps1: checksum mismatch for $Archive.`n  expected $Expected`n  actual   $Actual"
    }
    Write-Host "Checksum ok."

    $ExtractDir = Join-Path $Tmp "extract"
    Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force
    $BinSrc = Join-Path $ExtractDir "diffguard-$Target\diffguard.exe"
    if (-not (Test-Path $BinSrc)) {
        throw "install.ps1: the archive did not hold diffguard.exe."
    }

    New-Item -ItemType Directory -Path $Dir -Force | Out-Null
    $BinDst = Join-Path $Dir "diffguard.exe"
    Copy-Item -Path $BinSrc -Destination $BinDst -Force

    $InstalledVersion = & $BinDst --version
    Write-Host "Installed $InstalledVersion to $BinDst"

    if (($env:PATH -split ";") -notcontains $Dir) {
        Write-Host ""
        Write-Host "$Dir is not on your PATH. Add it in PowerShell:"
        Write-Host "  [Environment]::SetEnvironmentVariable('Path', `$env:Path + ';$Dir', 'User')"
    }

    Write-Host ""
    Write-Host "Next:"
    Write-Host "  diffguard scan                   see what it would have flagged in past sessions"
    Write-Host "  diffguard init                   connect Claude Code (or --agent codex / --agent agy)"
    Write-Host "  diffguard doctor                 check that it really blocks"
} finally {
    Remove-Item -Path $Tmp -Recurse -Force -ErrorAction SilentlyContinue
}
