<#
.SYNOPSIS
  Installer Global A.S.E.P. untuk Windows (PowerShell & CMD) - One-Line Installer!
.DESCRIPTION
  Mengunduh (atau menyalin) binary standalone asep.exe ke %LOCALAPPDATA%\ASEP\bin\asep.exe
  dan menambahkannya ke User PATH sehingga perintah `asep` bisa dijalankan secara global
  di PowerShell maupun Command Prompt (CMD) tanpa perlu menginstal Python.
.EXAMPLE
  irm https://raw.githubusercontent.com/A-S-E-P/Audit-Sistem-Evaluasi-Proteksi/main/installers/install.ps1 | iex
.EXAMPLE
  .\installers\install.ps1
#>

param(
    [string]$BinaryPath = "",
    [string]$DownloadUrl = "",
    [string]$Version = ""
)

$ErrorActionPreference = "Stop"

# Pastikan TLS 1.2 aktif pada Windows PowerShell 5.1
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
} catch {}

$RepoOwner   = "A-S-E-P"
$RepoName    = "Audit-Sistem-Evaluasi-Proteksi"
$AssetName   = "asep-windows-amd64.exe"
$InstallDir  = Join-Path $env:LOCALAPPDATA "ASEP\bin"
$TargetExe   = Join-Path $InstallDir "asep.exe"
$TmpExe      = Join-Path $env:TEMP ("asep-install-" + [Guid]::NewGuid().ToString("N") + ".exe")

Write-Host ""
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  A.S.E.P. - Installer Global Windows (PowerShell & CMD)  " -ForegroundColor White
Write-Host "==========================================================" -ForegroundColor Cyan

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

# 1. Tentukan sumber binary asep.exe (lokal jika dijalankan dari repo clone, atau unduh dari GitHub)
if (-not $BinaryPath -and $MyInvocation.MyCommand.Path) {
    $ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
    $LocalDist = Join-Path (Split-Path -Parent $ScriptDir) "dist\asep.exe"
    if (Test-Path $LocalDist) {
        $BinaryPath = $LocalDist
    }
}

function Install-BinaryFile {
    param([string]$Source, [string]$Dest)
    $BackupExe = "$Dest.old"
    if (Test-Path $BackupExe) {
        Remove-Item -Path $BackupExe -Force -ErrorAction SilentlyContinue
    }
    try {
        Copy-Item -Path $Source -Destination $Dest -Force
    } catch {
        if (Test-Path $Dest) {
            Move-Item -Path $Dest -Destination $BackupExe -Force
            Copy-Item -Path $Source -Destination $Dest -Force
        } else {
            throw
        }
    }
}

try {
    if ($BinaryPath -and (Test-Path $BinaryPath)) {
        Write-Host "[1/3] Menyalin binary standalone lokal dari: $BinaryPath" -ForegroundColor Gray
        Install-BinaryFile -Source $BinaryPath -Dest $TargetExe
    } else {
        $CandidateUrls = @()
        if ($DownloadUrl) {
            $CandidateUrls += $DownloadUrl
        } elseif ($Version) {
            $CandidateUrls += "https://github.com/$RepoOwner/$RepoName/releases/download/$Version/$AssetName"
        } else {
            $CandidateUrls += "https://github.com/$RepoOwner/$RepoName/releases/latest/download/$AssetName"
            $CandidateUrls += "https://raw.githubusercontent.com/$RepoOwner/$RepoName/main/dist/asep.exe"
        }

        $Downloaded = $false
        $OldProgress = $ProgressPreference
        $ProgressPreference = "SilentlyContinue"
        try {
            foreach ($Url in $CandidateUrls) {
                Write-Host "[1/3] Mengunduh binary standalone dari:" -ForegroundColor Gray
                Write-Host "      $Url" -ForegroundColor DarkGray
                try {
                    Invoke-WebRequest -Uri $Url -OutFile $TmpExe -UseBasicParsing
                    if ((Test-Path $TmpExe) -and ((Get-Item $TmpExe).Length -gt 102400)) {
                        $Downloaded = $true
                        break
                    }
                } catch {
                    if ($Url -ne $CandidateUrls[-1]) {
                        Write-Host "      Release belum tersedia, mencoba sumber fallback..." -ForegroundColor Yellow
                    } else {
                        throw
                    }
                }
            }
        } finally {
            $ProgressPreference = $OldProgress
        }

        if (-not $Downloaded) {
            throw "Gagal mengunduh binary asep.exe yang valid dari GitHub."
        }

        Install-BinaryFile -Source $TmpExe -Dest $TargetExe
    }
} finally {
    if (Test-Path $TmpExe) {
        Remove-Item -Path $TmpExe -Force -ErrorAction SilentlyContinue
    }
}

# 2. Tambahkan ke User PATH secara permanen (berlaku untuk PowerShell & CMD)
Write-Host "[2/3] Mendaftarkan $InstallDir ke User PATH..." -ForegroundColor Gray
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
$PathEntries = @()
if ($UserPath) {
    $PathEntries = $UserPath -split ";" | Where-Object { $_ -and $_.Trim() -ne "" }
}

$AlreadyExists = $PathEntries | Where-Object { $_.TrimEnd("\") -ieq $InstallDir.TrimEnd("\") }
if (-not $AlreadyExists) {
    $NewUserPath = ($PathEntries + $InstallDir) -join ";"
    [Environment]::SetEnvironmentVariable("Path", $NewUserPath, "User")
    Write-Host "      Berhasil ditambahkan ke User PATH." -ForegroundColor Green
} else {
    Write-Host "      Sudah terdaftar di User PATH." -ForegroundColor Green
}

# Update PATH sesi PowerShell saat ini agar langsung bisa dipakai tanpa restart
if (($env:Path -split ";") -notcontains $InstallDir) {
    $env:Path = "$InstallDir;$env:Path"
}

# 3. Verifikasi instalasi
Write-Host "[3/3] Memverifikasi instalasi..." -ForegroundColor Gray
if (Test-Path $TargetExe) {
    Write-Host ""
    Write-Host "SUKSES! A.S.E.P. berhasil diinstal secara global di:" -ForegroundColor Green
    Write-Host "  $TargetExe" -ForegroundColor White
    Write-Host ""
    Write-Host "Anda bisa langsung menjalankan (atau buka terminal baru):" -ForegroundColor Cyan
    Write-Host "  asep" -ForegroundColor White
    Write-Host "  asep run -u http://localhost:3000" -ForegroundColor White
    Write-Host "  asep rules" -ForegroundColor White
    Write-Host ""
} else {
    Write-Host "[ERROR] Instalasi gagal." -ForegroundColor Red
    exit 1
}
