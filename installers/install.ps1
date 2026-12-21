<#
.SYNOPSIS
  Installer Global A.S.E.P. untuk Windows (PowerShell & CMD) — Tanpa Python!
.DESCRIPTION
  Menyalin binary standalone asep.exe ke %LOCALAPPDATA%\ASEP\bin\asep.exe
  dan menambahkannya ke User PATH sehingga perintah `asep` bisa dijalankan
  secara global di PowerShell maupun Command Prompt (CMD).
.EXAMPLE
  .\install.ps1
  .\install.ps1 -DownloadUrl "https://github.com/<user>/<repo>/releases/latest/download/asep-windows-amd64.exe"
#>

param(
    [string]$BinaryPath = "",
    [string]$DownloadUrl = ""
)

$ErrorActionPreference = "Stop"

$InstallDir = Join-Path $env:LOCALAPPDATA "ASEP\bin"
$TargetExe  = Join-Path $InstallDir "asep.exe"

Write-Host ""
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  A.S.E.P. — Installer Global Windows (PowerShell & CMD)  " -ForegroundColor White
Write-Host "==========================================================" -ForegroundColor Cyan

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

# 1. Tentukan sumber binary asep.exe
if (-not $BinaryPath) {
    $ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
    $LocalDist = Join-Path (Split-Path -Parent $ScriptDir) "dist\asep.exe"
    if (Test-Path $LocalDist) {
        $BinaryPath = $LocalDist
    }
}

if ($BinaryPath -and (Test-Path $BinaryPath)) {
    Write-Host "[1/3] Menyalin binary standalone dari: $BinaryPath" -ForegroundColor Gray
    Copy-Item -Path $BinaryPath -Destination $TargetExe -Force
} elseif ($DownloadUrl) {
    Write-Host "[1/3] Mengunduh binary standalone dari: $DownloadUrl" -ForegroundColor Gray
    Invoke-WebRequest -Uri $DownloadUrl -OutFile $TargetExe -UseBasicParsing
} else {
    Write-Host "[ERROR] File dist\asep.exe tidak ditemukan dan -DownloadUrl tidak diisi." -ForegroundColor Red
    Write-Host "        Jika Anda berada di folder source, jalankan dulu: python build.py" -ForegroundColor Yellow
    exit 1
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

# Update PATH sesi PowerShell saat ini
if (($env:Path -split ";") -notcontains $InstallDir) {
    $env:Path = "$InstallDir;$env:Path"
}

# 3. Verifikasi
Write-Host "[3/3] Memverifikasi instalasi..." -ForegroundColor Gray
if (Test-Path $TargetExe) {
    Write-Host ""
    Write-Host "SUKSES! A.S.E.P. berhasil diinstal secara global di:" -ForegroundColor Green
    Write-Host "  $TargetExe" -ForegroundColor White
    Write-Host ""
    Write-Host "Buka terminal baru (PowerShell atau CMD), lalu jalankan:" -ForegroundColor Cyan
    Write-Host "  asep" -ForegroundColor White
    Write-Host "  asep run -u http://localhost:3000" -ForegroundColor White
    Write-Host "  asep rules" -ForegroundColor White
    Write-Host ""
} else {
    Write-Host "[ERROR] Instalasi gagal." -ForegroundColor Red
    exit 1
}
