$ErrorActionPreference = "Stop"
$InstallDir = Join-Path $env:LOCALAPPDATA "ASEP\bin"
$RootDir    = Join-Path $env:LOCALAPPDATA "ASEP"

if (Test-Path $RootDir) {
    Remove-Item -Path $RootDir -Recurse -Force
    Write-Host "Menghapus folder $RootDir" -ForegroundColor Yellow
}

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($UserPath) {
    $Filtered = ($UserPath -split ";") | Where-Object { $_ -and ($_.TrimEnd("\") -ine $InstallDir.TrimEnd("\")) }
    [Environment]::SetEnvironmentVariable("Path", ($Filtered -join ";"), "User")
    Write-Host "Menghapus $InstallDir dari User PATH." -ForegroundColor Yellow
}

Write-Host "A.S.E.P. berhasil dihapus dari sistem." -ForegroundColor Green
