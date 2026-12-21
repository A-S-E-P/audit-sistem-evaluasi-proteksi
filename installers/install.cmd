@echo off
setlocal
echo.
echo ==========================================================
echo   A.S.E.P. - Installer Global Windows (CMD ^& PowerShell)
echo ==========================================================
echo.

set "SCRIPT_DIR=%~dp0"
if exist "%SCRIPT_DIR%install.ps1" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%install.ps1" %*
) else (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "irm https://raw.githubusercontent.com/A-S-E-P/Audit-Sistem-Evaluasi-Proteksi/main/installers/install.ps1 | iex"
)

if %ERRORLEVEL% neq 0 (
    echo [ERROR] Instalasi gagal dengan kode %ERRORLEVEL%.
    exit /b %ERRORLEVEL%
)

echo Selesai! Silakan buka ulang Command Prompt (CMD) lalu ketik: asep
endlocal
