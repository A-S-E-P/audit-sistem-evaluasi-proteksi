@echo off
setlocal
echo.
echo ==========================================================
echo   A.S.E.P. - Installer Global Windows (CMD ^& PowerShell)
echo ==========================================================
echo.

set "SCRIPT_DIR=%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%install.ps1" %*
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Instalasi gagal dengan kode %ERRORLEVEL%.
    exit /b %ERRORLEVEL%
)

echo Selesai! Silakan buka ulang Command Prompt (CMD) lalu ketik: asep
endlocal
