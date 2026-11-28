@echo off
setlocal
cd /d "%~dp0"

rem --- elevate if not admin (pure-ASCII batch: cmd parser breaks on UTF-8/Cyrillic) ---
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [i] Requesting administrator rights...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

rem --- find interpreter: py launcher first, then python ---
set PY=
where py >nul 2>&1 && set PY=py
if not defined PY (
    where python >nul 2>&1 && set PY=python
)
if not defined PY (
    echo [!] Python 3 not found. Install it from https://www.python.org/downloads/
    echo     Check "Add python.exe to PATH" during setup.
    pause
    exit /b 1
)

%PY% "%~dp0rkn_dpi_bypass.py" %*
echo.
echo [i] Finished.
pause
