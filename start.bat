@echo off
setlocal
cd /d "%~dp0"

if not exist "node_modules" (
    echo [CyberShield] Installing Node.js packages...
    call npm install
    if errorlevel 1 (
        echo [ERROR] npm install failed.
        exit /b 1
    )
)

echo [CyberShield] Launching dev server via npm run dev...
call npm run dev
