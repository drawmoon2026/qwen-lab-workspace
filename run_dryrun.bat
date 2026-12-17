@echo off
cd /d "%~dp0"
echo [1/2] Checking ModelScope API connectivity...
python wrappers\api_check.py
if errorlevel 1 (
    echo.
    echo [HINT] 若报 SSL EOF 错误，请检查本机代理客户端（如 Clash / FlClash）是否将 *.modelscope.cn 设为了 DIRECT（国内直连）。
    pause
    exit /b 1
)

echo.
echo [2/2] Running 3-Stage Short-Session Relay Dry-Run...
python wrappers\relay_runner.py --mode dryrun3
echo.
echo Done! Check traces\last_run_report.md and notes\*.md for verified results.
pause
