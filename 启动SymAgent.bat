@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

set "PY=%~dp0.venv\Scripts\python.exe"
if not exist "%PY%" set "PY=python"

set "PYTHONPATH=%~dp0src;%PYTHONPATH%"
echo ============================================================
echo   SymAgent - 智能密码分析 Web 可视化与命令行一体化工作台
echo   启动后将自动在浏览器打开 http://127.0.0.1:8000
echo ============================================================
echo.

"%PY%" -m symagent web
if errorlevel 1 (
    echo.
    echo [错误] SymAgent 启动失败，请检查 Python 虚拟环境。
    pause
)
endlocal
