@echo off
setlocal
pushd "%~dp0"
set "PYTHONIOENCODING=utf-8"
set "PYTHONPATH=%~dp0src"
set "PYEXE=.venv\Scripts\python.exe"

if not exist "%PYEXE%" (
    echo [ERROR] Virtual environment .venv not found.
    echo         Run "uv sync"  ^(or "pip install -e ."^) in this folder first.
    echo.
    popd
    pause
    exit /b 1
)

rem -- launch the service (detached) and show Chinese messages from Python
"%PYEXE%" -m v2ray_checker.launcher
set "RC=%ERRORLEVEL%"
echo.
pause
popd
exit /b %RC%
