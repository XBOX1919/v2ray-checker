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

rem -- Service runs in this window. Close this window (or press Ctrl+C) to stop
rem    the service; its kernel processes and the listening port are released.
"%PYEXE%" -m v2ray_checker.launcher
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
    echo.
    echo [ERROR] Service exited with code %RC%.
    pause
)
popd
exit /b %RC%
