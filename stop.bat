@echo off
setlocal
pushd "%~dp0"
set "PYTHONIOENCODING=utf-8"
set "PYTHONPATH=%~dp0src"
set "PYEXE=.venv\Scripts\python.exe"

if not exist "%PYEXE%" (
    echo [ERROR] Virtual environment .venv not found.
    popd
    pause
    exit /b 1
)

"%PYEXE%" -m v2ray_checker.launcher --stop
set "RC=%ERRORLEVEL%"
echo.
pause
popd
exit /b %RC%
