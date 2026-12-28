@echo off
chcp 65001 >nul
title 节点检测服务 v3.0.0
pushd "%~dp0"
set PYTHONIOENCODING=utf-8
set PYTHONPATH=%~dp0src
set PORT=5000
set PYEXE=.venv\Scripts\python.exe

echo ============================================================
echo    节点检测服务 v3.0.0（真实内核验证）
echo ============================================================
echo.

if not exist "%PYEXE%" (
    echo [错误] 未找到虚拟环境 .venv
    echo        请先在本目录执行:  uv sync
    echo        或:  pip install -e .
    echo.
    popd
    pause
    exit /b 1
)

rem ---- 清理占用端口的残留进程（只结束监听该端口的进程） ----
for /f "tokens=5" %%p in ('netstat -ano ^| findstr ":%PORT%" ^| findstr "LISTENING"') do (
    echo [清理] 端口 %PORT% 已被进程 %%p 占用，正在结束...
    taskkill /F /PID %%p >nul 2>&1
)

echo [启动] 正在拉起服务（独立进程）...
"%PYEXE%" -m v2ray_checker.launcher
if errorlevel 1 goto FAILED

echo [等待] 正在等待服务就绪...
set /a WAITED=0
:WAITLOOP
"%PYEXE%" -m v2ray_checker.wait_port %PORT% 0.5
if %errorlevel%==0 goto WAITREADY
ping -n 2 127.0.0.1 >nul
set /a WAITED+=1
if %WAITED% lss 20 goto WAITLOOP

:FAILED
echo.
echo [失败] 服务未能启动。
echo   请查看日志文件：logs\server.log
echo   也可以前台运行查看报错：
echo       set PYTHONPATH=src
echo       %PYEXE% -m v2ray_checker
echo.
popd
pause
exit /b 1

:WAITREADY
echo.
echo [就绪] 服务已启动，耗时约 %WAITED% 秒
echo.
echo 正在打开浏览器...
start "" "http://localhost:%PORT%/"
echo.
echo 浏览器若未自动打开，手动访问：http://localhost:%PORT%/
echo -----------------------------------------
echo 本窗口可以直接关闭，服务会继续运行。
echo 要停止服务，请运行 stop.bat
echo 首次使用请在界面「内核管理」里下载 sing-box / xray
echo -----------------------------------------
echo.
popd
pause
