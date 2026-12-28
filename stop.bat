@echo off
chcp 65001 >nul
title 停止节点检测服务
pushd "%~dp0"
set PYTHONIOENCODING=utf-8
set PYTHONPATH=%~dp0src
set PORT=5000
set PYEXE=.venv\Scripts\python.exe

echo 正在停止检测服务...
echo.

rem 首选：调用服务自身的关闭接口（只结束本工具启动的内核，不会误杀其他代理客户端）
where curl >nul 2>&1
if %errorlevel%==0 (
    curl -s -m 3 -X POST "http://127.0.0.1:%PORT%/api/shutdown" >nul 2>&1
)

rem 等待进程自行退出（最多约 5 秒）
set /a WAITED=0
:WAIT1
if not exist "%PYEXE%" goto KILL_BY_PORT
"%PYEXE%" -m v2ray_checker.wait_port %PORT% 0.3
if errorlevel 1 goto WAIT_DONE
ping -n 2 127.0.0.1 >nul
set /a WAITED+=1
if %WAITED% lss 5 goto WAIT1

:KILL_BY_PORT
set FOUND=0
for /f "tokens=5" %%p in ('netstat -ano ^| findstr ":%PORT%" ^| findstr "LISTENING"') do (
    echo   结束残留服务进程 PID %%p
    taskkill /F /T /PID %%p >nul 2>&1
    set FOUND=1
)
if %FOUND%==0 echo   未发现监听 %PORT% 的服务进程。
goto DONE

:WAIT_DONE
echo   服务已通过关闭接口正常退出。

:DONE
echo.
echo 完成。窗口将在 3 秒后关闭。
ping -n 4 127.0.0.1 >nul
popd
