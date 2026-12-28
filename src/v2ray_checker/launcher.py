"""后台启动 / 停止 Web 服务（start.bat / stop.bat 的 Python 实现）。

为什么把逻辑放在 Python 里
--------------------------
1. 直接 `python -m v2ray_checker` 跑在批处理窗口里时：窗口一关，服务就停。
   这里用 ``subprocess.DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP`` 创建独立进程，
   不依赖 wmic / PowerShell（它们在受限环境里会被安全策略拦截）。
2. Windows 批处理在 UTF-8 代码页下输出中文并不可靠（cmd.exe 解析多字节字符有已知缺陷），
   所以所有中文提示都由 Python 打印（Python 3.6+ 直接走 Windows 控制台 Unicode API）。
3. 停止服务优先调用本工具自己的 ``/api/shutdown``（只结束本工具登记的内核），
   只有服务没响应时才按端口查找 PID 兜底。

用法::

    python -m v2ray_checker.launcher            # 启动（后台独立进程 + 等待就绪 + 打开浏览器）
    python -m v2ray_checker.launcher --stop     # 停止
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
import urllib.request
from typing import List, Optional

from . import __version__, config


def _target_host() -> str:
    host = os.environ.get("V2CHECKER_HOST", "127.0.0.1").strip() or "127.0.0.1"
    return host


def _target_port() -> int:
    try:
        port = int(os.environ.get("V2CHECKER_PORT", "5000"))
        return port if 1 <= port <= 65535 else 5000
    except ValueError:
        return 5000


def _probe_host() -> str:
    host = _target_host()
    return "127.0.0.1" if host in ("0.0.0.0", "::") else host


def port_open(host: str, port: int, timeout: float = 0.4) -> bool:
    """TCP 连接被接受即视为端口已就绪。"""
    import socket
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def parse_listening_pids(netstat_text: str, port: int) -> List[int]:
    """从 ``netstat -ano`` 输出里找出监听指定端口的 PID（只解析 ASCII 字段）。"""
    pids: List[int] = []
    suffix = f":{port}"
    for line in (netstat_text or "").splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        if parts[0].upper() not in ("TCP", "TCPV6"):
            continue
        if not parts[1].endswith(suffix):
            continue
        if parts[3].upper() != "LISTENING":
            continue
        try:
            pid = int(parts[4])
        except ValueError:
            continue
        if pid and pid not in pids:
            pids.append(pid)
    return pids


def _listening_pids(port: int) -> List[int]:
    """通过 netstat 找监听端口的 PID（Windows / Linux 均可）。"""
    try:
        if sys.platform == "win32":
            out = subprocess.run(["netstat", "-ano"], capture_output=True, timeout=10,
                                 stdin=subprocess.DEVNULL).stdout
        else:
            out = subprocess.run(["netstat", "-ltnp"], capture_output=True, timeout=10,
                                 stdin=subprocess.DEVNULL).stdout
    except Exception:
        return []
    text = (out or b"").decode("utf-8", errors="ignore") or (out or b"").decode("latin-1", errors="ignore")
    return parse_listening_pids(text, port)


def _kill_pid(pid: int) -> bool:
    try:
        if sys.platform == "win32":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True,
                           timeout=10, stdin=subprocess.DEVNULL)
        else:
            os.kill(pid, 9)
        return True
    except Exception:
        return False


def _request_shutdown(host: str, port: int) -> bool:
    """调用服务自己的关闭接口（只回收本工具启动的内核进程）。"""
    try:
        from urllib.request import ProxyHandler, Request, build_opener
        req = Request(f"http://{host}:{port}/api/shutdown", data=b"", method="POST")
        opener = build_opener(ProxyHandler({}))      # 本机请求不走代理
        with opener.open(req, timeout=4) as resp:
            return 200 <= resp.status < 300
    except Exception:
        return False


def open_in_default_browser(url: str) -> bool:
    """用系统默认浏览器打开 URL。

    为什么不直接用 ``webbrowser.open``：Windows 下它可能按注册表顺序直接启动某个
    已安装的 Chromium 内核浏览器（而不是系统默认浏览器），若那个浏览器本身有问题
    就会弹出莫名奇妙的错误。这里优先用 ``os.startfile``（ShellExecute），
    严格走 Windows「默认应用」设置；失败再依次兑底。
    """
    try:
        if sys.platform == "win32" and hasattr(os, "startfile"):
            os.startfile(url)              # noqa: S606 - 只是打开自己的本地地址
            return True
    except Exception:
        pass
    try:
        import webbrowser
        return bool(webbrowser.open(url))
    except Exception:
        return False


# --------------------------------------------------------------------------
# 启动
# --------------------------------------------------------------------------


def start_service() -> int:
    host, port = _target_host(), _target_port()
    probe = _probe_host()
    url = f"http://localhost:{port}/"

    print("=" * 60)
    print(f"   v2ray-checker {__version__} · 节点检测服务")
    print("=" * 60)
    print()

    if port_open(probe, port, 0.3):
        print(f"[信息] 服务已在运行：{url}")
        print("       无需重复启动；要重启请先运行 stop.bat")
        return 0

    flags = 0
    if sys.platform == "win32":
        flags = (
            subprocess.DETACHED_PROCESS
            | subprocess.CREATE_NEW_PROCESS_GROUP
            | subprocess.CREATE_NO_WINDOW
        )

    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONPATH"] = os.pathsep.join(
        [p for p in (str(config.PROJECT_ROOT / "src"), env.get("PYTHONPATH", "")) if p]
    )

    config.LOG_DIR.mkdir(parents=True, exist_ok=True)
    log_file = config.LOG_DIR / "server.log"

    print("[启动] 正在拉起服务（独立进程，关闭本窗口不影响服务）...")
    try:
        with open(log_file, "ab", buffering=0) as lf:
            subprocess.Popen(
                [sys.executable, "-m", "v2ray_checker"],
                cwd=str(config.PROJECT_ROOT),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=lf,               # 不继承控制台，避免管道关闭时崩溃
                stderr=subprocess.STDOUT,
                creationflags=flags,
                close_fds=True,
            )
    except Exception as exc:
        print(f"[错误] 启动失败：{type(exc).__name__}: {exc}")
        return 1

    t0 = time.time()
    ready = False
    while time.time() - t0 < 25.0:
        if port_open(probe, port, 0.3):
            ready = True
            break
        time.sleep(0.25)

    if not ready:
        print()
        print("[失败] 服务未能启动。")
        print(f"       请查看日志：{log_file}")
        print("       也可以在前台运行查看报错：")
        print(f"         set PYTHONPATH={config.PROJECT_ROOT / 'src'}")
        print(f"         {sys.executable} -m v2ray_checker")
        return 1

    print(f"[就绪] 服务已启动，耗时约 {time.time() - t0:.1f} 秒")
    print()
    print(f"访问地址：{url}")
    print("-----------------------------------------")
    print("· 本窗口可以直接关闭，服务会继续运行")
    print("· 要停止服务，请运行 stop.bat")
    print("· 首次使用请在界面「内核管理」下载 sing-box / xray")
    print("-----------------------------------------")

    # 自动用系统默认浏览器打开（失败不影响服务）
    opened = open_in_default_browser(url)
    if opened:
        print("· 已用系统默认浏览器打开检测页面（若未弹出，请手动复制上面的地址）")
    else:
        print("· 未能自动打开浏览器，请手动复制上面的地址到浏览器打开")
    return 0


# --------------------------------------------------------------------------
# 停止
# --------------------------------------------------------------------------


def stop_service() -> int:
    port = _target_port()
    probe = _probe_host()
    print("正在停止检测服务...")
    if not port_open(probe, port, 0.3):
        print("  服务未在运行（端口未监听）。")
        return 0

    # ① 首选：调用服务自己的关闭接口（只结束本工具启动的内核，不误杀其他客户端）
    if _request_shutdown(probe, port):
        for _ in range(24):                    # 最多约 6 秒
            if not port_open(probe, port, 0.25):
                print("  服务已通过关闭接口正常退出。")
                return 0
            time.sleep(0.25)

    # ② 兜底：按端口查找监听进程并结束
    pids = _listening_pids(port)
    if not pids:
        print("  没有找到监听该端口的进程。")
        return 0
    for pid in pids:
        print(f"  结束残留服务进程 PID {pid}")
        _kill_pid(pid)
    for _ in range(8):
        if not port_open(probe, port, 0.25):
            return 0
        time.sleep(0.25)
    print("  [警告] 端口仍在监听，请手动检查。")
    return 1


# --------------------------------------------------------------------------
# 入口
# --------------------------------------------------------------------------


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="v2ray-checker.launcher", description="启动 / 停止节点检测服务")
    parser.add_argument("--stop", action="store_true", help="停止服务")
    args = parser.parse_args(argv)
    return stop_service() if args.stop else start_service()


if __name__ == "__main__":
    raise SystemExit(main())
