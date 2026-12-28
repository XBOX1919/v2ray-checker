"""启动 / 停止 Web 服务（start.bat / stop.bat 的 Python 实现）。

设计（v3.1）
------------
- ``start.bat`` 调 ``python -m v2ray_checker.launcher``：
  服务作为**子进程**运行在当前控制台窗口里，并等待它退出。
  **关闭这个 cmd 窗口 = 服务收到 CTRL_CLOSE_EVENT → 结束登记的内核 → 进程退出 → 端口释放**；
  另外内核进程都挂在带 KILL_ON_JOB_CLOSE 的作业对象上，即使服务被强杀也不会残留内核。
- ``stop.bat`` 调 ``python -m v2ray_checker.launcher --stop``：先调用服务自己的
  ``/api/shutdown``（只结束本工具登记的内核），失败才按端口查 PID 兜底。
- 打开页面：严格走 Windows「默认应用」；如果默认浏览器是 Chrome++ 便携版
  （同目录有 version.dll / chrome++.ini，例如便携版 Helium）——这类浏览器被系统关联
  拉起时会自己崩溃（0x80000003 弹框）——则跳过自动打开并给出提示，不再弹错误框。
  可用环境变量 ``V2CHECKER_OPEN_BROWSER`` 覆盖：``auto``（默认）/ ``off`` /
  ``msedge`` / ``chrome`` / ``firefox`` / 浏览器 exe 的完整路径。
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional

from . import __version__, config


# --------------------------------------------------------------------------
# 基础工具
# --------------------------------------------------------------------------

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


# --------------------------------------------------------------------------
# 默认浏览器探测与打开
# --------------------------------------------------------------------------

def _reg_read(hive_name: str, subkey: str, value_name: str = "") -> Optional[str]:
    try:
        import winreg
        hive = getattr(winreg, hive_name)
        with winreg.OpenKey(hive, subkey) as k:
            val, _ = winreg.QueryValueEx(k, value_name)
            return str(val)
    except Exception:
        return None


def _exe_from_command(command: str) -> str:
    """从 ``"C:\\...\\chrome.exe" --single-argument %1`` 里取出 exe 路径。"""
    cmd = (command or "").strip()
    if not cmd:
        return ""
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        return cmd[1:end] if end > 0 else cmd.strip('"')
    low = cmd.lower()
    idx = low.find(".exe")
    return cmd[: idx + 4] if idx > 0 else cmd.split()[0]


def default_browser_info() -> Dict[str, str]:
    """读取 Windows 默认浏览器：{prog_id, exe, command}；读不到时返回空 dict。"""
    if sys.platform != "win32":
        return {}
    prog_id = ""
    for key in (
        r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoiceLatest\ProgId",
        r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice",
    ):
        prog_id = _reg_read("HKEY_CURRENT_USER", key, "ProgId") or ""
        if prog_id:
            break
    if not prog_id:
        return {}
    command = ""
    for hive in ("HKEY_CLASSES_ROOT", "HKEY_CURRENT_USER"):
        sub = f"{prog_id}\\shell\\open\\command" if hive == "HKEY_CLASSES_ROOT" else \
              f"Software\\Classes\\{prog_id}\\shell\\open\\command"
        command = _reg_read(hive, sub, "") or ""
        if command:
            break
    return {"prog_id": prog_id, "exe": _exe_from_command(command), "command": command}


def is_chromium_portable_patched(exe: str) -> bool:
    """Chrome++ / 便携补丁的 Chromium：同目录有 version.dll 或 chrome++.ini。

    这类浏览器被系统关联（ShellExecute / --single-argument）拉起时会自己崩溃
    （0x80000003 “应用程序错误”弹框），所以不能走默认浏览器关联，需跳过。
    """
    try:
        p = Path(exe)
        if not p.is_file():
            return False
        d = p.parent
        if (d / "chrome++.ini").is_file():
            return True
        return (d / "version.dll").is_file() and p.name.lower() == "chrome.exe"
    except OSError:
        return False


_BROWSER_CANDIDATES = {
    "msedge": [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
               r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"],
    "chrome": [r"C:\Program Files\Google\Chrome\Application\chrome.exe",
               r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"],
    "firefox": [r"C:\Program Files\Mozilla Firefox\firefox.exe",
                r"C:\Program Files (x86)\Mozilla Firefox\firefox.exe"],
    "brave": [r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"],
}


def _find_browser_exe(name: str) -> str:
    """按名字或路径找浏览器 exe（用于 V2CHECKER_OPEN_BROWSER 指定浏览器）。"""
    raw = (name or "").strip().strip('"')
    if not raw:
        return ""
    if os.path.isfile(raw):
        return raw
    key = raw.lower().replace(".exe", "")
    for cand in _BROWSER_CANDIDATES.get(key, []):
        if os.path.isfile(cand):
            return cand
    if sys.platform == "win32":
        val = _reg_read("HKEY_LOCAL_MACHINE",
                        f"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\{key}.exe", "")
        if val and os.path.isfile(val.strip('"')):
            return val.strip('"')
    return ""


def _open_via_startfile(url: str) -> bool:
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


def open_in_default_browser(url: str) -> str:
    """用系统默认浏览器打开 URL。

    返回状态字符串：
      ``opened``            已打开
      ``off``               用户关闭了自动打开（V2CHECKER_OPEN_BROWSER=off）
      ``portable-crash``    默认浏览器是 Chrome++ 便携版，ShellExecute 会让它崩溃 → 已跳过
      ``failed``            打开失败
    """
    mode = (os.environ.get("V2CHECKER_OPEN_BROWSER") or "auto").strip().lower()
    if mode in ("off", "0", "false", "no", "none"):
        return "off"

    if mode != "auto":
        exe = _find_browser_exe(mode)
        if exe:
            try:
                subprocess.Popen([exe, url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return "opened"
            except Exception:
                pass
        # 指定浏览器找不到 → 继续按默认浏览器处理

    info = default_browser_info()
    if info.get("exe") and is_chromium_portable_patched(info["exe"]):
        return "portable-crash"

    if _open_via_startfile(url):
        return "opened"
    if info.get("exe"):
        try:
            subprocess.Popen([info["exe"], url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return "opened"
        except Exception:
            pass
    return "failed"


# --------------------------------------------------------------------------
# 启动
# --------------------------------------------------------------------------

def _child_env() -> Dict[str, str]:
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONPATH"] = os.pathsep.join(
        [p for p in (str(config.PROJECT_ROOT / "src"), env.get("PYTHONPATH", "")) if p]
    )
    return env


def start_service() -> int:
    config.ensure_utf8_stdio()
    host, port = _target_host(), _target_port()
    probe = _probe_host()
    url = f"http://localhost:{port}/"

    print("=" * 60)
    print(f"   v2ray-checker {__version__} · 节点检测服务")
    print("=" * 60)
    print()

    if port_open(probe, port, 0.3):
        print(f"[信息] 服务已在运行：{url}")
        print("       无需重复启动；要停止请运行 stop.bat，或关闭运行它的那个窗口")
        return 0

    print("[启动] 正在启动服务（本窗口关闭后服务会一起停止）...")
    try:
        proc = subprocess.Popen(
            [sys.executable, "-m", "v2ray_checker"],
            cwd=str(config.PROJECT_ROOT),
            env=_child_env(),
        )
    except Exception as exc:
        print(f"[错误] 启动失败：{type(exc).__name__}: {exc}")
        return 1

    t0 = time.time()
    ready = False
    while time.time() - t0 < 25.0:
        if proc.poll() is not None:
            break
        if port_open(probe, port, 0.3):
            ready = True
            break
        time.sleep(0.25)

    if not ready:
        print()
        print("[失败] 服务未能启动。")
        if proc.poll() is not None:
            print(f"       服务进程已退出（exit={proc.returncode}），请查看上面的报错信息")
        else:
            print("       等待端口超时，可运行 stop.bat 后重试")
            try:
                proc.terminate()
            except Exception:
                pass
        return 1

    print(f"[就绪] 服务已启动，耗时约 {time.time() - t0:.1f} 秒")
    print()
    print(f"访问地址：{url}")
    print("-----------------------------------------")
    print("· 关闭本窗口 = 停止服务（内核进程与端口会一并释放）")
    print("· 也可以运行 stop.bat 停止服务")
    print("-----------------------------------------")

    status = open_in_default_browser(url)
    if status == "opened":
        print("· 已用系统默认浏览器打开检测页面（若未弹出，请手动复制上面的地址）")
    elif status == "portable-crash":
        print("· 默认浏览器是 Chrome++ 便携版（如便携版 Helium），通过系统关联拉起会崩溃，已跳过自动打开")
        print("  请手动复制上面的地址到浏览器打开；或设置 V2CHECKER_OPEN_BROWSER=msedge 指定浏览器")
    elif status == "off":
        print("· 已按 V2CHECKER_OPEN_BROWSER=off 关闭自动打开，请手动复制上面的地址")
    else:
        print("· 未能自动打开浏览器，请手动复制上面的地址到浏览器打开")

    # 阻塞等待服务退出：关闭窗口 / Ctrl+C / stop.bat / 网页里点「关闭服务」都会走到这里
    try:
        return int(proc.wait())
    except KeyboardInterrupt:
        try:
            proc.terminate()
        except Exception:
            pass
        try:
            return int(proc.wait(timeout=5))
        except Exception:
            return 0


# --------------------------------------------------------------------------
# 停止
# --------------------------------------------------------------------------

def stop_service() -> int:
    config.ensure_utf8_stdio()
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
