"""后台启动器：以独立（守护）进程运行 Web 服务。

为什么需要它
------------
直接 `python -m v2ray_checker` 跑在批处理窗口里时：窗口一关，服务就停。

常见替代方案都不可靠：
- ``start /min``：子进程同属一个作业对象，父进程退出会被连带结束
- ``wmic process call create`` / PowerShell：在部分受限环境里会被安全策略拦截

本模块用 ``subprocess.DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP``
创建独立进程，不依赖任何外部命令，父进程退出后服务继续运行。
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys

from . import config


def _target_port() -> int:
    try:
        port = int(os.environ.get("V2CHECKER_PORT", "5000"))
        return port if 1 <= port <= 65535 else 5000
    except ValueError:
        return 5000


def main() -> int:
    """以独立进程启动 Web 服务（python -m v2ray_checker）。"""
    port = _target_port()
    host = os.environ.get("V2CHECKER_HOST", "127.0.0.1").strip() or "127.0.0.1"
    probe_host = "127.0.0.1" if host in ("0.0.0.0", "::") else host

    # 若端口已有服务在跑，不要重复拉起（新进程会直接因端口占用而失败）
    try:
        with socket.create_connection((probe_host, port), timeout=0.3):
            print(f"[信息] 服务已在 http://localhost:{port} 运行，无需重复启动")
            return 0
    except OSError:
        pass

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
        print(f"[错误] 启动失败：{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
