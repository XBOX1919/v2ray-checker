"""端口就绪探测（供 start.bat / stop.bat 调用）。

批处理里没有可靠的「判断 TCP 端口是否已能接受连接」的内建命令：
- ``netstat`` 只能看到监听，不知道服务是否已可响应
- PowerShell 的 Test-NetConnection 在受限环境会被拦，且每次 1~2 秒

这里用极小的 Python：连接成功 exit 0，否则 exit 1。单次 ~10ms。

用法::

    python -m v2ray_checker.wait_port <port> [timeout_sec]
"""

from __future__ import annotations

import socket
import sys


def wait_port(port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return True
    except OSError:
        return False


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print("用法: python -m v2ray_checker.wait_port <port> [timeout_sec]", file=sys.stderr)
        return 2
    try:
        port = int(args[0])
        timeout = float(args[1]) if len(args) > 1 else 1.0
    except ValueError:
        print("参数必须是数字", file=sys.stderr)
        return 2
    return 0 if wait_port(port, timeout) else 1


if __name__ == "__main__":
    raise SystemExit(main())
