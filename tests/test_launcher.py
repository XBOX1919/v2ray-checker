"""launcher 纯函数测试（不启动真实服务）。"""

from __future__ import annotations

import socket
import unittest

from v2ray_checker import launcher

NETSTAT_WIN = """
活动连接

  协议  本地地址          外部地址        状态           PID
  TCP    0.0.0.0:5000           0.0.0.0:0              LISTENING       1234
  TCP    127.0.0.1:5000         127.0.0.1:51002        ESTABLISHED     1234
  TCP    0.0.0.0:50000          0.0.0.0:0              LISTENING       9999
  TCP    127.0.0.1:15000        0.0.0.0:0              LISTENING       7777
  UDP    0.0.0.0:5000           *:*                                    8888
"""


class LauncherTest(unittest.TestCase):
    def test_parse_listening_pids(self):
        self.assertEqual(launcher.parse_listening_pids(NETSTAT_WIN, 5000), [1234])
        self.assertEqual(launcher.parse_listening_pids(NETSTAT_WIN, 50000), [9999])
        self.assertEqual(launcher.parse_listening_pids("", 5000), [])

    def test_port_open(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            s.listen(1)
            port = s.getsockname()[1]
            self.assertTrue(launcher.port_open("127.0.0.1", port, 0.5))
        self.assertFalse(launcher.port_open("127.0.0.1", port, 0.2))

    def test_stop_when_not_running(self):
        # 找一个没人监听的端口，stop 应直接返回 0
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            free_port = s.getsockname()[1]
        import os
        from unittest import mock
        with mock.patch.dict(os.environ, {"V2CHECKER_PORT": str(free_port)}):
            self.assertEqual(launcher.stop_service(), 0)


    def test_open_in_default_browser_prefers_os_startfile(self):
        from unittest import mock
        calls = []
        with mock.patch.object(launcher.sys, "platform", "win32"), \
                mock.patch.object(launcher.os, "startfile",
                                  lambda url: calls.append(url), create=True):
            self.assertTrue(launcher.open_in_default_browser("http://localhost:5000/"))
        self.assertEqual(calls, ["http://localhost:5000/"])

    def test_open_in_default_browser_falls_back(self):
        from unittest import mock
        with mock.patch.object(launcher.sys, "platform", "linux"), \
                mock.patch("webbrowser.open", lambda url: True) as _m:
            self.assertTrue(launcher.open_in_default_browser("http://localhost:5000/"))


if __name__ == "__main__":
    unittest.main()
