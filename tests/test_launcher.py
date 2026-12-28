"""launcher 纯函数测试（不启动真实服务、不真的打开浏览器）。"""

from __future__ import annotations

import os
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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
        with mock.patch.dict(os.environ, {"V2CHECKER_PORT": str(free_port)}):
            self.assertEqual(launcher.stop_service(), 0)

    # ---- 默认浏览器 ----

    def test_exe_from_command(self):
        self.assertEqual(
            launcher._exe_from_command('"D:\\Helium\\chrome.exe" --single-argument %1'),
            "D:\\Helium\\chrome.exe")
        self.assertEqual(
            launcher._exe_from_command('"C:\\Program Files\\Edge\\msedge.exe" --single-argument %1'),
            "C:\\Program Files\\Edge\\msedge.exe")
        self.assertEqual(
            launcher._exe_from_command("C:\\x\\firefox.exe %1"), "C:\\x\\firefox.exe")

    def test_portable_patched_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            exe = d / "chrome.exe"
            exe.write_bytes(b"MZ")
            self.assertFalse(launcher.is_chromium_portable_patched(str(exe)))
            (d / "chrome++.ini").write_text("[general]", encoding="utf-8")
            self.assertTrue(launcher.is_chromium_portable_patched(str(exe)))
            (d / "chrome++.ini").unlink()
            (d / "version.dll").write_bytes(b"MZ")
            self.assertTrue(launcher.is_chromium_portable_patched(str(exe)))
            # 不是 chrome.exe 的同名 dll 不算（例如其它程序自带 version.dll）
            other = d / "msedge.exe"
            other.write_bytes(b"MZ")
            self.assertFalse(launcher.is_chromium_portable_patched(str(other)))

    def test_open_skips_portable_patched_browser(self):
        """默认浏览器是 Chrome++ 便携版时：不调用 ShellExecute（否则浏览器崩溃弹框）。"""
        called = []
        info = {"prog_id": "HeliumHTM", "exe": r"D:\Helium\chrome.exe", "command": ""}
        with mock.patch.object(launcher, "default_browser_info", lambda: info), \
                mock.patch.object(launcher, "is_chromium_portable_patched", lambda exe: True), \
                mock.patch.object(launcher, "_open_via_startfile", lambda url: called.append(url) or True):
            status = launcher.open_in_default_browser("http://localhost:5000/")
        self.assertEqual(status, "portable-crash")
        self.assertEqual(called, [])

    def test_open_uses_startfile_for_normal_browser(self):
        called = []
        info = {"prog_id": "MSEdgeHTM", "exe": r"C:\Edge\msedge.exe", "command": ""}
        with mock.patch.object(launcher, "default_browser_info", lambda: info), \
                mock.patch.object(launcher, "is_chromium_portable_patched", lambda exe: False), \
                mock.patch.object(launcher, "_open_via_startfile", lambda url: called.append(url) or True):
            status = launcher.open_in_default_browser("http://localhost:5000/")
        self.assertEqual(status, "opened")
        self.assertEqual(called, ["http://localhost:5000/"])

    def test_open_respects_env_off(self):
        called = []
        with mock.patch.dict(os.environ, {"V2CHECKER_OPEN_BROWSER": "off"}), \
                mock.patch.object(launcher, "_open_via_startfile", lambda url: called.append(url) or True):
            self.assertEqual(launcher.open_in_default_browser("http://localhost:5000/"), "off")
        self.assertEqual(called, [])

    def test_open_with_named_browser(self):
        popped = []
        with mock.patch.dict(os.environ, {"V2CHECKER_OPEN_BROWSER": "msedge"}), \
                mock.patch.object(launcher, "_find_browser_exe", lambda name: r"C:\Edge\msedge.exe"), \
                mock.patch.object(launcher.subprocess, "Popen",
                                  lambda args, **kw: popped.append(args)):
            self.assertEqual(launcher.open_in_default_browser("http://localhost:5000/"), "opened")
        self.assertEqual(popped, [[r"C:\Edge\msedge.exe", "http://localhost:5000/"]])

    def test_ensure_utf8_stdio_handles_plain_streams(self):
        """Windows 重定向 / 非中文代码页下打印中文不再抛 UnicodeEncodeError。"""
        from v2ray_checker import config

        class Dummy:
            pass

        config.ensure_utf8_stdio()          # 真实 stdout / stderr 可重配
        with mock.patch.object(sys, "stdout", Dummy()), mock.patch.object(sys, "stderr", Dummy()):
            config.ensure_utf8_stdio()      # 没有 reconfigure 的流静默跳过


if __name__ == "__main__":
    unittest.main()
