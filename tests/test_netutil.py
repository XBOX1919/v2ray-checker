"""netutil 拉取 / 断点续传测试（本地 HTTP 服务，不依赖外网）。"""

from __future__ import annotations

import http.server
import tempfile
import threading
import unittest
from pathlib import Path

from v2ray_checker.netutil import FetchError, download_to_file, fetch_bytes

PAYLOAD = bytes(range(256)) * 800          # 204800 字节
CUT = 60000                                # 第一次响应只发这么多就断开


class _ResumeHandler(http.server.BaseHTTPRequestHandler):
    state = {"requests": 0}

    def log_message(self, fmt, *args):      # 静默
        return

    def do_GET(self):                      # noqa: N802
        if self.path == "/redir":
            self.send_response(302)
            self.send_header("Location", "/file")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/empty":
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        _ResumeHandler.state["requests"] += 1
        rng = self.headers.get("Range")
        if rng and rng.startswith("bytes="):
            start = int(rng.split("=", 1)[1].split("-", 1)[0])
            body = PAYLOAD[start:]
            self.send_response(206)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(PAYLOAD)))
        self.end_headers()
        if self.path == "/cut":
            # 第一次：声明完整长度，但只发 CUT 字节就断开，模拟 CDN 中途断线
            self.wfile.write(PAYLOAD[:CUT])
            self.wfile.flush()
            self.close_connection = True
            return
        self.wfile.write(PAYLOAD)


class _Server:
    def __init__(self):
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ResumeHandler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class DownloadResumeTest(unittest.TestCase):
    def setUp(self):
        _ResumeHandler.state["requests"] = 0
        self.server = _Server()
        self.addCleanup(self.server.close)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_resume_after_disconnect(self):
        dest = Path(self.tmp.name) / "dl.bin"
        progress = []
        size = download_to_file(
            self.server.url("/cut"), dest, proxy="none", timeout=5.0,
            progress=lambda d, t: progress.append((d, t)), retries=3,
        )
        self.assertEqual(size, len(PAYLOAD))
        self.assertEqual(dest.read_bytes(), PAYLOAD)
        self.assertGreaterEqual(_ResumeHandler.state["requests"], 2)   # 确实断点续传了
        self.assertTrue(any(d and t == len(PAYLOAD) for d, t in progress))

    def test_max_bytes_aborts(self):
        dest = Path(self.tmp.name) / "dl2.bin"
        with self.assertRaises(FetchError):
            download_to_file(self.server.url("/cut"), dest, proxy="none", timeout=5.0,
                             max_bytes=1000, retries=1)

    def test_redirect_target_is_validated(self):
        dest = Path(self.tmp.name) / "dl3.bin"

        def reject(url: str) -> None:
            raise RuntimeError("host not allowed")

        with self.assertRaises(FetchError) as ctx:
            download_to_file(self.server.url("/redir"), dest, proxy="none", timeout=5.0,
                             retries=1, url_guard=reject)
        self.assertIn("host not allowed", str(ctx.exception))

        seen = []
        size = download_to_file(self.server.url("/redir"), dest, proxy="none", timeout=5.0,
                                retries=1, url_guard=seen.append)
        self.assertEqual(size, len(PAYLOAD))
        self.assertTrue(any(u.endswith("/file") for u in seen))

    def test_fetch_bytes_and_empty(self):
        data = fetch_bytes(self.server.url("/file"), proxy="none", timeout=5.0)
        self.assertEqual(data, PAYLOAD)
        with self.assertRaises(FetchError):
            fetch_bytes(self.server.url("/empty"), proxy="none", timeout=5.0)


if __name__ == "__main__":
    unittest.main()
