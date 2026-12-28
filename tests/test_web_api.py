"""Web API 测试（Flask test_client，不启动真实服务）。"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from v2ray_checker import __version__

try:
    from v2ray_checker import web
    HAVE_WEB = True
except Exception as exc:  # pragma: no cover - 依赖缺失时跳过
    web = None
    HAVE_WEB = False
    _IMPORT_ERROR = exc


@unittest.skipUnless(HAVE_WEB, "Web 依赖（flask / flask-socketio / eventlet）未安装")
class WebApiTest(unittest.TestCase):
    def setUp(self):
        self.client = web.app.test_client()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        patcher = mock.patch.object(web, "RESULT_DIR", Path(self.tmp.name))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_index_and_health(self):
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        html = r.get_data(as_text=True)
        self.assertIn("节点检测器", html)
        self.assertIn(__version__, html)

        r = self.client.get("/api/health")
        data = r.get_json()
        self.assertTrue(data["ok"])
        self.assertEqual(data["version"], __version__)

    def test_status_and_empty_results(self):
        data = self.client.get("/api/status").get_json()
        self.assertIn("log_messages", data)
        self.assertFalse(data["is_running"])
        self.assertIn("kernel_pids", data)

        data = self.client.get("/api/results").get_json()
        self.assertFalse(data["has_result"])
        self.assertEqual(data["top"], [])
        self.assertEqual(data["parse_errors"], [])

    def test_security_headers(self):
        r = self.client.get("/api/health")
        self.assertEqual(r.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertIn("default-src 'self'", r.headers.get("Content-Security-Policy", ""))
        self.assertEqual(r.headers.get("Cache-Control"), "no-store")

    def test_validate_endpoint(self):
        r = self.client.post("/api/validate", json={"nodes": "vless://bad@1.2.3.4:443#x\nfoo://bar"})
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertTrue(data["success"])
        self.assertEqual(data["total_lines"], 2)
        self.assertEqual(data["invalid_count"], 2)

        r = self.client.post("/api/validate", json={"nodes": ""})
        self.assertEqual(r.status_code, 400)

    def test_kernels_listing(self):
        data = self.client.get("/api/kernels").get_json()
        self.assertTrue(data["success"])
        kinds = {k["kind"] for k in data["kernels"]}
        self.assertEqual(kinds, {"sing-box", "xray"})
        for k in data["kernels"]:
            self.assertIn("protocols", k)
            self.assertIn("installed", k)

    def test_kernel_download_validation(self):
        r = self.client.post("/api/kernels/download", json={"kind": "evil"})
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/kernels/download", json={})
        self.assertEqual(r.status_code, 400)
        st = self.client.get("/api/kernels/download").get_json()
        self.assertIn("running", st)

    def test_check_nodes_validation(self):
        r = self.client.post("/api/check_nodes", json={"nodes": ""})
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/check_nodes", json={"nodes": "foo", "kernel": "bad-kernel"})
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/check", json={"urls": ["not-a-url"]})
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/check", json={"urls": []})
        self.assertEqual(r.status_code, 400)

    def test_stop_without_job(self):
        data = self.client.post("/api/stop").get_json()
        self.assertFalse(data["success"])

    def test_result_files_download_and_traversal(self):
        (Path(self.tmp.name) / "valid_1.txt").write_text("trojan://x#a\n", encoding="utf-8")
        files = self.client.get("/api/result_files").get_json()
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0]["kind"], "valid")

        r = self.client.get("/api/result/valid_1.txt")
        self.assertEqual(r.status_code, 200)
        self.assertIn("trojan://x", r.get_data(as_text=True))
        r.close()

        for bad in ("..%2F..%2Fpyproject.toml", "..%2Fsecret.txt", "sub%2F..%2F..%2Fx"):
            r = self.client.get("/api/result/" + bad)
            self.assertIn(r.status_code, (400, 404), bad)

        r = self.client.get("/api/result/nope.txt")
        self.assertEqual(r.status_code, 404)

    def test_clear_results_and_logs(self):
        (Path(self.tmp.name) / "valid_1.txt").write_text("x", encoding="utf-8")
        (Path(self.tmp.name) / "sub_1.txt").write_text("x", encoding="utf-8")

        r = self.client.post("/api/clear_results")
        data = r.get_json()
        self.assertTrue(data["success"])
        self.assertEqual(data["deleted"], 2)
        self.assertEqual(list(Path(self.tmp.name).iterdir()), [])

        r = self.client.post("/api/clear_logs")
        self.assertTrue(r.get_json()["success"])

    # ---- 订阅收藏 ----

    def test_subscriptions_roundtrip(self):
        from v2ray_checker import subscriptions as subs
        data_dir = Path(self.tmp.name) / "data"
        with mock.patch.object(subs.config, "DATA_DIR", data_dir):
            data = self.client.get("/api/subscriptions").get_json()
            self.assertTrue(data["success"])
            self.assertEqual(data["items"], [])

            r = self.client.post("/api/subscriptions", json={
                "items": [
                    {"name": "A", "url": "https://a.example/sub?token=1", "mode": "direct"},
                    {"url": "https://b.example/sub", "mode": "proxy", "proxy": "http://127.0.0.1:10808"},
                    {"url": "https://c.example/sub", "mode": "node"},
                ],
                "channel_node": "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443#ch",
            })
            self.assertEqual(r.status_code, 200)
            saved = r.get_json()
            self.assertTrue(saved["success"])
            self.assertEqual(len(saved["items"]), 3)
            self.assertTrue(all(it["id"] for it in saved["items"]))

            again = self.client.get("/api/subscriptions").get_json()
            self.assertEqual([it["url"] for it in again["items"]],
                             ["https://a.example/sub?token=1", "https://b.example/sub", "https://c.example/sub"])
            self.assertEqual(again["items"][1]["mode"], "proxy")
            self.assertEqual(again["items"][1]["proxy"], "http://127.0.0.1:10808")
            self.assertEqual(again["items"][2]["mode"], "node")
            self.assertEqual(again["channel_node"], "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443#ch")

            # 删除一条
            items = again["items"][:2]
            r = self.client.post("/api/subscriptions", json={"items": items, "channel_node": ""})
            self.assertEqual(len(r.get_json()["items"]), 2)

    def test_subscriptions_validation(self):
        r = self.client.post("/api/subscriptions", json={"items": [{"url": "not-a-url"}]})
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/subscriptions", json={"items": [{"url": "https://a.example/x", "mode": "weird"}]})
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/subscriptions", json={"items": [{"url": "https://a.example/x", "mode": "proxy", "proxy": "socks5://1.2.3.4:1"}]})
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/subscriptions", json={"items": "oops"})
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/subscriptions", json={"items": [], "channel_node": "not a uri"})
        self.assertEqual(r.status_code, 400)

    def test_check_subscriptions_validation(self):
        r = self.client.post("/api/check", json={"subscriptions": [{"url": "bad"}]})
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/check", json={"subscriptions": [{"url": "https://a.example/x", "mode": "nope"}]})
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/check", json={"subscriptions": [{"url": "https://a.example/x", "mode": "proxy", "proxy": "bad"}]})
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/check", json={"subscriptions": []})
        self.assertEqual(r.status_code, 400)

    def test_check_subscriptions_accepts_modes(self):
        """合法请求应进入任务（用 mock 替换实际拉取，避免外网）。"""
        from v2ray_checker import web as web_mod
        started = {}

        def fake_run(items, opts):
            started["items"] = items
            started["opts"] = opts

        with mock.patch.object(web_mod, "_try_begin_job", lambda: True),                 mock.patch.object(web_mod, "_gspawn", lambda fn, *a: fake_run(*a)):
            r = self.client.post("/api/check", json={
                "subscriptions": [
                    {"url": "https://a.example/x", "mode": "direct"},
                    {"url": "https://b.example/x", "mode": "proxy", "proxy": "http://127.0.0.1:10808"},
                    {"url": "https://c.example/x", "mode": "node"},
                ],
                "kernel": "xray",
            })
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.get_json()["success"])
        self.assertEqual([i["mode"] for i in started["items"]], ["direct", "proxy", "node"])
        self.assertEqual(started["items"][1]["proxy"], "http://127.0.0.1:10808")
        self.assertEqual(started["opts"]["kernel"], "xray")

    def test_api_404_json(self):
        r = self.client.get("/api/not-exist")
        self.assertEqual(r.status_code, 404)
        self.assertFalse(r.get_json()["success"])


if __name__ == "__main__":
    unittest.main()
