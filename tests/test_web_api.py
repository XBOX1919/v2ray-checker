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

    def test_api_host_and_origin_guard(self):
        """防 DNS rebinding / CSRF：非回环 Host、跨站 Origin 与 Sec-Fetch-Site 一律 403。"""
        r = self.client.get("/api/health", headers={"Host": "evil.example"})
        self.assertEqual(r.status_code, 403)
        r = self.client.post("/api/clear_logs", headers={"Host": "evil.example"})
        self.assertEqual(r.status_code, 403)
        r = self.client.post("/api/clear_logs", headers={"Origin": "https://evil.example"})
        self.assertEqual(r.status_code, 403)
        r = self.client.post("/api/clear_logs", headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(r.status_code, 403)
        r = self.client.post("/api/clear_logs", headers={"Origin": "null"})
        self.assertEqual(r.status_code, 403)

        # 同源（带 Origin）与无 Origin（curl / 测试客户端）正常放行
        r = self.client.post("/api/clear_logs", headers={"Origin": "http://localhost"})
        self.assertEqual(r.status_code, 200)
        r = self.client.post("/api/clear_logs", headers={"Origin": "http://localhost:5000"})
        self.assertEqual(r.status_code, 200)
        r = self.client.post("/api/clear_logs")
        self.assertEqual(r.status_code, 200)
        r = self.client.post("/api/clear_logs", headers={"Sec-Fetch-Site": "same-origin"})
        self.assertEqual(r.status_code, 200)

        # 页面本身不受 API 守卫影响
        self.assertEqual(self.client.get("/", headers={"Host": "evil.example"}).status_code, 200)

    def test_malformed_urls_return_400_not_500(self):
        bad_urls = ["http://[::1", "http://host:notaport/", "https://[bad/x"]
        for u in bad_urls:
            with self.subTest(url=u):
                r = self.client.post("/api/check", json={"urls": [u]})
                self.assertEqual(r.status_code, 400, u)
                r = self.client.post("/api/subscriptions", json={"items": [{"url": u}]})
                self.assertEqual(r.status_code, 400, u)
        r = self.client.post("/api/check_nodes", json={"nodes": "foo", "proxy": "http://[::1"})
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/kernels/download", json={"kind": "xray", "proxy": "http://host:bad"})
        self.assertEqual(r.status_code, 400)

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
        # 非法 204 检测地址直接 400，不进入任务
        for bad in ("ftp://x/204", "http://u:p@x/204", "not a url", "http://x:99999/204"):
            with self.subTest(probe_url=bad):
                r = self.client.post("/api/check_nodes", json={"nodes": self.GOOD, "probe_url": bad})
                self.assertEqual(r.status_code, 400)

    def test_probe_target_defaults_and_passthrough(self):
        data = self.client.get("/api/health").get_json()
        self.assertEqual(data["probe_url"], "http://www.gstatic.com/generate_204")
        self.assertIn("http://cp.cloudflare.com/generate_204", data["probe_urls"])

        from v2ray_checker import web as web_mod
        started = {}

        def fake_run(text, opts):
            started["opts"] = opts

        with mock.patch.object(web_mod, "_try_begin_job", lambda: True), \
                mock.patch.object(web_mod, "_gspawn", lambda fn, *a: fake_run(*a)):
            r = self.client.post("/api/check_nodes", json={
                "nodes": self.GOOD,
                "probe_url": "https://example.com:8443/204",
            })
        self.assertEqual(r.status_code, 200)
        self.assertEqual(started["opts"]["probe_url"], "https://example.com:8443/204")

        # 留空使用默认目标
        with mock.patch.object(web_mod, "_try_begin_job", lambda: True), \
                mock.patch.object(web_mod, "_gspawn", lambda fn, *a: fake_run(*a)):
            r = self.client.post("/api/check_nodes", json={"nodes": self.GOOD, "probe_url": ""})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(started["opts"]["probe_url"], "http://www.gstatic.com/generate_204")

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
                    {"name": "A", "url": "https://a.example/sub?token=1"},
                    {"url": "https://b.example/sub"},
                    {"url": "https://c.example/sub", "enabled": False},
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
            self.assertFalse(again["items"][2]["enabled"])
            self.assertEqual(again["channel_node"], "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443#ch")
            # v3.3：不再有逐条的 mode / proxy
            self.assertNotIn("mode", again["items"][0])
            self.assertNotIn("modes", again)

            # 删除一条
            items = again["items"][:2]
            r = self.client.post("/api/subscriptions", json={"items": items, "channel_node": ""})
            self.assertEqual(len(r.get_json()["items"]), 2)

    def test_subscriptions_validation(self):
        r = self.client.post("/api/subscriptions", json={"items": [{"url": "not-a-url"}]})
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/subscriptions", json={"items": [{"url": ""}]})
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/subscriptions", json={"items": "oops"})
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/subscriptions", json={"items": [], "channel_node": "not a uri"})
        self.assertEqual(r.status_code, 400)

    def test_check_subscriptions_validation(self):
        r = self.client.post("/api/check", json={"subscriptions": [{"url": "bad"}]})
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/check", json={"subscriptions": []})
        self.assertEqual(r.status_code, 400)
        r = self.client.post("/api/check", json={"subscriptions": ["not-a-dict"]})
        self.assertEqual(r.status_code, 400)

    def test_check_subscriptions_accepts_list(self):
        """合法请求应进入任务（用 mock 替换实际拉取，避免外网）；旧的 mode/proxy 字段被忽略。"""
        from v2ray_checker import web as web_mod
        started = {}

        def fake_run(items, opts):
            started["items"] = items
            started["opts"] = opts

        with mock.patch.object(web_mod, "_try_begin_job", lambda: True), \
                mock.patch.object(web_mod, "_gspawn", lambda fn, *a: fake_run(*a)):
            r = self.client.post("/api/check", json={
                "subscriptions": [
                    {"url": "https://a.example/x", "mode": "node", "proxy": "http://127.0.0.1:10808"},
                    {"url": "https://b.example/x"},
                ],
                "kernel": "xray",
            })
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.get_json()["success"])
        self.assertEqual([i["url"] for i in started["items"]],
                         ["https://a.example/x", "https://b.example/x"])
        self.assertEqual(started["items"][0], {"url": "https://a.example/x"})
        self.assertEqual(started["opts"]["kernel"], "xray")

    # ---- 订阅「自动」拉取链路：直连 → 订阅代理 → 已验证节点 ----

    def _auto_harness(self, direct, proxy, node):
        """direct / proxy / node 分别是返回 content 或抛异常的函数。"""
        proxy_ok = proxy
        from v2ray_checker import web as web_mod
        calls = []

        def fake_fetch(url, proxy=None, timeout=25.0, strict=False):
            if proxy is None:
                calls.append("direct")
                r = direct()
            else:
                calls.append("proxy")
                r = proxy_ok()          # 注意：形参 proxy 是地址字符串，别和回调重名
            if isinstance(r, Exception):
                raise r
            return r

        def fake_channel(url, store, result_dir, kernel=None, timeout=25.0):
            calls.append("node")
            r = node()
            if isinstance(r, Exception):
                raise r
            return r

        return web_mod, calls, fake_fetch, fake_channel

    GOOD = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=tls#a"

    def test_auto_chain_direct_first(self):
        web_mod, calls, fake_fetch, fake_channel = self._auto_harness(
            direct=lambda: self.GOOD,
            proxy=lambda: AssertionError("不该走到代理"),
            node=lambda: AssertionError("不该走到节点"),
        )
        with mock.patch.object(web_mod, "fetch_subscription", fake_fetch), \
                mock.patch.object(web_mod.subs_store, "fetch_with_channel", fake_channel):
            got, errors, stats, via = web_mod._fetch_auto("https://x/sub", "http://127.0.0.1:10808", {}, None)
        self.assertEqual(calls, ["direct"])
        self.assertEqual(len(got), 1)
        self.assertEqual(via, "直连")

    def test_auto_chain_falls_back_to_proxy(self):
        web_mod, calls, fake_fetch, fake_channel = self._auto_harness(
            direct=lambda: ConnectionError("blocked"),
            proxy=lambda: self.GOOD,
            node=lambda: AssertionError("不该走到节点"),
        )
        with mock.patch.object(web_mod, "fetch_subscription", fake_fetch), \
                mock.patch.object(web_mod.subs_store, "fetch_with_channel", fake_channel):
            got, errors, stats, via = web_mod._fetch_auto("https://x/sub", "http://127.0.0.1:10808", {}, None)
        self.assertEqual(calls, ["direct", "proxy"])
        self.assertEqual(len(got), 1)
        self.assertIn("订阅代理", via)

    def test_auto_chain_empty_content_continues(self):
        """直连拿到了内容但解析不出节点 → 继续走代理。"""
        web_mod, calls, fake_fetch, fake_channel = self._auto_harness(
            direct=lambda: "<html>not a subscription</html>",
            proxy=lambda: self.GOOD,
            node=lambda: AssertionError("不该走到节点"),
        )
        with mock.patch.object(web_mod, "fetch_subscription", fake_fetch), \
                mock.patch.object(web_mod.subs_store, "fetch_with_channel", fake_channel):
            got, errors, stats, via = web_mod._fetch_auto("https://x/sub", "http://127.0.0.1:10808", {}, None)
        self.assertEqual(calls, ["direct", "proxy"])
        self.assertEqual(len(got), 1)

    def test_auto_chain_skips_proxy_when_not_configured(self):
        """没填订阅代理 → 跳过第 2 步，直接到已验证节点。"""
        web_mod, calls, fake_fetch, fake_channel = self._auto_harness(
            direct=lambda: ConnectionError("blocked"),
            proxy=lambda: AssertionError("没配代理不该走这步"),
            node=lambda: (self.GOOD, "通道节点A"),
        )
        with mock.patch.object(web_mod, "fetch_subscription", fake_fetch), \
                mock.patch.object(web_mod.subs_store, "fetch_with_channel", fake_channel):
            got, errors, stats, via = web_mod._fetch_auto("https://x/sub", None, {}, None)
        self.assertEqual(calls, ["direct", "node"])
        self.assertEqual(len(got), 1)
        self.assertIn("已验证节点", via)

    def test_auto_chain_all_fail_raises_with_reasons(self):
        from v2ray_checker.netutil import FetchError
        web_mod, calls, fake_fetch, fake_channel = self._auto_harness(
            direct=lambda: ConnectionError("blocked"),
            proxy=lambda: TimeoutError("proxy timeout"),
            node=lambda: FetchError("no channel node"),
        )
        with mock.patch.object(web_mod, "fetch_subscription", fake_fetch), \
                mock.patch.object(web_mod.subs_store, "fetch_with_channel", fake_channel):
            with self.assertRaises(FetchError) as ctx:
                web_mod._fetch_auto("https://x/sub", "http://127.0.0.1:10808", {}, None)
        msg = str(ctx.exception)
        self.assertEqual(calls, ["direct", "proxy", "node"])
        self.assertIn("三种方式都失败", msg)
        self.assertIn("直连", msg)
        self.assertIn("代理", msg)
        self.assertIn("已验证节点", msg)

    def test_api_404_json(self):
        r = self.client.get("/api/not-exist")
        self.assertEqual(r.status_code, 404)
        self.assertFalse(r.get_json()["success"])


if __name__ == "__main__":
    unittest.main()
