"""订阅收藏 / 通道节点（用已验证节点拉取订阅）测试。"""

from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from v2ray_checker import config, subscriptions as subs
from v2ray_checker.netutil import FetchError

NODE_A = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=tls#A"
NODE_B = "vless://22222222-2222-2222-2222-222222222222@5.6.7.8:443?security=tls#B"


class SubscriptionsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data_dir = Path(self.tmp.name) / "data"
        patcher = mock.patch.object(config, "DATA_DIR", self.data_dir)
        patcher.start()
        self.addCleanup(patcher.stop)

    # ---- 校验 ----

    def test_normalize_proxy(self):
        self.assertIsNone(subs.normalize_proxy(""))
        self.assertIsNone(subs.normalize_proxy("none"))
        self.assertEqual(subs.normalize_proxy("http://127.0.0.1:10808"), "http://127.0.0.1:10808")
        self.assertIsNone(subs.normalize_proxy("127.0.0.1:10808"))          # 缺协议
        self.assertIsNone(subs.normalize_proxy("socks5://127.0.0.1:1080"))  # 不支持 socks
        self.assertIsNone(subs.normalize_proxy("http://127.0.0.1"))         # 缺端口

    def test_normalize_store_ok(self):
        store, err = subs.normalize_store({
            "items": [
                {"name": " 我的订阅 ", "url": "https://a.example/sub?token=x", "mode": "direct"},
                {"url": "https://b.example/sub", "mode": "proxy", "proxy": "http://127.0.0.1:10808"},
                {"url": "https://c.example/sub", "mode": "node", "enabled": False},
            ],
            "channel_node": NODE_A,
        })
        self.assertEqual(err, "")
        self.assertEqual(len(store["items"]), 3)
        self.assertEqual(store["items"][0]["name"], "我的订阅")
        self.assertEqual(store["items"][1]["proxy"], "http://127.0.0.1:10808")
        self.assertFalse(store["items"][2]["enabled"])
        self.assertTrue(store["items"][0]["id"])
        self.assertEqual(store["channel_node"], NODE_A)

    def test_normalize_store_errors(self):
        self.assertIsNone(subs.normalize_store({"items": "x"})[0])
        self.assertIsNone(subs.normalize_store({"items": [{"url": "ftp://a"}]})[0])
        self.assertIsNone(subs.normalize_store({"items": [{"url": "https://a", "mode": "x"}]})[0])
        self.assertIsNone(subs.normalize_store({"items": [{"url": "https://a", "mode": "proxy", "proxy": "bad"}]})[0])
        self.assertIsNone(subs.normalize_store({"items": [], "channel_node": "not a uri"})[0])
        # 空名字回退为域名
        store, _ = subs.normalize_store({"items": [{"url": "https://a.example/sub"}]})
        self.assertEqual(store["items"][0]["name"], "a.example")

    # ---- 存取 ----

    def test_save_load_roundtrip(self):
        store, _ = subs.normalize_store({
            "items": [{"url": "https://a.example/x", "mode": "node"}],
            "channel_node": NODE_B,
        })
        subs.save_store(store)
        loaded = subs.load_store()
        self.assertEqual(loaded["items"][0]["url"], "https://a.example/x")
        self.assertEqual(loaded["items"][0]["mode"], "node")
        self.assertEqual(loaded["channel_node"], NODE_B)

    def test_load_broken_file_returns_empty(self):
        subs.store_path().parent.mkdir(parents=True, exist_ok=True)
        subs.store_path().write_text("{not json", encoding="utf-8")
        self.assertEqual(subs.load_store()["items"], [])

    # ---- 通道节点候选 ----

    def test_channel_candidates_prefers_manual_then_latest_valid(self):
        result_dir = Path(self.tmp.name) / "result"
        result_dir.mkdir()
        (result_dir / "valid_1.txt").write_text(NODE_A + "\n" + NODE_B + "\n", encoding="utf-8")
        time.sleep(0.05)
        (result_dir / "valid_2.txt").write_text(NODE_B + "\n", encoding="utf-8")

        # 手动指定优先
        cands = subs.channel_candidates({"channel_node": NODE_A}, result_dir)
        self.assertEqual(cands[0], NODE_A)
        self.assertIn(NODE_B, cands)

        # 不手动指定 → 用最新的 valid_*.txt（valid_2 里的 NODE_B 排第一）
        cands = subs.channel_candidates({"channel_node": ""}, result_dir)
        self.assertEqual(cands[0], NODE_B)

    def test_fetch_with_channel_tries_candidates(self):
        result_dir = Path(self.tmp.name) / "result"
        result_dir.mkdir()
        (result_dir / "valid_1.txt").write_text(NODE_A + "\n", encoding="utf-8")

        calls = []

        def fake_fetch(url, node_uri, kernel=None, timeout=25.0):
            calls.append(node_uri)
            if node_uri == NODE_B:
                raise FetchError("node B down")
            return "vless://ok"

        with mock.patch.object(subs, "fetch_via_node", fake_fetch):
            content, used = subs.fetch_with_channel(
                "https://x.example/sub", {"channel_node": NODE_B}, result_dir)

        self.assertEqual(content, "vless://ok")
        self.assertEqual(calls, [NODE_B, NODE_A])
        self.assertIn("A", used)

    def test_fetch_with_channel_without_candidates(self):
        empty_dir = Path(self.tmp.name) / "empty"
        empty_dir.mkdir()
        with self.assertRaises(FetchError) as ctx:
            subs.fetch_with_channel("https://x.example/sub", {"channel_node": ""}, empty_dir)
        self.assertIn("没有可用的通道节点", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
