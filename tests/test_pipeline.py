"""数据模型、评分、导出格式测试。"""

from __future__ import annotations

import base64
import unittest

from v2ray_checker.parsing import parse_uri
from v2ray_checker.pipeline import (
    NodeSpec, apply_scores, build_report, dedupe_nodes, score_node,
    to_plain_list, to_v2rayn_subscription, validate_spec,
)

UUID = "11111111-1111-1111-1111-111111111111"


class ExportTest(unittest.TestCase):
    def test_score_tag_keeps_uri_body_intact(self):
        """导出的 URI 主体必须与原始输入逐字节一致（只替换 #fragment）。"""
        uri = (f"vless://{UUID}@example.com:443?encryption=none&security=reality"
               f"&sni=www.apple.com&fp=chrome&pbk={'B' * 43}&sid=abcd&type=tcp"
               "&flow=xtls-rprx-vision&extra=keepme#旧备注")
        node = parse_uri(uri)
        node.kernel_ok = True
        node.tcp_latency = 123.4
        node.score = 66.0
        out = node.with_score_tag()
        self.assertEqual(out.split("#", 1)[0], uri.split("#", 1)[0])
        self.assertIn("66%E5%88%86", out)          # "66分"
        self.assertIn("123ms", out)

    def test_wireguard_parameters_survive_export(self):
        uri = ("wireguard://cHJpdmF0ZQ%3D%3D@8.8.8.8:903?publickey=cHVibGlj&address=172.16.0.2%2F32"
               "&mtu=1280#wg")
        node = parse_uri(uri)
        node.kernel_ok = True
        out = node.with_score_tag()
        body = out.split("#", 1)[0]
        self.assertEqual(body, uri.split("#", 1)[0])
        for token in ("publickey=cHVibGlj", "address=172.16.0.2%2F32", "mtu=1280"):
            self.assertIn(token, body)

    def test_remark_newlines_are_escaped(self):
        node = parse_uri(f"trojan://pw@example.com:443?sni=a.com#name")
        node.kernel_ok = True
        node.remark = "a\nb#c"
        out = node.with_score_tag()
        self.assertNotIn("\n", out)
        # fragment 里不能出现裸 #（除首个分隔符）
        frag = out.split("#", 1)[1]
        self.assertNotIn("#", frag)

    def test_subscription_and_plain_are_consistent(self):
        nodes = []
        for port in (443, 8443):
            n = parse_uri(f"trojan://pw@example.com:{port}?sni=a.com#n{port}")
            n.kernel_ok = True
            n.score = 50.0
            nodes.append(n)
        dead = parse_uri("trojan://pw@example.com:9999?sni=a.com#dead")
        nodes.append(dead)

        plain = to_plain_list(nodes)
        sub = to_v2rayn_subscription(nodes)
        self.assertEqual(plain.count("\n"), 1)
        self.assertNotIn(":9999", plain)
        self.assertEqual(base64.b64decode(sub).decode("utf-8"), plain)

    def test_dedupe(self):
        a = parse_uri(f"vless://{UUID}@example.com:443?security=none#a")
        b = parse_uri(f"vless://{UUID}@example.com:443?security=none#b")   # 仅备注不同
        c = parse_uri(f"vless://{UUID}@example.com:444?security=none#c")
        self.assertEqual(len(dedupe_nodes([a, b, c])), 2)


class ScoreTest(unittest.TestCase):
    def test_only_kernel_ok_gets_score(self):
        good = NodeSpec(type="vless", kernel_ok=True, tcp_latency=80, mbps=20, jitter_ms=5)
        bad = NodeSpec(type="vless", kernel_ok=False)
        s, breakdown = score_node(good)
        self.assertGreater(s, 0)
        self.assertIn("稳定性", breakdown)
        self.assertEqual(score_node(bad), (0.0, {}))

        fast = NodeSpec(type="vless", kernel_ok=True, tcp_latency=80, mbps=50, jitter_ms=2)
        slow = NodeSpec(type="vless", kernel_ok=True, tcp_latency=600, mbps=3, jitter_ms=60)
        ordered = apply_scores([slow, fast])
        self.assertIs(ordered[0], fast)
        self.assertGreater(ordered[0].score, ordered[1].score)

    def test_report_counts(self):
        good = NodeSpec(type="vless", kernel_ok=True, tcp_ok=True, tls_ok=True, stage="L4", tcp_latency=50)
        dead = NodeSpec(type="vless", stage="L2", reason="TCP不通")
        rep = build_report([good, dead], kernel_version="sing-box 1.14.12", elapsed=1.23)
        self.assertEqual(rep["total"], 2)
        self.assertEqual(rep["funnel"]["L4"], 1)
        self.assertEqual(rep["summary"]["kernel_ok"], 1)
        self.assertEqual(rep["kernel"], "sing-box 1.14.12")

    def test_validate_spec_blocks_ssr(self):
        ok, why = validate_spec(NodeSpec(type="ssr", address="1.2.3.4", port=443))
        self.assertFalse(ok)
        self.assertIn("SSR", why)


if __name__ == "__main__":
    unittest.main()
