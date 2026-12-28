"""数据模型、评分、导出格式测试。"""

from __future__ import annotations

import base64
import json
import unittest

from unittest import mock

from v2ray_checker import pipeline
from v2ray_checker.parsing import parse_uri
from v2ray_checker.pipeline import (
    NodeSpec, apply_scores, build_report, dedupe_nodes, dedupe_valid, score_node,
    strip_score_tags, to_plain_list, to_v2rayn_subscription, validate_spec,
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
        self.assertEqual(len(dedupe_nodes([a, b, c], resolve=False)), 2)


PBK = "B" * 43


class SmartDedupeTest(unittest.TestCase):
    """「同一节点换了名字 / 多了杂项参数 / IP 与域名混用」都要能去重。"""

    def _reality(self, address="1.2.3.4", extra="", remark="n", net="tcp"):
        uri = (f"vless://{UUID}@{address}:443?security=reality&sni=s.example.com&pbk={PBK}"
               f"&sid=abcd&type={net}&headerType=none{extra}#{remark}")
        return parse_uri(uri)

    def test_remark_only_diff_is_duplicate(self):
        a = self._reality(remark="name-1")
        b = self._reality(remark="完全不同的名字")
        self.assertEqual(len(dedupe_nodes([a, b], resolve=False)), 1)

    def test_tcp_junk_host_param_is_duplicate(self):
        # tcp 传输根本不用 host；host=%2F%3FTelegram 这类杂项不应把同一节点拆成两个
        a = self._reality(remark="plain")
        b = self._reality(extra="&host=%2F%3FTelegram", remark="with-junk")
        self.assertEqual(len(dedupe_nodes([a, b], resolve=False)), 1)

    def test_param_order_and_fp_difference_is_duplicate(self):
        a = parse_uri(f"vless://{UUID}@1.2.3.4:443?security=tls&sni=a.com&fp=chrome&type=ws&path=%2Fws&host=a.com#one")
        b = parse_uri(f"vless://{UUID}@1.2.3.4:443?host=a.com&path=%2Fws&type=ws&sni=a.com&fp=firefox&security=tls#two")
        self.assertEqual(len(dedupe_nodes([a, b], resolve=False)), 1)

    def test_ws_host_and_path_still_matter(self):
        base = "vless://{u}@1.2.3.4:443?security=tls&sni=a.com&type=ws&path={p}&host={h}#x"
        a = parse_uri(base.format(u=UUID, p="/ws", h="a.com"))
        b = parse_uri(base.format(u=UUID, p="/ws", h="b.com"))      # Host 不同 → 真实不同节点
        c = parse_uri(base.format(u=UUID, p="/ws2", h="a.com"))     # Path 不同
        self.assertEqual(len(dedupe_nodes([a, b, c], resolve=False)), 3)

    def test_domain_and_ip_resolving_to_same_ip_is_duplicate(self):
        """域名解析到同一 IP → 视为同一节点（DNS 结果来自预取缓存，不在去重循环里阻塞解析）。"""
        a = self._reality(address="1.2.3.4", remark="by-ip")
        b = self._reality(address="node.example.com", remark="by-domain")
        with mock.patch.object(pipeline, "_prefetch_hosts",
                               lambda hosts, timeout=5.0: pipeline._DNS_CACHE.update({"node.example.com": "1.2.3.4"})):
            self.assertEqual(len(dedupe_nodes([a, b], resolve=True)), 1)
        self.assertEqual(len(dedupe_nodes([a, b], resolve=False)), 2)   # 不解析时看起来不同

    def test_unresolved_domain_does_not_block(self):
        """没预取到结果的域名按原域名比较，绝不在循环里阻塞 DNS。"""
        b = self._reality(address="never-resolved.example.com", remark="x")
        with mock.patch.object(pipeline, "_prefetch_hosts", lambda hosts, timeout=5.0: None),                 mock.patch.object(pipeline, "_resolve_host", side_effect=AssertionError("不应在去重循环里调 DNS")):
            pipeline._DNS_CACHE.pop("never-resolved.example.com", None)
            self.assertEqual(len(dedupe_nodes([b], resolve=True)), 1)

    def test_dedupe_valid_marks_merged_node(self):
        a = self._reality(remark="best")
        b = self._reality(remark="dup")
        for n, sc in ((a, 80.0), (b, 60.0)):
            n.kernel_ok = True
            n.valid = True
            n.score = sc
            n.stage = "L4"
        kept = dedupe_valid([a, b], resolve=False)
        self.assertEqual(kept, [a])
        self.assertTrue(a.kernel_ok)
        self.assertFalse(b.kernel_ok)
        self.assertFalse(b.valid)
        self.assertIn("重复节点", b.reason)

    def test_fallback_l3_nodes_count_as_accepted(self):
        """未启用内核的回退模式：L3 初筛通过的节点要能进导出、报告与排名。"""
        n = parse_uri("trojan://pw@example.com:443?sni=a.com#fallback")
        n.stage, n.valid, n.kernel_ok = "L3", True, False
        n.reason = "仅 TCP+TLS 通过（未做真实代理验证，可能不可用）"
        dead = parse_uri("trojan://pw@example.com:444?sni=a.com#dead")
        dead.stage = "L3"

        plain = to_plain_list([n, dead])
        self.assertIn(":443", plain)
        self.assertNotIn(":444", plain)
        sub = to_v2rayn_subscription([n, dead])
        self.assertEqual(base64.b64decode(sub).decode("utf-8"), plain)

        rep = build_report([n, dead])
        self.assertEqual(rep["summary"]["kernel_ok"], 1)
        self.assertTrue(rep["nodes"][0]["valid"])
        self.assertFalse(rep["nodes"][1]["valid"])

        self.assertEqual(dedupe_valid([n, dead], resolve=False), [n])
        ordered = apply_scores([dead, n])
        self.assertIs(ordered[0], n)
        self.assertGreater(n.score, 0)
        self.assertEqual(dead.score, 0.0)


class RemarkTagTest(unittest.TestCase):
    def test_strip_repeated_score_tags(self):
        self.assertEqual(strip_score_tags("香港01 [23分 2786ms]"), "香港01")
        self.assertEqual(strip_score_tags("香港01 [23分 2786ms] [66分 120ms 12.3M ±5ms]"), "香港01")
        self.assertEqual(strip_score_tags("[66分 120ms]"), "")
        self.assertEqual(strip_score_tags("[4K] 香港[Netflix]"), "[4K] 香港[Netflix]")   # 非评分标签不动

    def test_rescan_exported_node_keeps_single_tag(self):
        """把导出的节点再次导入检查 / 导出，名字里的评分标签不能越叠越长。"""
        n = parse_uri(f"trojan://pw@1.2.3.4:443?sni=a.com#香港01")
        n.kernel_ok = True
        n.valid = True
        n.tcp_latency = 120.0
        n.score = 66.0
        first = n.with_score_tag()
        self.assertEqual(n.label, "香港01")

        again = parse_uri(first)          # 导入导出后的那一行
        self.assertEqual(again.label, "香港01")
        again.kernel_ok = True
        again.valid = True
        again.tcp_latency = 130.0
        again.score = 70.0
        second = again.with_score_tag()
        from urllib.parse import unquote as _uq
        frag = _uq(second.split("#", 1)[1])
        self.assertTrue(frag.startswith("香港01 ["))
        self.assertEqual(frag.count("分"), 1)          # 只有一个评分标签
        self.assertNotIn("66分", frag)                 # 旧标签已被清掉
        self.assertEqual(second.split("#", 1)[0], first.split("#", 1)[0])

    def test_long_remark_truncated(self):
        n = parse_uri(f"trojan://pw@1.2.3.4:443?sni=a.com#{'很长的名字' * 30}")
        self.assertLessEqual(len(n.label), 64)
        self.assertTrue(n.label.endswith("…"))
        n.kernel_ok = True
        out = n.with_score_tag()
        from urllib.parse import unquote as _uq
        frag = _uq(out.split("#", 1)[1])
        self.assertIn("分", frag)
        self.assertLess(len(frag), 120)


class VmessExportTest(unittest.TestCase):
    """vmess 是 base64(JSON)：评分标签必须写进 ps，不能追加 #fragment（v2rayN 会整行解析失败）。"""

    def _vmess_node(self, raw_suffix=""):
        payload = {
            "v": "2", "ps": "德国 | DEU 9", "add": "82.153.62.171", "port": 1270,
            "id": UUID, "aid": 0, "scy": "auto", "net": "tcp", "type": "none",
            "tls": "tls", "sni": "example.com", "fp": "chrome", "alpn": "h2,http/1.1",
        }
        b64 = base64.b64encode(
            json.dumps(payload, ensure_ascii=False).encode("utf-8")
        ).decode("ascii")
        node = parse_uri(f"vmess://{b64}{raw_suffix}")
        node.kernel_ok = True
        node.valid = True
        node.stage = "L4"
        node.tcp_latency = 123.4
        node.score = 66.0
        return node, payload

    def test_score_tag_goes_into_ps_without_fragment(self):
        node, original = self._vmess_node()
        out = node.with_score_tag()
        self.assertTrue(out.startswith("vmess://"))
        self.assertNotIn("#", out)
        # 模拟 v2rayN 等客户端：整段 base64 解码（不剥 #）
        decoded = json.loads(base64.b64decode(out[len("vmess://"):]).decode("utf-8"))
        self.assertTrue(decoded["ps"].startswith("德国 | DEU 9 ["))
        self.assertIn("66分", decoded["ps"])
        self.assertIn("123ms", decoded["ps"])
        # 其余连接字段与未知字段原样保留
        for key in ("add", "port", "id", "aid", "scy", "net", "type", "tls", "sni", "fp", "alpn"):
            self.assertEqual(decoded[key], original[key], key)

    def test_legacy_fragment_input_is_normalized(self):
        node, _ = self._vmess_node("#旧备注")
        out = node.with_score_tag()
        self.assertNotIn("#", out)
        decoded = json.loads(base64.b64decode(out[len("vmess://"):]).decode("utf-8"))
        self.assertEqual(decoded["ps"].count("分"), 1)
        self.assertTrue(decoded["ps"].startswith("德国 | DEU 9 ["))

    def test_reimport_and_reexport_does_not_stack_tags(self):
        node, _ = self._vmess_node()
        first = node.with_score_tag()
        again = parse_uri(first)
        self.assertEqual(again.label, "德国 | DEU 9")
        again.kernel_ok = True
        again.valid = True
        again.tcp_latency = 130.0
        again.score = 70.0
        second = again.with_score_tag()
        decoded = json.loads(base64.b64decode(second[len("vmess://"):]).decode("utf-8"))
        self.assertTrue(decoded["ps"].startswith("德国 | DEU 9 ["))
        self.assertEqual(decoded["ps"].count("分"), 1)
        self.assertNotIn("66分", decoded["ps"])

    def test_plain_and_sub_are_v2rayn_parseable(self):
        node, _ = self._vmess_node()
        plain = to_plain_list([node])
        self.assertNotIn("#", plain)
        sub = to_v2rayn_subscription([node])
        self.assertEqual(base64.b64decode(sub).decode("utf-8"), plain)
        json.loads(base64.b64decode(plain[len("vmess://"):]).decode("utf-8"))

    def test_rebuilt_vmess_without_raw_also_has_no_fragment(self):
        n = NodeSpec(
            type="vmess", address="1.2.3.4", port=443, uuid=UUID, remark="rebuild",
            network="ws", path="/ws", host="a.com", tls=True, sni="a.com",
            kernel_ok=True, valid=True, stage="L4", score=50.0,
        )
        out = n.with_score_tag()
        self.assertNotIn("#", out)
        decoded = json.loads(base64.b64decode(out[len("vmess://"):]).decode("utf-8"))
        self.assertEqual(decoded["add"], "1.2.3.4")
        self.assertTrue(decoded["ps"].startswith("rebuild ["))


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
