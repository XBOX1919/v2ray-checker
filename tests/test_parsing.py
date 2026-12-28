"""解析与格式检查单元测试。"""

from __future__ import annotations

import base64
import json
import unittest

from v2ray_checker.parsing import (
    analyze_input, mask_uri, parse_subscription, parse_subscription_checked, parse_uri,
    parse_uri_checked,
)
from v2ray_checker.pipeline import validate_spec

UUID = "11111111-1111-1111-1111-111111111111"
PBK = "A" * 43


def b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def b64url(s: str) -> str:
    return base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")


def vmess_link(**kw) -> str:
    data = {
        "v": "2", "ps": "vmess-node", "add": "example.com", "port": "443",
        "id": UUID, "aid": "0", "scy": "auto", "net": "ws", "type": "none",
        "host": "example.com", "path": "/ws", "tls": "tls", "sni": "example.com",
    }
    data.update(kw)
    return "vmess://" + b64(json.dumps(data))


VALID_URIS = {
    "vless": f"vless://{UUID}@example.com:443?encryption=none&security=reality&sni=www.apple.com"
             f"&fp=chrome&pbk={PBK}&sid=abcd&type=tcp&flow=xtls-rprx-vision#reality",
    "vmess": vmess_link(),
    "trojan": "trojan://password@example.com:443?sni=example.com&type=tcp#trojan",
    "ss_sip002": "ss://" + b64url("aes-256-gcm:password") + "@example.com:8388#ss",
    "ss_legacy": "ss://" + b64("aes-128-gcm:password@example.com:8388") + "#legacy",
    "hysteria2": "hysteria2://password@example.com:443?sni=example.com&insecure=1"
                 "&obfs=salamander&obfs-password=op#hy2",
    "hysteria": "hysteria://example.com:443?protocol=udp&auth=password&peer=example.com"
                "&upmbps=10&downmbps=50&insecure=1#hy1",
    "tuic": f"tuic://{UUID}:password@example.com:443?sni=example.com&alpn=h3"
            "&congestion_control=bbr&udp_relay_mode=native#tuic",
    "anytls": "anytls://password@example.com:443?sni=example.com&insecure=1#anytls",
    "shadowtls": "shadowtls://password@example.com:443?version=3&sni=example.com#stls",
    "socks": "socks5://user:pass@example.com:1080#socks",
    "socks_v2rayn": "socks://" + b64url("user:pass") + "@example.com:1080#socks2",
    "http": "http://user:pass@example.com:8080#http-proxy",
    "wireguard": "wireguard://private@8.8.8.8:903?publickey=abc&address=172.16.0.2/32#wg",
    "ssr": "ssr://" + b64url("1.2.3.4:443:origin:aes-256-cfb:plain:" + b64url("pw") + "/?remarks=" + b64url("x")),
}


class ParseTest(unittest.TestCase):
    def test_valid_protocols_parse_and_validate(self):
        for name, uri in VALID_URIS.items():
            with self.subTest(protocol=name):
                node, err = parse_uri_checked(uri)
                self.assertIsNotNone(node, f"{name} 解析失败: {err}")
                self.assertEqual(err, "")
                ok, why = validate_spec(node)
                if name == "ssr":
                    self.assertFalse(ok)
                    self.assertIn("SSR", why)
                else:
                    self.assertTrue(ok, f"{name} 校验失败: {why}")

    def test_key_fields(self):
        n = parse_uri(VALID_URIS["vless"])
        self.assertEqual((n.type, n.address, n.port, n.flow), ("vless", "example.com", 443, "xtls-rprx-vision"))
        self.assertTrue(n.reality and n.tls)
        self.assertEqual(n.reality_sid, "abcd")
        self.assertEqual(n.reality_pbk, PBK)

        vm = parse_uri(VALID_URIS["vmess"])
        self.assertEqual((vm.type, vm.network, vm.path, vm.host), ("vmess", "ws", "/ws", "example.com"))
        self.assertTrue(vm.tls)

        ss = parse_uri(VALID_URIS["ss_sip002"])
        self.assertEqual((ss.security, ss.password), ("aes-256-gcm", "password"))

        hy2 = parse_uri(VALID_URIS["hysteria2"])
        self.assertEqual((hy2.obfs, hy2.obfs_password, hy2.password), ("salamander", "op", "password"))

        hy1 = parse_uri(VALID_URIS["hysteria"])
        self.assertEqual((hy1.up_mbps, hy1.down_mbps, hy1.password), (10, 50, "password"))

        tuic = parse_uri(VALID_URIS["tuic"])
        self.assertEqual((tuic.uuid, tuic.password, tuic.congestion_control), (UUID, "password", "bbr"))

        socks = parse_uri(VALID_URIS["socks_v2rayn"])
        self.assertEqual((socks.username, socks.password), ("user", "pass"))

        wg = parse_uri(VALID_URIS["wireguard"])
        self.assertEqual((wg.private_key, wg.public_key, wg.wg_address), ("private", "abc", "172.16.0.2/32"))

        st = parse_uri(VALID_URIS["shadowtls"])
        self.assertEqual(st.shadowtls_version, 3)

    def test_invalid_uris(self):
        cases = {
            "vless://not-a-uuid@1.2.3.4:443?security=none#x": "VLESS uuid",
            f"vless://{UUID}@1.2.3.4:443?security=reality&sni=a.com#x": "REALITY 缺少 pbk",
            f"vless://{UUID}@1.2.3.4:443?security=reality&sni=a.com&pbk=short#x": "pbk 格式非法",
            f"vless://{UUID}@1.2.3.4:443?security=tls&sni=a.com&flow=xtls-rprx-direct#x": "flow 非法",
            "vless://" + UUID + "@1.2.3.4:443?security=none&type=weird#x": "未知传输方式",
            "ss://" + b64url("rc4-md5:pw") + "@1.2.3.4:8388#x": "SS 加密方式不受支持",
            "trojan://@1.2.3.4:443?sni=a.com#x": "Trojan 缺少密码",
            "socks5://1.2.3.4#x": "端口非法",
        }
        for uri, keyword in cases.items():
            with self.subTest(uri=uri[:50]):
                node, _ = parse_uri_checked(uri)
                self.assertIsNotNone(node)
                ok, why = validate_spec(node)
                self.assertFalse(ok, uri)
                self.assertIn(keyword, why)

    def test_tls_without_sni_defaults_to_address(self):
        """v2rayN 规则：TLS 节点没写 sni 时用地址当 SNI（不再判死）。"""
        node, _ = parse_uri_checked("vless://" + UUID + "@1.2.3.4:443?security=tls#x")
        ok, why = validate_spec(node)
        self.assertTrue(ok, why)
        self.assertEqual(node.sni, "1.2.3.4")
        node2, _ = parse_uri_checked("vless://" + UUID + "@example.com:443?security=tls#x")
        ok, why = validate_spec(node2)
        self.assertTrue(ok, why)
        self.assertEqual(node2.sni, "example.com")

    def test_type_raw_is_tcp(self):
        """xray v25+ 的 type=raw 就是 tcp，不能判成未知传输方式。"""
        for uri in (
            "vless://" + UUID + "@1.2.3.4:443?security=reality&sni=a.com&pbk=" + "A" * 43 + "&sid=ab&type=raw&flow=xtls-rprx-vision#raw",
            "trojan://pw@1.2.3.4:443?security=tls&sni=a.com&type=none#none",
        ):
            node, _ = parse_uri_checked(uri)
            self.assertIsNotNone(node)
            self.assertEqual(node.network, "tcp", uri)
            ok, why = validate_spec(node)
            self.assertTrue(ok, why)

    def test_bad_lines_are_reported_or_ignored(self):
        node, err = parse_uri_checked("foo://bar")
        self.assertIsNone(node)
        self.assertIn("不支持的协议", err)

        node, err = parse_uri_checked("just some text")
        self.assertIsNone(node)
        self.assertTrue(err)

        node, err = parse_uri_checked("https://example.com/ad")
        self.assertIsNone(node)
        self.assertEqual(err, "")          # 普通网页链接静默忽略

        node, err = parse_uri_checked("vless://broken")
        self.assertIsNotNone(node)         # 能解析成节点，但没有端口 → 由 L1 校验拦截
        ok, why = validate_spec(node)
        self.assertFalse(ok)
        self.assertIn("端口非法", why)

    def test_base64_subscription(self):
        text = "\n".join([VALID_URIS["vless"], VALID_URIS["trojan"], "foo://bar"])
        sub = base64.b64encode(text.encode()).decode()
        nodes, errors, stats = parse_subscription_checked(sub)
        self.assertEqual(len(nodes), 2)
        self.assertEqual(len(errors), 1)
        self.assertEqual(stats["failed"], 1)
        self.assertEqual(stats["parsed"], 2)

    def test_json_subscription(self):
        cfg = {
            "outbounds": [
                {
                    "protocol": "vless", "tag": "json-node",
                    "settings": {"vnext": [{"address": "example.com", "port": 443,
                                            "users": [{"id": UUID, "encryption": "none"}]}]},
                    "streamSettings": {"network": "ws", "security": "tls",
                                       "tlsSettings": {"serverName": "example.com"},
                                       "wsSettings": {"path": "/ws", "headers": {"Host": "example.com"}}},
                },
                {"protocol": "freedom", "tag": "direct"},
            ]
        }
        nodes = parse_subscription(json.dumps(cfg))
        self.assertEqual(len(nodes), 1)
        self.assertEqual((nodes[0].type, nodes[0].network, nodes[0].sni), ("vless", "ws", "example.com"))
        self.assertTrue(validate_spec(nodes[0])[0])

    def test_analyze_input(self):
        text = "\n".join([
            VALID_URIS["vless"], VALID_URIS["vless"],     # 重复
            VALID_URIS["vmess"], VALID_URIS["ssr"],
            "vless://bad-uuid@1.2.3.4:443?security=none#bad",
            "foo://bar",
            "https://example.com",
            "",
        ])
        r = analyze_input(text)
        self.assertEqual(r["total_lines"], 7)
        self.assertEqual(r["parsed"], 5)
        self.assertEqual(r["valid"], 3)
        self.assertEqual(r["duplicates"], 1)
        self.assertEqual(r["unique"], 4)
        self.assertEqual(r["invalid_count"], 3)
        self.assertEqual(r["ignored_lines"], 1)
        self.assertEqual(r["protocols"]["vless"], 3)
        self.assertTrue(any("SSR" in x["reason"] for x in r["format_fail"]))
        self.assertTrue(r["parse_fail"])

    def test_mask_uri_hides_credentials(self):
        masked = mask_uri(VALID_URIS["vless"])
        self.assertNotIn(UUID, masked)
        self.assertIn("example.com", masked)
        self.assertEqual(mask_uri(vmess_link()).count("***"), 1)
        self.assertEqual(mask_uri("plain text")[:6], "plain ")

    def test_mask_uri_hides_ss_legacy_and_ssr_payload(self):
        """旧版 SS / SSR 把凭据整体编码在 base64 里，脱敏后不能泄露任何可解码的片段。"""
        legacy = VALID_URIS["ss_legacy"]
        masked = mask_uri(legacy)
        self.assertEqual(masked, "ss://***")
        self.assertNotIn("password", masked)
        self.assertNotIn(legacy.split("ss://", 1)[1].split("#", 1)[0][:8], masked)

        masked_ssr = mask_uri(VALID_URIS["ssr"])
        self.assertEqual(masked_ssr, "ssr://***")

        # SIP002（base64@host:port）仍然只显示主机与端口
        sip = mask_uri(VALID_URIS["ss_sip002"])
        self.assertIn("example.com:8388", sip)
        self.assertNotIn("password", sip)

    def test_json_subscription_shadowsocks_outbound(self):
        """v2rayN 配置里 SS 的 protocol 是 "shadowsocks"，不能被当成不支持的协议丢掉。"""
        cfg = {"outbounds": [{
            "protocol": "shadowsocks", "tag": "ss-json",
            "settings": {"servers": [{"address": "example.com", "port": 8388,
                                      "method": "aes-256-gcm", "password": "pw"}]},
        }]}
        nodes = parse_subscription(json.dumps(cfg))
        self.assertEqual(len(nodes), 1)
        n = nodes[0]
        self.assertEqual((n.type, n.address, n.port, n.security, n.password),
                         ("ss", "example.com", 8388, "aes-256-gcm", "pw"))
        self.assertTrue(validate_spec(n)[0])


if __name__ == "__main__":
    unittest.main()
