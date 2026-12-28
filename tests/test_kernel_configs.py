"""内核配置生成测试：用真实的 sing-box / xray 二进制做 `check` 校验。

没有安装内核二进制时（例如 CI）自动跳过。
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest

from v2ray_checker import config, kernels
from v2ray_checker.kernel_probe import (
    build_singbox_batch_config, build_singbox_config, build_xray_batch_config, build_xray_config,
)
from v2ray_checker.pipeline import NodeSpec

UUID = "11111111-1111-1111-1111-111111111111"
PBK = "A" * 43


def _n(**kw) -> NodeSpec:
    base = dict(type="vless", address="example.com", port=443, uuid=UUID,
                tls=True, sni="example.com", allow_insecure=True)
    base.update(kw)
    return NodeSpec(**base)


def _samples():
    return [
        _n(reality=True, reality_pbk=PBK, reality_sid="abcd", flow="xtls-rprx-vision"),
        _n(reality=True, reality_pbk=PBK, reality_sid="", flow="xtls-rprx-vision"),   # 无 fp → 默认 chrome
        _n(network="ws", path="/ws", host="example.com"),
        _n(network="grpc", path="svc"),
        _n(network="h2", path="/h2", host="example.com"),
        _n(network="http", path="/h", host="example.com"),
        _n(network="httpupgrade", path="/hu", host="example.com"),
        _n(network="xhttp", path="/x", host="example.com", mode="auto"),
        _n(network="kcp", header_type="none"),
        _n(network="quic"),
        NodeSpec(type="vmess", address="example.com", port=443, uuid=UUID, network="ws",
                 path="/ws", host="example.com", tls=True, sni="example.com"),
        NodeSpec(type="trojan", address="example.com", port=443, password="pw", tls=True, sni="example.com"),
        NodeSpec(type="ss", address="example.com", port=8388, password="pw", security="aes-256-gcm"),
        NodeSpec(type="ss", address="example.com", port=8388, password="pw", security="aes-256-gcm",
                 plugin="v2ray-plugin", plugin_opts="mode=websocket;host=example.com"),
        NodeSpec(type="hysteria2", address="example.com", port=443, password="pw", tls=True,
                 sni="example.com", obfs="salamander", obfs_password="op"),
        NodeSpec(type="hysteria", address="example.com", port=443, password="pw", tls=True,
                 sni="example.com", up_mbps=10, down_mbps=50),
        NodeSpec(type="tuic", address="example.com", port=443, uuid=UUID, password="pw",
                 tls=True, sni="example.com", alpn="h3", congestion_control="bbr"),
        NodeSpec(type="anytls", address="example.com", port=443, password="pw", tls=True, sni="example.com"),
        NodeSpec(type="shadowtls", address="example.com", port=443, password="pw", tls=True,
                 sni="example.com", shadowtls_version=3),
        NodeSpec(type="socks", address="example.com", port=1080, username="u", password="p"),
        NodeSpec(type="http", address="example.com", port=8080, username="u", password="p"),
        NodeSpec(type="wireguard", address="8.8.8.8", port=903,
                 private_key="a" * 43 + "=", public_key="b" * 43 + "=", wg_address="172.16.0.2/32"),
    ]


def _check(exe: str, cfg: dict, kind: str) -> tuple:
    # 显式指定临时目录：某些环境下 tempfile.gettempdir() 会回退到当前目录
    with tempfile.TemporaryDirectory(prefix="v2chk_") as tmp:
        path = os.path.join(tmp, "config.json")
        # 注意：在 eventlet monkey_patch 之后 os.fdopen 在 Windows 上不可用，直接用 open()
        with open(path, "w", encoding="utf-8") as f:
            json.dump(cfg, f)
        if kind == "sing-box":
            cmd = [exe, "check", "-c", path]
        else:
            cmd = [exe, "run", "-test", "-c", path]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
        out = (proc.stderr or proc.stdout or "").strip()
        return proc.returncode == 0, out[-300:]


def _have(kind: str) -> bool:
    try:
        kernels.find_kernel(kind)
        return True
    except Exception:
        return False


@unittest.skipUnless(_have("sing-box"), "未安装 sing-box，跳过配置校验")
class SingBoxConfigTest(unittest.TestCase):
    def test_single_and_batch_configs(self):
        kernel = kernels.find_kernel("sing-box")
        exe = kernel["path"]
        supported = [n for n in _samples() if kernels.node_support(kernel, n)[0]]
        for i, node in enumerate(supported):
            with self.subTest(node=(node.type, node.network)):
                ok, msg = _check(exe, build_singbox_config(node, 10801 + i), "sing-box")
                self.assertTrue(ok, msg)

        ports = list(range(21000, 21000 + len(supported)))
        cfg = build_singbox_batch_config(supported, ports)
        ok, msg = _check(exe, cfg, "sing-box")
        self.assertTrue(ok, msg)
        self.assertEqual(len(cfg["inbounds"]), len(supported))


@unittest.skipUnless(_have("xray"), "未安装 xray，跳过配置校验")
class XrayConfigTest(unittest.TestCase):
    def test_single_and_batch_configs(self):
        kernel = kernels.find_kernel("xray")
        exe = kernel["path"]
        major = int(kernel.get("major") or 0)
        supported = [n for n in _samples() if kernels.node_support(kernel, n)[0]]
        for i, node in enumerate(supported):
            with self.subTest(node=(node.type, node.network)):
                ok, msg = _check(exe, build_xray_config(node, 10801 + i, major=major), "xray")
                self.assertTrue(ok, msg)

        ports = list(range(22000, 22000 + len(supported)))
        cfg = build_xray_batch_config(supported, ports, major=major)
        ok, msg = _check(exe, cfg, "xray")
        self.assertTrue(ok, msg)


if __name__ == "__main__":
    unittest.main()
