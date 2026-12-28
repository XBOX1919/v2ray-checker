"""204 检测目标（ProbeTarget / parse_probe_url）相关测试。"""

from __future__ import annotations

import os
import unittest
from unittest import mock

from v2ray_checker import config, kernel_probe
from v2ray_checker.pipeline import NodeSpec


class ParseProbeUrlTest(unittest.TestCase):
    def test_default_target(self):
        with mock.patch.dict(os.environ, {config.PROBE_URL_ENV: ""}):
            t = kernel_probe.parse_probe_url("")
            self.assertEqual(t.url, config.DEFAULT_PROBE_URL)
            self.assertEqual((t.host, t.port, t.path), ("www.gstatic.com", 80, "/generate_204"))
            self.assertFalse(t.use_tls)
            self.assertEqual(t.expect_status, 204)
            # None 与纯空白同样回落到默认
            self.assertEqual(kernel_probe.parse_probe_url(None).url, config.DEFAULT_PROBE_URL)
            self.assertEqual(kernel_probe.parse_probe_url("   ").url, config.DEFAULT_PROBE_URL)

    def test_env_override(self):
        with mock.patch.dict(os.environ, {config.PROBE_URL_ENV: "http://cp.cloudflare.com/generate_204"}):
            t = kernel_probe.parse_probe_url("")
        self.assertEqual(t.host, "cp.cloudflare.com")
        self.assertEqual(t.url, "http://cp.cloudflare.com/generate_204")

    def test_explicit_http_and_https(self):
        t = kernel_probe.parse_probe_url("http://connect.rom.miui.com/generate_204")
        self.assertEqual((t.host, t.port, t.path, t.use_tls), ("connect.rom.miui.com", 80, "/generate_204", False))

        t = kernel_probe.parse_probe_url("https://example.com:8443/204?x=1#frag")
        self.assertEqual((t.host, t.port, t.path, t.use_tls), ("example.com", 8443, "/204?x=1", True))
        self.assertEqual(t.url, "https://example.com:8443/204?x=1")

        t = kernel_probe.parse_probe_url("https://example.com")
        self.assertEqual((t.port, t.path), (443, "/"))
        self.assertEqual(t.url, "https://example.com/")

    def test_invalid_urls_rejected(self):
        bad = [
            "ftp://example.com/204",
            "example.com/generate_204",
            "http:///generate_204",
            "http://user:pass@example.com/generate_204",
            "http://example.com:99999/generate_204",
            "http://example.com:abc/generate_204",
            "http://example.com/generate_204 extra",
            "http://[::1",
        ]
        for u in bad:
            with self.subTest(url=u):
                with self.assertRaises(ValueError):
                    kernel_probe.parse_probe_url(u)

    def test_public_probe_urls_are_valid(self):
        self.assertEqual(config.PUBLIC_PROBE_URLS[0], config.DEFAULT_PROBE_URL)
        for u in config.PUBLIC_PROBE_URLS:
            with self.subTest(url=u):
                t = kernel_probe.parse_probe_url(u)
                self.assertEqual(t.expect_status, 204)
                self.assertEqual(t.url, u)


class CheckViaPortProbeTest(unittest.TestCase):
    def _node(self):
        return NodeSpec(type="vless", address="127.0.0.1", port=443)

    def test_uses_custom_probe_target(self):
        probe = kernel_probe.parse_probe_url("https://example.com:8443/204")
        seen = {}

        def fake_http(port, host, p, path, timeout, **kw):
            seen.update(host=host, port=p, path=path, **kw)
            return {"ok": True, "status": 204, "body": ""}

        with mock.patch.object(kernel_probe, "_http_via_socks", fake_http), \
                mock.patch.object(kernel_probe, "_tunnel_exit_ip", lambda *a, **k: ""):
            r = kernel_probe._check_via_port(self._node(), 1080, 5.0, "sing-box 1.0", probe=probe)
        self.assertTrue(r.ok)
        self.assertEqual(r.http_status, 204)
        self.assertEqual(seen, {"host": "example.com", "port": 8443, "path": "/204", "use_tls": True})

    def test_non_204_status_rejected(self):
        probe = kernel_probe.parse_probe_url("http://cp.cloudflare.com/generate_204")
        fake = {"ok": True, "status": 200, "body": ""}
        with mock.patch.object(kernel_probe, "_http_via_socks", lambda *a, **k: fake), \
                mock.patch.object(kernel_probe, "_tunnel_exit_ip", lambda *a, **k: ""):
            r = kernel_probe._check_via_port(self._node(), 1080, 5.0, "xray 1.0", probe=probe)
        self.assertFalse(r.ok)
        self.assertIn("HTTP 200", r.reason)
        self.assertIn("期望 204", r.reason)


class CliProbeUrlTest(unittest.TestCase):
    def test_help_lists_probe_url(self):
        from v2ray_checker import cli
        self.assertIn("--probe-url", cli.build_parser().format_help())

    def test_invalid_probe_url_returns_2(self):
        import io
        from contextlib import redirect_stderr
        from v2ray_checker import cli
        err = io.StringIO()
        with redirect_stderr(err), mock.patch("sys.stdin", io.StringIO("")):
            code = cli.main(["--paste", "--probe-url", "ftp://x/204"])
        self.assertEqual(code, 2)
        self.assertIn("必须", err.getvalue())


if __name__ == "__main__":
    unittest.main()