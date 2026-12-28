"""内核管理能力矩阵 / 下载校验测试。"""

from __future__ import annotations

import hashlib
import http.server
import io
import json
import tarfile
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from v2ray_checker import config, kernels
from v2ray_checker.pipeline import NodeSpec

UUID = "11111111-1111-1111-1111-111111111111"


class CapabilityTest(unittest.TestCase):
    def test_sing_box_matrix(self):
        k = {"kind": "sing-box", "major": 1, "version": "1.14.12"}
        ok, _ = kernels.node_support(k, NodeSpec(type="vless", network="ws"))
        self.assertTrue(ok)
        ok, why = kernels.node_support(k, NodeSpec(type="vless", network="xhttp"))
        self.assertFalse(ok)
        self.assertIn("xhttp", why)
        ok, _ = kernels.node_support(k, NodeSpec(type="hysteria2", network="tcp"))
        self.assertTrue(ok)
        ok, _ = kernels.node_support(k, NodeSpec(type="anytls", network="tcp"))
        self.assertTrue(ok)
        ok, _ = kernels.node_support(k, NodeSpec(type="wireguard", network="tcp"))
        self.assertTrue(ok)
        ok, _ = kernels.node_support(k, NodeSpec(type="ssr", network="tcp"))
        self.assertFalse(ok)

    def test_xray_matrix(self):
        k = {"kind": "xray", "major": 26, "version": "26.12.22"}
        ok, _ = kernels.node_support(k, NodeSpec(type="vless", network="xhttp"))
        self.assertTrue(ok)
        ok, _ = kernels.node_support(k, NodeSpec(type="vless", network="kcp"))
        self.assertTrue(ok)
        ok, why = kernels.node_support(k, NodeSpec(type="hysteria2", network="tcp"))
        self.assertFalse(ok)
        self.assertIn("可切换 sing-box", why)
        ok, why = kernels.node_support(k, NodeSpec(type="vless", network="quic"))
        self.assertFalse(ok)
        ok, _ = kernels.node_support(k, NodeSpec(type="wireguard", network="tcp"))
        self.assertTrue(ok)
        # 旧版 xray 允许 quic / h2
        old = {"kind": "xray", "major": 25, "version": "25.1.1"}
        ok, _ = kernels.node_support(old, NodeSpec(type="vless", network="quic"))
        self.assertTrue(ok)


class AssetTest(unittest.TestCase):
    def test_version_line_parsing(self):
        self.assertEqual(kernels._parse_version_line("sing-box", "sing-box version 1.14.12"), ("1.14.12", 1))
        self.assertEqual(
            kernels._parse_version_line("xray", "Xray 26.12.22 (Xray, Penetrates Everything.) cb0b20e"),
            ("26.12.22", 26),
        )

    def test_pick_asset(self):
        assets = [
            {"name": "Xray-windows-64.zip.dgst", "browser_download_url": "https://github.com/x"},
            {"name": "Xray-windows-64.zip", "browser_download_url": "https://github.com/x"},
        ]
        picked = kernels._pick_asset(assets, "xray-windows-64.zip")
        self.assertEqual(picked["name"], "Xray-windows-64.zip")
        self.assertIsNone(kernels._pick_asset(assets, "xray-linux-64.zip"))
        self.assertEqual(kernels._asset_suffix("sing-box").endswith((".zip", ".tar.gz")), True)

    def test_verify_url(self):
        kernels._verify_url("https://github.com/a/b/releases/download/v1/x.zip")
        with self.assertRaises(kernels.KernelDownloadError):
            kernels._verify_url("http://github.com/a.zip")
        with self.assertRaises(kernels.KernelDownloadError):
            kernels._verify_url("https://evil.example.com/a.zip")

    def test_extract_zip_allowlist_and_zip_slip(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "pkg.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("sing-box-1.14.12-windows-amd64/sing-box.exe", b"exe-bytes")
                zf.writestr("sing-box-1.14.12-windows-amd64/LICENSE", b"license")
                zf.writestr("../../evil.exe", b"evil")
                zf.writestr("sing-box-1.14.12-windows-amd64/notes.txt", b"notes")
            files = kernels._extract_archive(archive, "sing-box-1.14.12-windows-amd64.zip", "sing-box")
            self.assertEqual(set(files), {"sing-box.exe", "LICENSE"})
            self.assertEqual(files["sing-box.exe"], b"exe-bytes")

    def test_extract_tar_gz_allowlist(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "pkg.tar.gz"
            with tarfile.open(archive, mode="w:gz") as tf:
                for name, data in [("sing-box-1.14.12-linux-amd64/sing-box", b"elf"),
                                   ("sing-box-1.14.12-linux-amd64/LICENSE", b"lic"),
                                   ("../escape", b"bad")]:
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    tf.addfile(info, io.BytesIO(data))
            files = kernels._extract_archive(archive, "sing-box-1.14.12-linux-amd64.tar.gz", "sing-box")
            self.assertEqual(set(files), {"sing-box", "LICENSE"})
            self.assertEqual(files["sing-box"], b"elf")

    def test_install_rollback_on_bad_binary(self):
        """解压出的程序无法运行时，必须恢复旧版本文件。"""
        with tempfile.TemporaryDirectory() as tmp:
            old_bin = config.BIN_DIR
            old_root = config.PROJECT_ROOT
            try:
                tmp_path = Path(tmp)
                config.BIN_DIR = tmp_path / "bin"
                config.PROJECT_ROOT = tmp_path
                (config.BIN_DIR).mkdir()
                exe_name = kernels._exe_member_name("sing-box")
                old_exe = config.BIN_DIR / exe_name
                old_exe.write_bytes(b"old-version")

                with self.assertRaises(kernels.KernelDownloadError):
                    kernels._install_files("sing-box", {exe_name: b"not-a-real-executable"})

                self.assertTrue(old_exe.exists())
                self.assertEqual(old_exe.read_bytes(), b"old-version")
                leftovers = [p.name for p in config.BIN_DIR.iterdir() if p.name.endswith((".old", ".new"))]
                self.assertEqual(leftovers, [])
            finally:
                config.BIN_DIR = old_bin
                config.PROJECT_ROOT = old_root
                kernels.clear_cache()


def _have_xray_exe() -> bool:
    try:
        return kernels.exe_path("xray").is_file() and bool(kernels.installed_info("xray"))
    except Exception:
        return False


class _MockGitHub(http.server.BaseHTTPRequestHandler):
    """本地假 GitHub：/repos/XTLS/Xray-core/releases/latest + /download/<asset>"""

    zip_bytes = b""
    asset_name = ""
    digest = ""
    asset_size = 0

    def log_message(self, fmt, *args):
        return

    def do_GET(self):                      # noqa: N802
        base = f"http://127.0.0.1:{self.server.server_address[1]}"
        if self.path.endswith("/releases/latest"):
            body = json.dumps({
                "tag_name": "vTEST",
                "assets": [{
                    "name": _MockGitHub.asset_name,
                    "size": _MockGitHub.asset_size,
                    "browser_download_url": base + "/download/" + _MockGitHub.asset_name,
                    "digest": "sha256:" + _MockGitHub.digest if _MockGitHub.digest else None,
                }],
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/download/"):
            self.send_response(200)
            self.send_header("Content-Length", str(len(_MockGitHub.zip_bytes)))
            self.end_headers()
            self.wfile.write(_MockGitHub.zip_bytes)
            return
        self.send_response(404)
        self.end_headers()


@unittest.skipUnless(_have_xray_exe(), "本机没有 xray 内核，跳过下载安装集成测试")
class LocalDownloadInstallTest(unittest.TestCase):
    """用本地假 GitHub 服务 + 真实 xray.exe 验证 下载 → 校验 → 解压 → 安装 → version 挽查 。"""

    def setUp(self):
        exe = kernels.exe_path("xray")
        self.exe_bytes = exe.read_bytes()
        self.version = kernels.installed_info("xray")["version"]
        exe_member = kernels._exe_member_name("xray")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
            zf.writestr("Xray-test/" + exe_member, self.exe_bytes)
            zf.writestr("Xray-test/LICENSE", b"license")
            zf.writestr("../../../evil.txt", b"evil")
        _MockGitHub.zip_bytes = buf.getvalue()
        _MockGitHub.asset_name = "Xray-" + kernels._asset_suffix("xray")[5:]
        _MockGitHub.digest = hashlib.sha256(_MockGitHub.zip_bytes).hexdigest()
        _MockGitHub.asset_size = len(_MockGitHub.zip_bytes)

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockGitHub)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        tmp_path = Path(self.tmp.name)
        for target, value in (
            ("GITHUB_API", self.base),
            ("BIN_DIR", tmp_path / "bin"),
            ("TEMP_DIR", tmp_path / "temp"),
            ("PROJECT_ROOT", tmp_path),
        ):
            p = mock.patch.object(config, target, value)
            p.start()
            self.addCleanup(p.stop)
        v = mock.patch.object(kernels, "_verify_url", lambda url: None)
        v.start()
        self.addCleanup(v.stop)
        self.addCleanup(kernels.clear_cache)

    def test_download_and_install(self):
        events = []
        result = kernels.download_kernel("xray", "latest", proxy="none",
                                         on_event=lambda ph, pct, msg: events.append((ph, pct)))
        self.assertEqual(result["kind"], "xray")
        self.assertEqual(result["version"], self.version)
        exe = config.BIN_DIR / kernels._exe_member_name("xray")
        self.assertTrue(exe.is_file())
        self.assertEqual(exe.stat().st_size, len(self.exe_bytes))
        phases = [e[0] for e in events]
        for ph in ("meta", "download", "extract", "verify", "done"):
            self.assertIn(ph, phases)
        # 临时下载分片已清理，没有残留 .part / .old
        self.assertEqual(list(config.TEMP_DIR.glob("*.part")), [])
        self.assertEqual([p.name for p in config.BIN_DIR.iterdir() if p.name.endswith((".old", ".new"))], [])

    def test_digest_mismatch_is_rejected(self):
        _MockGitHub.digest = "0" * 64
        with self.assertRaises(kernels.KernelDownloadError) as ctx:
            kernels.download_kernel("xray", "latest", proxy="none")
        self.assertIn("SHA-256", str(ctx.exception))
        # 没有写出任何可执行文件
        self.assertEqual(list(config.BIN_DIR.glob("*")) if config.BIN_DIR.exists() else [], [])


if __name__ == "__main__":
    unittest.main()
