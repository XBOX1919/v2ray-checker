"""内核临时目录清理测试。"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from v2ray_checker import kernel_probe


class StaleTmpdirTest(unittest.TestCase):
    def test_cleanup_stale_tmpdirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "nodecfg_abc").mkdir()
            (root / "nodecfg_abc" / "config.json").write_text("{}", encoding="utf-8")
            (root / "batch_sing-box_x1").mkdir()
            (root / "fetchcfg_q").mkdir()
            (root / "keepme").mkdir()
            (root / "somefile.txt").write_text("x", encoding="utf-8")

            with mock.patch.object(kernel_probe, "RUNTIME_TMP_DIR", root):
                removed = kernel_probe.cleanup_stale_tmpdirs()

            self.assertEqual(removed, 3)
            self.assertFalse((root / "nodecfg_abc").exists())
            self.assertFalse((root / "batch_sing-box_x1").exists())
            self.assertFalse((root / "fetchcfg_q").exists())
            self.assertTrue((root / "keepme").exists())
            self.assertTrue((root / "somefile.txt").exists())

    def test_cleanup_stale_tmpdirs_missing_dir(self):
        with mock.patch.object(kernel_probe, "RUNTIME_TMP_DIR", Path(tempfile.gettempdir()) / "no-such-dir-xyz"):
            self.assertEqual(kernel_probe.cleanup_stale_tmpdirs(), 0)

    def test_cleanup_max_age(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "nodecfg_new").mkdir()
            with mock.patch.object(kernel_probe, "RUNTIME_TMP_DIR", root):
                self.assertEqual(kernel_probe.cleanup_stale_tmpdirs(max_age=3600), 0)
                self.assertTrue((root / "nodecfg_new").exists())


if __name__ == "__main__":
    unittest.main()
