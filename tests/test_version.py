"""版本号与发布元数据一致性检查。"""

from __future__ import annotations

import unittest
from pathlib import Path

from v2ray_checker import config

ROOT = Path(__file__).resolve().parent.parent


class VersionConsistencyTest(unittest.TestCase):
    def test_versions_match(self):
        ver = config.__version__
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn(f'version = "{ver}"', pyproject)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"v2ray-checker {ver}", readme)
        self.assertIn(f"version-{ver}-blue", readme)
        html = (ROOT / "src" / "v2ray_checker" / "templates" / "index.html").read_text(encoding="utf-8")
        self.assertIn(f"v{ver}", html)
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn(f"## [{ver}]", changelog)
        self.assertIn(f"releases/tag/v{ver}", changelog)


if __name__ == "__main__":
    unittest.main()