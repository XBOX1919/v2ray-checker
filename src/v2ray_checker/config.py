"""全局配置与路径约定。

所有路径都可以通过环境变量覆盖（见 .env.example），方便在容器或只读目录里运行：

    V2CHECKER_BIN_DIR     内核目录（默认 <项目根>/bin）
    V2CHECKER_RESULT_DIR  结果目录（默认 <项目根>/result）
    V2CHECKER_TEMP_DIR    临时目录（默认 <项目根>/temp）
    V2CHECKER_LOG_DIR     日志目录（默认 <项目根>/logs）
    V2CHECKER_DATA_DIR    本地数据目录（默认 <项目根>/data，保存订阅收藏等）
    V2CHECKER_HOST        监听地址（默认 127.0.0.1）
    V2CHECKER_PORT        监听端口（默认 5000）
"""

from __future__ import annotations

import os
from pathlib import Path

__version__ = "3.1.0"

PACKAGE_DIR = Path(__file__).resolve().parent


def _find_project_root() -> Path:
    """定位项目根目录：源码运行时向上找到含 pyproject.toml 的目录。"""
    for parent in PACKAGE_DIR.parents:
        if (parent / "pyproject.toml").is_file():
            return parent
    return Path.cwd()


def _env_path(name: str, default: Path) -> Path:
    raw = os.environ.get(name, "").strip()
    return Path(raw).expanduser().resolve() if raw else default


PROJECT_ROOT = _find_project_root()
BIN_DIR = _env_path("V2CHECKER_BIN_DIR", PROJECT_ROOT / "bin")
RESULT_DIR = _env_path("V2CHECKER_RESULT_DIR", PROJECT_ROOT / "result")
TEMP_DIR = _env_path("V2CHECKER_TEMP_DIR", PROJECT_ROOT / "temp")
LOG_DIR = _env_path("V2CHECKER_LOG_DIR", PROJECT_ROOT / "logs")
DATA_DIR = _env_path("V2CHECKER_DATA_DIR", PROJECT_ROOT / "data")

# 外部服务地址（仅用于下载内核；可在测试中替换）
GITHUB_API = os.environ.get("V2CHECKER_GITHUB_API", "https://api.github.com").rstrip("/")
GITHUB_DOWNLOAD_HOSTS = ("github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com")

# 默认检测目标：能稳定返回 HTTP 204 的站点，用来证明「隧道真的能出网」
DEFAULT_TARGET_HOST = "www.gstatic.com"
DEFAULT_TARGET_PORT = 80
DEFAULT_TARGET_PATH = "/generate_204"
DEFAULT_EXPECT_STATUS = 204

# 防假阳性：通过隧道访问该地址获取出口 IP，与本机直连出口 IP 对比
EXIT_IP_HOST = "www.cloudflare.com"
EXIT_IP_PATH = "/cdn-cgi/trace"
