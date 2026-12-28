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
import sys
from pathlib import Path

__version__ = "3.4.2"


def ensure_utf8_stdio() -> None:
    """让 stdout / stderr 用 UTF-8 输出。

    Windows 下输出被重定向（管道 / 文件 / CI）或系统代码页不是中文时，控制台编码可能是
    cp1252 / cp936，直接 print 中文会抛 UnicodeEncodeError；入口处统一重配为 UTF-8，
    不可重配的流（如测试里的 StringIO）静默跳过。
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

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

# 默认检测目标：能稳定返回 HTTP 204 的站点，用来证明「隧道真的能出网」
DEFAULT_PROBE_URL = "http://www.gstatic.com/generate_204"
# 内置公开连通性检测地址（全部为 HTTP 204，适合高并发批量探测）；第一项为默认。
# 可用环境变量 V2CHECKER_PROBE_URL 或界面 / CLI 参数覆盖，也支持自行填写任意 204 地址。
PUBLIC_PROBE_URLS = (
    DEFAULT_PROBE_URL,
    "http://connectivitycheck.gstatic.com/generate_204",
    "http://cp.cloudflare.com/generate_204",
    "http://connect.rom.miui.com/generate_204",
    "http://edge-http.microsoft.com/captiveportal/generate_204",
    "http://wifi.vivo.com.cn/generate_204",
    "http://conn1.oppomobile.com/generate_204",
)
PROBE_URL_ENV = "V2CHECKER_PROBE_URL"

DEFAULT_TARGET_HOST = "www.gstatic.com"
DEFAULT_TARGET_PORT = 80
DEFAULT_TARGET_PATH = "/generate_204"
DEFAULT_EXPECT_STATUS = 204


def default_probe_url() -> str:
    """默认 204 检测地址：优先环境变量 ``V2CHECKER_PROBE_URL``，否则内置 gstatic。"""
    raw = os.environ.get(PROBE_URL_ENV, "").strip()
    return raw or DEFAULT_PROBE_URL

# 防假阳性：通过隧道访问该地址获取出口 IP，与本机直连出口 IP 对比
EXIT_IP_HOST = "www.cloudflare.com"
EXIT_IP_PATH = "/cdn-cgi/trace"
