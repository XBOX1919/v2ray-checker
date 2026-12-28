"""内核管理：探测、能力矩阵、下载与安装、切换。

内置两个可用内核：

- **sing-box**（默认）：协议覆盖最全，支持 VLESS / VMess / Trojan / Shadowsocks /
  Hysteria / Hysteria2 / TUIC / WireGuard / AnyTLS / ShadowTLS / SOCKS / HTTP。
- **xray**：支持 VLESS / VMess / Trojan / Shadowsocks / WireGuard / SOCKS / HTTP，
  传输层覆盖 XHTTP / kcp 等 sing-box 不支持的形态。

「切换内核」是在检测请求里带 ``kernel: auto | sing-box | xray`` 实现的；
「下载最新内核」会从 GitHub Releases 拉取对应平台的最新版，校验 SHA-256（若 API 提供
digest）后解压到 ``bin/`` 目录并做一次 ``version`` 冒烟验证。
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import stat
import subprocess
import sys
import tarfile
import time
import zipfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import config
from .netutil import FetchError, download_to_file, fetch_bytes

KERNEL_KINDS = ("sing-box", "xray")

KERNEL_INFO: Dict[str, Dict[str, Any]] = {
    "sing-box": {
        "label": "sing-box",
        "repo": "SagerNet/sing-box",
        "license": "GPL-3.0",
        "homepage": "https://github.com/SagerNet/sing-box",
        "exe_names": {"win32": "sing-box.exe", "linux": "sing-box", "darwin": "sing-box"},
    },
    "xray": {
        "label": "xray",
        "repo": "XTLS/Xray-core",
        "license": "MPL-2.0",
        "homepage": "https://github.com/XTLS/Xray-core",
        "exe_names": {"win32": "xray.exe", "linux": "xray", "darwin": "xray"},
    },
}

#: 各内核支持的协议（归一化后的 NodeSpec.type）
KERNEL_PROTOCOLS: Dict[str, set] = {
    "sing-box": {
        "vless", "vmess", "trojan", "ss", "hysteria", "hysteria2", "tuic",
        "wireguard", "anytls", "shadowtls", "socks", "http",
    },
    "xray": {"vless", "vmess", "trojan", "ss", "wireguard", "socks", "http"},
}

#: 各内核支持的传输方式（NodeSpec.network 的归一化名字）
KERNEL_TRANSPORTS: Dict[str, set] = {
    "sing-box": {"tcp", "ws", "grpc", "http", "h2", "httpupgrade", "quic"},
    # 注：quic 仅旧版 xray（< v26）支持；node_support 会按版本拦截
    "xray": {"tcp", "ws", "grpc", "http", "h2", "xhttp", "splithttp", "httpupgrade", "kcp", "quic"},
}

#: 每个内核额外附带、解压时需要保留的文件（DLL 等运行依赖）
KERNEL_EXTRA_FILES = {
    "sing-box": {"sing-box.exe", "sing-box", "LICENSE"},
    "xray": {"xray.exe", "xray", "wintun.dll", "LICENSE", "LICENSE-Wintun"},
}

#: 平台 → 发布包文件名后缀（小写匹配）
_ASSET_SUFFIX = {
    ("sing-box", "win32", "amd64"): "-windows-amd64.zip",
    ("sing-box", "win32", "arm64"): "-windows-arm64.zip",
    ("sing-box", "linux", "amd64"): "-linux-amd64.tar.gz",
    ("sing-box", "linux", "arm64"): "-linux-arm64.tar.gz",
    ("sing-box", "darwin", "amd64"): "-darwin-amd64.tar.gz",
    ("sing-box", "darwin", "arm64"): "-darwin-arm64.tar.gz",
    ("xray", "win32", "amd64"): "xray-windows-64.zip",
    ("xray", "win32", "arm64"): "xray-windows-arm64-v8a.zip",
    ("xray", "linux", "amd64"): "xray-linux-64.zip",
    ("xray", "linux", "arm64"): "xray-linux-arm64-v8a.zip",
    ("xray", "darwin", "amd64"): "xray-macos-64.zip",
    ("xray", "darwin", "arm64"): "xray-macos-arm64-v8a.zip",
}

_ALLOWED_DOWNLOAD_HOSTS = {
    "github.com", "api.github.com", "objects.githubusercontent.com",
    "release-assets.githubusercontent.com", "codeload.github.com",
}


class KernelNotFound(RuntimeError):
    """找不到可用的代理内核。"""


class KernelDownloadError(RuntimeError):
    """下载 / 校验 / 安装内核失败。"""


# --------------------------------------------------------------------------
# 平台与路径
# --------------------------------------------------------------------------


def _platform_key() -> Tuple[str, str]:
    """返回 (sys.platform, 架构)；架构只会是 amd64 / arm64。"""
    sysname = "win32" if sys.platform.startswith("win") else ("darwin" if sys.platform == "darwin" else "linux")
    machine = (platform.machine() or "").lower()
    arch = "arm64" if machine in ("arm64", "aarch64") else "amd64"
    return sysname, arch


def exe_path(kind: str) -> Path:
    sysname, _arch = _platform_key()
    name = KERNEL_INFO[kind]["exe_names"].get(sysname, kind)
    return config.BIN_DIR / name


def _asset_suffix(kind: str) -> str:
    sysname, arch = _platform_key()
    suffix = _ASSET_SUFFIX.get((kind, sysname, arch))
    if not suffix:
        raise KernelDownloadError(f"暂不支持当前平台: {sysname}/{arch}")
    return suffix


# --------------------------------------------------------------------------
# 版本探测（带缓存）
# --------------------------------------------------------------------------

_PROBE_CACHE: Dict[str, Dict[str, Any]] = {}
_SHA_CACHE: Dict[str, Tuple[float, int, str]] = {}


def _parse_version_line(kind: str, line: str) -> Tuple[str, int]:
    """从 `version` 输出第一行解析出 (短版本号, 主版本号)。"""
    text = (line or "").strip()
    if kind == "sing-box":
        # "sing-box version 1.14.11"
        parts = text.split()
        short = parts[-1] if parts else ""
        try:
            major = int(short.split(".")[0])
        except ValueError:
            major = 1
        return short, major
    # "Xray 26.12.22 (Xray, Penetrates Everything.) ..."
    parts = text.split()
    short = parts[1] if len(parts) > 1 else ""
    try:
        major = int(short.split(".")[0])
    except ValueError:
        major = 0
    return short, major


def _run_version(exe: Path) -> Optional[Dict[str, Any]]:
    """运行 `<exe> version`，成功返回版本信息，失败返回 None。"""
    if not exe.is_file():
        return None
    try:
        st = exe.stat()
    except OSError:
        return None
    key = str(exe)
    cached = _PROBE_CACHE.get(key)
    if cached and cached.get("mtime") == st.st_mtime and cached.get("size") == st.st_size:
        return cached
    try:
        proc = subprocess.run(
            [str(exe), "version"],
            capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        text = (proc.stdout or proc.stderr or "").strip()
    except Exception:
        return None
    if proc.returncode != 0 or not text:
        return None
    first = text.splitlines()[0].strip()
    kind = "sing-box" if "sing-box" in first.lower() or exe.name.startswith("sing-box") else "xray"
    short, major = _parse_version_line(kind, first)
    info = {
        "line": first, "version": short, "major": major,
        "mtime": st.st_mtime, "size": st.st_size,
    }
    _PROBE_CACHE[key] = info
    return info


def clear_cache() -> None:
    _PROBE_CACHE.clear()
    _SHA_CACHE.clear()


def _sha256_file(path: Path) -> str:
    try:
        st = path.stat()
    except OSError:
        return ""
    cached = _SHA_CACHE.get(str(path))
    if cached and cached[0] == st.st_mtime and cached[1] == st.st_size:
        return cached[2]
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    digest = h.hexdigest()
    _SHA_CACHE[str(path)] = (st.st_mtime, st.st_size, digest)
    return digest


def installed_info(kind: str) -> Optional[Dict[str, Any]]:
    """返回已安装内核的详细信息；未安装返回 None。"""
    if kind not in KERNEL_INFO:
        return None
    exe = exe_path(kind)
    ver = _run_version(exe)
    if not ver:
        return None
    return {
        "kind": kind,
        "label": KERNEL_INFO[kind]["label"],
        "installed": True,
        "version": ver["version"],
        "major": ver["major"],
        "version_line": ver["line"],
        "path": _display_path(exe),
        "size": ver["size"],
        "sha256": _sha256_file(exe),
    }


def _display_path(path: Path) -> str:
    """尽量显示相对项目根的路径，避免把本机绝对路径暴露给前端。"""
    try:
        return str(path.resolve().relative_to(config.PROJECT_ROOT.resolve()))
    except Exception:
        return path.name


def find_kernel(prefer: str = "auto") -> Dict[str, Any]:
    """探测可用的内核。

    prefer: ``auto`` | ``sing-box`` | ``xray``（auto 时 sing-box 优先）
    返回 ``{"kind", "path", "version", "major"}``；都不可用时抛 KernelNotFound。
    """
    if prefer not in ("auto", "sing-box", "xray"):
        raise KernelNotFound(f"不支持的内核选项: {prefer}")
    order = ["sing-box", "xray"] if prefer == "auto" else [prefer]
    found: Dict[str, Dict[str, Any]] = {}
    for kind in order:
        info = installed_info(kind)
        if info:
            found[kind] = {
                "kind": kind, "path": str(exe_path(kind)),
                "version": info["version"], "major": info["major"],
                "line": info["version_line"],
            }
    if not found:
        where = _display_path(config.BIN_DIR)
        raise KernelNotFound(
            f"未找到可用的代理内核（{where}）。可在界面的「内核管理」里一键下载最新版，"
            "或把 sing-box.exe / xray.exe 放进该目录。"
        )
    if prefer != "auto":
        return found[prefer]
    return found.get("sing-box") or found["xray"]


def _listing_transports(kind: str, major: int) -> set:
    """展示用的传输能力：按已安装版本剔除该版本已移除的传输。"""
    trans = set(KERNEL_TRANSPORTS[kind])
    if kind == "xray" and major >= 26:
        trans.discard("quic")
    return trans


def list_kernels() -> List[Dict[str, Any]]:
    """给 Web UI 的内核清单：是否安装、版本、协议支持。"""
    out: List[Dict[str, Any]] = []
    for kind in KERNEL_KINDS:
        info = installed_info(kind) or {}
        meta = KERNEL_INFO[kind]
        out.append({
            "kind": kind,
            "label": meta["label"],
            "repo": meta["repo"],
            "homepage": meta["homepage"],
            "license": meta["license"],
            "installed": bool(info),
            "version": info.get("version", ""),
            "path": info.get("path", _display_path(exe_path(kind))),
            "size": info.get("size", 0),
            "sha256": info.get("sha256", ""),
            "protocols": sorted(KERNEL_PROTOCOLS[kind]),
            "transports": sorted(_listing_transports(kind, int(info.get("major") or 0))),
        })
    return out


# --------------------------------------------------------------------------
# 能力矩阵：某节点能否被某内核验证
# --------------------------------------------------------------------------


def node_support(kernel: Dict[str, Any], node: Any) -> Tuple[bool, str]:
    """返回 (是否支持, 不支持的原因)。"""
    kind = kernel.get("kind", "")
    major = int(kernel.get("major") or 0)
    proto = node.type
    other = "xray" if kind == "sing-box" else "sing-box"

    if kind not in KERNEL_PROTOCOLS:
        return False, f"未知内核: {kind}"
    if proto not in KERNEL_PROTOCOLS[kind]:
        return False, f"{kind} 内核不支持 {proto} 协议（可切换 {other} 内核）"

    net = (node.network or "tcp").lower()
    if net not in KERNEL_TRANSPORTS[kind]:
        return False, f"{kind} 内核不支持 {net} 传输（可切换 {other} 内核）"

    # xray v26 起移除了 QUIC 传输（并入 XHTTP H3）
    if kind == "xray" and net == "quic" and major >= 26:
        return False, f"xray {major} 不支持 quic 传输（可切换 sing-box 内核）"
    # xray v26 起移除了 HTTP/2 传输（迁移到 XHTTP）
    if kind == "xray" and net == "h2" and major and major < 26:
        return True, ""
    return True, ""


# --------------------------------------------------------------------------
# 下载与安装
# --------------------------------------------------------------------------


def _settings_url(kind: str, version: str) -> str:
    repo = KERNEL_INFO[kind]["repo"]
    if not version or version == "latest":
        return f"{config.GITHUB_API}/repos/{repo}/releases/latest"
    tag = version if version.startswith("v") else f"v{version}"
    # 只允许普通的版本号 / 标签，避免奇怪的路径注入
    if not all(c.isalnum() or c in "._-+" for c in tag):
        raise KernelDownloadError(f"版本号非法: {version}")
    return f"{config.GITHUB_API}/repos/{repo}/releases/tags/{tag}"


def _pick_asset(assets: List[Dict[str, Any]], suffix: str) -> Optional[Dict[str, Any]]:
    suffix = suffix.lower()
    for a in assets:
        if str(a.get("name", "")).lower().endswith(suffix):
            return a
    return None


def _verify_url(url: str) -> None:
    from urllib.parse import urlsplit
    try:
        p = urlsplit(url)
        host = (p.hostname or "").lower()
    except ValueError as exc:
        raise KernelDownloadError("内核下载地址格式非法，已拒绝") from exc
    if p.scheme != "https" or host not in _ALLOWED_DOWNLOAD_HOSTS:
        raise KernelDownloadError("内核下载地址不在受信任的 GitHub 域名内，已拒绝")


def _sha256_of_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _extract_archive(archive: Path, filename: str, kind: str) -> Dict[str, bytes]:
    """从 zip / tar.gz 里只取白名单文件，返回 {文件名: 内容}。"""
    allow = KERNEL_EXTRA_FILES[kind]
    files: Dict[str, bytes] = {}
    lower = filename.lower()
    if lower.endswith(".zip"):
        with zipfile.ZipFile(archive) as zf:
            for info in zf.infolist():
                base = info.filename.replace("\\", "/").rsplit("/", 1)[-1]
                if base not in allow or info.is_dir():
                    continue
                if info.file_size > 300 * 1024 * 1024:
                    raise KernelDownloadError("压缩包内文件过大，已中止")
                if base not in files:      # 取第一个匹配（通常在顶层目录下）
                    files[base] = zf.read(info)
    elif lower.endswith((".tar.gz", ".tgz")):
        with tarfile.open(archive, mode="r:gz") as tf:
            for m in tf.getmembers():
                base = m.name.replace("\\", "/").rsplit("/", 1)[-1]
                if base not in allow or not m.isfile():
                    continue
                if m.size > 300 * 1024 * 1024:
                    raise KernelDownloadError("压缩包内文件过大，已中止")
                if base not in files:
                    f = tf.extractfile(m)
                    if f is not None:
                        files[base] = f.read()
    else:
        raise KernelDownloadError(f"不支持的压缩格式: {filename}")
    return files


def _exe_member_name(kind: str) -> str:
    sysname, _ = _platform_key()
    return KERNEL_INFO[kind]["exe_names"].get(sysname, kind)


def _install_files(kind: str, files: Dict[str, bytes]) -> Dict[str, Any]:
    """把解压出的文件放到 bin/ 目录；失败自动回滚。"""
    exe_name = _exe_member_name(kind)
    if exe_name not in files:
        raise KernelDownloadError(f"发布包里没有找到 {exe_name}")

    config.BIN_DIR.mkdir(parents=True, exist_ok=True)
    # 结束正在运行的内核（Windows 下 exe 被占用时无法覆盖）
    try:
        from . import kernel_probe
        kernel_probe.stop_all_kernels()
    except Exception:
        pass

    backups: List[Tuple[Path, Path]] = []
    written: List[Path] = []

    def rollback() -> None:
        for p in written:
            try:
                p.unlink()
            except OSError:
                pass
        for target, bak in backups:
            try:
                os.replace(bak, target)
            except OSError:
                pass

    try:
        for name, content in files.items():
            target = config.BIN_DIR / name
            if target.exists():
                bak = target.with_suffix(target.suffix + ".old")
                try:
                    if bak.exists():
                        bak.unlink()
                    os.replace(target, bak)
                    backups.append((target, bak))
                except OSError as exc:
                    raise KernelDownloadError(f"无法替换 {name}（可能仍被占用）: {exc}") from exc
            tmp = target.with_suffix(target.suffix + ".new")
            tmp.write_bytes(content)
            os.replace(tmp, target)
            written.append(target)
            if sys.platform != "win32":
                try:
                    target.chmod(target.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
                except OSError:
                    pass

        clear_cache()
        exe = config.BIN_DIR / exe_name
        ver = _run_version(exe)
        if not ver:
            raise KernelDownloadError(f"新下载的 {exe_name} 无法运行（version 校验失败），已恢复旧版本")
        digest = _sha256_file(exe)
    except Exception:
        rollback()
        clear_cache()
        raise

    for _target, bak in backups:
        try:
            bak.unlink()
        except OSError:
            pass

    return {
        "kind": kind,
        "version": ver["version"],
        "major": ver["major"],
        "path": _display_path(exe),
        "size": ver["size"],
        "sha256": digest,
    }


def download_kernel(
    kind: str,
    version: str = "latest",
    proxy: Optional[str] = None,
    on_event: Optional[Callable[[str, int, str], None]] = None,
) -> Dict[str, Any]:
    """下载并安装指定内核的最新版（或指定版本）。

    :param on_event: 进度回调 ``(phase, percent, message)``，
        phase ∈ meta / download / extract / verify / done。
    """
    if kind not in KERNEL_INFO:
        raise KernelDownloadError(f"未知内核: {kind}")

    def emit(phase: str, percent: int, message: str) -> None:
        if on_event:
            try:
                on_event(phase, percent, message)
            except Exception:
                pass

    emit("meta", 2, "正在查询 GitHub 最新发布…")
    api_url = _settings_url(kind, version)
    try:
        raw = fetch_bytes(api_url, proxy=proxy, timeout=25.0,
                          headers={"Accept": "application/vnd.github+json"}, max_bytes=4 * 1024 * 1024)
        release = json.loads(raw.decode("utf-8", errors="ignore"))
    except FetchError as exc:
        raise KernelDownloadError(f"查询发布信息失败：{exc}") from exc
    except Exception as exc:
        raise KernelDownloadError(f"解析发布信息失败：{type(exc).__name__}: {exc}") from exc

    assets = release.get("assets") or []
    suffix = _asset_suffix(kind)
    asset = _pick_asset(assets, suffix)
    if not asset:
        names = ", ".join(str(a.get("name")) for a in assets[:12])
        raise KernelDownloadError(f"该版本没有适配当前平台的安装包（需要 *{suffix}）。可用: {names or '无'}")
    url = str(asset.get("browser_download_url") or "")
    _verify_url(url)
    expected = str(asset.get("digest") or "")
    expected_sha = expected.split(":", 1)[1] if expected.startswith("sha256:") else ""
    tag = str(release.get("tag_name") or version)
    total_expected = int(asset.get("size") or 0)

    emit("download", 5, f"正在下载 {asset.get('name')}（{total_expected / 1048576:.1f} MB）…")

    def on_progress(done: int, total: int) -> None:
        total = total or total_expected or 0
        pct = int(min(80, 5 + (done * 75 / total if total else 0)))
        emit("download", pct, f"正在下载 {done / 1048576:.1f} MB" + (f" / {total / 1048576:.1f} MB" if total else ""))

    config.TEMP_DIR.mkdir(parents=True, exist_ok=True)
    part = config.TEMP_DIR / f".kernel_dl_{kind}.part"
    try:
        try:
            # 流式下载到临时文件：断线用 Range 续传（GitHub CDN 偶尔会中途断开）。
            # url_guard：GitHub Release 会 302 到 CDN，每一次跳转都必须仍落在官方域名内
            download_to_file(url, part, proxy=proxy, timeout=60.0, progress=on_progress,
                             max_bytes=300 * 1024 * 1024, retries=3, url_guard=_verify_url)
        except FetchError as exc:
            raise KernelDownloadError(f"下载内核失败：{exc}") from exc

        emit("extract", 82, "下载完成，正在校验并解压…")
        if expected_sha:
            got = _sha256_of_file(part)
            if got != expected_sha:
                raise KernelDownloadError("安装包 SHA-256 校验失败，已中止安装")
        try:
            files = _extract_archive(part, str(asset.get("name") or ""), kind)
        except KernelDownloadError:
            raise
        except Exception as exc:
            raise KernelDownloadError(f"解压失败：{type(exc).__name__}: {exc}") from exc
    finally:
        try:
            part.unlink()
        except OSError:
            pass

    emit("verify", 92, "正在安装并校验可执行文件…")
    result = _install_files(kind, files)
    result["tag"] = tag
    result["sha256_archive"] = expected_sha
    emit("done", 100, f"{kind} {result['version']} 安装完成")
    result["installed_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
    return result
