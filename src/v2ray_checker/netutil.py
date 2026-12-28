"""HTTP 拉取工具：订阅拉取与内核下载共用。

代理优先顺序：**显式代理 → 环境变量代理 → 直连**。

为什么不能只依赖环境变量：某些工具会把 ``https_proxy`` 设成白名单代理，
访问 GitHub 会 502；而本机 Clash / v2rayN 的端口又不一样。所以界面里
「订阅拉取代理」显式指定的值排在最前。
"""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional, Union
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

DEFAULT_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) v2ray-checker/3.0"


class FetchError(RuntimeError):
    """网络拉取失败（消息可直接给用户看）。"""


def mask_url(url: str) -> str:
    """把订阅 URL 的 query（常带 token）脱敏，用于日志/报错输出。"""
    try:
        p = urlsplit(url)
        host = p.hostname or ""
        if p.port:
            host += f":{p.port}"
        path = p.path if len(p.path) <= 32 else p.path[:32] + "…"
        return f"{p.scheme}://{host}{path}" + ("?***" if p.query else "")
    except Exception:
        return "***"


def _attempts(proxy: Optional[str], strict: bool = False) -> List[tuple]:
    """返回要尝试的 (标签, ProxyHandler 映射) 列表。

    ``strict=True`` 时**只**用显式指定的那一种方式（显式代理，或没给代理就是直连），
    不再回退到环境变量代理 / 直连 —— 订阅自动拉取链路需要明确区分每一步的结果。
    """
    out: List[tuple] = []
    proxy = (proxy or "").strip()
    has_proxy = bool(proxy) and proxy.lower() != "none"
    if has_proxy:
        out.append(("显式代理", {"http": proxy, "https": proxy}))
    if strict:
        if not has_proxy:
            out.append(("直连", {}))
        return out
    env_proxy = os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY")
    if env_proxy and env_proxy != proxy:
        out.append(("环境代理", {"http": env_proxy, "https": env_proxy}))
    out.append(("直连", {}))
    return out


def fetch_bytes(
    url: str,
    *,
    proxy: Optional[str] = None,
    timeout: float = 25.0,
    headers: Optional[Dict[str, str]] = None,
    progress: Optional[Callable[[int, int], None]] = None,
    max_bytes: Optional[int] = None,
    strict: bool = False,
) -> bytes:
    """拉取 URL 内容，返回字节。

    :param progress: 进度回调 ``(已下载字节, 总字节)``；总字节未知时为 0。
    :param max_bytes: 超过该大小时中止（防恶意大响应）。
    """
    hdrs = {"User-Agent": DEFAULT_UA, "Accept": "*/*"}
    if headers:
        hdrs.update(headers)

    errors: List[str] = []
    for label, pmap in _attempts(proxy, strict=strict):
        try:
            req = Request(url, headers=hdrs)
            opener = build_opener(ProxyHandler(pmap))
            with opener.open(req, timeout=timeout) as resp:
                total = int(resp.headers.get("Content-Length") or 0)
                chunks: List[bytes] = []
                done = 0
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    done += len(chunk)
                    if max_bytes is not None and done > max_bytes:
                        raise FetchError(f"响应内容超过上限 {max_bytes} 字节")
                    if progress:
                        progress(done, total)
                data = b"".join(chunks)
                if not data:
                    errors.append(f"{label}返回空内容")
                    continue
                if total and len(data) < total:
                    # 响应被中途截断：不能把半截内容当成功
                    errors.append(f"{label}响应不完整（{len(data)}/{total}）")
                    continue
                return data
        except FetchError:
            raise
        except Exception as exc:
            errors.append(f"{label}失败({type(exc).__name__}: {str(exc)[:80]})")

    joined = "; ".join(errors)
    raise FetchError(f"拉取失败：{joined}{_hint(joined, proxy)}")


def _hint(joined: str, proxy: Optional[str]) -> str:
    """把「代理连不上」翻译成用户能直接照做的建议。"""
    if any(k in joined for k in ("10061", "拒绝", "无法连接", "RemoteDisconnected",
                                 "Connection refused", "Tunnel connection failed")):
        return ("\n   → 代理端口连不上。若用 Clash，请确认它已启动且混合端口正确；"
                f"也可把代理填 none 直连（国内 CDN 源不需要代理）。当前代理: {proxy or '未指定'}")
    if any(k in joined for k in ("10054", "重置", "ConnectionReset", "EOF", "timed out")):
        return "\n   → 连接被重置或超时，说明该地址可能是境外源，需要可用的本地代理"
    if "502" in joined:
        return "\n   → 502 通常是代理只放行部分域名，换一个全量代理（如 Clash / v2rayN 本地端口）"
    return ""


def _guarded_redirect_handler(url_guard: Callable[[str], None]) -> HTTPRedirectHandler:
    """每次 301/302/303/307/308 跳转前都调用 url_guard(新地址) 校验，拒绝跳到未授权域名。"""

    class _GuardedRedirectHandler(HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
            # urllib 传入的 newurl 已经过 urljoin 转成绝对地址
            try:
                url_guard(newurl)
            except FetchError:
                raise
            except Exception as exc:
                # 统一转成 FetchError：download_to_file 会立即中止而不是重试
                raise FetchError(str(exc)) from exc
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    return _GuardedRedirectHandler()


def download_to_file(
    url: str,
    dest: Union[str, Path],
    *,
    proxy: Optional[str] = None,
    timeout: float = 60.0,
    progress: Optional[Callable[[int, int], None]] = None,
    max_bytes: Optional[int] = None,
    retries: int = 3,
    headers: Optional[Dict[str, str]] = None,
    url_guard: Optional[Callable[[str], None]] = None,
) -> int:
    """流式下载到文件，断线时用 Range 续传（最多 retries 次）。

    相比一次性读入内存的 :func:`fetch_bytes`，这里适合几十 MB 的安装包：
    不占内存、不完整的响应会被识别并用 ``Range: bytes=已下载-`` 接着下。
    ``url_guard`` 若提供，则每一次重定向的目标地址都会先交给它校验（不通过抛异常即中止）。
    返回最终文件字节数。
    """
    dest = Path(dest)
    hdrs = {"User-Agent": DEFAULT_UA, "Accept": "*/*"}
    if headers:
        hdrs.update(headers)

    errors: List[str] = []
    last_exc: Optional[Exception] = None

    def ensure_parent() -> None:
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass

    ensure_parent()
    if dest.exists():
        try:
            dest.unlink()
        except OSError:
            pass

    for label, pmap in _attempts(proxy):
        for attempt in range(max(1, retries)):
            have = dest.stat().st_size if dest.exists() else 0
            req_headers = dict(hdrs)
            if have > 0:
                req_headers["Range"] = f"bytes={have}-"
            try:
                req = Request(url, headers=req_headers)
                handlers = [ProxyHandler(pmap)]
                if url_guard is not None:
                    handlers.append(_guarded_redirect_handler(url_guard))
                opener = build_opener(*handlers)
                with opener.open(req, timeout=timeout) as resp:
                    status = int(getattr(resp, "status", 200) or 200)
                    if have > 0 and status != 206:
                        # 服务端不支持 Range → 从头下载
                        have = 0
                    mode = "ab" if have > 0 else "wb"
                    length = int(resp.headers.get("Content-Length") or 0)
                    total = have + length if length else 0
                    with open(dest, mode) as f:
                        while True:
                            chunk = resp.read(65536)
                            if not chunk:
                                break
                            f.write(chunk)
                            have += len(chunk)
                            if max_bytes is not None and have > max_bytes:
                                raise FetchError(f"响应内容超过上限 {max_bytes} 字节")
                            if progress:
                                progress(have, total)
                    if total and have < total:
                        raise ConnectionError(f"下载不完整：{have}/{total}")
                    if have <= 0:
                        errors.append(f"{label}返回空内容")
                        continue
                    return have
            except FetchError:
                raise
            except Exception as exc:
                last_exc = exc
                errors.append(f"{label}失败({type(exc).__name__}: {str(exc)[:60]})")
                if attempt + 1 < retries:
                    time.sleep(0.5)          # 下一轮会用 Range 续传

    joined = "; ".join(errors[-4:]) or (type(last_exc).__name__ if last_exc else "未知错误")
    raise FetchError(f"下载失败：{joined}{_hint(joined, proxy)}")


def fetch_subscription(url: str, *, timeout: float = 25.0, proxy: Optional[str] = None,
                       strict: bool = False) -> str:
    """拉取订阅内容并解码为文本。``strict=True`` 时只用指定的那一种方式（不回退）。"""
    try:
        raw = fetch_bytes(url, proxy=proxy, timeout=timeout, max_bytes=32 * 1024 * 1024,
                          strict=strict)
    except FetchError as exc:
        raise FetchError(f"订阅{exc}\n   url={mask_url(url)}") from exc
    return raw.decode("utf-8", errors="ignore")
