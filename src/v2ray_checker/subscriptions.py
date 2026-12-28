"""订阅收藏：保存订阅链接与各自的拉取方式，并提供「用已验证节点拉取订阅」的通道。

拉取策略（v3.3 起统一为「自动」，逐级回退）
--------------------------------------------
1. **直连**：不走任何代理；
2. 直连失败或没解析到节点 → **订阅代理**（设置里的「订阅代理」，留空则跳过）；
3. 代理失败 / 未填写 → **已验证节点**：用本工具自己启动的内核 + 一个已验证可用的节点做本地
   HTTP 代理来拉取订阅 —— **不需要本机再开 v2rayN / Clash 之类的客户端**；
4. 三级都失败 → 该订阅判定为不可用（日志里给出每一步的原因）。

通道节点来源（按优先级）
------------------------
1. 收藏里手动填写的 ``channel_node``（一个节点 URI）
2. 最近一次检测结果（``result/valid_*.txt``，已按评分排序，第一行是 TOP1）

数据保存在 ``<项目根>/data/subscriptions.json``（已 gitignore）。
"""

from __future__ import annotations

import json
import os
import shutil
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from . import config
from .netutil import FetchError, fetch_subscription

MAX_ITEMS = 300
MAX_NAME_LEN = 60
MAX_URL_LEN = 4096
MAX_PROXY_LEN = 200
MAX_CHANNEL_NODE_LEN = 8192


# --------------------------------------------------------------------------
# 存取
# --------------------------------------------------------------------------

def store_path() -> Path:
    return config.DATA_DIR / "subscriptions.json"


def _empty_store() -> Dict[str, Any]:
    return {"version": 1, "items": [], "channel_node": ""}


def normalize_proxy(raw: Any) -> Optional[str]:
    """把代理地址规范成 ``scheme://host:port``；空值或 none 返回 None。"""
    s = str(raw or "").strip()
    if not s or s.lower() == "none":
        return None
    try:
        p = urlsplit(s)
        if p.scheme not in ("http", "https") or not p.hostname or not p.port:
            return None
        return f"{p.scheme}://{p.hostname}:{p.port}"
    except ValueError:
        return None


def _clean_item(raw: Dict[str, Any], used_ids: set) -> Tuple[Optional[Dict[str, Any]], str]:
    url = str(raw.get("url") or "").strip()
    if not url:
        return None, "订阅链接不能为空"
    if len(url) > MAX_URL_LEN:
        return None, "订阅链接过长"
    try:
        p = urlsplit(url)
        _ = p.port
    except ValueError:
        return None, "订阅链接格式错误"
    if p.scheme not in ("http", "https") or not p.hostname:
        return None, f"订阅链接格式错误：{url[:60]}"

    # v3.3 起订阅统一走「自动」拉取链路（直连 → 订阅代理 → 已验证节点），
    # 每条订阅不再单独存 mode / proxy（旧数据里的这两个字段会被忽略并丢弃）。
    name = str(raw.get("name") or "").strip()[:MAX_NAME_LEN] or (p.hostname or "订阅")
    item_id = str(raw.get("id") or "").strip()
    if not item_id or item_id in used_ids or len(item_id) > 40:
        item_id = uuid.uuid4().hex[:10]
    used_ids.add(item_id)

    return {
        "id": item_id,
        "name": name,
        "url": url,
        "enabled": bool(raw.get("enabled", True)),
    }, ""


def load_store() -> Dict[str, Any]:
    """读取收藏；文件损坏/不存在时返回空收藏（不抛异常）。"""
    path = store_path()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return _empty_store()
    if not isinstance(raw, dict):
        return _empty_store()

    items: List[Dict[str, Any]] = []
    used: set = set()
    for entry in (raw.get("items") or [])[:MAX_ITEMS]:
        if not isinstance(entry, dict):
            continue
        item, err = _clean_item(entry, used)
        if item is not None and not err:
            items.append(item)

    channel_node = str(raw.get("channel_node") or "").strip()[:MAX_CHANNEL_NODE_LEN]
    return {"version": 1, "items": items, "channel_node": channel_node}


def save_store(store: Dict[str, Any]) -> None:
    """原子写入收藏文件（先写临时文件再 replace，避免写一半损坏）。

    覆盖前把上一版另存为 ``subscriptions.json.bak``：万一被误覆盖，还能从备份找回。
    """
    path = store_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        try:
            shutil.copy2(path, path.with_suffix(".json.bak"))
        except OSError:
            pass
    tmp = path.with_suffix(".json.tmp")
    payload = {
        "version": 1,
        "items": store.get("items") or [],
        "channel_node": str(store.get("channel_node") or "").strip()[:MAX_CHANNEL_NODE_LEN],
    }
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def normalize_store(data: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], str]:
    """校验前端提交的整份收藏；返回 (store, 错误信息)。"""
    items_raw = data.get("items")
    if items_raw is None:
        items_raw = []
    if not isinstance(items_raw, list):
        return None, "items 必须是数组"
    if len(items_raw) > MAX_ITEMS:
        return None, f"订阅数量最多 {MAX_ITEMS} 个"

    items: List[Dict[str, Any]] = []
    used: set = set()
    for i, raw in enumerate(items_raw, 1):
        if not isinstance(raw, dict):
            return None, f"第 {i} 条订阅格式错误"
        item, err = _clean_item(raw, used)
        if item is None:
            return None, f"第 {i} 条订阅：{err}"
        items.append(item)

    channel_node = str(data.get("channel_node") or "").strip()
    if len(channel_node) > MAX_CHANNEL_NODE_LEN:
        return None, "通道节点 URI 过长"
    if channel_node and "://" not in channel_node:
        return None, "通道节点应为节点 URI（如 vless://… / vmess://…）"

    return {"version": 1, "items": items, "channel_node": channel_node}, ""


# --------------------------------------------------------------------------
# 通道节点：用已验证节点拉取订阅（无需本地 v2rayN / Clash）
# --------------------------------------------------------------------------

def latest_valid_nodes(result_dir: Path, limit: int = 5) -> List[str]:
    """从最近一次检测结果（valid_*.txt）里取评分最高的可用节点 URI。"""
    out: List[str] = []
    try:
        files = sorted(result_dir.glob("valid_*.txt"), key=lambda p: p.stat().st_mtime, reverse=True)
    except OSError:
        return out
    if not files:
        return out
    try:
        text = files[0].read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return out
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "://" in line:
            out.append(line)
            if len(out) >= limit:
                break
    return out


def channel_candidates(store: Dict[str, Any], result_dir: Path, limit: int = 4) -> List[str]:
    """通道节点候选（按优先级）：收藏里手动填写的 → 最近一次检测结果的 TOP 节点。"""
    out: List[str] = []
    manual = str(store.get("channel_node") or "").strip()
    if manual:
        out.append(manual)
    for uri in latest_valid_nodes(result_dir, limit=limit):
        if uri not in out:
            out.append(uri)
        if len(out) >= limit:
            break
    return out


def fetch_via_node(url: str, node_uri: str, kernel: Optional[Dict[str, Any]] = None,
                   timeout: float = 25.0) -> str:
    """启动一个临时内核（单节点 + 本地 HTTP 代理），通过该节点拉取订阅。

    内核：sing-box 用 ``mixed`` 入站（同时支持 HTTP / SOCKS），xray 用 ``http`` 入站。
    任何异常都会以 :class:`FetchError` 抛出（消息可直接展示给用户）。
    """
    from .kernel_probe import (
        _free_port, _kernel_session_cfg, build_singbox_config, build_xray_config,
    )
    from .kernels import KernelNotFound, find_kernel
    from .parsing import parse_uri_checked

    node, err = parse_uri_checked(node_uri)
    if node is None:
        raise FetchError(f"通道节点无法解析：{err or '格式错误'}")

    if kernel is None:
        try:
            kernel = find_kernel("auto")
        except KernelNotFound as exc:
            raise FetchError(f"没有可用内核：{exc}") from exc

    kind = kernel["kind"]
    port = _free_port()
    if kind == "sing-box":
        cfg = build_singbox_config(node, port)
        cfg["inbounds"][0] = {
            "type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": port,
        }
    else:
        cfg = build_xray_config(node, port, major=int(kernel.get("major") or 0) or None)
        cfg["inbounds"][0] = {
            "protocol": "http", "port": port, "listen": "127.0.0.1",
            "settings": {}, "tag": "in",
        }

    try:
        with _kernel_session_cfg(kind, kernel["path"], cfg, [port],
                                 startup_timeout=8.0, log_prefix="fetchcfg_"):
            return fetch_subscription(url, proxy=f"http://127.0.0.1:{port}", timeout=timeout,
                                      strict=True)
    except FetchError:
        raise
    except Exception as exc:
        raise FetchError(f"通道节点不可用：{type(exc).__name__}: {str(exc)[:120]}") from exc


def fetch_with_channel(url: str, store: Dict[str, Any], result_dir: Path,
                       kernel: Optional[Dict[str, Any]] = None,
                       timeout: float = 25.0) -> Tuple[str, str]:
    """按候选顺序尝试用已验证节点拉取订阅；返回 (内容, 用到的节点备注)。"""
    candidates = channel_candidates(store, result_dir)
    if not candidates:
        raise FetchError(
            "没有可用的通道节点：请先用「节点列表」检测一批节点（会自动记录可用节点），"
            "或在订阅设置里填写「通道节点」URI"
        )
    errors: List[str] = []
    for uri in candidates:
        try:
            content = fetch_via_node(url, uri, kernel=kernel, timeout=timeout)
            label = uri.split("#", 1)[1][:40] if "#" in uri else uri.split("@", 1)[-1][:40]
            return content, label
        except FetchError as exc:
            errors.append(str(exc)[:120])
            continue
    raise FetchError("所有通道节点都拉取失败：" + "；".join(errors[:3]))
