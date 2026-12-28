"""真实内核端到端验证（Level 4 / 5）。

为什么必须有这一层
------------------
端口能连 + TLS 能握手 只能证明「端口开着」，不能证明这是个能用的代理。
唯一权威判据是：**通过节点自己的隧道，拿到目标站返回的真实 HTTP 响应**。

设计要点
--------
1. **批量验证（v3.0）**：把多个节点放进一个 sing-box / xray 实例，每个节点
   一个本地 SOCKS 入站 + 一个出站，按入站路由。启动一次进程即可并发验证一批节点，
   比「每个节点起一个内核」快一个数量级（几千个节点时从几分钟降到几十秒）。
   若某个节点配置让整批启动失败，该批自动退回逐节点单实例验证，保证结果完整。
2. 内核二进制由 :mod:`v2ray_checker.kernels` 管理（sing-box 优先，xray 兜底/可切换）。
3. 本地 SOCKS 只监听 127.0.0.1 临时端口；内核子进程环境里的代理变量会被清空，
   检测流量不会走本机已有代理。
4. 内核进程登记在 ``_ACTIVE_PROCS``，异常退出时 ``cleanup_active_kernels()``
   只回收本工具自己启动的进程；临时目录在 finally 里重试删除。
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
from urllib.parse import urlsplit
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

from . import config
from .concurrency import parallel_foreach
from .kernels import node_support
from .pipeline import NodeSpec

BIN_DIR = config.BIN_DIR
RUNTIME_TMP_DIR = config.TEMP_DIR


# --------------------------------------------------------------------------
# eventlet 兼容
# --------------------------------------------------------------------------

try:  # pragma: no cover - 取决于运行环境
    import eventlet as _eventlet
    from eventlet import patcher as _patcher
    _EVENTLET_PATCHED = bool(_patcher.is_monkey_patched("socket"))
except Exception:  # pragma: no cover
    _eventlet = None
    _EVENTLET_PATCHED = False


def _sleep(sec: float) -> None:
    """兼容 sleep：eventlet 已 monkey_patch 时用 eventlet.sleep 让出 CPU。"""
    if _EVENTLET_PATCHED and _eventlet is not None:
        try:
            _eventlet.sleep(sec)
            return
        except Exception:
            pass
    time.sleep(sec)


def _new_tmpdir(prefix: str) -> Path:
    try:
        RUNTIME_TMP_DIR.mkdir(parents=True, exist_ok=True)
        return Path(tempfile.mkdtemp(prefix=prefix, dir=str(RUNTIME_TMP_DIR)))
    except Exception:
        return Path(tempfile.mkdtemp(prefix=prefix))


# --------------------------------------------------------------------------
# 子进程登记：只回收自己启动的内核
# --------------------------------------------------------------------------

_ACTIVE_PROCS: Dict[int, subprocess.Popen] = {}


def active_pids() -> List[int]:
    """当前本进程启动且仍在运行的内核 PID 列表。"""
    return sorted(pid for pid, p in list(_ACTIVE_PROCS.items()) if p.poll() is None)


def cleanup_active_kernels() -> int:
    """结束所有由本工具启动的内核进程，返回处理的进程数。"""
    count = 0
    for pid, proc in list(_ACTIVE_PROCS.items()):
        try:
            if proc.poll() is None:
                proc.kill()
                count += 1
        except Exception:
            pass
        _ACTIVE_PROCS.pop(pid, None)
    return count


def stop_all_kernels(grace: float = 1.5) -> int:
    """停止并等待所有由本工具启动的内核（安装新内核前调用，避免文件被占用）。"""
    count = 0
    for proc in list(_ACTIVE_PROCS.values()):
        _stop_proc(proc, grace=grace)
        count += 1
    return count


# --------------------------------------------------------------------------
# Windows 作业对象：服务进程退出（包括被强杀）时内核随之结束，不留残留
# --------------------------------------------------------------------------

_JOB_HANDLE: Optional[int] = None
_JOB_TRIED = False


def _kernel_job() -> Optional[int]:
    """创建带 JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE 的作业对象（仅 Windows）。"""
    global _JOB_HANDLE, _JOB_TRIED
    if _JOB_TRIED:
        return _JOB_HANDLE
    _JOB_TRIED = True
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        k32 = ctypes.windll.kernel32
        k32.CreateJobObjectW.restype = wintypes.HANDLE
        k32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
        job = k32.CreateJobObjectW(None, None)
        if not job:
            return None

        class _Basic(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class _Io(ctypes.Structure):
            _fields_ = [(n, ctypes.c_uint64) for n in (
                "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

        class _Extended(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", _Basic),
                ("IoInfo", _Io),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        info = _Extended()
        info.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = k32.SetInformationJobObject(
            wintypes.HANDLE(job), 9, ctypes.byref(info), ctypes.sizeof(info))
        if not ok:
            k32.CloseHandle(wintypes.HANDLE(job))
            return None
        _JOB_HANDLE = int(job)
        return _JOB_HANDLE
    except Exception:
        return None


def _assign_to_job(proc: subprocess.Popen) -> None:
    job = _kernel_job()
    if not job:
        return
    try:
        import ctypes
        from ctypes import wintypes
        ctypes.windll.kernel32.AssignProcessToJobObject(
            wintypes.HANDLE(job), wintypes.HANDLE(int(proc._handle)))
    except Exception:
        pass


def _spawn_kernel(cmd: List[str], stdout: Any, env: Dict[str, str]) -> subprocess.Popen:
    proc = subprocess.Popen(
        cmd,
        stdout=stdout,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        env=env,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    _assign_to_job(proc)
    _ACTIVE_PROCS[proc.pid] = proc
    return proc


def _stop_proc(proc: Optional[subprocess.Popen], grace: float = 2.5) -> None:
    """非阻塞地停止内核进程：terminate → 轮询 → 超时强杀。"""
    if proc is None:
        return
    try:
        if proc.poll() is None:
            try:
                proc.terminate()
            except Exception:
                pass
            deadline = time.time() + grace
            while proc.poll() is None and time.time() < deadline:
                _sleep(0.05)
            if proc.poll() is None:
                try:
                    proc.kill()
                except Exception:
                    pass
                deadline = time.time() + 1.0
                while proc.poll() is None and time.time() < deadline:
                    _sleep(0.05)
    finally:
        _ACTIVE_PROCS.pop(proc.pid, None)


def _cleanup_dir(path: Path) -> None:
    """删除临时目录；Windows 上文件句柄刚关闭时可能短暂占用，重试几次。"""
    for _ in range(20):
        shutil.rmtree(path, ignore_errors=True)
        if not path.exists():
            return
        _sleep(0.1)


# 内核临时目录前缀（配置里含节点凭据，绝不能长期留在磁盘上）
_TMP_PREFIXES = ("nodecfg_", "batch_", "fetchcfg_", "nodespeed_", "nodertt_")


def cleanup_stale_tmpdirs(max_age: float = 0.0) -> int:
    """清理上次运行遗留的内核临时目录（服务启动时调用）。

    正常路径下每个临时目录都会在 finally 里删掉；但如果服务是被强杀 / 关窗 / 崩溃的，
    finally 来不及执行，就会留下配置（含节点凭据）。启动时统一扫一遍。
    :param max_age: 只清理超过这个秒数的目录（0 = 全部）
    """
    removed = 0
    try:
        entries = list(RUNTIME_TMP_DIR.iterdir())
    except OSError:
        return 0
    now = time.time()
    for d in entries:
        try:
            if not d.is_dir() or not d.name.startswith(_TMP_PREFIXES):
                continue
            if max_age and (now - d.stat().st_mtime) < max_age:
                continue
            shutil.rmtree(d, ignore_errors=True)
            if not d.exists():
                removed += 1
        except OSError:
            continue
    return removed


def _clean_env() -> Dict[str, str]:
    """清掉所有代理相关环境变量，避免内核出站被本机代理接管。"""
    return {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}


# --------------------------------------------------------------------------
# 端口分配
# --------------------------------------------------------------------------


def _free_port() -> int:
    """向系统借一个空闲端口（bind 后立刻关闭，由内核稍后接管）。"""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _free_ports(n: int) -> List[int]:
    ports: List[int] = []
    seen = set()
    while len(ports) < n:
        p = _free_port()
        if p not in seen:
            seen.add(p)
            ports.append(p)
    return ports


def _wait_ports(ports: List[int], proc: subprocess.Popen, deadline: float) -> bool:
    """等待内核的所有本地 SOCKS 端口就绪（协作式等待，不阻塞 eventlet）。"""
    pending = list(ports)
    while pending and time.time() < deadline:
        if proc.poll() is not None:
            return False
        still: List[int] = []
        for p in pending:
            try:
                with socket.create_connection(("127.0.0.1", p), timeout=0.3):
                    pass
            except OSError:
                still.append(p)
        pending = still
        if pending:
            _sleep(0.05)
    return not pending


# --------------------------------------------------------------------------
# sing-box 配置生成
# --------------------------------------------------------------------------


def _singbox_type(node: NodeSpec) -> str:
    return "shadowsocks" if node.type in ("ss", "shadowsocks") else node.type


def _build_tls(node: NodeSpec) -> Dict[str, Any]:
    tls: Dict[str, Any] = {"enabled": True}
    tls["server_name"] = node.sni or node.host or node.address
    tls["insecure"] = bool(node.allow_insecure)
    if node.alpn:
        tls["alpn"] = [a for a in node.alpn.split(",") if a]
    fp = node.fingerprint or ("chrome" if node.reality else "")
    if fp:
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    if node.reality:
        tls["reality"] = {
            "enabled": True,
            "public_key": node.reality_pbk or "",
            "short_id": node.reality_sid or "",
        }
    return tls


def _singbox_transport(node: NodeSpec) -> Optional[Dict[str, Any]]:
    """把节点传输层归一为 sing-box 1.11+ 的统一 ``transport`` 字段。"""
    net = (node.network or "tcp").lower()
    if net == "ws":
        t: Dict[str, Any] = {"type": "ws", "path": node.path or "/"}
        if node.host:
            t["headers"] = {"Host": node.host}
        if node.mode:
            t["max_early_data"] = 2048
        return t
    if net == "grpc":
        return {"type": "grpc", "service_name": node.path or ""}
    if net in ("http", "h2"):
        t = {"type": "http", "path": node.path or "/"}
        if node.host:
            t["host"] = [h.strip() for h in node.host.split(",") if h.strip()]
        return t
    if net == "httpupgrade":
        t = {"type": "httpupgrade", "path": node.path or "/"}
        if node.host:
            t["host"] = node.host
        return t
    if net == "quic":
        return {"type": "quic"}
    if net == "tcp":
        return None
    # xhttp / splithttp / kcp：sing-box 不支持，应由 node_support 提前拦截
    return {"type": net}


def _singbox_outbound(node: NodeSpec) -> Tuple[str, Dict[str, Any]]:
    """返回 (``outbound`` | ``endpoint``, 配置字典)。配置里不带 tag。"""
    if node.type == "wireguard":
        addresses = [x.strip() for x in (node.wg_address or "172.16.0.2/32").split(",") if x.strip()]
        return "endpoint", {
            "type": "wireguard",
            "system": False,
            "mtu": node.mtu or 1420,
            "address": addresses,
            "private_key": node.private_key or "",
            "peers": [{
                "address": node.address,
                "port": node.port,
                "public_key": node.public_key or "",
                "allowed_ips": ["0.0.0.0/0", "::/0"],
            }],
        }

    sb_type = _singbox_type(node)
    outbound: Dict[str, Any] = {
        "type": sb_type,
        "server": node.address,
        "server_port": node.port,
    }
    # QUIC 类协议（hysteria / hysteria2 / tuic）与 shadowsocks 由协议自身决定传输，
    # 不能带 transport 字段（实测 sing-box 会报 unknown field "transport"）。
    if node.type not in ("hysteria", "hysteria2", "tuic", "ss"):
        transport = _singbox_transport(node)
        if transport:
            outbound["transport"] = transport

    if node.tls or node.type in ("hysteria", "hysteria2", "tuic", "anytls", "shadowtls"):
        outbound["tls"] = _build_tls(node)

    if node.type == "vless":
        outbound["uuid"] = node.uuid or ""
        if node.flow:
            outbound["flow"] = node.flow
        outbound["packet_encoding"] = "xudp"
    elif node.type == "vmess":
        outbound["uuid"] = node.uuid or ""
        outbound["alter_id"] = node.aid or 0
        outbound["security"] = (node.security or "auto").lower()
    elif node.type == "trojan":
        outbound["password"] = node.password or node.uuid or ""
    elif node.type == "ss":
        outbound["method"] = (node.security or "aes-256-gcm").lower()
        outbound["password"] = node.password or ""
        if node.plugin:
            outbound["plugin"] = node.plugin
            if node.plugin_opts:
                outbound["plugin_opts"] = node.plugin_opts
    elif node.type == "hysteria2":
        outbound["password"] = node.password or ""
        if node.up_mbps:
            outbound["up_mbps"] = node.up_mbps
        if node.down_mbps:
            outbound["down_mbps"] = node.down_mbps
        if node.obfs:
            outbound["obfs"] = {"type": node.obfs, "password": node.obfs_password or ""}
    elif node.type == "hysteria":
        outbound["auth_str"] = node.password or ""
        outbound["up_mbps"] = node.up_mbps or 50
        outbound["down_mbps"] = node.down_mbps or 200
        obfs = node.obfs_password or (node.obfs if node.obfs not in ("xplus",) else "")
        if obfs:
            outbound["obfs"] = obfs
    elif node.type == "tuic":
        outbound["uuid"] = node.uuid or ""
        outbound["password"] = node.password or ""
        if node.congestion_control:
            outbound["congestion_control"] = node.congestion_control
        if node.udp_relay_mode:
            outbound["udp_relay_mode"] = node.udp_relay_mode
    elif node.type == "anytls":
        outbound["password"] = node.password or ""
    elif node.type == "shadowtls":
        outbound["version"] = node.shadowtls_version or 3
        outbound["password"] = node.password or ""
    elif node.type == "socks":
        outbound["version"] = "5"
        if node.username:
            outbound["username"] = node.username
        if node.password:
            outbound["password"] = node.password
    elif node.type == "http":
        if node.username:
            outbound["username"] = node.username
        if node.password:
            outbound["password"] = node.password

    return "outbound", outbound


def build_singbox_config(node: NodeSpec, socks_port: int) -> Dict[str, Any]:
    """生成单节点 sing-box 配置（节点 → 本地 SOCKS 入站）。"""
    kind, spec = _singbox_outbound(node)
    inbound = {
        "type": "socks", "tag": "in",
        "listen": "127.0.0.1", "listen_port": socks_port,
    }
    if kind == "endpoint":
        spec["tag"] = "wg"
        return {
            "log": {"level": "warn"},
            "inbounds": [inbound],
            "endpoints": [spec],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {
                # WireGuard endpoint 是路由目标，不能指向 direct（否则本机直连会假阳性）
                "rules": [{"inbound": "in", "action": "route", "outbound": "wg"}],
                "final": "wg",
                "auto_detect_interface": True,
            },
        }
    spec["tag"] = "proxy"
    return {
        "log": {"level": "warn"},
        "inbounds": [inbound],
        "outbounds": [spec],
        "route": {
            "rules": [{"inbound": "in", "action": "route", "outbound": "proxy"}],
            "final": "proxy",
            "auto_detect_interface": True,
        },
    }


def build_singbox_batch_config(nodes: List[NodeSpec], ports: List[int]) -> Dict[str, Any]:
    """批量 sing-box 配置：每个节点一个 SOCKS 入站 + 一个出站，按入站路由。"""
    cfg: Dict[str, Any] = {
        "log": {"level": "warn"},
        "inbounds": [], "outbounds": [], "endpoints": [],
        "route": {"rules": [], "final": "direct", "auto_detect_interface": True},
    }
    for i, (node, port) in enumerate(zip(nodes, ports)):
        kind, spec = _singbox_outbound(node)
        tag = f"out{i}"
        spec["tag"] = tag
        if kind == "endpoint":
            cfg["endpoints"].append(spec)
        else:
            cfg["outbounds"].append(spec)
        cfg["inbounds"].append({
            "type": "socks", "tag": f"in{i}",
            "listen": "127.0.0.1", "listen_port": port,
        })
        cfg["route"]["rules"].append({
            "inbound": [f"in{i}"], "action": "route", "outbound": tag,
        })
    cfg["outbounds"].append({"type": "direct", "tag": "direct"})
    if not cfg["endpoints"]:
        cfg.pop("endpoints")
    return cfg


# --------------------------------------------------------------------------
# xray 配置生成（兼容 v26 新配置格式与旧版 vnext / servers 格式）
# --------------------------------------------------------------------------


def _xray_stream(node: NodeSpec, major: int) -> Dict[str, Any]:
    net = (node.network or "tcp").lower()
    modern = major >= 26
    stream: Dict[str, Any] = {"network": "tcp"}

    if net == "ws":
        stream["network"] = "ws"
        ws: Dict[str, Any] = {"path": node.path or "/"}
        if node.host:
            ws["headers"] = {"Host": node.host}
        stream["wsSettings"] = ws
    elif net == "grpc":
        stream["network"] = "grpc"
        stream["grpcSettings"] = {"serviceName": node.path or ""}
        if node.mode:
            stream["grpcSettings"]["multiMode"] = node.mode.lower() in ("multi", "true", "1")
    elif net in ("http", "h2"):
        if modern:
            # xray v26 移除了 HTTP/2 传输，迁移到 XHTTP（H2）
            stream["network"] = "xhttp"
            xh: Dict[str, Any] = {"path": node.path or "/", "mode": node.mode or "auto"}
            if node.host:
                xh["host"] = node.host
            stream["xhttpSettings"] = xh
        else:
            stream["network"] = "h2"
            stream["httpSettings"] = {"path": node.path or "/"}
            if node.host:
                stream["httpSettings"]["host"] = [h.strip() for h in node.host.split(",") if h.strip()]
    elif net in ("xhttp", "splithttp"):
        stream["network"] = "xhttp"
        xh = {"path": node.path or "/", "mode": node.mode or "auto"}
        if node.host:
            xh["host"] = node.host
        stream["xhttpSettings"] = xh
    elif net == "httpupgrade":
        stream["network"] = "httpupgrade"
        hu: Dict[str, Any] = {"path": node.path or "/"}
        if node.host:
            hu["host"] = node.host
        stream["httpupgradeSettings"] = hu
    elif net == "kcp":
        stream["network"] = "kcp"
        stream["kcpSettings"] = {
            "header": {"type": node.header_type or "none"},
            **({"seed": node.seed} if node.seed else {}),
        }
    elif net == "quic" and not modern:
        stream["network"] = "quic"
        stream["quicSettings"] = {"security": "none", "key": "", "header": {"type": "none"}}

    # ---- 安全层 ----
    if node.reality:
        stream["security"] = "reality"
        stream["realitySettings"] = {
            "serverName": node.sni or node.host or node.address,
            "publicKey": node.reality_pbk or "",
            "shortId": node.reality_sid or "",
            "fingerprint": node.fingerprint or "chrome",
            **({"allowInsecure": bool(node.allow_insecure)} if not modern else {}),
        }
    elif node.tls:
        stream["security"] = "tls"
        tls_settings: Dict[str, Any] = {"serverName": node.sni or node.host or node.address}
        if not modern:
            # xray v26 已移除 allowInsecure
            tls_settings["allowInsecure"] = bool(node.allow_insecure)
        if node.alpn:
            tls_settings["alpn"] = [a for a in node.alpn.split(",") if a]
        if node.fingerprint:
            tls_settings["fingerprint"] = node.fingerprint
        stream["tlsSettings"] = tls_settings
    else:
        stream["security"] = "none"
    return stream


def _xray_settings(node: NodeSpec, major: int) -> Dict[str, Any]:
    proto = node.type
    modern = major >= 26
    if proto == "shadowsocks":
        proto = "ss"

    if proto == "vless":
        flow = {"flow": node.flow} if node.flow else {}
        if modern:
            return {"address": node.address, "port": node.port, "id": node.uuid or "",
                    "encryption": "none", **flow}
        return {"vnext": [{"address": node.address, "port": node.port, "users": [
            {"id": node.uuid or "", "encryption": "none", **flow}]}]}
    if proto == "vmess":
        if modern:
            return {"address": node.address, "port": node.port, "id": node.uuid or "",
                    "alterId": node.aid or 0, "security": (node.security or "auto").lower()}
        return {"vnext": [{"address": node.address, "port": node.port, "users": [
            {"id": node.uuid or "", "alterId": node.aid or 0,
             "security": (node.security or "auto").lower()}]}]}
    if proto == "trojan":
        if modern:
            return {"address": node.address, "port": node.port, "password": node.password or ""}
        return {"servers": [{"address": node.address, "port": node.port,
                             "password": node.password or ""}]}
    if proto == "ss":
        if modern:
            return {"address": node.address, "port": node.port,
                    "method": node.security or "aes-256-gcm", "password": node.password or ""}
        return {"servers": [{"address": node.address, "port": node.port,
                             "method": node.security or "aes-256-gcm",
                             "password": node.password or ""}]}
    if proto == "socks":
        if modern:
            return {"address": node.address, "port": node.port,
                    **({"user": node.username} if node.username else {}),
                    **({"pass": node.password} if node.password else {})}
        return {"servers": [{"address": node.address, "port": node.port, "users": [
            {"user": node.username or "", "pass": node.password or ""}]}]}
    if proto == "http":
        if modern:
            return {"address": node.address, "port": node.port,
                    **({"user": node.username} if node.username else {}),
                    **({"pass": node.password} if node.password else {})}
        return {"servers": [{"address": node.address, "port": node.port, "users": [
            {"user": node.username or "", "pass": node.password or ""}]}]}
    if proto == "wireguard":
        addr = [x.strip() for x in (node.wg_address or "172.16.0.2/32").split(",") if x.strip()]
        return {
            "secretKey": node.private_key or "",
            "address": addr,
            "peers": [{
                "publicKey": node.public_key or "",
                "endpoint": f"{node.address}:{node.port}",
                "allowedIPs": ["0.0.0.0/0", "::/0"],
            }],
            "mtu": node.mtu or 1280,
        }
    raise ValueError(f"xray 不支持协议: {node.type}")


def _xray_outbound(node: NodeSpec, major: int) -> Dict[str, Any]:
    proto = "shadowsocks" if node.type == "ss" else node.type
    out: Dict[str, Any] = {
        "protocol": proto,
        "settings": _xray_settings(node, major),
    }
    if proto in ("vless", "vmess", "trojan", "shadowsocks"):
        out["streamSettings"] = _xray_stream(node, major)
    return out


def build_xray_config(node: NodeSpec, socks_port: int, *, major: Optional[int] = None) -> Dict[str, Any]:
    """生成单节点 Xray 配置（节点 → 本地 SOCKS 入站）。"""
    if major is None:
        major = _default_xray_major()
    out = _xray_outbound(node, major)
    out["tag"] = "proxy"
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "protocol": "socks", "port": socks_port, "listen": "127.0.0.1",
            "settings": {"udp": False}, "tag": "in",
        }],
        "outbounds": [out],
    }


def build_xray_batch_config(nodes: List[NodeSpec], ports: List[int], *, major: Optional[int] = None) -> Dict[str, Any]:
    """批量 Xray 配置：每个节点一个 SOCKS 入站 + 出站，按 inboundTag 路由。"""
    if major is None:
        major = _default_xray_major()
    inbounds: List[Dict[str, Any]] = []
    outbounds: List[Dict[str, Any]] = []
    rules: List[Dict[str, Any]] = []
    for i, (node, port) in enumerate(zip(nodes, ports)):
        out = _xray_outbound(node, major)
        out["tag"] = f"out{i}"
        outbounds.append(out)
        inbounds.append({
            "protocol": "socks", "port": port, "listen": "127.0.0.1",
            "settings": {"udp": False}, "tag": f"in{i}",
        })
        rules.append({"inboundTag": [f"in{i}"], "outboundTag": f"out{i}"})
    outbounds.append({"protocol": "freedom", "tag": "direct"})
    return {
        "log": {"loglevel": "warning"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"rules": rules},
    }


def _default_xray_major() -> int:
    try:
        from .kernels import installed_info
        info = installed_info("xray")
        if info:
            return int(info.get("major") or 0)
    except Exception:
        pass
    return 26


# --------------------------------------------------------------------------
# 内核会话（启动 / 回收一体化）
# --------------------------------------------------------------------------


class _KernelStartError(RuntimeError):
    def __init__(self, reason: str, log_tail: str = ""):
        super().__init__(reason)
        self.reason = reason
        self.log_tail = log_tail


def _tail(path: Optional[Path], n: int = 400) -> str:
    """读日志尾部，便于定位握手失败原因。"""
    try:
        if path is not None and path.exists():
            data = path.read_bytes()[-4000:]
            return data.decode("utf-8", errors="replace")[-n:].strip()
    except Exception:
        pass
    return ""


@contextmanager
def _kernel_session_cfg(
    kind: str,
    exe: str,
    cfg: Dict[str, Any],
    ports: List[int],
    *,
    startup_timeout: float = 6.0,
    log_prefix: str = "nodecfg_",
) -> Iterator[Dict[str, Any]]:
    """通用的内核会话：写配置 → 启动 → 等端口 → yield → 保证回收。"""
    tmpdir = _new_tmpdir(log_prefix)
    cfg_path = tmpdir / "config.json"
    log_path = tmpdir / f"{kind}.log"
    cfg_path.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")

    if kind == "sing-box":
        cmd = [exe, "run", "-c", str(cfg_path), "-D", str(tmpdir)]
    else:
        cmd = [exe, "run", "-c", str(cfg_path)]

    lf = None
    proc: Optional[subprocess.Popen] = None
    try:
        lf = open(log_path, "wb")
        proc = _spawn_kernel(cmd, lf, _clean_env())
        if not _wait_ports(ports, proc, time.time() + startup_timeout):
            if proc.poll() is not None:
                reason = f"内核启动即退出(exit={proc.returncode})"
            else:
                reason = "内核未能建立本地代理端口"
            raise _KernelStartError(reason, _tail(log_path))
    except _KernelStartError:
        _stop_proc(proc)
        if lf is not None:
            try:
                lf.close()
            except Exception:
                pass
        _cleanup_dir(tmpdir)
        raise
    except Exception as exc:
        _stop_proc(proc)
        if lf is not None:
            try:
                lf.close()
            except Exception:
                pass
        _cleanup_dir(tmpdir)
        raise _KernelStartError(
            f"内核启动异常: {type(exc).__name__}: {exc}", _tail(log_path)
        ) from exc

    try:
        yield {
            "kind": kind,
            "ports": ports,
            "tmpdir": tmpdir,
            "log_path": log_path,
            "proc": proc,
        }
    finally:
        _stop_proc(proc)
        if lf is not None:
            try:
                lf.close()
            except Exception:
                pass
        _cleanup_dir(tmpdir)


@contextmanager
def _kernel_session(
    node: NodeSpec,
    kernel: Dict[str, Any],
    *,
    startup_timeout: float = 6.0,
    log_prefix: str = "nodecfg_",
) -> Iterator[Dict[str, Any]]:
    """启动一个只服务单节点的内核实例，退出时保证进程与临时目录被回收。"""
    kind = kernel["kind"]
    exe = kernel["path"]
    socks_port = _free_port()
    if kind == "sing-box":
        cfg = build_singbox_config(node, socks_port)
    else:
        cfg = build_xray_config(node, socks_port, major=int(kernel.get("major") or 0) or None)
    with _kernel_session_cfg(
        kind, exe, cfg, [socks_port],
        startup_timeout=startup_timeout, log_prefix=log_prefix,
    ) as sess:
        sess["socks_port"] = socks_port
        yield sess


@contextmanager
def _kernel_session_batch(
    nodes: List[NodeSpec],
    kernel: Dict[str, Any],
    ports: List[int],
    *,
    startup_timeout: float = 6.0,
    log_prefix: str = "batchcfg_",
) -> Iterator[Dict[str, Any]]:
    """启动一个服务整批节点的内核实例（每个节点一个 SOCKS 入站）。"""
    kind = kernel["kind"]
    exe = kernel["path"]
    if kind == "sing-box":
        cfg = build_singbox_batch_config(nodes, ports)
    else:
        cfg = build_xray_batch_config(nodes, ports, major=int(kernel.get("major") or 0) or None)
    with _kernel_session_cfg(
        kind, exe, cfg, ports,
        startup_timeout=startup_timeout, log_prefix=log_prefix,
    ) as sess:
        yield sess


# --------------------------------------------------------------------------
# 检测目标（HTTP 204 连通性地址）
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class ProbeTarget:
    """解析后的 204 检测目标，用于在 SOCKS 隧道内发起真实 HTTP(S) 请求。"""

    url: str
    host: str
    port: int
    path: str
    use_tls: bool = False
    expect_status: int = config.DEFAULT_EXPECT_STATUS


def parse_probe_url(raw: Optional[str] = None) -> ProbeTarget:
    """校验并解析 204 检测地址；留空时使用内置默认（或环境变量覆盖）地址。

    只接受 http:// 或 https://，不允许携带用户名密码；非法输入抛 ``ValueError``（消息可直接展示）。
    """
    raw_text = "" if raw is None else str(raw)
    text = raw_text.strip() or config.default_probe_url()
    if any(ch.isspace() for ch in text):
        raise ValueError("检测地址不能包含空白字符")
    try:
        parts = urlsplit(text)
        port = parts.port
        host = parts.hostname
    except ValueError as exc:
        raise ValueError(f"检测地址格式非法：{exc}") from None
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError("检测地址必须以 http:// 或 https:// 开头")
    if not host:
        raise ValueError("检测地址缺少主机名")
    if parts.username is not None or parts.password is not None:
        raise ValueError("检测地址不能包含用户名或密码")
    default_port = 443 if scheme == "https" else 80
    port = port or default_port
    if not (1 <= port <= 65535):
        raise ValueError("检测地址端口超出范围")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    host_for_url = f"[{host}]" if ":" in host else host
    port_part = "" if port == default_port else f":{port}"
    return ProbeTarget(
        url=f"{scheme}://{host_for_url}{port_part}{path}",
        host=host,
        port=port,
        path=path,
        use_tls=(scheme == "https"),
    )


# --------------------------------------------------------------------------
# SOCKS5 客户端 + 真实 HTTP 请求
# --------------------------------------------------------------------------


class _SocksError(RuntimeError):
    """SOCKS5 握手或隧道建立失败（消息可直接展示给用户）。"""


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    """精确读满 n 字节（超时抛异常，由调用方捕获）。"""
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def _socks_connect(proxy_port: int, host: str, port: int, timeout: float) -> socket.socket:
    """与本地内核的 SOCKS5 端口握手并 CONNECT 目标，返回已建好的隧道 socket。"""
    sock: Optional[socket.socket] = None
    try:
        sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
        sock.settimeout(timeout)

        # ---- SOCKS5 握手（无认证）----
        sock.sendall(b"\x05\x01\x00")
        resp = _recv_exact(sock, 2)
        if not resp or resp[0] != 0x05:
            raise _SocksError("SOCKS5 握手无响应")

        # ---- CONNECT 到目标 ----
        host_b = host.encode("idna") if any(ord(c) > 127 for c in host) else host.encode()
        if len(host_b) > 255:
            raise _SocksError("目标域名过长")
        port_b = int(port).to_bytes(2, "big")
        req = b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + port_b
        sock.sendall(req)

        head = _recv_exact(sock, 4)
        if not head or len(head) < 4:
            raise _SocksError("SOCKS5 CONNECT 无响应")
        if head[1] != 0x00:
            raise _SocksError(f"SOCKS5 CONNECT 被拒(rep={head[1]})")

        # BND.ADDR 长度随 ATYP 变化，必须精确读取
        atyp = head[3]
        if atyp == 0x01:      # IPv4: 4 + 2
            _recv_exact(sock, 6)
        elif atyp == 0x03:    # 域名: 1 + N + 2
            ln = _recv_exact(sock, 1)
            if not ln:
                raise _SocksError("SOCKS5 响应截断")
            _recv_exact(sock, ln[0] + 2)
        elif atyp == 0x04:    # IPv6: 16 + 2
            _recv_exact(sock, 18)
        else:
            raise _SocksError(f"未知 ATYP={atyp}")
        return sock
    except Exception:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
        raise


def _wrap_tls(sock: socket.socket, host: str) -> socket.socket:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx.wrap_socket(sock, server_hostname=host)


def _http_via_socks(
    proxy_port: int,
    host: str,
    port: int,
    path: str,
    timeout: float,
    body_limit: Optional[int] = 8192,
    use_tls: bool = False,
) -> Dict[str, Any]:
    """经本地 SOCKS5 端口发起真实 HTTP(S) 请求。

    use_tls=True 时在隧道内做端到端 TLS（TLS 终止在目标站，与节点本身是否 TLS 无关）。
    """
    sock: Optional[socket.socket] = None
    try:
        sock = _socks_connect(proxy_port, host, port, timeout)
        if use_tls:
            sock = _wrap_tls(sock, host)
            sock.settimeout(timeout)

        http_req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "User-Agent: Mozilla/5.0 (compatible; node-checker/3.0)\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        ).encode()
        sock.sendall(http_req)

        max_bytes = 65536 if body_limit is None else body_limit
        raw = b""
        while len(raw) < max_bytes:
            try:
                chunk = sock.recv(min(16384, max_bytes - len(raw)))
            except socket.timeout:
                break
            if not chunk:
                break
            raw += chunk
            if body_limit is not None and b"\r\n\r\n" in raw:
                break

        if not raw:
            return {"ok": False, "reason": "隧道建立但目标无响应"}

        head_txt = raw.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1", errors="replace")
        first = head_txt.splitlines()[0] if head_txt else ""
        parts = first.split()
        if len(parts) < 2 or not parts[1].isdigit():
            return {"ok": False, "reason": f"响应首行异常: {first[:80]!r}"}

        status = int(parts[1])
        body = raw.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in raw else b""
        return {
            "ok": True,
            "status": status,
            "headers": head_txt,
            "body_len": len(body),
            "body": body.decode("utf-8", errors="replace"),
        }

    except socket.timeout:
        return {"ok": False, "reason": f"请求超时(>{timeout:.0f}s)"}
    except _SocksError as exc:
        return {"ok": False, "reason": str(exc)}
    except ssl.SSLError as exc:
        return {"ok": False, "reason": f"隧道内 TLS 失败: {exc.reason or exc}"}
    except Exception as exc:
        return {"ok": False, "reason": f"{type(exc).__name__}: {exc}"}
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


# --------------------------------------------------------------------------
# 出口 IP（防假阳性）与本地出口 IP 缓存
# --------------------------------------------------------------------------


def _tunnel_exit_ip(socks_port: int, timeout: float = 6.0) -> str:
    """通过本地 SOCKS 隧道访问 Cloudflare trace，取节点出口 IP。失败返回空串。"""
    try:
        res = _http_via_socks(
            socks_port, config.EXIT_IP_HOST, 80, config.EXIT_IP_PATH,
            timeout, body_limit=None,
        )
        if not res.get("ok"):
            return ""
        body = res.get("body", "") or ""
        m = re.search(r"^ip=([0-9a-fA-F:.]+)\s*$", body, re.M)
        return m.group(1) if m else ""
    except Exception:
        return ""


_LOCAL_IP_CACHE: Dict[str, Any] = {"value": "", "expires": 0.0}


def _local_public_ip() -> str:
    """取本机直连出口 IP（带缓存），用于对比防假阳性。失败返回空串。"""
    now = time.time()
    if now < float(_LOCAL_IP_CACHE.get("expires", 0)):
        return str(_LOCAL_IP_CACHE.get("value", ""))
    value = ""
    try:
        req = urllib.request.Request(
            f"http://{config.EXIT_IP_HOST}{config.EXIT_IP_PATH}",
            headers={"User-Agent": "node-checker/3.0"},
        )
        # 必须直连：不能受 http_proxy / https_proxy 环境变量影响，否则拿到的可能不是本机出口 IP
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=5) as r:
            body = r.read().decode("utf-8", errors="replace")
        m = re.search(r"^ip=([0-9a-fA-F:.]+)\s*$", body, re.M)
        value = m.group(1) if m else ""
    except Exception:
        value = ""
    _LOCAL_IP_CACHE["value"] = value
    _LOCAL_IP_CACHE["expires"] = now + (600 if value else 120)
    return value


# --------------------------------------------------------------------------
# 主入口：端到端验证
# --------------------------------------------------------------------------


@dataclass
class KernelResult:
    """内核级检测结果。"""

    ok: bool = False
    reason: str = ""
    http_status: int = 0
    elapsed_ms: float = 0.0
    kernel: str = ""
    log_tail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok, "reason": self.reason, "http_status": self.http_status,
            "elapsed_ms": round(self.elapsed_ms, 1), "kernel": self.kernel,
        }


def _kernel_label(kernel: Dict[str, Any]) -> str:
    return f"{kernel.get('kind', '')} {kernel.get('version', '')}".strip()


def _check_via_port(
    node: NodeSpec,
    socks_port: int,
    timeout: float,
    kver: str,
    log_path: Optional[Path] = None,
    probe: Optional[ProbeTarget] = None,
) -> KernelResult:
    """在已启动的内核会话上，通过指定 SOCKS 端口验证一个节点。"""
    t0 = time.time()
    if node.type == "wireguard":
        timeout = max(timeout, 25.0)

    target = probe or parse_probe_url()
    res = _http_via_socks(
        socks_port, target.host, target.port, target.path, timeout,
        use_tls=target.use_tls,
    )
    elapsed = (time.time() - t0) * 1000

    if not res["ok"]:
        return KernelResult(ok=False, reason=res["reason"], elapsed_ms=elapsed,
                            kernel=kver, log_tail=_tail(log_path))

    status = res["status"]
    if status != target.expect_status:
        return KernelResult(
            ok=False,
            reason=f"目标返回 HTTP {status}（期望 {target.expect_status}）",
            http_status=status, elapsed_ms=elapsed, kernel=kver, log_tail=_tail(log_path),
        )

    # 防假阳性：确认流量真的走了节点出口，而不是本机直连
    exit_ip = _tunnel_exit_ip(socks_port, min(timeout, 6.0))
    if exit_ip:
        local_ip = _local_public_ip()
        if local_ip and exit_ip == local_ip:
            return KernelResult(
                ok=False,
                reason=f"疑似直连假阳性：隧道出口 IP 与本机相同（{exit_ip}）",
                elapsed_ms=elapsed, kernel=kver, log_tail=_tail(log_path),
            )

    return KernelResult(
        ok=True,
        reason=f"隧道内拿到 HTTP {status}" + (f"（出口 {exit_ip}）" if exit_ip else ""),
        http_status=status, elapsed_ms=elapsed, kernel=kver, log_tail=_tail(log_path),
    )


def verify_node(
    node: NodeSpec,
    kernel: Dict[str, Any],
    *,
    timeout: float = 8.0,
    startup_timeout: float = 6.0,
    probe: Optional[ProbeTarget] = None,
) -> KernelResult:
    """用真实内核端到端验证单个节点（独立内核实例）。"""
    kver = _kernel_label(kernel)

    ok, why = node_support(kernel, node)
    if not ok:
        return KernelResult(ok=False, reason=why, kernel=kver)

    if node.type == "wireguard":
        startup_timeout = max(startup_timeout, 8.0)

    try:
        with _kernel_session(
            node, kernel, startup_timeout=startup_timeout, log_prefix="nodecfg_"
        ) as sess:
            return _check_via_port(
                node, sess["socks_port"], timeout, kver, sess["log_path"], probe=probe,
            )
    except _KernelStartError as exc:
        return KernelResult(ok=False, reason=exc.reason, kernel=kver, log_tail=exc.log_tail)
    except Exception as exc:
        return KernelResult(ok=False, reason=f"检测异常: {type(exc).__name__}: {exc}", kernel=kver)


def _verify_chunk(
    chunk: List[NodeSpec],
    kernel: Dict[str, Any],
    *,
    timeout: float,
    startup_timeout: float,
    emit: Callable[[NodeSpec, KernelResult], None],
    should_stop: Optional[Callable[[], bool]],
    probe: Optional[ProbeTarget] = None,
) -> None:
    """验证一批节点：先尝试共享一个内核实例；失败则退回逐节点单实例。"""
    kver = _kernel_label(kernel)
    kind = kernel["kind"]
    try:
        ports = _free_ports(len(chunk))
    except Exception as exc:  # pragma: no cover
        for n in chunk:
            emit(n, KernelResult(ok=False, reason=f"端口分配失败: {exc}", kernel=kver))
        return

    st = startup_timeout
    if any(n.type == "wireguard" for n in chunk):
        st = max(st, 8.0)

    try:
        with _kernel_session_batch(
            chunk, kernel, ports, startup_timeout=st, log_prefix=f"batch_{kind}_"
        ) as sess:
            port_of = dict(zip((id(n) for n in chunk), ports))
            inner = max(4, min(len(chunk), 16))

            def test_one(node: NodeSpec) -> None:
                r = _check_via_port(
                    node, port_of[id(node)], timeout, kver, sess["log_path"], probe=probe,
                )
                emit(node, r)

            parallel_foreach(
                test_one, chunk, size=inner,
                should_stop=should_stop,
            )
        return
    except _KernelStartError:
        # 整批配置里有让内核拒绝的节点 → 退回逐节点验证，保证结果完整
        pass
    except Exception:
        pass

    def one(node: NodeSpec) -> None:
        r = verify_node(node, kernel, timeout=timeout, startup_timeout=startup_timeout, probe=probe)
        emit(node, r)

    parallel_foreach(one, chunk, size=min(len(chunk), 4), should_stop=should_stop)


def verify_nodes(
    nodes: List[NodeSpec],
    kernel: Dict[str, Any],
    *,
    timeout: float = 8.0,
    startup_timeout: float = 6.0,
    batch_size: int = 24,
    concurrency: int = 4,
    probe: Optional[ProbeTarget] = None,
    on_result: Optional[Callable[[NodeSpec, KernelResult], None]] = None,
    should_stop: Optional[Callable[[], bool]] = None,
) -> None:
    """批量端到端验证。

    对每个节点恰好回调一次 ``on_result(node, KernelResult)``（包括「内核不支持」的节点）。
    不在本函数内修改节点字段，由调用方决定如何落库。
    """
    kver = _kernel_label(kernel)
    target = probe or parse_probe_url()
    batch_size = max(1, int(batch_size))
    concurrency = max(1, int(concurrency))

    pending: List[NodeSpec] = []
    for n in nodes:
        ok, why = node_support(kernel, n)
        if ok:
            pending.append(n)
        elif on_result is not None:
            on_result(n, KernelResult(ok=False, reason=why, kernel=kver))
    if not pending:
        return

    chunks = [pending[i:i + batch_size] for i in range(0, len(pending), batch_size)]

    def run_chunk(chunk: List[NodeSpec]) -> None:
        done: set = set()

        def emit(node: NodeSpec, result: KernelResult) -> None:
            key = id(node)
            if key in done:
                return
            done.add(key)
            if on_result is not None:
                on_result(node, result)

        try:
            _verify_chunk(
                chunk, kernel, timeout=timeout, startup_timeout=startup_timeout,
                emit=emit, should_stop=should_stop, probe=target,
            )
        finally:
            # 被 should_stop 跳过的节点也要有结果，避免进度永远差几个
            for node in chunk:
                if id(node) not in done:
                    emit(node, KernelResult(ok=False, reason="用户中止", kernel=kver))

    parallel_foreach(run_chunk, chunks, size=concurrency, should_stop=should_stop)


# --------------------------------------------------------------------------
# 测速（Level 5）
# --------------------------------------------------------------------------

# 测速目标：(host, port, path, use_tls)
# 带宽测量在「隧道 socket 上做端到端 TLS」，与节点自身是否启用 TLS 无关。
SPEED_TARGETS = (
    ("cachefly.cachefly.net", 443, "/1mb.test", True),
    ("speed.cloudflare.com", 443, "/__down?bytes=8000000", True),
    ("proof.ovh.net", 80, "/files/1Mb.dat", False),
    ("speedtest.tele2.net", 80, "/1MB.zip", False),
)


def _speed_download(
    socks_port: int,
    host: str,
    port: int,
    path: str,
    *,
    use_tls: bool,
    deadline: float,
    timeout: float = 4.0,
) -> int:
    """经隧道下载，返回在 deadline 前读到的正文字节数。"""
    total = 0
    got_error: Optional[Exception] = None

    while time.time() < deadline:
        sock: Optional[socket.socket] = None
        try:
            remain = max(1.0, min(timeout, deadline - time.time()))
            sock = _socks_connect(socks_port, host, port, remain)
            if use_tls:
                sock = _wrap_tls(sock, host)
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                "User-Agent: Mozilla/5.0 (compatible; node-checker/3.0)\r\n"
                "Accept: */*\r\n"
                "Connection: close\r\n\r\n"
            ).encode()
            sock.sendall(req)

            header_done = False
            header_buf = b""
            while time.time() < deadline:
                interval = max(0.3, min(timeout, deadline - time.time()))
                sock.settimeout(interval)
                try:
                    chunk = sock.recv(65536)
                except socket.timeout:
                    break
                if not chunk:
                    break
                if not header_done:
                    header_buf += chunk
                    sep = header_buf.find(b"\r\n\r\n")
                    if sep < 0:
                        if len(header_buf) > 65536:
                            raise _SocksError("响应头过大")
                        continue
                    first = header_buf.split(b"\r\n", 1)[0].decode("iso-8859-1", "replace")
                    parts = first.split()
                    status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
                    if status not in (200, 206):
                        raise _SocksError(f"测速目标返回 HTTP {status}")
                    total += len(header_buf[sep + 4:])
                    header_done = True
                else:
                    total += len(chunk)
        except Exception as exc:
            got_error = exc
            if total > 0:
                break
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
        if total >= 64 * 1024 * 1024:
            break

    if total == 0:
        if got_error is not None:
            raise got_error
        raise _SocksError("下载无数据")
    return total


def speed_test(
    node: NodeSpec,
    kernel: Dict[str, Any],
    *,
    seconds: float = 6.0,
    probe: Optional[ProbeTarget] = None,
) -> Dict[str, Any]:
    """Level 5：真实性能测量。

    A. 大文件下载 → 真实 Mbps（同一内核实例依次尝试各测速站）
    B. 204 连发探测 → RTT + 抖动（测速站都不通时的降级方案）
    """
    ok, why = node_support(kernel, node)
    if not ok:
        return {"ok": False, "reason": why, "mbps": 0.0}

    target = probe or parse_probe_url()
    last_err = "测速站不可达"
    try:
        with _kernel_session(
            node, kernel, startup_timeout=6.0, log_prefix="nodespeed_"
        ) as sess:
            socks_port = sess["socks_port"]
            deadline = time.time() + max(1.0, seconds)
            for host, port, path, use_tls in SPEED_TARGETS:
                if time.time() >= deadline:
                    break
                t_target = time.time()
                try:
                    total = _speed_download(
                        socks_port, host, port, path,
                        use_tls=use_tls, deadline=deadline,
                    )
                except Exception as exc:
                    last_err = f"{host}: {str(exc)[:70]}"
                    continue
                dur = max(time.time() - t_target, 0.05)
                mbps = (total * 8 / 1e6) / dur
                return {
                    "ok": True,
                    "bytes": total,
                    "seconds": round(dur, 2),
                    "mbps": round(mbps, 2),
                    "target": host,
                    "measured": "bandwidth",
                }
    except _KernelStartError as exc:
        last_err = exc.reason
    except Exception as exc:
        last_err = f"{type(exc).__name__}: {str(exc)[:70]}"

    rtt = _rtt_probe(node, kernel, count=6, probe=target)
    if rtt["ok"]:
        rtt["measured"] = "rtt"
        rtt["mbps"] = 0.0
        rtt["target"] = target.host
        rtt["note"] = (
            f"测速站不可达（{last_err}），降级为 RTT 探测："
            f"平均 {rtt['avg_ms']:.0f}ms，抖动 {rtt['jitter_ms']:.0f}ms"
        )
        return rtt

    return {
        "ok": False,
        "reason": f"测速站全不通({last_err})且 RTT 探测也失败({rtt.get('reason', '')})",
        "mbps": 0.0,
    }


def _rtt_probe(
    node: NodeSpec,
    kernel: Dict[str, Any],
    *,
    count: int = 6,
    probe: Optional[ProbeTarget] = None,
) -> Dict[str, Any]:
    """连发若干次 204 探测，统计 RTT 与抖动（标准差）。"""
    target = probe or parse_probe_url()
    try:
        with _kernel_session(
            node, kernel, startup_timeout=6.0, log_prefix="nodertt_"
        ) as sess:
            rtts: List[float] = []
            for _ in range(count):
                t0 = time.time()
                r = _http_via_socks(
                    sess["socks_port"], target.host, target.port, target.path,
                    timeout=6.0, use_tls=target.use_tls,
                )
                if not r["ok"] or r.get("status") != target.expect_status:
                    return {"ok": False, "reason": r.get("reason", "非 204 响应")}
                rtts.append((time.time() - t0) * 1000)

            if len(rtts) < 2:
                return {"ok": False, "reason": "样本不足"}

            avg = sum(rtts) / len(rtts)
            var = sum((x - avg) ** 2 for x in rtts) / len(rtts)
            return {
                "ok": True,
                "samples": len(rtts),
                "avg_ms": round(avg, 1),
                "min_ms": round(min(rtts), 1),
                "max_ms": round(max(rtts), 1),
                "jitter_ms": round(var ** 0.5, 1),
            }
    except _KernelStartError as exc:
        return {"ok": False, "reason": exc.reason}
    except Exception as exc:
        return {"ok": False, "reason": str(exc)}
