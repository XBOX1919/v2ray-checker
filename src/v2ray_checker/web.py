"""节点检测 Web 服务（Flask + Socket.IO）。

职责
----
- 提供 Web UI（templates/index.html）与 JSON API
- 在进程内调用「五级漏斗 + 真实内核端到端验证」
- 通过 Socket.IO 实时推送状态，通过 /api/status 轮询兜底
- 把本次结果写入 result/ 目录（base64 订阅、明文 URI、JSON 报告）

接口
----
GET  /                           Web UI
GET  /api/health                 服务存活 / 版本 / 已启动内核 PID
GET  /api/status                 检测状态 + 日志（前端轮询，增量补齐日志）
POST /api/check                  按订阅检测   {urls: [...]} 或 {subscriptions: [{url}]}（自动拉取）
POST /api/check_nodes            按节点 URI 检测  {nodes: [...] | "多行文本", ...opts}
POST /api/stop                   停止当前任务
GET  /api/results                最近一次结构化结果（未检测时 has_result=false）
GET  /api/result_files           结果文件列表
GET  /api/result/<name>          下载结果文件
POST /api/clear_results          清空结果文件 + 面板 + 日志（运行中拒绝）
POST /api/clear_logs             仅清空日志
POST /api/validate               节点格式检查（v2rayN / Xray 共享链接规范）
GET  /api/subscriptions          订阅收藏（订阅链接 + 每条自己的拉取方式）
POST /api/subscriptions          保存订阅收藏 {items, channel_node}
GET  /api/kernels                可用内核清单（是否安装 / 版本 / 协议支持）
POST /api/kernels/download       开始下载最新内核 {kind, version?, proxy?}
GET  /api/kernels/download       当前下载任务进度
POST /api/shutdown               关闭服务（只结束本工具启动的内核）

安全 / 稳定说明
---------------
- 默认只监听 127.0.0.1（可用环境变量 V2CHECKER_HOST 覆盖）；Socket.IO 仅允许同源
- 安全响应头 + CSP + 请求体大小上限；下载接口防目录穿越
- 关闭服务 / 安装内核只结束本工具自己登记的内核 PID
- 节点数量不设上限：进度回调做节流、日志做防刷屏，大批量检测不拖慢界面
"""

from __future__ import annotations

import base64
import json
import logging
import os
import secrets
import sys
import time
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

import eventlet

# 必须在导入任何标准库网络模块之前完成 monkey_patch；__main__ 里已提前 patch 过则跳过
if not eventlet.patcher.is_monkey_patched("socket"):
    eventlet.monkey_patch()

from eventlet import Event as _Evt, Semaphore as _Sem, spawn as _gspawn  # noqa: E402
from flask import Flask, jsonify, render_template, request, send_file     # noqa: E402
from flask_socketio import SocketIO, emit                                 # noqa: E402

from . import __version__, config                                         # noqa: E402
from . import subscriptions as subs_store                                 # noqa: E402
from .funnel import run_funnel                                            # noqa: E402
from .kernels import (                                                    # noqa: E402
    KERNEL_INFO, KernelDownloadError, KernelNotFound, download_kernel,
    find_kernel, list_kernels,
)
from .kernel_probe import (  # noqa: E402
    active_pids, cleanup_active_kernels, cleanup_stale_tmpdirs, parse_probe_url, speed_test,
)
from .netutil import FetchError, fetch_subscription, mask_url              # noqa: E402
from .parsing import analyze_input, parse_subscription_checked            # noqa: E402
from .pipeline import (                                                   # noqa: E402
    apply_scores, build_report, dedupe_nodes, dedupe_valid, to_plain_list, to_v2rayn_subscription,
)

# --------------------------------------------------------------------------
# 配置
# --------------------------------------------------------------------------

HOST = os.environ.get("V2CHECKER_HOST", "127.0.0.1").strip() or "127.0.0.1"
try:
    PORT = int(os.environ.get("V2CHECKER_PORT", "5000"))
    if not (1 <= PORT <= 65535):
        raise ValueError
except ValueError:
    PORT = 5000

# 仅用于 Flask session（本项目不依赖 session），随机生成即可，不写死密钥
SECRET_KEY = os.environ.get("V2CHECKER_SECRET_KEY") or secrets.token_hex(32)

MAX_URLS = 50
MAX_URL_LEN = 4096
MAX_BODY_BYTES = 64 * 1024 * 1024
MAX_LOG_ENTRIES = 3000
DETAIL_LOG_LIMIT = 40          # 逐节点明细日志最多打印这么多条，避免几千节点刷屏

app = Flask(__name__)
app.config.update(
    SECRET_KEY=SECRET_KEY,
    MAX_CONTENT_LENGTH=MAX_BODY_BYTES,
    TEMPLATES_AUTO_RELOAD=False,
)
try:
    app.json.ensure_ascii = False
except Exception:
    pass

# 默认 cors_allowed_origins 仅同源；不要放开成 "*"
socketio = SocketIO(app, async_mode="eventlet")

RESULT_DIR = config.RESULT_DIR
RESULT_DIR.mkdir(parents=True, exist_ok=True)
TEMP_DIR = config.TEMP_DIR
TEMP_DIR.mkdir(parents=True, exist_ok=True)

# --------------------------------------------------------------------------
# 全局状态（必须用 eventlet 原生原语）
# --------------------------------------------------------------------------

_stop_flag = _Evt()
_lock = _Sem(1)
_t_start = 0.0
_job_parse_errors: List[Dict[str, Any]] = []


def _idle_status() -> Dict[str, Any]:
    return {
        "is_running": False,
        "progress": 0,
        "total_nodes": 0,
        "checked_nodes": 0,
        "valid_nodes": 0,
        "invalid_nodes": 0,
        "current_node": "",
        "log_messages": [],
        "start_time": None,
        "end_time": None,
        "elapsed": 0.0,
        "stage": "idle",
        "stage_detail": "空闲",
        "kernel": "",
        "kernel_selected": "",
        "last_error": "",
        "server_pid": os.getpid(),
    }


checking_status: Dict[str, Any] = _idle_status()


def _empty_result() -> Dict[str, Any]:
    return {
        "has_result": False,
        "funnel": {},
        "summary": None,
        "top": [],
        "failure_reasons": [],
        "parse_errors": [],
        "report_path": "",
        "sub_path": "",
        "plain_path": "",
        "kernel": "",
        "mode": "",
        "elapsed": 0.0,
        "generated_at": "",
        "total": 0,
    }


last_result: Dict[str, Any] = _empty_result()


def _status_payload(include_logs: bool = True) -> Dict[str, Any]:
    with _lock:
        base = dict(checking_status)
        if include_logs:
            base["log_messages"] = list(checking_status.get("log_messages", []))
        else:
            base.pop("log_messages", None)
    base["kernel_pids"] = active_pids()
    return base


def reset_status() -> None:
    global checking_status, _stop_flag, _t_start, _job_parse_errors
    _t_start = time.time()
    _job_parse_errors = []
    with _lock:
        checking_status = {
            "is_running": True,
            "progress": 0,
            "total_nodes": 0,
            "checked_nodes": 0,
            "valid_nodes": 0,
            "invalid_nodes": 0,
            "current_node": "",
            "log_messages": [],
            "start_time": datetime.now().isoformat(),
            "end_time": None,
            "elapsed": 0.0,
            "stage": "starting",
            "stage_detail": "正在解析输入...",
            "kernel": "",
            "kernel_selected": "",
            "last_error": "",
            "server_pid": os.getpid(),
        }
    # eventlet.Event 没有 clear()，只能换一个新实例
    _stop_flag = _Evt()


def _try_begin_job() -> bool:
    """原子地占住「运行中」标志，避免并发请求同时启动两个任务。"""
    global _stop_flag
    with _lock:
        if checking_status.get("is_running"):
            return False
        _stop_flag = _Evt()
        checking_status["is_running"] = True
        checking_status["stage"] = "starting"
        checking_status["stage_detail"] = "正在准备..."
        checking_status["start_time"] = datetime.now().isoformat()
        checking_status["end_time"] = None
        checking_status["progress"] = 0
        checking_status["total_nodes"] = 0
        checking_status["checked_nodes"] = 0
        checking_status["valid_nodes"] = 0
        checking_status["invalid_nodes"] = 0
        checking_status["current_node"] = ""
        checking_status["kernel"] = ""
        checking_status["kernel_selected"] = ""
        checking_status["elapsed"] = 0.0
        checking_status["log_messages"] = []
        checking_status["last_error"] = ""
        return True


def add_log(message: str, level: str = "info") -> None:
    """追加日志并推送。字段与前端约定一致：time / timestamp / message / level。"""
    ts = datetime.now().strftime("%H:%M:%S")
    entry = {"time": ts, "timestamp": ts, "message": message, "level": level}
    with _lock:
        logs = checking_status["log_messages"]
        logs.append(entry)
        if len(logs) > MAX_LOG_ENTRIES:
            checking_status["log_messages"] = logs[-MAX_LOG_ENTRIES:]
    socketio.emit("log", entry)


def push_status(**kw: Any) -> None:
    with _lock:
        checking_status.update(kw)
    socketio.emit("status", _status_payload(include_logs=False))


def _elapsed() -> float:
    return round(max(0.0, time.time() - _t_start), 1)


def _abort_job(message: str, detail: str = "") -> None:
    """任务早期失败：记录错误并恢复为空闲/错误状态，不让按钮卡在运行中。"""
    add_log(f"❌ {message}", "error")
    push_status(
        is_running=False,
        end_time=datetime.now().isoformat(),
        stage="error",
        stage_detail=detail or message,
        last_error=message,
        elapsed=_elapsed(),
    )


# --------------------------------------------------------------------------
# 请求解析 / 校验
# --------------------------------------------------------------------------


def _clamped_float(value: Any, default: float, low: float, high: float) -> float:
    try:
        v = float(value)
    except (TypeError, ValueError):
        return default
    if v != v:  # NaN
        return default
    return max(low, min(high, v))


def _clamped_int(value: Any, default: int, low: int, high: int) -> int:
    try:
        v = int(float(value))
    except (TypeError, ValueError):
        return default
    if v != v:  # NaN
        return default
    return max(low, min(high, v))


def _to_bool(value: Any, default: bool = False) -> bool:
    """宽松解析布尔值：兼容 true / false / "false" / 0 / 1 / "on"。"""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    s = str(value).strip().lower()
    if not s:
        return default
    return s not in ("0", "false", "no", "off")


def _extract_proxy(data: Dict[str, Any]) -> Optional[str]:
    proxy_raw = str(data.get("proxy") or "").strip()
    if not proxy_raw or proxy_raw.lower() == "none":
        return None
    try:
        p = urlsplit(proxy_raw)
        if p.scheme not in ("http", "https") or not p.hostname or not p.port:
            raise ValueError
        return f"{p.scheme}://{p.hostname}:{p.port}"
    except ValueError:
        raise ValueError("订阅代理格式应为 http://127.0.0.1:10808，或填 none 表示直连") from None


def _extract_opts(data: Dict[str, Any]) -> Dict[str, Any]:
    kernel = str(data.get("kernel") or "auto").strip().lower()
    if kernel not in ("auto", "sing-box", "xray"):
        raise ValueError("kernel 只能是 auto / sing-box / xray")
    return {
        "timeout": _clamped_float(data.get("timeout"), 3.0, 1.0, 15.0),
        "workers": _clamped_int(data.get("workers"), 64, 1, 256),
        "kernel_timeout": _clamped_float(data.get("kernel_timeout"), 8.0, 3.0, 30.0),
        "speed": _to_bool(data.get("speed", False)),
        "top": _clamped_int(data.get("top"), 10, 1, 100),
        "speed_seconds": _clamped_float(data.get("speed_seconds"), 6.0, 2.0, 30.0),
        "batch_size": _clamped_int(data.get("batch_size"), 24, 1, 64),
        "probe_url": parse_probe_url(data.get("probe_url")).url,
        "proxy": _extract_proxy(data),
        "kernel": kernel,
    }


def _safe_result_path(filename: str) -> Optional[Path]:
    """校验结果文件名并返回 result/ 内的真实路径；非法或越界返回 None。"""
    name = (filename or "").strip()
    if not name or name in (".", ".."):
        return None
    if "/" in name or "\\" in name or "\x00" in name:
        return None
    base = RESULT_DIR.resolve()
    try:
        target = (base / name).resolve()
    except OSError:
        return None
    try:
        if not target.is_relative_to(base):
            return None
    except ValueError:
        return None
    if target.parent != base:
        return None
    return target


def _node_text(data: Dict[str, Any]) -> str:
    raw_nodes = data.get("nodes", "")
    if isinstance(raw_nodes, list):
        return "\n".join(str(x) for x in raw_nodes)
    return str(raw_nodes or "")


# --------------------------------------------------------------------------
# HTTP 路由
# --------------------------------------------------------------------------

#: 监听这些地址表示用户主动把服务暴露到局域网 / 公网 → 不限定 Host 白名单
_WILDCARD_HOSTS = ("0.0.0.0", "::")


def _allowed_hosts() -> set:
    """允许访问 /api/* 的 Host 名（防 DNS rebinding）。

    额外域名（例如局域网访问用的机器名 / 内网 IP）可用环境变量
    ``V2CHECKER_ALLOWED_HOSTS=a.local,192.168.1.20`` 追加。
    """
    hosts = {"localhost", "127.0.0.1", "::1"}
    configured = HOST.strip().lower()
    if configured and configured not in _WILDCARD_HOSTS:
        hosts.add(configured)
    for extra in os.environ.get("V2CHECKER_ALLOWED_HOSTS", "").split(","):
        extra = extra.strip().lower()
        if extra:
            hosts.add(extra)
    return hosts


def _host_only(value: str) -> str:
    """从 Host 头 / URL netloc 里取出主机名（去掉端口与 IPv6 方括号）。"""
    h = (value or "").strip().lower()
    if h.startswith("["):
        end = h.find("]")
        return h[1:end] if end > 0 else h
    if h.count(":") == 1:
        return h.split(":", 1)[0]
    return h


def _origin_host(origin: str) -> str:
    try:
        return _host_only(urlsplit(origin).netloc)
    except ValueError:
        return ""


def _origin_allowed(origin: str) -> bool:
    ohost = _origin_host(origin)
    if not ohost:
        return False
    if ohost in _allowed_hosts():
        return True
    # 监听 0.0.0.0 / :: 时，允许与当前请求 Host 一致的同源请求（局域网访问）
    if HOST.lower() in _WILDCARD_HOSTS:
        return ohost == _host_only(request.headers.get("Host", ""))
    return False


@app.before_request
def _guard_local_api():
    """防 CSRF / DNS rebinding：/api/* 只接受本机回环 Host 与同源写请求。

    浏览器允许任何网页向 http://127.0.0.1:5000 发「简单请求」（form / no-cors fetch），
    若只靠默认同源策略，恶意网页可以悄悄触发 /api/shutdown、/api/clear_results、
    覆盖订阅收藏等写接口；DNS rebinding 还能读走 /api/subscriptions 里的订阅 token。
    这里对 /api/* 统一校验：
    - Host 必须在白名单（localhost / 127.0.0.1 / ::1 / 配置的监听地址 / V2CHECKER_ALLOWED_HOSTS）；
    - 非只读请求若带 Origin / Sec-Fetch-Site，必须是同源。
    """
    if not request.path.startswith("/api/"):
        return None
    if HOST.lower() not in _WILDCARD_HOSTS:
        host = _host_only(request.headers.get("Host", ""))
        if host and host not in _allowed_hosts():
            return jsonify({"success": False, "message": "拒绝访问：Host 不在允许列表内"}), 403
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        if request.headers.get("Sec-Fetch-Site", "").strip().lower() == "cross-site":
            return jsonify({"success": False, "message": "拒绝访问：不接受跨站请求"}), 403
        origin = request.headers.get("Origin", "").strip()
        if origin and not _origin_allowed(origin):
            return jsonify({"success": False, "message": "拒绝访问：不接受跨站来源"}), 403
    return None


@app.after_request
def _security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; "
        "img-src 'self' data:; base-uri 'self'; frame-ancestors 'none'",
    )
    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.errorhandler(404)
def _err_404(e):
    if request.path.startswith("/api/"):
        return jsonify({"success": False, "message": "接口不存在"}), 404
    return e


@app.errorhandler(413)
def _err_413(e):
    return jsonify({"success": False, "message": "请求内容过大"}), 413


@app.errorhandler(500)
def _err_500(e):  # pragma: no cover
    if request.path.startswith("/api/"):
        return jsonify({"success": False, "message": "服务器内部错误，请查看 logs/server.log"}), 500
    return "Internal Server Error", 500


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/health")
def health():
    return jsonify({
        "ok": True,
        "version": __version__,
        "pid": os.getpid(),
        "kernel_pids": active_pids(),
        "is_running": bool(checking_status.get("is_running")),
        "probe_url": parse_probe_url().url,
        "probe_urls": list(config.PUBLIC_PROBE_URLS),
    })


@app.route("/api/status")
def get_status():
    return jsonify(_status_payload(include_logs=True))


@app.route("/api/results")
def get_results():
    return jsonify(last_result)


@app.route("/api/result_files")
def get_result_files():
    files = []
    for f in sorted(RESULT_DIR.glob("*"), key=lambda x: -x.stat().st_mtime):
        if not f.is_file():
            continue
        name = f.name
        if name.startswith("sub_"):
            kind = "sub"
        elif name.startswith("valid_"):
            kind = "valid"
        elif name.startswith("report_"):
            kind = "report"
        else:
            kind = "other"
        try:
            stat = f.stat()
        except OSError:
            continue
        files.append({
            "name": name,
            "kind": kind,
            "size": stat.st_size,
            "modified": datetime.fromtimestamp(stat.st_mtime).isoformat(),
        })
    return jsonify(files)


@app.route("/api/result/<path:filename>")
def download_result(filename: str):
    target = _safe_result_path(filename)
    if target is None:
        return jsonify({"success": False, "message": "非法文件名"}), 400
    if not target.is_file():
        return jsonify({"success": False, "message": "文件不存在"}), 404
    return send_file(target, as_attachment=True, download_name=target.name, max_age=0)


@app.route("/api/validate", methods=["POST"])
def validate_input():
    """格式检查：按 v2rayN / Xray 共享链接规范检查粘贴的节点文本。"""
    data = request.get_json(silent=True) or {}
    text = _node_text(data)
    if not text.strip():
        return jsonify({"success": False, "message": "请先粘贴节点 URI"}), 400
    try:
        report = analyze_input(text)
    except Exception as exc:  # pragma: no cover - 防御
        return jsonify({"success": False, "message": f"格式检查失败：{type(exc).__name__}"}), 400
    report["success"] = True
    return jsonify(report)


@app.route("/api/check", methods=["POST"])
def start_check():
    """按订阅检测。

    请求体（两种都支持，v3.3 起订阅统一走「自动」拉取链路，不再需要 mode / proxy）：

    - ``{"subscriptions": [{"url": "https://..."}]}``
    - ``{"urls": ["https://..."]}``（旧格式）

    自动链路：直连 → 订阅代理（设置里的 proxy，可留空）→ 已验证节点（通道节点 / 最近可用节点）。
    """
    data = request.get_json(silent=True) or {}

    items: List[Dict[str, Any]] = []
    raw_subs = data.get("subscriptions")
    if isinstance(raw_subs, list) and raw_subs:
        for i, sub in enumerate(raw_subs, 1):
            if not isinstance(sub, dict):
                return jsonify({"success": False, "message": f"第 {i} 条订阅格式错误"}), 400
            url = str(sub.get("url") or "").strip()
            err = _validate_sub_url(url)
            if err:
                return jsonify({"success": False, "message": f"第 {i} 条订阅：{err}"}), 400
            items.append({"url": url})
    else:
        raw_urls = data.get("urls", [])
        if isinstance(raw_urls, str):
            raw_urls = raw_urls.splitlines()
        if not isinstance(raw_urls, list):
            return jsonify({"success": False, "message": "urls 格式错误"}), 400
        for raw in raw_urls:
            u = str(raw).strip()
            if not u or u.startswith("#"):
                continue
            err = _validate_sub_url(u)
            if err:
                return jsonify({"success": False, "message": err}), 400
            items.append({"url": u})

    if not items:
        return jsonify({"success": False, "message": "请至少填写一个订阅链接"}), 400
    if len(items) > MAX_URLS:
        return jsonify({"success": False, "message": f"订阅链接最多 {MAX_URLS} 个"}), 400

    try:
        opts = _extract_opts(data)
    except ValueError as exc:
        return jsonify({"success": False, "message": str(exc)}), 400

    if not _try_begin_job():
        return jsonify({"success": False, "message": "已有检测任务在运行"}), 409

    _gspawn(_run_by_url, items, opts)
    return jsonify({"success": True, "message": f"已开始检测 {len(items)} 个订阅"})


def _validate_sub_url(u: str) -> str:
    """校验订阅链接；合法返回空串，否则返回错误信息。"""
    if len(u) > MAX_URL_LEN:
        return "订阅链接过长"
    try:
        p = urlsplit(u)
        host = p.hostname
        _ = p.port             # 端口非法（非数字 / 越界）会在这里抛 ValueError
    except ValueError:
        return "订阅链接格式错误"
    if p.scheme not in ("http", "https") or not host:
        return f"订阅链接格式错误: {u[:60]}"
    return ""


@app.route("/api/check_nodes", methods=["POST"])
def start_nodes_check():
    data = request.get_json(silent=True) or {}
    text = _node_text(data)
    if not text.strip():
        return jsonify({"success": False, "message": "请粘贴节点 URI"}), 400
    if len(text.encode("utf-8", errors="ignore")) > MAX_BODY_BYTES:
        return jsonify({"success": False, "message": "节点内容过大"}), 400

    try:
        opts = _extract_opts(data)
    except ValueError as exc:
        return jsonify({"success": False, "message": str(exc)}), 400

    if not _try_begin_job():
        return jsonify({"success": False, "message": "已有检测任务在运行"}), 409

    _gspawn(_run_by_nodes, text, opts)
    return jsonify({"success": True, "message": "已开始检测"})


@app.route("/api/stop", methods=["POST"])
def stop_check():
    if not checking_status.get("is_running"):
        return jsonify({"success": False, "message": "当前没有运行中的任务"})
    if not _stop_flag.ready():
        _stop_flag.send()
    add_log("⏹️ 已请求停止，等待正在检测的节点收尾…", "warning")
    push_status(stage="stopping", stage_detail="正在停止…")
    return jsonify({"success": True, "message": "正在停止"})


@app.route("/api/clear_logs", methods=["POST"])
def clear_logs():
    with _lock:
        checking_status["log_messages"] = []
    return jsonify({"success": True, "message": "日志已清空"})


@app.route("/api/clear_results", methods=["POST"])
def clear_results():
    global last_result
    if checking_status.get("is_running"):
        return jsonify({"success": False, "message": "检测进行中，请先停止检测再清空"}), 409

    deleted = 0
    failed: List[str] = []
    for f in list(RESULT_DIR.iterdir()):
        if not f.is_file():
            continue
        try:
            f.unlink()
            deleted += 1
        except OSError:
            failed.append(f.name)

    last_result = _empty_result()
    with _lock:
        checking_status.clear()
        checking_status.update(_idle_status())
    socketio.emit("status", _status_payload(include_logs=False))
    socketio.emit("results", last_result)

    if failed:
        msg = f"已删除 {deleted} 个文件，{len(failed)} 个文件删除失败（可能被占用）"
        return jsonify({"success": False, "message": msg, "deleted": deleted, "failed": failed})
    return jsonify({
        "success": True,
        "message": f"已清空 {deleted} 个结果文件",
        "deleted": deleted,
        "failed": [],
    })


# --------------------------------------------------------------------------
# 订阅收藏（保存订阅链接与各自的拉取方式）
# --------------------------------------------------------------------------


@app.route("/api/subscriptions", methods=["GET"])
def api_subscriptions_get():
    store = subs_store.load_store()
    return jsonify({
        "success": True,
        "items": store["items"],
        "channel_node": store["channel_node"],
    })


@app.route("/api/subscriptions", methods=["POST"])
def api_subscriptions_save():
    """整份保存订阅收藏：{items: [...], channel_node: "节点 URI 或空"}。"""
    data = request.get_json(silent=True) or {}
    store, err = subs_store.normalize_store(data)
    if store is None:
        return jsonify({"success": False, "message": err or "订阅收藏格式错误"}), 400
    try:
        subs_store.save_store(store)
    except OSError as exc:
        return jsonify({"success": False, "message": f"保存失败：{exc}"}), 500
    add_log(f"💾 订阅收藏已保存：{len(store['items'])} 条订阅", "info")
    return jsonify({
        "success": True,
        "items": store["items"],
        "channel_node": store["channel_node"],
        "message": f"已保存 {len(store['items'])} 个订阅",
    })


# --------------------------------------------------------------------------
# 内核管理接口
# --------------------------------------------------------------------------

_dl_state: Dict[str, Any] = {
    "running": False, "kind": "", "phase": "", "percent": 0,
    "message": "", "error": "", "result": None,
    "started_at": "", "finished_at": "",
}


@app.route("/api/kernels", methods=["GET"])
def api_kernels():
    return jsonify({"success": True, "kernels": list_kernels(), "version": __version__})


def _download_state_payload() -> Dict[str, Any]:
    return dict(_dl_state)


def _run_kernel_download(kind: str, version: str, proxy: Optional[str]) -> None:
    def on_event(phase: str, percent: int, message: str) -> None:
        _dl_state.update(phase=phase, percent=int(percent), message=message)
        socketio.emit("kernel_download", _download_state_payload())

    try:
        result = download_kernel(kind, version=version, proxy=proxy, on_event=on_event)
        _dl_state.update(phase="done", percent=100, message=f"{kind} {result.get('version')} 安装完成",
                         result=result, error="")
        add_log(f"✅ 内核已更新：{kind} {result.get('version')}（{result.get('path')}）", "success")
    except KernelDownloadError as exc:
        _dl_state.update(phase="error", error=str(exc), message=str(exc))
        add_log(f"❌ 内核安装失败：{exc}", "error")
    except Exception as exc:  # pragma: no cover - 防御
        msg = f"{type(exc).__name__}: {exc}"
        _dl_state.update(phase="error", error=msg, message=msg)
        add_log(f"❌ 内核安装异常：{msg}", "error")
    finally:
        _dl_state["running"] = False
        _dl_state["finished_at"] = datetime.now().isoformat()
        socketio.emit("kernel_download", _download_state_payload())


@app.route("/api/kernels/download", methods=["POST"])
def api_kernel_download_start():
    data = request.get_json(silent=True) or {}
    kind = str(data.get("kind") or "").strip().lower()
    if kind not in KERNEL_INFO:
        return jsonify({"success": False, "message": "kind 只能是 sing-box 或 xray"}), 400
    version = str(data.get("version") or "latest").strip()
    try:
        proxy = _extract_proxy(data)
    except ValueError as exc:
        return jsonify({"success": False, "message": str(exc)}), 400
    if _dl_state.get("running"):
        return jsonify({"success": False, "message": "已有内核下载任务在进行，请稍候"}), 409
    if checking_status.get("is_running"):
        return jsonify({"success": False, "message": "检测进行中，请先停止检测再更新内核"}), 409
    _dl_state.update({
        "running": True, "kind": kind, "phase": "meta", "percent": 0,
        "message": "正在准备下载…", "error": "", "result": None,
        "started_at": datetime.now().isoformat(), "finished_at": "",
    })
    socketio.emit("kernel_download", _download_state_payload())
    _gspawn(_run_kernel_download, kind, version, proxy)
    return jsonify({"success": True, "message": f"开始下载最新版 {kind}", "task": _download_state_payload()})


@app.route("/api/kernels/download", methods=["GET"])
def api_kernel_download_status():
    return jsonify(_download_state_payload())


@app.route("/api/shutdown", methods=["POST"])
def shutdown():
    add_log("🛑 正在从 Web UI 关闭服务…", "warning")
    if not _stop_flag.ready():
        try:
            _stop_flag.send()
        except Exception:
            pass
    # 只结束本工具登记的内核进程，绝不按进程名误杀用户自己的客户端
    killed = cleanup_active_kernels()

    def _exit_later():
        time.sleep(0.5)
        os._exit(0)

    _gspawn(_exit_later)
    return jsonify({
        "success": True,
        "message": f"服务正在关闭（已结束 {killed} 个内核进程）",
    })


@socketio.on("connect")
def handle_connect():
    emit("status", _status_payload(include_logs=False))


# --------------------------------------------------------------------------
# 核心执行
# --------------------------------------------------------------------------


def _record_parse_errors(errors: List[Dict[str, Any]], prefix: str = "") -> None:
    """把解析失败行聚合进本次任务的 parse_errors（最多保留前 200 条明细）。"""
    if not errors:
        return
    c: Counter = Counter()
    for e in errors:
        c[e.get("reason", "未知")] += 1
    for reason, count in c.items():
        _job_parse_errors.append({"reason": reason, "count": count})


def _channel_kernel(opts: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """拉取通道（走已验证节点）用的内核：优先用户选择的内核，失败时自动回退。"""
    try:
        return find_kernel(opts.get("kernel", "auto"))
    except KernelNotFound:
        return None


def _short_err(exc: BaseException) -> str:
    """把异常压成一行短说明（日志里用）。"""
    text = str(exc).strip().splitlines()[0] if str(exc).strip() else ""
    return f"{type(exc).__name__}: {text[:120]}" if text else type(exc).__name__


def _fetch_auto(url: str, proxy: Optional[str], store: Dict[str, Any],
                kernel: Optional[Dict[str, Any]]):
    """订阅「自动」拉取链路：直连 → 订阅代理 → 已验证节点。

    每一步都要求「拿到内容 + 解析出至少 1 个节点」才算成功；否则自动尝试下一步。
    返回 ``(nodes, parse_errors, stats, via)``；三级都失败抛 :class:`FetchError`（带每一步的原因）。
    """
    reasons: List[str] = []

    # ① 直连
    try:
        content = fetch_subscription(url, proxy=None, timeout=25.0, strict=True)
        got, errors, stats = parse_subscription_checked(content)
        if got:
            return got, errors, stats, "直连"
        reasons.append("直连: 内容里没有可解析的节点")
    except Exception as exc:
        reasons.append(f"直连: {_short_err(exc)}")

    # ② 订阅代理（设置里填了才试）
    if proxy:
        try:
            content = fetch_subscription(url, proxy=proxy, timeout=25.0, strict=True)
            got, errors, stats = parse_subscription_checked(content)
            if got:
                return got, errors, stats, f"订阅代理 {proxy}"
            reasons.append("代理: 内容里没有可解析的节点")
        except Exception as exc:
            reasons.append(f"代理: {_short_err(exc)}")
    else:
        reasons.append("代理: 未填写，跳过")

    # ③ 已验证节点（手动通道节点 或 最近一次检测结果里的可用节点）
    try:
        content, used = subs_store.fetch_with_channel(
            url, store, RESULT_DIR, kernel=kernel, timeout=25.0)
        got, errors, stats = parse_subscription_checked(content)
        if got:
            return got, errors, stats, f"已验证节点（{used}）"
        reasons.append("已验证节点: 内容里没有可解析的节点")
    except Exception as exc:
        reasons.append(f"已验证节点: {_short_err(exc)}")

    raise FetchError("三种方式都失败 → " + "；".join(reasons))


def _collect(items: List[Dict[str, Any]], opts: Dict[str, Any]) -> List:
    """逐条拉取订阅并解析节点（统一走「直连 → 订阅代理 → 已验证节点」自动链路）。"""
    nodes = []
    proxy = opts.get("proxy")
    store = subs_store.load_store()
    kernel = _channel_kernel(opts)
    for it in items:
        if _stop_flag.ready():
            break
        url = it["url"]
        add_log(f"📥 拉取订阅 {mask_url(url)}（自动：直连 → 代理 → 已验证节点）", "info")
        try:
            got, errors, _stats, via = _fetch_auto(url, proxy, store, kernel)
            _record_parse_errors(errors)
            msg = f"✅ 通过「{via}」拉取成功，解析 {len(got)} 个节点"
            if errors:
                msg += f"（{len(errors)} 行无法解析）"
            add_log(msg, "success")
            nodes.extend(got)
        except FetchError as exc:
            add_log(f"❌ 订阅不可用：{str(exc)[:300]}", "error")
        except Exception as exc:
            add_log(f"❌ 订阅失败：{type(exc).__name__}: {str(exc)[:200]}", "error")
    return nodes


def _classify_failure(nodes: List) -> List[Dict[str, Any]]:
    """把失败原因聚合成排行，供前端展示。"""
    c: Counter = Counter()
    for n in nodes:
        if n.valid:
            continue
        r = n.reason or ""
        if "用户中止" in r:
            key = "用户中止"
        elif "假阳性" in r:
            key = "疑似直连（出口 IP 与本机相同）"
        elif "TCP" in r:
            key = "TCP 不通"
        elif "TLS" in r:
            key = "TLS 握手失败"
        elif "CONNECT 被拒" in r:
            key = "隧道握手被拒（节点失效或参数错）"
        elif "无响应" in r:
            key = "隧道建立但目标无响应（出口受限）"
        elif "超时" in r:
            key = "请求超时"
        elif "uuid" in r:
            key = "uuid 格式非法"
        elif "内核启动" in r or "未就绪" in r:
            key = "内核未能启动"
        elif "不支持" in r:
            key = r[:48]
        else:
            key = (r[:36] or "未知")
        c[key] += 1
    return [{"reason": k, "count": v} for k, v in c.most_common(12)]


def _finalize(nodes: List, kernel_info: Dict[str, Any], opts: Dict[str, Any],
              mode: str, elapsed: float) -> None:
    """打分、排序、写文件、推送最终结果。"""
    global last_result, _job_parse_errors

    nodes = apply_scores(nodes)
    # 按「连接身份」再去重一次（同节点换名 / IP 与域名混用 / 参数顺序不同等），
    # 被合并的重复节点会标记为「重复节点」，保证结果 / 报告 / 导出文件里的可用数一致。
    working = dedupe_valid(nodes)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    # ---- TOP 排行 ----
    top = []
    for i, n in enumerate(working[:50], 1):
        top.append({
            "rank": i,
            "label": n.label,
            "address": n.address,
            "port": n.port,
            "type": n.type,
            "network": n.network,
            "score": n.score,
            "latency": round(n.latency, 1),
            "jitter": round(n.jitter_ms, 1),
            "mbps": n.mbps,
            "speed_mode": n.speed_mode,
            "remark": n.remark,
        })

    # ---- 写文件（只导出通过内核验证的节点）----
    sub_name = plain_name = ""
    if working:
        plain_text = to_plain_list(nodes)
        sub_text = to_v2rayn_subscription(nodes)
        if plain_text:
            plain_name = f"valid_{stamp}.txt"
            (RESULT_DIR / plain_name).write_text(plain_text + "\n", encoding="utf-8")

            # 自检：订阅文件必须是明文列表的 base64，否则不写出坏文件
            try:
                decoded = base64.b64decode(sub_text).decode("utf-8")
            except Exception:
                decoded = ""
            if decoded == plain_text:
                sub_name = f"sub_{stamp}.txt"
                (RESULT_DIR / sub_name).write_text(sub_text, encoding="utf-8")
            else:
                add_log("⚠️ 订阅内容自检未通过，已跳过写入 sub 文件", "error")

    rep_name = f"report_{stamp}.json"
    report = build_report(
        nodes, kernel_version=kernel_info.get("version_str", ""), elapsed=elapsed,
    )
    (RESULT_DIR / rep_name).write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    # 解析失败原因聚合
    agg: Dict[str, int] = {}
    for pe in _job_parse_errors:
        agg[pe["reason"]] = agg.get(pe["reason"], 0) + pe["count"]
    parse_errors = [{"reason": k, "count": v} for k, v in sorted(agg.items(), key=lambda kv: -kv[1])]

    last_result = {
        "has_result": True,
        "funnel": report["funnel"],
        "summary": report["summary"],
        "top": top,
        "failure_reasons": _classify_failure(nodes),
        "parse_errors": parse_errors,
        "report_path": rep_name,
        "sub_path": sub_name,
        "plain_path": plain_name,
        "kernel": kernel_info.get("version_str", ""),
        "mode": mode,
        "elapsed": round(elapsed, 1),
        "generated_at": report["generated_at"],
        "total": len(nodes),
    }

    # ---- 日志摘要 ----
    add_log("─" * 46, "info")
    if kernel_info.get("version_str") and kernel_info.get("version_str") != "未启用":
        add_log(f"总节点 {len(nodes)}｜★真实可用 {len(working)}", "success")
    else:
        add_log(f"总节点 {len(nodes)}｜初判可用（仅 TCP+TLS，未验证）{len(working)}", "warning")
    add_log(
        f"TCP 通 {report['summary']['tcp_ok']}｜TLS 通 {report['summary']['tls_ok']}",
        "info",
    )
    if working:
        add_log(
            f"🏆 TOP1 {working[0].label} 评分 {working[0].score:.0f}"
            f"（{working[0].latency:.0f}ms）",
            "success",
        )
    for fr in last_result["failure_reasons"][:6]:
        add_log(f"  × {fr['count']:>4} {fr['reason']}", "warning")
    if parse_errors:
        add_log(f"  × 未解析行 {sum(p['count'] for p in parse_errors)}（格式不符合 v2ray 链接规范）", "warning")
    add_log(f"⏱️ 总耗时 {elapsed:.1f}s", "info")

    push_status(
        progress=100,
        checked_nodes=len(nodes),
        total_nodes=len(nodes),
        valid_nodes=len(working),
        invalid_nodes=len(nodes) - len(working),
        current_node="完成",
        elapsed=round(elapsed, 1),
        stage="done",
        stage_detail=f"检测完成，耗时 {elapsed:.1f}s",
        is_running=False,
        end_time=datetime.now().isoformat(),
    )
    socketio.emit("results", last_result)


def _fail_job(exc: BaseException) -> None:
    """任务异常终止：记录日志并把状态恢复为「未运行」，避免按钮卡在检测中。"""
    add_log(f"❌ 检测异常终止：{type(exc).__name__}: {exc}", "error")
    push_status(
        is_running=False,
        end_time=datetime.now().isoformat(),
        stage="error",
        stage_detail=f"检测异常终止：{type(exc).__name__}",
        last_error=f"{type(exc).__name__}: {exc}",
        elapsed=_elapsed(),
    )


def _run_by_url(items: List[Dict[str, Any]], opts: Dict[str, Any]) -> None:
    try:
        reset_status()
        add_log("🚀 开始订阅检测（真实内核验证）", "success")
        push_status(kernel_selected=opts.get("kernel", "auto"))

        nodes = _collect(items, opts)
        if not nodes:
            _abort_job("未取到任何节点", detail="未取到任何节点（订阅拉取失败或内容为空）")
            return

        nodes = dedupe_nodes(nodes)
        add_log(f"✅ 去重后共 {len(nodes)} 个节点", "success")
        push_status(total_nodes=len(nodes))
        _execute(nodes, opts, "url")
    except Exception as exc:  # 任何环节异常都不能把按钮卡在「检测中」
        _fail_job(exc)


def _run_by_nodes(text: str, opts: Dict[str, Any]) -> None:
    try:
        reset_status()
        add_log("🚀 开始节点检测（真实内核验证）", "success")
        push_status(kernel_selected=opts.get("kernel", "auto"))

        nodes, errors, stats = parse_subscription_checked(text)
        _record_parse_errors(errors)
        if errors:
            add_log(
                f"⚠️ 有 {stats['failed']} 行不符合 v2ray 链接格式（将跳过；可点「格式检查」查看原因）",
                "warning",
            )
        if not nodes:
            _abort_job("没有解析到有效节点，请检查格式",
                       detail="没有解析到有效节点（可点「格式检查」查看原因）")
            return

        deduped = dedupe_nodes(nodes)
        add_log(f"✅ 解析到 {len(nodes)} 个节点，去重后 {len(deduped)} 个", "success")
        push_status(total_nodes=len(deduped))
        _execute(deduped, opts, "nodes")
    except Exception as exc:
        _fail_job(exc)


def _execute(nodes: List, opts: Dict[str, Any], mode: str) -> None:
    try:
        _execute_inner(nodes, opts, mode)
    except Exception as exc:  # 保证任何异常都不会把按钮卡在「检测中」
        _fail_job(exc)


def _execute_inner(nodes: List, opts: Dict[str, Any], mode: str) -> None:
    # ---- 内核（支持切换：auto / sing-box / xray）----
    selected = opts.get("kernel", "auto")
    kernel: Optional[Dict[str, Any]] = None
    try:
        kernel = find_kernel(selected)
        version_str = f"{kernel['kind']} {kernel['version']}"
        add_log(f"内核：{version_str}（选择：{selected}）", "info")
        push_status(kernel=version_str, stage="kernel", stage_detail=f"已加载 {version_str}")
        kernel_info = {"version_str": version_str}
    except KernelNotFound as exc:
        if selected != "auto":
            _abort_job(f"未找到指定内核 {selected}：{exc}",
                       detail=f"未找到指定内核 {selected}，可在「内核管理」里下载")
            return
        add_log(f"⚠️ {exc}", "warning")
        add_log("回退到「仅 TCP+TLS」模式 —— 结果含假阳性，仅供参考", "warning")
        kernel = None
        kernel_info = {"version_str": "未启用"}

    # ---- 目标 ----
    try:
        probe = parse_probe_url(opts.get("probe_url"))
    except ValueError as exc:
        _abort_job(str(exc))
        return
    opts["probe_url"] = probe.url
    add_log(f"检测目标：{probe.url}", "info")

    # ---- 进度回调：每个节点恰好计数一次；批量时做节流与防刷屏 ----
    valid_box = [0]
    seen_stages: set = set()
    detail_logs = [0]
    last_push = [0.0]
    step_lock = _Sem(1)

    def progress_cb(done: int, total: int, stage: str) -> None:
        s = str(stage)
        short = s.split(":", 1)[0]
        with step_lock:
            if "✅" in s:
                valid_box[0] += 1
            valid_now = valid_box[0]
            need_stage_log = short not in seen_stages
            if need_stage_log:
                seen_stages.add(short)
            detail = ""
            if ("❌" in s or "✅" in s) and detail_logs[0] < DETAIL_LOG_LIMIT:
                detail_logs[0] += 1
                detail = f"[{done}/{total}] {s}"
                if detail_logs[0] == DETAIL_LOG_LIMIT:
                    detail_more = True
                else:
                    detail_more = False
            else:
                detail_more = False
        if need_stage_log:
            add_log(f"▶ 进入阶段 {short}（已完成 {done}/{total}）", "info")
        if detail:
            level = "success" if "✅" in s else "warning"
            add_log(detail, level)
        if detail_more:
            add_log("…节点较多，后续明细不再逐条显示（完整结果见结果报告）", "info")

        now = time.time()
        if done == total or now - last_push[0] >= 0.25:
            last_push[0] = now
            pct = int(done * 90 / total) if total else 0
            push_status(
                progress=max(0, min(90, pct)),
                checked_nodes=done,
                total_nodes=total,
                valid_nodes=valid_now,
                invalid_nodes=max(0, done - valid_now),
                current_node=short,
                stage=short if short else "running",
                stage_detail=f"{short} · {done}/{total}" + (" · " + s.split("·", 1)[-1].strip()[:70] if "·" in s else ""),
                elapsed=_elapsed(),
            )

    # ---- 漏斗 ----
    nodes = run_funnel(
        nodes,
        kernel=kernel,
        workers=opts["workers"],
        tcp_timeout=opts["timeout"],
        tls_timeout=max(2.0, opts["timeout"] + 1.0),
        kernel_timeout=opts["kernel_timeout"],
        batch_size=opts["batch_size"],
        probe=probe,
        stop_flag=_stop_flag,
        on_progress=progress_cb,
    )

    # ---- 测速（仅 TOP N：按当前评分（延迟/稳定性）排序后取前 N）----
    if opts["speed"] and kernel:
        nodes = apply_scores(nodes)
        pool = [n for n in nodes if n.accepted][: opts["top"]]
        if pool:
            add_log(
                f"⏱️ 测速 TOP {len(pool)}（每节点 {opts['speed_seconds']:.0f}s）",
                "info",
            )
            total_pool = len(pool)
            for i, n in enumerate(pool, 1):
                if _stop_flag.ready():
                    add_log("⏹️ 测速已中止", "warning")
                    break
                push_status(
                    stage="L5",
                    stage_detail=f"测速 {i}/{total_pool}：{n.label}",
                    current_node=f"测速 {i}/{total_pool}",
                    elapsed=_elapsed(),
                )
                r = speed_test(n, kernel, seconds=opts["speed_seconds"], probe=probe)
                if r.get("ok"):
                    n.speed_mode = r.get("measured", "bandwidth")
                    n.mbps = r.get("mbps", 0.0)
                    n.speed_bytes = r.get("bytes", 0)
                    n.jitter_ms = r.get("jitter_ms", 0.0)
                    n.stage = "L5"
                    if n.speed_mode == "rtt" and r.get("note"):
                        add_log(f"  {n.label[:30]} {r['note']}", "info")
                    else:
                        add_log(
                            f"  {n.label[:30]} {r.get('mbps', 0):.2f} Mbps "
                            f"（{r.get('target', '')}）",
                            "success",
                        )
                else:
                    add_log(f"  {n.label[:30]} 测速失败：{str(r.get('reason', ''))[:80]}", "warning")
                pct = 90 + int(10 * i / total_pool)
                push_status(progress=min(99, pct), elapsed=_elapsed())

    elapsed = time.time() - _t_start
    _finalize(nodes, kernel_info, opts, mode, elapsed)


# --------------------------------------------------------------------------
# 入口
# --------------------------------------------------------------------------


# --------------------------------------------------------------------------
# 退出清理：关闭控制台窗口 / Ctrl+C / 系统关机 时回收内核，不留残留
# --------------------------------------------------------------------------

_ctrl_handler_ref = None      # 保持引用，避免回调被 GC


def install_exit_handlers() -> None:
    """注册进程退出钩子。

    Windows：SetConsoleCtrlHandler 捕获 CTRL_CLOSE_EVENT（关闭 cmd 窗口）、
    CTRL_C_EVENT、CTRL_BREAK_EVENT、CTRL_SHUTDOWN_EVENT → 结束登记的内核后立即退出。
    另外内核进程都挂在带 KILL_ON_JOB_CLOSE 的作业对象上（见 kernel_probe），
    所以即使本进程被强杀，内核也会跟着结束。
    """
    global _ctrl_handler_ref
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes

            HANDLER = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)

            def _on_ctrl(ctrl_type: int) -> bool:   # noqa: ARG001
                try:
                    cleanup_active_kernels()
                except Exception:
                    pass
                os._exit(0)

            _ctrl_handler_ref = HANDLER(_on_ctrl)
            ctypes.windll.kernel32.SetConsoleCtrlHandler(_ctrl_handler_ref, True)
            return
        except Exception:
            pass
    try:
        import signal

        def _on_signal(signum, frame):            # noqa: ARG001
            try:
                cleanup_active_kernels()
            except Exception:
                pass
            os._exit(0)

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                signal.signal(sig, _on_signal)
            except Exception:
                pass
    except Exception:
        pass


def _setup_file_logging() -> None:
    """把服务端日志写入 logs/server.log（500 错误提示里指向的就是它），滚动保留 3 份。"""
    try:
        from logging.handlers import RotatingFileHandler

        config.LOG_DIR.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(
            config.LOG_DIR / "server.log", maxBytes=2 * 1024 * 1024, backupCount=2, encoding="utf-8",
        )
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        root = logging.getLogger()
        root.setLevel(logging.INFO)
        root.addHandler(handler)
    except OSError:
        pass


def main() -> int:
    config.ensure_utf8_stdio()
    install_exit_handlers()
    _setup_file_logging()
    logging.getLogger(__name__).info("v2ray-checker %s 启动：http://%s:%s/", __version__, HOST, PORT)
    # 上次异常退出可能留下含节点凭据的临时配置目录 → 启动时清理
    try:
        cleanup_stale_tmpdirs()
    except Exception:
        pass
    print(f"v2ray-checker {__version__} 节点检测服务")
    print(f"访问地址: http://localhost:{PORT}/")
    print(f"结果目录: {RESULT_DIR}")
    print(f"内核目录: {config.BIN_DIR}")
    try:
        socketio.run(app, host=HOST, port=PORT, debug=False)
    finally:
        # 正常退出路径：确保内核都被回收（异常/被关闭窗口时由上面的钩子处理）
        try:
            cleanup_active_kernels()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
