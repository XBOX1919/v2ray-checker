"""订阅 / 节点 URI 解析与格式检查。

支持 v2rayN / Xray 共享链接格式：

    vless://  vmess://  trojan://  ss://  ssr://  hysteria://  hysteria2:// / hy2://
    tuic://  wireguard://  anytls://  shadowtls://  socks:// / socks5://  http(s)://

解析器只负责把 URI 变成 :class:`NodeSpec`；「能不能被当前内核验证」由
:mod:`v2ray_checker.kernels` 的能力矩阵判断。
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlsplit

from .pipeline import (
    KNOWN_PROTOCOLS, SCHEME_TO_TYPE, NodeSpec, dedupe_nodes, validate_spec,
)


# --------------------------------------------------------------------------
# 基础工具
# --------------------------------------------------------------------------


def _b64_text(raw: str) -> str:
    """容错 base64 解码：支持 urlsafe、缺省 padding、夹杂空白。"""
    s = re.sub(r"\s+", "", raw or "")
    s += "=" * (-len(s) % 4)
    s = s.replace("-", "+").replace("_", "/")
    return base64.b64decode(s).decode("utf-8", errors="ignore")


def _qs(query: str) -> Dict[str, str]:
    """query → 单值字典（保留空值，忽略大小写差异由调用方处理）。"""
    out: Dict[str, str] = {}
    for k, v in parse_qs(query or "", keep_blank_values=True).items():
        out[k] = v[-1] if v else ""
    return out


def norm_network(value: Any) -> str:
    """规范化传输方式名。

    xray v25+ 把 ``tcp`` 传输改名为 ``raw``（旧名 ``tcp`` 仍兼容）；
    v2rayN 里 ``type=none`` 也表示纯 TCP。这里统一成 ``tcp``，避免误判成「未知传输方式」。
    """
    n = str(value or "").strip().lower()
    if n in ("", "raw", "none", "tcp"):
        return "tcp"
    return n


def _truthy(value: Any, default: bool = True) -> bool:
    """解析 allowInsecure / insecure 这类布尔参数。"""
    if value is None or value == "":
        return default
    return str(value).strip().lower() not in ("0", "false", "no", "off")


def _first(q: Dict[str, str], *keys: str) -> str:
    for k in keys:
        if q.get(k):
            return q[k]
    return ""


def mask_uri(uri: str) -> str:
    """脱敏显示 URI：去掉凭据与参数，只保留 scheme、主机、端口和备注。"""
    s = (uri or "").strip()
    if not s:
        return ""
    if s.lower().startswith("vmess://"):
        return "vmess://***"
    if "://" not in s:
        return (s[:16] + "…") if len(s) > 16 else s
    scheme = (s.split("://", 1)[0] or "?").lower()
    try:
        u = urlsplit(s)
        # 旧版 SS（ss://base64(method:password@host:port)）与 SSR（ssr://base64(整份配置)）
        # 把凭据整体编码在「主机」位置：取 hostname 会把 base64（可解出密码）原样带出来，只能整体打码
        if scheme in ("ss", "ssr") and "@" not in (u.netloc or ""):
            return f"{scheme}://***"
        host = u.hostname or "?"
        port = f":{u.port}" if u.port else ""
        frag = (u.fragment or "").strip()[:28]
        masked = f"{scheme}://***@{host}{port}"
        if frag:
            masked += f"#{frag}"
        return masked
    except Exception:
        return scheme + "://…"


# --------------------------------------------------------------------------
# 各协议解析器：统一返回 NodeSpec（字段缺失留给 validate_spec 给出原因）
# --------------------------------------------------------------------------


def parse_vless(uri: str) -> Optional[NodeSpec]:
    try:
        u = urlsplit(uri)
        q = _qs(u.query)
        security = (_first(q, "security") or "").lower()
        if not security and _truthy(_first(q, "tls"), default=False):
            security = "tls"
        reality = security == "reality"
        pbk = _first(q, "pbk", "publicKey").rstrip("=")
        return NodeSpec(
            type="vless",
            address=u.hostname or "",
            port=u.port or 0,
            uuid=unquote(u.username or ""),
            network=norm_network(_first(q, "type")),
            path=unquote(_first(q, "path") or "/") or "/",
            host=_first(q, "host"),
            sni=_first(q, "sni", "peer"),
            alpn=_first(q, "alpn"),
            flow=_first(q, "flow"),
            fingerprint=_first(q, "fp"),
            mode=_first(q, "mode"),
            header_type=_first(q, "headerType"),
            tls=security in ("tls", "reality", "xtls"),
            reality=reality,
            reality_pbk=pbk if reality or pbk else "",
            reality_sid=_first(q, "sid"),
            allow_insecure=_truthy(_first(q, "allowInsecure", "insecure", "skip-cert-verify")),
            remark=unquote(u.fragment or ""),
            raw=uri,
        )
    except Exception:
        return None


def parse_wireguard(uri: str) -> Optional[NodeSpec]:
    """wireguard://<private_key>@<host>:<port>?publickey=...&address=...&mtu=...#tag"""
    try:
        u = urlsplit(uri)
        q = _qs(u.query)
        try:
            mtu = int(_first(q, "mtu") or 0)
        except ValueError:
            mtu = 0
        return NodeSpec(
            type="wireguard",
            address=u.hostname or "",
            port=u.port or 0,
            private_key=unquote(u.username or ""),
            public_key=unquote(_first(q, "publickey", "publicKey")),
            wg_address=unquote(_first(q, "address", "ip")),
            mtu=mtu,
            remark=unquote(u.fragment or ""),
            raw=uri,
        )
    except Exception:
        return None


def parse_vmess(uri: str) -> Optional[NodeSpec]:
    """vmess:// 是 base64(JSON)，不是标准 URL。"""
    try:
        body = uri[len("vmess://"):].split("#", 1)[0].strip()
        data = json.loads(_b64_text(body))
        if not isinstance(data, dict):
            return None
        tls_raw = data.get("tls", "")
        tls_on = str(tls_raw).lower() in ("tls", "true", "1", "reality")
        net = str(data.get("net", "tcp") or "tcp").lower()
        header_type = str(data.get("type", "") or "")
        security = str(data.get("scy", data.get("security", "auto")) or "auto").lower()
        try:
            aid = int(data.get("aid", 0) or 0)
        except (TypeError, ValueError):
            aid = 0
        return NodeSpec(
            type="vmess",
            address=str(data.get("add", "") or ""),
            port=int(data.get("port", 0) or 0),
            uuid=str(data.get("id", "") or ""),
            aid=aid,
            security=security,
            network=norm_network(net),
            path=str(data.get("path", "/") or "/"),
            host=str(data.get("host", "") or ""),
            sni=str(data.get("sni", "") or ""),
            alpn=str(data.get("alpn", "") or ""),
            fingerprint=str(data.get("fp", "") or ""),
            mode=str(data.get("mode", "") or ""),
            header_type=header_type if header_type not in ("none",) else "",
            tls=tls_on,
            allow_insecure=_truthy(data.get("allowInsecure", data.get("skip-cert-verify"))),
            remark=str(data.get("ps", "") or ""),
            raw=uri,
        )
    except Exception:
        return None


def parse_trojan(uri: str) -> Optional[NodeSpec]:
    try:
        u = urlsplit(uri)
        q = _qs(u.query)
        security = (_first(q, "security") or "tls").lower()
        reality = security == "reality"
        return NodeSpec(
            type="trojan",
            address=u.hostname or "",
            port=u.port or 0,
            password=unquote(u.username or ""),
            network=norm_network(_first(q, "type")),
            path=unquote(_first(q, "path") or "/") or "/",
            host=_first(q, "host"),
            sni=_first(q, "sni", "peer"),
            alpn=_first(q, "alpn"),
            flow=_first(q, "flow"),
            fingerprint=_first(q, "fp"),
            mode=_first(q, "mode"),
            header_type=_first(q, "headerType"),
            tls=True,
            reality=reality,
            reality_pbk=_first(q, "pbk").rstrip("=") if reality else "",
            reality_sid=_first(q, "sid") if reality else "",
            allow_insecure=_truthy(_first(q, "allowInsecure", "insecure", "skip-cert-verify")),
            remark=unquote(u.fragment or ""),
            raw=uri,
        )
    except Exception:
        return None


def _parse_ss_parts(uri: str) -> Optional[NodeSpec]:
    """SIP002 形态：ss://userinfo@host:port?plugin=..."""
    u = urlsplit(uri)
    userinfo = unquote(u.username or "")
    if ":" in userinfo and u.password is None:
        method, pw = userinfo.split(":", 1)
    elif u.password is not None:
        method, pw = userinfo, unquote(u.password)
    else:
        decoded = _b64_text(userinfo)
        if ":" not in decoded:
            return None
        method, pw = decoded.split(":", 1)

    q = _qs(u.query)
    plugin_raw = unquote(_first(q, "plugin"))
    plugin, plugin_opts = "", ""
    if plugin_raw:
        if ";" in plugin_raw:
            plugin, plugin_opts = plugin_raw.split(";", 1)
        else:
            plugin = plugin_raw
    return NodeSpec(
        type="ss",
        address=u.hostname or "",
        port=u.port or 0,
        password=pw,
        security=method.strip().lower(),
        network=norm_network(_first(q, "type")),
        path=unquote(_first(q, "path") or "/") or "/",
        host=_first(q, "host"),
        sni=_first(q, "sni"),
        plugin=plugin.strip(),
        plugin_opts=plugin_opts.strip(),
        remark=unquote(u.fragment or ""),
        raw=uri,
    )


def parse_ss(uri: str) -> Optional[NodeSpec]:
    """ss:// 有两种形态：SIP002（ss://userinfo@host:port）与旧式（整体 base64）。"""
    try:
        body = uri[len("ss://"):].split("#", 1)[0]
        if "@" in body:
            return _parse_ss_parts(uri)
        decoded = _b64_text(body.split("?", 1)[0])
        if "@" not in decoded:
            return None
        frag = unquote(uri.split("#", 1)[1]) if "#" in uri else ""
        node = _parse_ss_parts("ss://" + decoded)
        if node is not None:
            node.remark = frag
            node.raw = uri
        return node
    except Exception:
        return None


def parse_ssr(uri: str) -> Optional[NodeSpec]:
    """ssr://base64(host:port:protocol:method:obfs:base64(password)/?params)"""
    try:
        decoded = _b64_text(uri[len("ssr://"):])
        main, _, query = decoded.partition("/?")
        parts = main.split(":")
        if len(parts) < 6:
            return None
        host, port, protocol, method, obfs, pw_b64 = parts[:6]
        q = _qs(query)
        remark = ""
        if q.get("remarks"):
            try:
                remark = _b64_text(q["remarks"])
            except Exception:
                remark = ""
        return NodeSpec(
            type="ssr",
            address=host,
            port=int(port or 0),
            password=_b64_text(pw_b64),
            security=method,
            network=obfs or "origin",
            remark=remark,
            raw=uri,
        )
    except Exception:
        return None


def parse_hysteria(uri: str) -> Optional[NodeSpec]:
    """hysteria://host:port?protocol=udp&auth=...&peer=...&upmbps=..&downmbps=.."""
    try:
        u = urlsplit(uri)
        q = _qs(u.query)
        auth = _first(q, "auth") or unquote(u.username or "")
        alpn = _first(q, "alpn")
        try:
            up = int(float(_first(q, "upmbps") or 0))
            down = int(float(_first(q, "downmbps") or 0))
        except ValueError:
            up = down = 0
        return NodeSpec(
            type="hysteria",
            address=u.hostname or "",
            port=u.port or 0,
            password=auth,
            sni=_first(q, "peer", "sni") or (u.hostname or ""),
            alpn=alpn,
            obfs=_first(q, "obfs"),
            obfs_password=_first(q, "obfsParam"),
            up_mbps=up,
            down_mbps=down,
            tls=True,
            allow_insecure=_truthy(_first(q, "insecure", "allowInsecure")),
            remark=unquote(u.fragment or ""),
            raw=uri,
        )
    except Exception:
        return None


def parse_hysteria2(uri: str) -> Optional[NodeSpec]:
    try:
        u = urlsplit(uri)
        q = _qs(u.query)
        password = unquote(u.username or "") or _first(q, "auth")
        try:
            up = int(float(_first(q, "upmbps") or 0))
            down = int(float(_first(q, "downmbps") or 0))
        except ValueError:
            up = down = 0
        return NodeSpec(
            type="hysteria2",
            address=u.hostname or "",
            port=u.port or 0,
            password=password,
            sni=_first(q, "sni", "peer"),
            alpn=_first(q, "alpn"),
            obfs=_first(q, "obfs"),
            obfs_password=_first(q, "obfs-password", "obfs_password"),
            up_mbps=up,
            down_mbps=down,
            tls=True,
            allow_insecure=_truthy(_first(q, "insecure", "allowInsecure")),
            remark=unquote(u.fragment or ""),
            raw=uri,
        )
    except Exception:
        return None


def parse_tuic(uri: str) -> Optional[NodeSpec]:
    try:
        u = urlsplit(uri)
        q = _qs(u.query)
        return NodeSpec(
            type="tuic",
            address=u.hostname or "",
            port=u.port or 0,
            uuid=unquote(u.username or ""),
            password=unquote(u.password or "") or _first(q, "password"),
            sni=_first(q, "sni"),
            alpn=_first(q, "alpn"),
            congestion_control=_first(q, "congestion_control"),
            udp_relay_mode=_first(q, "udp_relay_mode"),
            tls=True,
            allow_insecure=_truthy(_first(q, "allow_insecure", "insecure")),
            remark=unquote(u.fragment or ""),
            raw=uri,
        )
    except Exception:
        return None


def parse_anytls(uri: str) -> Optional[NodeSpec]:
    try:
        u = urlsplit(uri)
        q = _qs(u.query)
        return NodeSpec(
            type="anytls",
            address=u.hostname or "",
            port=u.port or 0,
            password=unquote(u.username or ""),
            sni=_first(q, "sni", "peer"),
            alpn=_first(q, "alpn"),
            fingerprint=_first(q, "fp"),
            tls=True,
            allow_insecure=_truthy(_first(q, "insecure", "allowInsecure")),
            remark=unquote(u.fragment or ""),
            raw=uri,
        )
    except Exception:
        return None


def parse_shadowtls(uri: str) -> Optional[NodeSpec]:
    try:
        u = urlsplit(uri)
        q = _qs(u.query)
        try:
            version = int(_first(q, "version") or 3)
        except ValueError:
            version = 0
        return NodeSpec(
            type="shadowtls",
            address=u.hostname or "",
            port=u.port or 0,
            password=unquote(u.username or ""),
            sni=_first(q, "sni", "peer", "host"),
            alpn=_first(q, "alpn"),
            fingerprint=_first(q, "fp"),
            shadowtls_version=version,
            tls=True,
            allow_insecure=_truthy(_first(q, "insecure", "allowInsecure")),
            remark=unquote(u.fragment or ""),
            raw=uri,
        )
    except Exception:
        return None


def parse_socks(uri: str) -> Optional[NodeSpec]:
    """socks:// 或 socks5://；v2rayN 的 socks 链接把 user:pass 整体 base64 放在 userinfo。"""
    try:
        u = urlsplit(uri)
        userinfo = unquote(u.username or "")
        password = unquote(u.password or "")
        if not password and userinfo:
            # v2rayN：socks://base64(user:pass)@host:port
            try:
                decoded = _b64_text(userinfo)
            except Exception:
                decoded = ""
            if decoded and ":" in decoded:
                userinfo, password = decoded.split(":", 1)
            elif ":" in userinfo:
                userinfo, password = userinfo.split(":", 1)
        return NodeSpec(
            type="socks",
            address=u.hostname or "",
            port=u.port or 0,
            username=userinfo,
            password=password,
            remark=unquote(u.fragment or ""),
            raw=uri,
        )
    except Exception:
        return None


def parse_http_proxy(uri: str) -> Optional[NodeSpec]:
    """http://user:pass@host:port#name（HTTP 代理节点；只接受带端口与备注的形态）。"""
    try:
        u = urlsplit(uri)
        if not u.port:
            return None
        return NodeSpec(
            type="http",
            address=u.hostname or "",
            port=u.port or 0,
            username=unquote(u.username or ""),
            password=unquote(u.password or ""),
            tls=(u.scheme or "").lower() == "https",
            remark=unquote(u.fragment or ""),
            raw=uri,
        )
    except Exception:
        return None


# --------------------------------------------------------------------------
# 统一入口
# --------------------------------------------------------------------------

_PARSERS = {
    "vless": parse_vless,
    "vmess": parse_vmess,
    "trojan": parse_trojan,
    "ss": parse_ss,
    "ssr": parse_ssr,
    "hysteria": parse_hysteria,
    "hysteria2": parse_hysteria2,
    "tuic": parse_tuic,
    "wireguard": parse_wireguard,
    "anytls": parse_anytls,
    "shadowtls": parse_shadowtls,
    "socks": parse_socks,
    "http": parse_http_proxy,
}

_UNSUPPORTED_SCHEMES = ("ssh", "naive", "naive+https", "quic", "kcp", "v2ray", "vmess1", "brook", "juicity", "mieru")


def _scheme_of(uri: str) -> str:
    if "://" not in uri:
        return ""
    return uri.split("://", 1)[0].strip().lower()


def strip_uri(uri: str) -> str:
    """清理单行 URI：去空白、BOM、零宽字符。"""
    s = (uri or "").strip().strip("\ufeff").replace("\u200b", "").replace("\u200c", "").replace("\u200d", "")
    return s.strip()


def parse_uri_checked(uri: str) -> Tuple[Optional[NodeSpec], str]:
    """解析单条 URI。

    返回 ``(node, error)``：

    - 解析成功：``(node, "")``
    - 应当忽略（空行 / 广告 http 链接等）：``(None, "")``
    - 解析失败：``(None, "原因")``
    """
    s = strip_uri(uri)
    if not s or s.startswith("#"):
        return None, ""
    scheme = _scheme_of(s)
    if not scheme:
        return None, "不是有效的 URI（缺少 scheme://）"
    if scheme in _UNSUPPORTED_SCHEMES:
        return None, f"暂不支持的协议: {scheme}"
    stype = SCHEME_TO_TYPE.get(scheme)
    if stype not in KNOWN_PROTOCOLS:
        return None, f"不支持的协议: {scheme}"
    if scheme in ("http", "https"):
        # 订阅内容里的普通 http 链接（广告 / 注释）不是节点：静默忽略
        try:
            u = urlsplit(s)
        except ValueError:
            return None, "URL 格式非法"
        if not u.port or not u.fragment or (u.path not in ("", "/")):
            return None, ""
    parser = _PARSERS[stype]
    try:
        node = parser(s)
    except Exception as exc:  # 解析器内部已捕获大多数情况，这里兜底
        return None, f"解析异常: {type(exc).__name__}"
    if node is None:
        return None, f"{stype} 链接格式无法解析"
    return node, ""


def parse_uri(uri: str) -> Optional[NodeSpec]:
    """解析单条 URI；失败返回 None（与旧版兼容的简单接口）。"""
    node, _ = parse_uri_checked(uri)
    return node


# --------------------------------------------------------------------------
# 订阅内容（base64 / 明文 URI 列表 / JSON）
# --------------------------------------------------------------------------


def _node_from_v2ray_outbound(it: Dict[str, Any]) -> Optional[NodeSpec]:
    """v2rayN 客户端配置里的 outbound（protocol + settings.vnext/servers + streamSettings）。"""
    proto = str(it.get("protocol") or "").lower()
    if proto == "shadowsocks":          # v2rayN / Xray 配置里 SS 叫 shadowsocks
        proto = "ss"
    settings = it.get("settings") or {}
    stream = it.get("streamSettings") or {}
    if proto not in _PARSERS or proto in ("ssr",):
        return None
    if proto in ("vless", "vmess"):
        vnext = (settings.get("vnext") or [{}])[0]
        user = (vnext.get("users") or [{}])[0]
        node = NodeSpec(
            type=proto,
            address=str(vnext.get("address") or ""),
            port=int(vnext.get("port") or 0),
            uuid=str(user.get("id") or ""),
            flow=str(user.get("flow") or ""),
            aid=int(user.get("alterId") or 0),
            security=str(user.get("security") or "auto").lower(),
            remark=str(it.get("tag") or ""),
        )
    elif proto == "trojan":
        srv = (settings.get("servers") or [{}])[0]
        node = NodeSpec(
            type="trojan",
            address=str(srv.get("address") or ""),
            port=int(srv.get("port") or 0),
            password=str(srv.get("password") or ""),
            remark=str(it.get("tag") or ""),
        )
    elif proto == "ss":
        srv = (settings.get("servers") or [{}])[0]
        node = NodeSpec(
            type="ss",
            address=str(srv.get("address") or ""),
            port=int(srv.get("port") or 0),
            password=str(srv.get("password") or ""),
            security=str(srv.get("method") or "").lower(),
            remark=str(it.get("tag") or ""),
        )
        node.raw = ""
    elif proto in ("socks", "http"):
        srv = (settings.get("servers") or [{}])[0] if isinstance(settings.get("servers"), list) else settings
        users = (srv.get("users") or [{}])[0] if isinstance(srv.get("users"), list) else {}
        node = NodeSpec(
            type=proto,
            address=str(srv.get("address") or ""),
            port=int(srv.get("port") or 0),
            username=str(users.get("user") or srv.get("user") or ""),
            password=str(users.get("pass") or srv.get("pass") or ""),
            remark=str(it.get("tag") or ""),
        )
    else:
        return None

    if not node.address or not node.port:
        return None

    node.network = norm_network(stream.get("network"))
    node.tls = str(stream.get("security") or "none").lower() == "tls" or str(stream.get("security") or "").lower() == "reality"
    node.reality = str(stream.get("security") or "").lower() == "reality"
    tls_settings = stream.get("tlsSettings") or {}
    node.sni = str(tls_settings.get("serverName") or "")
    node.alpn = ",".join(tls_settings.get("alpn") or [])
    node.fingerprint = str(tls_settings.get("fingerprint") or "")
    node.allow_insecure = bool(tls_settings.get("allowInsecure", False))
    reality_settings = stream.get("realitySettings") or {}
    if node.reality:
        node.reality_pbk = str(reality_settings.get("publicKey") or "").rstrip("=")
        node.reality_sid = str(reality_settings.get("shortId") or "")
        node.sni = str(reality_settings.get("serverName") or node.sni)
    ws = stream.get("wsSettings") or {}
    if ws:
        node.path = str(ws.get("path") or "/")
        headers = ws.get("headers") or {}
        node.host = str(headers.get("Host") or headers.get("host") or "")
    grpc = stream.get("grpcSettings") or {}
    if grpc:
        node.path = str(grpc.get("serviceName") or "")
    xhttp = stream.get("xhttpSettings") or stream.get("splithttpSettings") or {}
    if xhttp:
        node.path = str(xhttp.get("path") or "/")
        node.host = str(xhttp.get("host") or "")
        node.mode = str(xhttp.get("mode") or "")
    http_settings = stream.get("httpSettings") or {}
    if http_settings:
        node.path = str(http_settings.get("path") or "/")
        host = http_settings.get("host") or []
        node.host = ",".join(host) if isinstance(host, list) else str(host)
    kcp = stream.get("kcpSettings") or {}
    if kcp:
        node.header_type = str((kcp.get("header") or {}).get("type") or "")
        node.seed = str(kcp.get("seed") or "")
    return node


def _node_from_singbox_outbound(it: Dict[str, Any]) -> Optional[NodeSpec]:
    """sing-box 配置里的 outbound。"""
    typ = str(it.get("type") or "").lower()
    mapping = {
        "vless": "vless", "vmess": "vmess", "trojan": "trojan", "shadowsocks": "ss",
        "hysteria2": "hysteria2", "hysteria": "hysteria", "tuic": "tuic",
        "wireguard": "wireguard", "anytls": "anytls", "shadowtls": "shadowtls",
        "socks": "socks", "http": "http",
    }
    if typ not in mapping:
        return None
    node = NodeSpec(
        type=mapping[typ],
        address=str(it.get("server") or ""),
        port=int(it.get("server_port") or 0),
        uuid=str(it.get("uuid") or ""),
        password=str(it.get("password") or ""),
        security=str(it.get("security") or it.get("method") or "auto"),
        remark=str(it.get("tag") or ""),
    )
    if typ == "vless":
        node.flow = str(it.get("flow") or "")
        node.security = "auto"
    if typ == "shadowsocks":
        node.security = str(it.get("method") or "").lower()
        node.plugin = str(it.get("plugin") or "")
        node.plugin_opts = str(it.get("plugin_opts") or "")
    if typ == "socks":
        node.username = str(it.get("username") or "")
        node.security = "auto"
    if typ == "http":
        node.username = str(it.get("username") or "")
        node.security = "auto"
    if typ == "shadowtls":
        node.shadowtls_version = int(it.get("version") or 3)
    if not node.address or not node.port:
        return None
    tls = it.get("tls") or {}
    node.tls = bool(tls.get("enabled"))
    node.sni = str(tls.get("server_name") or "")
    node.allow_insecure = bool(tls.get("insecure", False))
    alpn = tls.get("alpn") or []
    node.alpn = ",".join(alpn) if isinstance(alpn, list) else str(alpn)
    utls = tls.get("utls") or {}
    if isinstance(utls, dict):
        node.fingerprint = str(utls.get("fingerprint") or "")
    reality = tls.get("reality") or {}
    if isinstance(reality, dict) and reality.get("enabled"):
        node.reality = True
        node.reality_pbk = str(reality.get("public_key") or "").rstrip("=")
        node.reality_sid = str(reality.get("short_id") or "")
    transport = it.get("transport") or {}
    if isinstance(transport, dict) and transport.get("type"):
        ttype = str(transport.get("type")).lower()
        node.network = "http" if ttype == "http" else norm_network(ttype)
        node.path = str(transport.get("path") or "/")
        node.host = str(transport.get("host") or "")
        node.mode = str(transport.get("mode") or "")
        node.path = str(transport.get("service_name") or node.path) if ttype == "grpc" else node.path
    return node


def _nodes_from_json(text: str) -> List[NodeSpec]:
    data = json.loads(text)
    if isinstance(data, dict):
        items = data.get("outbounds") or data.get("nodes") or []
    elif isinstance(data, list):
        items = data
    else:
        items = []
    out: List[NodeSpec] = []
    for it in items:
        if not isinstance(it, dict):
            continue
        if it.get("type") == "direct" or it.get("tag") in ("direct", "block", "dns"):
            continue
        node = None
        try:
            if "protocol" in it:
                node = _node_from_v2ray_outbound(it)
            else:
                node = _node_from_singbox_outbound(it)
        except Exception:
            node = None
        if node and node.type and node.address:
            node.raw = node.raw or node.to_uri()
            out.append(node)
    return out


def parse_subscription_checked(content: str) -> Tuple[List[NodeSpec], List[Dict[str, Any]], Dict[str, int]]:
    """解析订阅内容。

    返回 ``(nodes, errors, stats)``：

    - ``errors``：``[{"line": 行号, "preview": 脱敏预览, "reason": 原因}]``
    - ``stats``：``{"total_lines", "parsed", "ignored", "failed"}``
    """
    content = (content or "").strip().strip("\ufeff")
    errors: List[Dict[str, Any]] = []
    stats = {"total_lines": 0, "parsed": 0, "ignored": 0, "failed": 0}
    if not content:
        return [], errors, stats

    # ---- base64 订阅 ----
    if re.fullmatch(r"[A-Za-z0-9+/=_\-\s]{24,}", content):
        try:
            decoded = _b64_text(content)
        except Exception:
            decoded = ""
        if "://" in decoded or decoded.lstrip().startswith(("{", "[")):
            content = decoded.strip()

    # ---- JSON（v2rayN / sing-box 配置）----
    if content[:1] in ("{", "["):
        try:
            nodes = _nodes_from_json(content)
            if nodes:
                stats["parsed"] = len(nodes)
                stats["total_lines"] = len(nodes)
                return nodes, errors, stats
        except Exception:
            pass

    # ---- 纯文本 URI 列表 ----
    nodes: List[NodeSpec] = []
    for lineno, raw_line in enumerate(content.splitlines(), 1):
        line = strip_uri(raw_line)
        if not line or line.startswith("#"):
            continue
        stats["total_lines"] += 1
        node, err = parse_uri_checked(line)
        if node is not None:
            nodes.append(node)
            stats["parsed"] += 1
        elif err:
            stats["failed"] += 1
            if len(errors) < 200:
                errors.append({"line": lineno, "preview": mask_uri(line), "reason": err})
        else:
            stats["ignored"] += 1
    return nodes, errors, stats


def parse_subscription(content: str) -> List[NodeSpec]:
    """解析订阅内容，只返回节点列表（忽略错误明细）。"""
    nodes, _errors, _stats = parse_subscription_checked(content)
    return nodes


# --------------------------------------------------------------------------
# 格式检查（给 UI 的「格式检查」按钮使用）
# --------------------------------------------------------------------------


def _short_reason(reason: str) -> str:
    """把带变量值的过长原因归并成稳定类别，便于聚合统计。"""
    r = (reason or "未知").strip()
    for prefix in ("SS 加密方式不受支持", "未知传输方式", "不支持的协议", "暂不支持的协议",
                   "地址格式非法", "端口非法", "VLESS uuid", "TUIC uuid", "REALITY shortId",
                   "REALITY 公钥", "REALITY 缺少", "VMess 加密方式非法", "Hysteria2 obfs",
                   "ShadowTLS 版本非法"):
        if r.startswith(prefix):
            return prefix
    return r[:48]


def analyze_input(text: str) -> Dict[str, Any]:
    """检查粘贴的节点文本是否符合 v2rayN / Xray 共享链接格式。

    做两层检查：
      1. URI 能否解析（scheme、base64、JSON、必填字段结构）
      2. :func:`validate_spec` 的协议级校验（uuid / 加密方式 / REALITY 参数等）
    """
    nodes, parse_errors, stats = parse_subscription_checked(text or "")
    # 格式检查不联网：不做 DNS 解析（IP/域名混用的重复在真正检测时会再去重）
    deduped = dedupe_nodes(nodes, resolve=False)

    protocols: Dict[str, int] = {}
    invalid: List[Dict[str, Any]] = []
    bad_reasons: Dict[str, int] = {}
    for n in nodes:
        protocols[n.type] = protocols.get(n.type, 0) + 1
    for n in nodes:
        ok, why = validate_spec(n)
        if ok:
            continue
        bad_reasons[_short_reason(why)] = bad_reasons.get(_short_reason(why), 0) + 1
        if len(invalid) < 100:
            invalid.append({
                "preview": mask_uri(n.raw or n.to_uri()),
                "remark": (n.remark or "")[:32],
                "reason": why,
            })

    # 解析失败行的原因聚合
    reasons: Dict[str, int] = {}
    for e in parse_errors:
        reasons[_short_reason(e["reason"])] = reasons.get(_short_reason(e["reason"]), 0) + 1

    valid_count = len(nodes) - sum(bad_reasons.values())
    return {
        "total_lines": stats["total_lines"],
        "parsed": stats["parsed"],
        "valid": max(0, valid_count),
        "invalid_count": sum(bad_reasons.values()) + stats["failed"],
        "duplicates": len(nodes) - len(deduped),
        "ignored_lines": stats["ignored"],
        "protocols": dict(sorted(protocols.items(), key=lambda kv: -kv[1])),
        "format_fail": [
            {"reason": k, "count": v}
            for k, v in sorted(bad_reasons.items(), key=lambda kv: -kv[1])
        ],
        "parse_fail": [
            {"reason": k, "count": v}
            for k, v in sorted(reasons.items(), key=lambda kv: -kv[1])
        ],
        "invalid": invalid[:50],
        "parse_error_lines": parse_errors[:50],
        "unique": len(deduped),
    }
