"""节点数据模型、格式校验、评分与导出格式。

所有协议解析后的结果统一归一到 :class:`NodeSpec`。导出的每一行只重写备注 / 评分标签：
非 vmess 协议替换 ``#fragment``（URI 主体与通过内核验证的原始输入逐字节一致）；
vmess 把评分标签写入 base64(JSON) 的 ``ps`` 字段（不追加 ``#``，兼容 v2rayN 等客户端），
避免丢失 REALITY / WireGuard / 插件等参数。
"""

from __future__ import annotations

import base64
import ipaddress
import json
import math
import re
import socket
import ssl
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Tuple
from urllib.parse import quote

# --------------------------------------------------------------------------
# 协议与参数常量
# --------------------------------------------------------------------------

#: URI scheme → 归一化协议名
SCHEME_TO_TYPE = {
    "vless": "vless",
    "vmess": "vmess",
    "trojan": "trojan",
    "ss": "ss",
    "shadowsocks": "ss",
    "ssr": "ssr",
    "hysteria": "hysteria",
    "hysteria2": "hysteria2",
    "hy2": "hysteria2",
    "tuic": "tuic",
    "wireguard": "wireguard",
    "wg": "wireguard",
    "anytls": "anytls",
    "shadowtls": "shadowtls",
    "socks": "socks",
    "socks5": "socks",
    "socks5h": "socks",
    "http": "http",
    "https": "http",
}

#: v2rayN / Xray 支持的传输方式（解析层认识的全部名字）
TRANSPORTS = ("tcp", "ws", "grpc", "http", "h2", "xhttp", "splithttp", "kcp", "quic", "httpupgrade")

#: sing-box 支持的 Shadowsocks AEAD 加密方式（其余老式流加密内核会直接拒绝启动）
SS_METHODS = {
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
    "chacha20-ietf-poly1305", "chacha20-poly1305",
    "xchacha20-ietf-poly1305", "xchacha20-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "none", "plain",
}

VMESS_SECURITIES = {"auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"}

VLESS_FLOWS = {"", "xtls-rprx-vision", "xtls-rprx-vision-udp443"}

#: 项目能解析的全部协议（ssr 仅做解析与提示，内核不支持）
KNOWN_PROTOCOLS = (
    "vless", "vmess", "trojan", "ss", "ssr", "hysteria", "hysteria2",
    "tuic", "wireguard", "anytls", "shadowtls", "socks", "http",
)

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
REALITY_PBK_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
REALITY_SID_RE = re.compile(r"^(?:[0-9a-fA-F]{2}){0,8}$")
DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$")


# --------------------------------------------------------------------------
# 数据模型
# --------------------------------------------------------------------------


@dataclass
class NodeSpec:
    """统一的节点表示。所有协议的解析结果都归一到这里。"""

    # ---- 身份 ----
    type: str = ""                    # 见 KNOWN_PROTOCOLS
    address: str = ""
    port: int = 0
    remark: str = ""                  # 节点备注（用于排序后展示）

    # ---- 认证 ----
    uuid: str = ""
    password: str = ""
    username: str = ""
    aid: int = 0
    security: str = "auto"            # vmess 加密 / ss 方法
    flow: str = ""

    # ---- 传输 ----
    network: str = "tcp"              # 见 TRANSPORTS
    path: str = "/"
    host: str = ""                    # HTTP Host 头
    sni: str = ""
    alpn: str = ""
    fingerprint: str = ""
    mode: str = ""                    # xhttp / grpc 的模式
    header_type: str = ""             # kcp / tcp 伪装头类型
    seed: str = ""                    # kcp seed

    # ---- TLS ----
    tls: bool = False
    allow_insecure: bool = True
    reality: bool = False
    reality_pbk: str = ""
    reality_sid: str = ""

    # ---- Shadowsocks 插件 ----
    plugin: str = ""
    plugin_opts: str = ""

    # ---- Hysteria / TUIC ----
    obfs: str = ""
    obfs_password: str = ""
    up_mbps: int = 0
    down_mbps: int = 0
    congestion_control: str = ""
    udp_relay_mode: str = ""

    # ---- ShadowTLS ----
    shadowtls_version: int = 3

    # ---- WireGuard ----
    private_key: str = ""
    public_key: str = ""
    wg_address: str = ""
    mtu: int = 0

    # ---- 原始 URI（输出时复用，避免信息丢失）----
    raw: str = ""

    # ---- 检测结果 ----
    stage: str = "init"               # 到达的最深层级：init / L1 / L2 / L3 / L4 / L5
    valid: bool = False
    reason: str = ""

    # TCP / TLS 层
    tcp_ok: bool = False
    tcp_latency: float = 0.0
    tls_ok: bool = False
    tls_latency: float = 0.0

    # 内核层
    kernel_ok: bool = False
    kernel_reason: str = ""
    kernel_http_status: int = 0
    kernel_version: str = ""

    # 测速层
    mbps: float = 0.0
    speed_bytes: int = 0
    jitter_ms: float = 0.0          # RTT 抖动（标准差）
    speed_mode: str = ""            # bandwidth（真实带宽） / rtt（降级探测）

    # 评分
    score: float = 0.0
    score_breakdown: Dict[str, float] = field(default_factory=dict)

    # ---- URI 往返 ----
    def to_uri(self) -> str:
        """返回原始 URI；没有原始 URI（如 JSON 订阅）时按字段重建。"""
        if self.raw:
            return self.raw

        frag = quote(self.remark or f"{self.type}-{self.address}", safe="")

        if self.type == "vmess":
            payload = {
                "v": "2", "ps": self.remark or f"{self.address}:{self.port}",
                "add": self.address, "port": str(self.port), "id": self.uuid,
                "aid": str(self.aid or 0), "scy": self.security or "auto",
                "net": self.network or "tcp", "type": "none",
                "host": self.host, "path": self.path or "/",
                "tls": "tls" if self.tls else "", "sni": self.sni or self.host,
            }
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            return "vmess://" + base64.b64encode(body).decode("ascii")

        if self.type == "wireguard":
            q = [f"publickey={quote(self.public_key, safe='')}"]
            if self.wg_address:
                q.append(f"address={quote(self.wg_address, safe='')}")
            if self.mtu:
                q.append(f"mtu={self.mtu}")
            return (f"wireguard://{quote(self.private_key, safe='')}"
                    f"@{self.address}:{self.port}?{'&'.join(q)}#{frag}")

        if self.type == "ss":
            userinfo = base64.urlsafe_b64encode(
                f"{self.security}:{self.password}".encode("utf-8")
            ).decode("ascii").rstrip("=")
            q: List[str] = []
            if self.network and self.network != "tcp":
                q.append(f"type={quote(self.network)}")
            if self.path and self.path != "/":
                q.append(f"path={quote(self.path)}")
            if self.host:
                q.append(f"host={quote(self.host)}")
            if self.plugin:
                opts = quote(self.plugin_opts, safe="")
                q.append(f"plugin={quote(self.plugin)}" + (f";{opts}" if opts else ""))
            tail = ("?" + "&".join(q)) if q else ""
            return f"ss://{userinfo}@{self.address}:{self.port}{tail}#{frag}"

        if self.type == "hysteria2":
            q = []
            if self.sni:
                q.append(f"sni={quote(self.sni)}")
            if self.allow_insecure:
                q.append("insecure=1")
            if self.obfs:
                q.append(f"obfs={quote(self.obfs)}")
            if self.obfs_password:
                q.append(f"obfs-password={quote(self.obfs_password)}")
            tail = ("?" + "&".join(q)) if q else ""
            return (f"hysteria2://{quote(self.password, safe='')}"
                    f"@{self.address}:{self.port}{tail}#{frag}")

        if self.type == "hysteria":
            q = []
            if self.sni:
                q.append(f"peer={quote(self.sni)}")
            if self.obfs:
                q.append(f"obfs={quote(self.obfs)}")
            if self.obfs_password:
                q.append(f"obfsParam={quote(self.obfs_password)}")
            if self.up_mbps:
                q.append(f"upmbps={self.up_mbps}")
            if self.down_mbps:
                q.append(f"downmbps={self.down_mbps}")
            if self.allow_insecure:
                q.append("insecure=1")
            if self.alpn:
                q.append(f"alpn={quote(self.alpn)}")
            params = [f"auth={quote(self.password, safe='')}", *q]
            return f"hysteria://{self.address}:{self.port}?{'&'.join(params)}#{frag}"

        if self.type == "tuic":
            q = []
            if self.sni:
                q.append(f"sni={quote(self.sni)}")
            if self.alpn:
                q.append(f"alpn={quote(self.alpn)}")
            if self.congestion_control:
                q.append(f"congestion_control={quote(self.congestion_control)}")
            if self.udp_relay_mode:
                q.append(f"udp_relay_mode={quote(self.udp_relay_mode)}")
            if self.allow_insecure:
                q.append("allow_insecure=1")
            tail = ("?" + "&".join(q)) if q else ""
            return (f"tuic://{quote(self.uuid, safe='')}:{quote(self.password, safe='')}"
                    f"@{self.address}:{self.port}{tail}#{frag}")

        if self.type == "anytls":
            q = ["security=tls"]
            if self.sni:
                q.append(f"sni={quote(self.sni)}")
            if self.alpn:
                q.append(f"alpn={quote(self.alpn)}")
            if self.fingerprint:
                q.append(f"fp={quote(self.fingerprint)}")
            if self.allow_insecure:
                q.append("insecure=1")
            return (f"anytls://{quote(self.password, safe='')}@{self.address}:{self.port}"
                    f"?{'&'.join(q)}#{frag}")

        if self.type == "shadowtls":
            q = [f"version={self.shadowtls_version}"]
            if self.sni:
                q.append(f"sni={quote(self.sni)}")
            if self.allow_insecure:
                q.append("insecure=1")
            if self.alpn:
                q.append(f"alpn={quote(self.alpn)}")
            return (f"shadowtls://{quote(self.password, safe='')}@{self.address}:{self.port}"
                    f"?{'&'.join(q)}#{frag}")

        if self.type in ("socks", "http"):
            auth = ""
            if self.username or self.password:
                auth = (f"{quote(self.username, safe='')}:{quote(self.password, safe='')}@")
            scheme = "socks5" if self.type == "socks" else "http"
            return f"{scheme}://{auth}{self.address}:{self.port}#{frag}"

        # vless / trojan
        q = []
        if self.type == "vless":
            q.append("encryption=none")
        if self.flow:
            q.append(f"flow={quote(self.flow)}")
        if self.network and self.network != "tcp":
            q.append(f"type={quote(self.network)}")
        if self.host:
            q.append(f"host={quote(self.host)}")
        if self.path:
            q.append(f"path={quote(self.path)}")
        if self.reality:
            q.append("security=reality")
            if self.reality_pbk:
                q.append(f"pbk={quote(self.reality_pbk)}")
            if self.reality_sid:
                q.append(f"sid={quote(self.reality_sid)}")
        elif self.tls:
            q.append("security=tls")
        else:
            q.append("security=none")
        if self.sni:
            q.append(f"sni={quote(self.sni)}")
        if self.alpn:
            q.append(f"alpn={quote(self.alpn)}")
        if self.fingerprint:
            q.append(f"fp={quote(self.fingerprint)}")
        if self.allow_insecure:
            q.append("allowInsecure=1")
        auth = self.uuid if self.type == "vless" else (self.password or self.uuid)
        return (f"{self.type}://{quote(auth or '', safe='')}"
                f"@{self.address}:{self.port}?{'&'.join(q)}#{frag}")

    def _vmess_payload(self) -> Dict[str, Any]:
        """取 vmess 原始 JSON 字典（保留 fp/alpn 等未知字段）；解析失败时按字段重建最小 JSON。"""
        body = ""
        for candidate in (self.raw, self.to_uri()):
            c = (candidate or "").strip()
            if c.lower().startswith("vmess://"):
                body = c[len("vmess://"):].split("#", 1)[0].strip()
                if body:
                    try:
                        loaded = json.loads(
                            base64.b64decode(body + "=" * (-len(body) % 4)).decode("utf-8", "replace")
                        )
                        if isinstance(loaded, dict) and loaded:
                            return loaded
                    except Exception:
                        continue
        return {
            "v": "2", "ps": self.remark or f"{self.address}:{self.port}",
            "add": self.address, "port": str(self.port), "id": self.uuid,
            "aid": str(self.aid or 0), "scy": self.security or "auto",
            "net": self.network or "tcp", "type": "none",
            "host": self.host, "path": self.path or "/",
            "tls": "tls" if self.tls else "", "sni": self.sni or self.host,
        }

    def with_score_tag(self) -> str:
        """带评分标签的 URI（用于输出排序后的订阅）。

        关键：只重写备注/评分标签，URI 主体（含协议参数、凭据、传输层字段）保持不变 ——
        除 vmess 外都是替换 ``#fragment``；vmess 是 base64(JSON)，不少客户端（如 v2rayN）
        不识别 ``vmess://...`` 后面的 ``#fragment``，会把整行当成坏节点丢弃，因此改为只更新
        JSON 里的 ``ps`` 字段并重新 base64，不再追加 ``#``。
        备注里的旧评分标签会先被清掉，所以重复检测 / 重复导出不会让名字越来越长。
        """
        base = self.to_uri().strip().split("#", 1)[0]
        base = re.sub(r"[\r\n]+", "", base)
        bits = [f"{self.score:.0f}分", f"{self.latency:.0f}ms"]
        if self.mbps:
            bits.append(f"{self.mbps:.1f}M")
        if self.jitter_ms:
            bits.append(f"±{self.jitter_ms:.0f}ms")
        # 备注名统一清理（去旧评分标签 / 控制字符 / 截断）
        name = display_name(self)
        label = re.sub(r"[\r\n\t]+", " ", f"{name} [{' '.join(bits)}]").strip()
        if self.type == "vmess":
            data = self._vmess_payload()
            data["ps"] = label
            raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
            return "vmess://" + base64.b64encode(raw).decode("ascii")
        # fragment 不能含换行 / 控制字符 / 裸 #，统一 percent-encode
        return f"{base}#{quote(label, safe='')}"

    @property
    def latency(self) -> float:
        """取实际测到的延迟：优先内核级，其次 TLS/TCP。"""
        if self.kernel_ok and self.tcp_latency:
            return self.tcp_latency
        return self.tls_latency or self.tcp_latency or 0.0

    @property
    def accepted(self) -> bool:
        """最终是否判为「可用」。

        - 正常模式：通过真实内核端到端验证（``kernel_ok``）；
        - 回退模式（未启用 / 未安装内核）：通过 TCP+TLS 初筛（``valid`` 且停在 L3），
          结果含假阳性，仅供参考。
        """
        return bool(self.kernel_ok or (self.valid and self.stage == "L3"))

    @property
    def label(self) -> str:
        """人类可读标签（已去掉重复叠加的评分标签，过长会截断）。"""
        return display_name(self)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# --------------------------------------------------------------------------
# Level 1 —— 格式校验（纯本地，零成本）
# --------------------------------------------------------------------------


def _valid_host(address: str) -> bool:
    if not address or len(address) > 253:
        return False
    if any(c.isspace() for c in address):
        return False
    if ":" in address:                       # IPv6
        return all(c in "0123456789abcdefABCDEF:." for c in address)
    if re.fullmatch(r"[0-9.]+", address):    # IPv4
        parts = address.split(".")
        return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)
    return bool(DOMAIN_RE.fullmatch(address))


def _valid_uuid(value: str) -> bool:
    return bool(UUID_RE.fullmatch(value or ""))


def validate_spec(node: NodeSpec) -> Tuple[bool, str]:
    """按 v2rayN / Xray 的共享链接规范检查必填字段与格式。不涉及任何网络。"""
    if not node.type:
        return False, "缺少协议类型"
    if node.type not in KNOWN_PROTOCOLS:
        return False, f"不支持的协议: {node.type}"
    if node.type == "ssr":
        return False, "SSR（ShadowsocksR）协议不受 sing-box / xray 内核支持，无法做真实内核验证"
    if not _valid_host(node.address):
        return False, f"地址格式非法: {node.address[:48] or '(空)'}"
    if not (0 < node.port < 65536):
        return False, f"端口非法: {node.port}"

    network = (node.network or "tcp").lower()
    if network not in TRANSPORTS:
        return False, f"未知传输方式 type={network}"

    # ---- 各协议的认证 / 必填字段 ----
    if node.type == "vless":
        if not _valid_uuid(node.uuid):
            return False, "VLESS uuid 格式非法"
        if node.flow and node.flow not in VLESS_FLOWS:
            return False, f"VLESS flow 非法: {node.flow}"
        if node.reality:
            if not node.reality_pbk:
                return False, "REALITY 缺少 pbk 公钥"
            if not REALITY_PBK_RE.fullmatch(node.reality_pbk):
                return False, "REALITY 公钥 pbk 格式非法（应为 43 位 base64url）"
            if node.reality_sid and not REALITY_SID_RE.fullmatch(node.reality_sid):
                return False, f"REALITY shortId 非法: {node.reality_sid}"
            if not (node.sni or node.host):
                return False, "REALITY 缺少 sni"
    elif node.type == "vmess":
        if not node.uuid:
            return False, "VMess 缺少 uuid"
        if (node.security or "auto").lower() not in VMESS_SECURITIES:
            return False, f"VMess 加密方式非法: {node.security}"
        if not (0 <= node.aid <= 65535):
            return False, f"VMess alterId 非法: {node.aid}"
    elif node.type == "trojan":
        if not node.password:
            return False, "Trojan 缺少密码"
    elif node.type == "ss":
        if not node.password or not node.security:
            return False, "SS 缺少密码或加密方式"
        if node.security.lower() not in SS_METHODS:
            return False, f"SS 加密方式不受支持: {node.security}"
    elif node.type == "hysteria2":
        if not node.password:
            return False, "Hysteria2 缺少密码"
        if node.obfs and node.obfs not in ("salamander",):
            return False, f"Hysteria2 obfs 不受支持: {node.obfs}"
    elif node.type == "hysteria":
        if not node.password:
            return False, "Hysteria 缺少认证密码 (auth)"
    elif node.type == "tuic":
        if not _valid_uuid(node.uuid):
            return False, "TUIC uuid 格式非法"
        if not node.password:
            return False, "TUIC 缺少密码"
    elif node.type == "anytls":
        if not node.password:
            return False, "AnyTLS 缺少密码"
    elif node.type == "shadowtls":
        if not node.password:
            return False, "ShadowTLS 缺少密码"
        if node.shadowtls_version not in (1, 2, 3):
            return False, f"ShadowTLS 版本非法: {node.shadowtls_version}"
    elif node.type == "wireguard":
        if not node.private_key or not node.public_key:
            return False, "WireGuard 缺少 private-key / publickey"
        if not node.wg_address:
            node.wg_address = "172.16.0.2/32"

    # TLS 节点没写 SNI / Host：v2rayN 的做法是用节点地址当 SNI（内核配置里同样会回退到 address），
    # 所以这里补默认值而不是判死 —— 公共订阅里这种写法很常见。
    needs_sni = node.tls or node.reality
    if needs_sni and node.type in ("vless", "vmess", "trojan", "anytls", "shadowtls"):
        if not (node.sni or node.host):
            node.sni = node.address
    if node.type == "shadowtls" and not (node.sni or node.host):
        node.sni = node.address

    return True, "ok"


# --------------------------------------------------------------------------
# Level 2 / 3 —— TCP 与 TLS
# --------------------------------------------------------------------------


def probe_tcp(node: NodeSpec, timeout: float = 4.0) -> Tuple[bool, float]:
    t0 = time.time()
    try:
        with socket.create_connection((node.address, node.port), timeout=timeout):
            return True, (time.time() - t0) * 1000
    except Exception:
        return False, 0.0


def probe_tls(node: NodeSpec, timeout: float = 5.0) -> Tuple[bool, float, str]:
    """TLS 握手 + 证书检查。返回 (成功, 延迟ms, 说明)。"""
    t0 = time.time()
    try:
        ctx = ssl.create_default_context()
        # 公共节点证书普遍不规范，默认不校验链；SNI 仍会发给服务端
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        server_name = node.sni or node.host or node.address
        with socket.create_connection((node.address, node.port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=server_name) as ss:
                ss.getpeercert()
                return True, (time.time() - t0) * 1000, "TLS ok"
    except ssl.SSLError as exc:
        return False, 0.0, f"TLS 失败: {exc.reason if hasattr(exc, 'reason') else exc}"
    except socket.timeout:
        return False, 0.0, "TLS 握手超时"
    except Exception as exc:
        return False, 0.0, f"{type(exc).__name__}"


# --------------------------------------------------------------------------
# Level 5 —— 评分
# --------------------------------------------------------------------------


def score_node(node: NodeSpec) -> Tuple[float, Dict[str, float]]:
    """给可用节点打分，返回 (总分, 分项明细)。

    权重设计：**稳定性 > 速度 > 延迟**。
    国内实测里，一个 60ms 但 5% 丢包的节点，体感远差于 90ms 但稳定的节点。
    """
    if not node.accepted:
        return 0.0, {}

    # ---- 稳定性：延迟 + 抖动的综合表现 ----
    lat = node.latency
    if lat <= 100:
        stability = 100.0
    elif lat <= 200:
        stability = 92.0
    elif lat <= 400:
        stability = 80.0
    elif lat <= 800:
        stability = 62.0
    else:
        stability = 40.0

    if node.jitter_ms > 0:
        stability = max(10.0, stability - min(30.0, node.jitter_ms * 0.5))

    # ---- 速度：对数刻度，1Mbps 与 10Mbps 的差距远小于 10 与 50 ----
    if node.mbps <= 0:
        speed = 0.0
    else:
        speed = min(100.0, 40.0 * math.log10(1 + node.mbps))

    # ---- 延迟分 ----
    if lat <= 0:
        latency_score = 0.0
    elif lat <= 80:
        latency_score = 100.0
    elif lat <= 150:
        latency_score = 88.0
    elif lat <= 300:
        latency_score = 70.0
    elif lat <= 600:
        latency_score = 48.0
    else:
        latency_score = 25.0

    breakdown = {
        "稳定性": round(stability * 0.45, 1),
        "速度": round(speed * 0.30, 1),
        "延迟": round(latency_score * 0.20, 1),
    }
    total = round(sum(breakdown.values()), 1)
    return total, breakdown


def apply_scores(nodes: List[NodeSpec]) -> List[NodeSpec]:
    """为所有可用节点打分，并按总分降序排列。"""
    for n in nodes:
        if n.accepted:
            n.score, n.score_breakdown = score_node(n)
        else:
            n.score = 0.0
            n.score_breakdown = {}
    return sorted(nodes, key=lambda n: (-n.score, n.latency or 9999))


# --------------------------------------------------------------------------
# 备注名清理 / 去重
# --------------------------------------------------------------------------

#: 导出时追加的评分标签，例如 ``[66分 120ms 12.3M ±5ms]``；重复导入会被识别并清掉
_SCORE_TAG_RE = re.compile(r"\s*\[[^\[\]]*?\d+(?:\.\d+)?\s*分[^\[\]]*\]\s*$")

#: 备注名最大长度（超出截断，避免导出后的名字过长）
MAX_REMARK_LEN = 64


def strip_score_tags(remark: str) -> str:
    """去掉备注末尾重复叠加的评分标签（可能有多层）。"""
    r = (remark or "").strip()
    while True:
        m = _SCORE_TAG_RE.search(r)
        if not m:
            break
        r = r[:m.start()].rstrip()
    return r


def display_name(node: "NodeSpec") -> str:
    """展示 / 导出用的节点名：去评分标签 → 回退 → 截断。"""
    r = strip_score_tags(node.remark)
    if not r or r.startswith("http://") or r.startswith("https://"):
        return f"{node.type}@{node.address}:{node.port}"
    if len(r) > MAX_REMARK_LEN:
        r = r[: MAX_REMARK_LEN - 1].rstrip() + "…"
    return r


#: 只有这些传输方式才会用到 Host / Path 参数；其它传输里出现的 host 多是无效杂项
_HOST_TRANSPORTS = {"ws", "h2", "http", "xhttp", "splithttp", "httpupgrade"}
_PATH_TRANSPORTS = {"ws", "grpc", "h2", "http", "xhttp", "splithttp", "httpupgrade"}

_DNS_CACHE: dict = {}


def _is_ip(addr: str) -> bool:
    try:
        ipaddress.ip_address(addr)
        return True
    except ValueError:
        return False


def _resolve_host(host: str) -> str:
    """DNS 解析（带缓存）；失败返回空串。"""
    if host in _DNS_CACHE:
        return _DNS_CACHE[host]
    ip = ""
    try:
        infos = socket.getaddrinfo(host, 0, socket.AF_INET, socket.SOCK_STREAM)
        if infos:
            ip = infos[0][4][0]
    except Exception:
        ip = ""
    _DNS_CACHE[host] = ip
    return ip


def _prefetch_hosts(hosts: List[str], timeout: float = 5.0) -> None:
    """并发预取 DNS，避免大量域名逐条串行解析拖慢去重。"""
    todo = [h for h in set(hosts) if h and not _is_ip(h) and h not in _DNS_CACHE]
    if not todo:
        return
    try:
        from concurrent.futures import ThreadPoolExecutor, wait
        workers = max(1, min(16, len(todo)))
        ex = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="dedupe-dns")
        try:
            futures = [ex.submit(_resolve_host, h) for h in todo]
            wait(futures, timeout=timeout)
        finally:
            ex.shutdown(wait=False, cancel_futures=True)
    except Exception:
        pass


def _norm_addr(address: str, resolve: bool) -> str:
    addr = (address or "").strip().lower()
    if not resolve or not addr or _is_ip(addr):
        return addr
    # 只用 _prefetch_hosts 预取好的结果：没解析出来的域名按原样比较，
    # 绝不在去重循环里逐条阻塞做 DNS（几千个域名时那会是几分钟的停顿）
    return _DNS_CACHE.get(addr) or addr


def _norm_header(value: str) -> str:
    v = (value or "").strip().lower()
    return "" if v in ("none", "") else v


def identity_key(node: "NodeSpec", *, resolve: bool = True) -> tuple:
    """节点的「连接身份」—— 与备注、参数顺序、无关项无关，用于去重。

    规则：
    - 地址若为域名，会解析为 IP 再比较（同一台服务器的 IP 写法和域名写法视为同一节点）；
    - 只比较真正影响连接的字段：协议、端口、认证信息、传输方式、以及该传输方式
      实际会用到的 host / path / mode；tcp 节点上的 ``host=/?Telegram`` 这类杂项忽略；
    - 忽略客户端偏好项：备注、评分、fp / alpn / allowInsecure / mtu / 上下行速率等。
    """
    proto = node.type
    net = (node.network or "tcp").strip().lower()
    addr = _norm_addr(node.address, resolve)

    host = (node.host or "").strip().lower() if net in _HOST_TRANSPORTS else ""
    path = (node.path or "").strip() if net in _PATH_TRANSPORTS else ""
    mode = (node.mode or "").strip().lower() if net in ("xhttp", "splithttp") else ""
    header = _norm_header(node.header_type) if net in ("kcp", "tcp") else ""
    seed = (node.seed or "") if net == "kcp" else ""

    method = (node.security or "").strip().lower() if proto == "ss" else ""

    tls_part = (
        bool(node.tls or node.reality),
        bool(node.reality),
        (node.reality_pbk or "").rstrip("="),
        (node.reality_sid or "").lower(),
        ((node.sni or node.host or "") if (node.tls or node.reality) else "").strip().lower(),
    )

    wg = (node.wg_address or "").strip().lower() if proto == "wireguard" else ""
    shadow_ver = node.shadowtls_version if proto == "shadowtls" else 0

    return (
        proto, addr, node.port,
        (node.uuid or "").strip().lower(),
        node.password or "",
        (node.username or "").strip(),
        (node.private_key or "").strip(),
        (node.public_key or "").strip(),
        wg,
        net, host, path, mode, header, seed,
        tls_part,
        (node.flow or "").strip(),
        method,
        (node.plugin or "").strip().lower(), (node.plugin_opts or "").strip(),
        (node.obfs or "").strip().lower(), node.obfs_password or "",
        shadow_ver,
    )


def dedupe_nodes(nodes: List[NodeSpec], *, resolve: bool = True) -> List[NodeSpec]:
    """按连接身份去重，保留首次出现。

    常见重复来源：同一节点在订阅里被换了个名字 / 参数顺序不同 / 多了无用参数 /
    同一服务器既有 IP 写法又有域名写法 —— 这些都算同一个节点，只检测一次。
    """
    if resolve:
        hosts = [n.address for n in nodes if n.address and not _is_ip(n.address.strip())]
        if hosts:
            _prefetch_hosts(hosts)
    seen = set()
    out: List[NodeSpec] = []
    for n in nodes:
        key = identity_key(n, resolve=resolve)
        if key in seen:
            continue
        seen.add(key)
        out.append(n)
    return out


def dedupe_valid(nodes: List[NodeSpec], *, resolve: bool = True) -> List[NodeSpec]:
    """对已通过验证的节点再按身份去重（防止极端情况下漏网），返回保留列表。

    被合并掉的节点标记为「重复节点」，保证结果 / 报告 / 导出文件里的可用数一致。
    """
    kept: List[NodeSpec] = []
    seen = set()
    for n in nodes:
        if not n.accepted:
            continue
        key = identity_key(n, resolve=resolve)
        if key in seen:
            n.valid = False
            n.kernel_ok = False
            n.kernel_reason = "重复节点（连接信息与另一节点相同）"
            n.reason = n.kernel_reason
            n.score = 0.0
            n.score_breakdown = {}
            continue
        seen.add(key)
        kept.append(n)
    return kept


# --------------------------------------------------------------------------
# 导出
# --------------------------------------------------------------------------


def to_v2rayn_subscription(nodes: List[NodeSpec], only_working: bool = True) -> str:
    """输出 v2rayN 可直接导入的 base64 订阅。"""
    pool = [n for n in nodes if n.accepted] if only_working else nodes
    lines = [n.with_score_tag() for n in pool]
    body = "\n".join(lines)
    return base64.b64encode(body.encode("utf-8")).decode("ascii")


def to_plain_list(nodes: List[NodeSpec]) -> str:
    """输出明文 URI 列表（便于查看和粘贴）。"""
    return "\n".join(n.with_score_tag() for n in nodes if n.accepted)


def build_report(
    nodes: List[NodeSpec],
    kernel_version: str = "",
    elapsed: float = 0.0,
) -> Dict[str, Any]:
    """输出结构化 JSON 报告，含漏斗各级淘汰统计。"""
    stages = ["init", "L1", "L2", "L3", "L4", "L5"]
    funnel = {s: sum(1 for n in nodes if n.stage == s) for s in stages}

    working = [n for n in nodes if n.accepted]
    measured = [n for n in nodes if n.mbps > 0]

    return {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "kernel": kernel_version,
        "elapsed_seconds": round(elapsed, 1),
        "total": len(nodes),
        "funnel": funnel,
        "summary": {
            "tcp_ok": sum(1 for n in nodes if n.tcp_ok),
            "tls_ok": sum(1 for n in nodes if n.tls_ok),
            "kernel_ok": len(working),
            "speed_measured": len(measured),
        },
        "nodes": [
            {
                "type": n.type,
                "address": n.address,
                "port": n.port,
                "remark": n.label,
                "network": n.network,
                "tls": n.tls,
                "stage": n.stage,
                "valid": n.accepted,
                "latency_ms": round(n.latency, 1),
                "mbps": n.mbps,
                "jitter_ms": n.jitter_ms,
                "speed_mode": n.speed_mode,
                "score": n.score,
                "score_breakdown": n.score_breakdown,
                "http_status": n.kernel_http_status,
                "kernel": n.kernel_version,
                "reason": n.kernel_reason or n.reason,
            }
            for n in nodes
        ],
    }
