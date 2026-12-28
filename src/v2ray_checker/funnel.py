"""五级漏斗：解析校验 → TCP → TLS → 真实内核端到端 → 测速（只对 TOP N）。

- L1 解析校验（本地，~0ms）：字段缺失 / 格式非法
- L2 TCP 连通（并发）
- L3 TLS 握手（仅对启用 TLS 的节点）
- L4 真实内核端到端（唯一权威判据）：批量共享内核实例，见 ``kernel_probe.verify_nodes``
- L5 测速在 ``cli`` / Web 层对通过 L4 的 TOP N 串行执行

进度口径：每个节点恰好完成一次 —— 进度最终严格等于总节点数。
WireGuard 是纯 UDP 协议，跳过 L2/L3 的 TCP 预筛，直接进入 L4。
"""

from __future__ import annotations

from typing import Callable, List, Optional

from .concurrency import parallel_foreach
from .kernel_probe import KernelResult, ProbeTarget, _kernel_label, verify_nodes
from .pipeline import NodeSpec, probe_tcp, probe_tls, validate_spec


def _stopped(stop_flag) -> bool:
    """停止信号是否已置位。兼容 eventlet.Event 与 threading.Event。"""
    if stop_flag is None:
        return False
    if hasattr(stop_flag, "ready"):        # eventlet.Event
        return bool(stop_flag.ready())
    if hasattr(stop_flag, "is_set"):       # threading.Event
        return bool(stop_flag.is_set())
    return False


def apply_kernel_result(node: NodeSpec, r: KernelResult) -> None:
    """把内核验证结果写回节点。"""
    node.kernel_ok = r.ok
    node.kernel_reason = r.reason
    node.kernel_http_status = r.http_status
    node.kernel_version = r.kernel
    if r.ok:
        node.stage, node.valid, node.reason = "L4", True, r.reason
        # 内核级耗时比 TCP 探测更能反映真实体感延迟
        if r.elapsed_ms:
            node.tcp_latency = r.elapsed_ms
    else:
        node.stage, node.reason = "L4", r.reason


def run_funnel(
    nodes: List[NodeSpec],
    *,
    kernel: Optional[dict] = None,
    workers: int = 64,
    tcp_timeout: float = 3.0,
    tls_timeout: float = 5.0,
    kernel_timeout: float = 8.0,
    batch_size: int = 24,
    l4_concurrency: Optional[int] = None,
    probe: Optional[ProbeTarget] = None,
    stop_flag=None,
    on_progress: Optional[Callable[[int, int, str], None]] = None,
) -> List[NodeSpec]:
    """按五级漏斗检测节点，返回同一列表（节点字段被就地更新）。

    ``kernel=None`` 表示不启用内核验证：L3 通过的节点视为「初判可用」（含假阳性）。
    """
    total = len(nodes)
    done = [0]

    def advance(label: str) -> None:
        done[0] += 1
        if on_progress:
            on_progress(done[0], total, label)

    # ---- L1 解析 / 格式校验（纯本地，零成本）----
    survivors: List[NodeSpec] = []
    for n in nodes:
        if _stopped(stop_flag):
            n.stage, n.reason = "L1", "用户中止"
            advance(f"L1:❌ {n.label} · 用户中止")
            continue
        ok, why = validate_spec(n)
        if ok:
            n.stage, n.reason = "L1", ""
            survivors.append(n)
        else:
            n.stage, n.reason = "L1", why
            advance(f"L1:❌ {n.label} · {why or '解析失败'}")

    if not survivors:
        return nodes

    # ---- L2 + L3（并发）----
    # 注意：函数名不要叫 probe，否则会遮蔽同名参数 probe（ProbeTarget）
    def probe_node(n: NodeSpec) -> None:
        # WireGuard 是纯 UDP 协议，用 TCP connect 预筛会 100% 误杀；
        # 直接跳过 L2/L3，交给 L4 内核握手做权威判据。
        if n.type == "wireguard":
            n.tcp_ok, n.tcp_latency = False, 0.0
            n.stage = "L3"
            return
        n.tcp_ok, n.tcp_latency = probe_tcp(n, timeout=tcp_timeout)
        if not n.tcp_ok:
            n.stage, n.reason = "L2", f"TCP不通 {n.address}:{n.port}"
            return
        n.stage = "L2"
        if n.tls:
            n.tls_ok, n.tls_latency, why = probe_tls(n, timeout=tls_timeout)
            if not n.tls_ok:
                n.stage, n.reason = "L3", why
                return
        n.stage = "L3"

    def l23_done(n: NodeSpec) -> None:
        # 通过 L3 的节点留到 L4 结束后再计数
        if n.stage == "L3":
            return
        if not n.reason:
            n.reason = "用户中止"
        if n.stage == "L1":
            n.stage = "L2"
        advance(f"{n.stage}:❌ {n.label} · {n.reason or '探测失败'}")

    def l23_error(n: NodeSpec, exc: BaseException) -> None:
        if not n.reason:
            n.reason = f"检测异常: {type(exc).__name__}: {exc}"
        if n.stage in ("init", "L1"):
            n.stage = "L2"

    parallel_foreach(
        probe_node, survivors, size=workers, on_done=l23_done, on_error=l23_error,
        should_stop=lambda: _stopped(stop_flag),
    )

    l3_ok = [n for n in survivors if n.stage == "L3"]

    # ---- L4 内核端到端（★ 权威判据）----
    if kernel and l3_ok:
        conc = l4_concurrency if l4_concurrency else max(2, min(8, max(2, int(workers) // 8)))

        def on_result(n: NodeSpec, r: KernelResult) -> None:
            apply_kernel_result(n, r)
            if r.ok:
                advance(f"L4:✅ {n.label}")
            else:
                advance(f"L4:❌ {n.label} · {n.reason or '内核验证失败'}")

        verify_nodes(
            l3_ok,
            kernel,
            timeout=kernel_timeout,
            batch_size=batch_size,
            concurrency=conc,
            probe=probe,
            on_result=on_result,
            should_stop=lambda: _stopped(stop_flag),
        )

        # 被停止信号跳过、未进入验证流程的节点
        for n in l3_ok:
            if n.stage == "L3":
                n.stage, n.valid, n.reason = "L4", False, "用户中止"
                advance(f"L4:❌ {n.label} · 用户中止")
    else:
        # 未启用内核：L3 通过者视为「初判可用」，但明确标记未做真实验证
        # （pipeline.NodeSpec.accepted 会把它们算作可用结果，报告 / 导出里同样带未验证提示）
        for n in l3_ok:
            n.stage, n.valid = "L3", True
            n.reason = "仅 TCP+TLS 通过（未做真实代理验证，可能不可用）"
            advance(f"L3:✅ {n.label}")

    return nodes


def run_speed(
    nodes: List[NodeSpec],
    kernel: dict,
    top_n: int = 10,
    seconds: float = 6.0,
    probe: Optional[ProbeTarget] = None,
) -> None:
    """只对当前评分最高的 top_n 个可用节点做隧道测速（串行，避免互相抢带宽）。"""
    from .kernel_probe import speed_test
    from .pipeline import apply_scores

    # 先按现有指标（延迟 / 稳定性）打分排序，再取前 top_n —— 测速名额要留给最优节点
    pool = apply_scores([n for n in nodes if n.accepted])[:max(0, top_n)]
    for n in pool:
        r = speed_test(n, kernel, seconds=seconds, probe=probe)
        if r.get("ok"):
            n.speed_mode = r.get("measured", "bandwidth")
            n.mbps = r.get("mbps", 0.0)
            n.speed_bytes = r.get("bytes", 0)
            n.jitter_ms = r.get("jitter_ms", 0.0)
            n.stage = "L5"
            if n.speed_mode == "rtt" and r.get("note"):
                n.reason = r["note"]
        else:
            n.reason += f" | 测速失败: {r.get('reason', '')}"


__all__ = ["run_funnel", "run_speed", "apply_kernel_result", "_kernel_label"]
