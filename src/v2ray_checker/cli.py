"""命令行入口：五级漏斗 + 真实内核验证 + 评分排序。

用法示例::

    python -m v2ray_checker.cli --url <订阅URL> [--url <更多>] --proxy http://127.0.0.1:10808
    python -m v2ray_checker.cli --file nodes.txt --kernel xray --speed
    python -m v2ray_checker.cli --paste < nodes.txt
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path
from typing import List, Optional

from . import __version__, config
from .funnel import run_funnel, run_speed
from .kernel_probe import parse_probe_url
from .kernels import KernelNotFound, find_kernel
from .netutil import fetch_subscription, mask_url
from .parsing import parse_subscription
from .pipeline import (
    NodeSpec, apply_scores, build_report, dedupe_nodes, dedupe_valid, to_plain_list,
    to_v2rayn_subscription,
)


def _probe_proxy(proxy: str, probe_url: str = "", expect: int = 204, timeout: float = 8.0) -> bool:
    """检查代理是否真的能出网（使用与节点检测相同的 204 目标）。"""
    try:
        from urllib.request import ProxyHandler, Request, build_opener
        opener = build_opener(ProxyHandler({"http": proxy, "https": proxy}))
        req = Request(probe_url or config.default_probe_url(),
                      headers={"User-Agent": "Mozilla/5.0"})
        with opener.open(req, timeout=timeout) as r:
            if r.status != expect:
                print(f"   目标返回 HTTP {r.status}（期望 {expect}）")
                return False
            print(f"✅ 代理可用（HTTP {r.status}）")
            return True
    except Exception as exc:
        print(f"   原因：{type(exc).__name__}: {str(exc)[:60]}")
        return False


def _classify_failure(nodes: List[NodeSpec]) -> Counter:
    c: Counter = Counter()
    for n in nodes:
        if n.valid:
            continue
        r = n.reason or ""
        if "TCP" in r:
            key = "TCP 不通"
        elif "TLS" in r:
            key = "TLS 握手失败"
        elif "CONNECT 被拒" in r:
            key = "隧道握手被拒（节点已失效/参数错）"
        elif "超时" in r:
            key = "请求超时"
        elif "不支持" in r:
            key = r[:48]
        else:
            key = r[:40] or "未知"
        c[key] += 1
    return c


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="v2ray-checker",
        description="节点检测：五级漏斗 + 真实内核验证 + 评分排序",
    )
    ap.add_argument("--version", action="version", version=f"v2ray-checker {__version__}")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--url", action="append", help="订阅链接（可多次）")
    src.add_argument("--file", help="节点文件（每行一个 URI）")
    src.add_argument("--paste", action="store_true", help="从标准输入读取")

    ap.add_argument("--kernel", default="auto", choices=["auto", "sing-box", "xray"],
                    help="验证内核（默认 auto：sing-box 优先）")
    ap.add_argument("--no-kernel", action="store_true",
                    help="只跑到 L3（快，但有假阳性）")
    ap.add_argument("--speed", action="store_true", help="对 TOP N 做隧道测速")
    ap.add_argument("--top", type=int, default=10, help="测速节点数（默认 10）")
    ap.add_argument("--speed-seconds", type=float, default=6.0)
    ap.add_argument("--workers", type=int, default=64, help="L2/L3 并发数（默认 64）")
    ap.add_argument("--timeout", type=float, default=3.0, help="TCP/TLS 连接超时秒数（默认 3）")
    ap.add_argument("--kernel-timeout", type=float, default=8.0)
    ap.add_argument("--batch-size", type=int, default=24,
                    help="每个内核实例同时验证的节点数（批量验证提效）")
    ap.add_argument("--out", default="result", help="输出目录")
    ap.add_argument("--json", help="JSON 报告路径")
    ap.add_argument("--proxy", default="http://127.0.0.1:10808",
                    help="拉取订阅用的本地代理（默认 Clash 10808；填 none 表示直连）")
    ap.add_argument("--probe-url", default="",
                    help="自定义 204 检测地址（默认取 V2CHECKER_PROBE_URL 或 "
                         "http://www.gstatic.com/generate_204）")
    return ap


def _print_proxy_help() -> None:
    print("")
    print("⚠️ 检测存在前置依赖，原理如下：")
    print("   项目内的 sing-box/xray 是通用引擎，本身【不含节点】")
    print("   ① 拉取订阅 → 需要一个【已能上网的外部代理】")
    print("   ② 检测节点 → 把 ① 拿到的节点喂给内核验证")
    print("   若 ① 失败，② 必然是 0 个节点 —— 这不是工具故障")
    print("")
    print("💡 解决办法（三选一）：")
    print("   a) 启动 v2rayN / Clash 等，本工具 --proxy 填它的端口")
    print("   b) 用 --file / --paste 直接粘贴节点 URI，完全不需要代理")
    print("   c) --proxy none 走直连 —— 仅当订阅源在境内可达时")


def main(argv: Optional[List[str]] = None) -> int:
    config.ensure_utf8_stdio()
    args = build_parser().parse_args(argv)
    t0 = time.time()

    try:
        probe = parse_probe_url(args.probe_url)
    except ValueError as exc:
        print(f"❌ {exc}", file=sys.stderr)
        return 2

    # ---- 1. 收集节点 ----
    nodes: List[NodeSpec] = []
    if args.url:
        proxy = None if str(args.proxy).lower() == "none" else args.proxy
        if proxy is None:
            print("🔍 未指定代理，尝试直连拉取订阅")
        else:
            print(f"🔍 检查代理 {proxy} ...")
            if not _probe_proxy(proxy, probe.url, probe.expect_status):
                _print_proxy_help()
                return 3
        for u in args.url:
            try:
                content = fetch_subscription(u, proxy=proxy)
                got = parse_subscription(content)
                print(f"订阅 {mask_url(u)} → {len(got)} 个节点")
                nodes.extend(got)
            except Exception as exc:
                print(f"❌ 订阅拉取失败 {mask_url(u)}: {exc}", file=sys.stderr)
    elif args.file:
        text = Path(args.file).read_text(encoding="utf-8", errors="ignore")
        nodes = parse_subscription(text)
        print(f"文件 {args.file} → {len(nodes)} 个节点")
    else:
        text = sys.stdin.read()
        nodes = parse_subscription(text)
        print(f"标准输入 → {len(nodes)} 个节点")

    if not nodes:
        print("没有可解析的节点。", file=sys.stderr)
        return 2

    nodes = dedupe_nodes(nodes)

    # ---- 2. 内核 ----
    kernel = None
    if not args.no_kernel:
        try:
            kernel = find_kernel(args.kernel)
            print(f"内核: {kernel['kind']} {kernel['version']}")
        except KernelNotFound as exc:
            print(f"⚠️ {exc}\n   → 回退到仅 TCP+TLS 模式（结果含假阳性）", file=sys.stderr)
            args.no_kernel = True

    # ---- 3. 漏斗 ----
    print(f"\n检测目标: {probe.url}")
    print(f"开始检测 {len(nodes)} 个节点（并发 {args.workers}，批量 {args.batch_size}）...")
    last = [0.0]

    def progress(done: int, total: int, stage: str) -> None:
        now = time.time()
        if now - last[0] > 0.4 or done == total:
            last[0] = now
            text = stage if len(stage) <= 60 else stage[:60] + "…"
            print(f"\r  {done}/{total}  {text:<62}", end="", flush=True)

    nodes = run_funnel(
        nodes,
        kernel=None if args.no_kernel else kernel,
        workers=args.workers,
        tcp_timeout=args.timeout,
        tls_timeout=max(2.0, args.timeout + 1.0),
        kernel_timeout=args.kernel_timeout,
        batch_size=args.batch_size,
        probe=probe,
        on_progress=progress,
    )
    print()

    # ---- 4. 测速 ----
    if args.speed and kernel:
        print(f"\n隧道测速（TOP {args.top}，每节点 {args.speed_seconds:.0f}s）...")
        run_speed(nodes, kernel, top_n=args.top, seconds=args.speed_seconds, probe=probe)
        print("测速完成")

    # ---- 5. 评分排序 ----
    nodes = apply_scores(nodes)
    working = dedupe_valid(nodes)
    elapsed = time.time() - t0

    # ---- 6. 报告 ----
    print("\n" + "=" * 68)
    print("漏斗统计")
    print("=" * 68)
    for s in ("L1", "L2", "L3", "L4", "L5"):
        c = sum(1 for n in nodes if n.stage == s)
        if c:
            print(f"  {s}: {c}")
    print(f"  TCP 通: {sum(1 for n in nodes if n.tcp_ok)}"
          f" | TLS 通: {sum(1 for n in nodes if n.tls_ok)}")
    if kernel:
        print(f"  ★ 真实可用（内核验证通过）: {len(working)}")
    else:
        print(f"  ★ 初判可用（仅 TCP+TLS，未做真实代理验证，含假阳性）: {len(working)}")

    if working:
        print("\n" + "=" * 68)
        print(f"TOP {min(20, len(working))} 可用节点")
        print("=" * 68)
        print(f"{'排名':<4}{'节点':<30}{'评分':>6}{'延迟':>8}{'抖动':>8}{'速度':>9}")
        print("-" * 72)
        for i, n in enumerate(working[:20], 1):
            label = n.label[:28]
            spd = f"{n.mbps:.1f}M" if n.mbps else "--"
            jit = f"±{n.jitter_ms:.0f}ms" if n.jitter_ms else "--"
            print(f"{i:<5}{label:<30}{n.score:>6.0f}{n.latency:>7.0f}ms{jit:>8}{spd:>9}")

    failed = [n for n in nodes if not n.valid]
    if failed:
        print("\n" + "=" * 68)
        print("失败原因 TOP 8")
        print("=" * 68)
        for k, v in _classify_failure(failed).most_common(8):
            print(f"  {v:>5}  {k}")

    # ---- 7. 输出文件 ----
    outdir = Path(args.out)
    outdir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    if working:
        sub_file = outdir / f"sub_{stamp}.txt"
        sub_file.write_text(to_v2rayn_subscription(nodes), encoding="utf-8")
        plain_file = outdir / f"valid_{stamp}.txt"
        plain_file.write_text(to_plain_list(nodes) + "\n", encoding="utf-8")
        print(f"\n✅ v2rayN 订阅: {sub_file}")
        print(f"✅ 明文列表  : {plain_file}")
    else:
        if kernel:
            print("\n⚠️ 没有通过真实内核验证的节点。")
        else:
            print("\n⚠️ 没有通过 TCP+TLS 初筛的节点。")
            print("   提示：去掉 --no-kernel 并安装内核后可做真实验证。")

    rep = build_report(
        nodes,
        kernel_version=(f"{kernel['kind']} {kernel['version']}" if kernel else "未启用"),
        elapsed=elapsed,
    )
    jf = Path(args.json) if args.json else outdir / f"report_{stamp}.json"
    jf.write_text(json.dumps(rep, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"✅ JSON 报告 : {jf}")
    print(f"\n耗时 {elapsed:.1f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
