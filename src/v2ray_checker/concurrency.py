"""并发原语适配。

- Web 服务里 eventlet 已 monkey_patch：用绿线程 + Semaphore 限流（非阻塞，不占线程）。
- CLI 里没有 eventlet：退化为标准线程池。

对外只有一个阻塞函数 :func:`parallel_foreach`，两种环境下行为一致。
"""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Iterable, Optional


def _eventlet_module():
    """若 eventlet 已 monkey_patch（socket 已是绿 socket），返回 eventlet 模块。"""
    try:
        import eventlet
        from eventlet import patcher
        if patcher.is_monkey_patched("socket"):
            return eventlet
    except Exception:
        pass
    return None


def is_green() -> bool:
    return _eventlet_module() is not None


def parallel_foreach(
    func: Callable[[Any], None],
    items: Iterable[Any],
    *,
    size: int = 16,
    on_done: Optional[Callable[[Any], None]] = None,
    on_error: Optional[Callable[[Any, BaseException], None]] = None,
    should_stop: Optional[Callable[[], bool]] = None,
) -> None:
    """对 items 并发执行 func(item)，并发上限 size；全部结束后返回。

    :param on_done: 每个 item 处理结束时调用（无论成功、失败还是被跳过）
    :param on_error: func 抛异常时调用；不传则吞掉异常
    :param should_stop: 返回 True 时跳过尚未开始的 item（仍会调用 on_done）

    实现：固定数量的工作协程 / 工作线程共享一个下标（cursor）自取任务，
    不为每个 item 预先创建协程或 Future —— 上万个节点时内存与调度开销更小。
    """
    items = list(items)
    if not items:
        return
    size = max(1, int(size))

    def stop() -> bool:
        if should_stop is None:
            return False
        try:
            return bool(should_stop())
        except Exception:
            return False

    def run_one(item: Any) -> None:
        if stop():
            return
        try:
            func(item)
        except Exception as exc:  # noqa: BLE001 - 单个 item 失败不能中断整体
            if on_error is not None:
                try:
                    on_error(item, exc)
                except Exception:
                    pass

    total = len(items)
    n_workers = min(size, total)

    ev = _eventlet_module()
    if ev is not None:
        # 固定数量的工作协程从共享下标取任务（不再为每个 item 各 spawn 一个协程）
        from eventlet import Event, Semaphore, spawn

        lock = Semaphore(1)
        cursor = [0]
        done = [0]
        all_done = Event()

        def finish(item: Any) -> None:
            if on_done is not None:
                try:
                    on_done(item)
                except Exception:
                    pass
            with lock:
                done[0] += 1
                if done[0] >= total and not all_done.ready():
                    all_done.send()

        def worker() -> None:
            while True:
                with lock:
                    i = cursor[0]
                    if i >= total:
                        return
                    cursor[0] = i + 1
                item = items[i]
                try:
                    run_one(item)
                finally:
                    # 无论 func 正常返回还是抛出 BaseException，都要计数，否则 all_done 永远等不到
                    finish(item)

        for _ in range(n_workers):
            spawn(worker)
        all_done.wait()
        return

    # ---- 线程池模式 ----
    lock = threading.Lock()
    cursor = [0]

    def thread_worker() -> None:
        while True:
            with lock:
                i = cursor[0]
                if i >= total:
                    return
                cursor[0] = i + 1
            item = items[i]
            try:
                run_one(item)
            finally:
                if on_done is not None:
                    try:
                        on_done(item)
                    except Exception:
                        pass

    # with 退出时会等待所有工作线程结束
    with ThreadPoolExecutor(max_workers=n_workers, thread_name_prefix="worker") as pool:
        for _ in range(n_workers):
            pool.submit(thread_worker)