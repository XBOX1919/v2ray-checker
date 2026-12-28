"""``python -m v2ray_checker`` → 前台启动 Web 服务。"""

# 尽可能早地完成 eventlet monkey_patch（web.py 里也会检查，已 patch 则跳过）
import eventlet

eventlet.monkey_patch()

from .web import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
