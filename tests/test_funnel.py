"""漏斗逻辑测试（不依赖外网与内核）。"""

from __future__ import annotations

import socket
import threading
import unittest

from v2ray_checker.funnel import run_funnel
from v2ray_checker.parsing import parse_uri
from v2ray_checker.pipeline import NodeSpec

UUID = "11111111-1111-1111-1111-111111111111"


class _Listener:
    """本地可连接的 TCP 端口，用来让节点通过 L2。"""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = int(self.sock.getsockname()[1])
        self._stop = False
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self) -> None:
        while not self._stop:
            try:
                self.sock.settimeout(0.2)
                conn, _ = self.sock.accept()
                conn.close()
            except OSError:
                continue

    def close(self) -> None:
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass


class FunnelTest(unittest.TestCase):
    def setUp(self) -> None:
        self.listener = _Listener()
        self.addCleanup(self.listener.close)

    def test_progress_counts_each_node_once(self):
        port = self.listener.port
        nodes = [
            parse_uri(f"vless://{UUID}@127.0.0.1:{port}?security=none#ok-1"),
            parse_uri(f"vless://{UUID}@127.0.0.1:{port}?security=none&type=weird#bad-format"),
            parse_uri(f"vless://{UUID}@127.0.0.1:{port}?security=none#ok-2"),
        ]
        events = []
        run_funnel(nodes, kernel=None, workers=4, tcp_timeout=1.0,
                   on_progress=lambda d, t, s: events.append((d, t, s)))

        self.assertEqual(len(events), 3)
        self.assertEqual([e[0] for e in events], [1, 2, 3])
        self.assertTrue(all(e[1] == 3 for e in events))

        self.assertEqual(nodes[1].stage, "L1")          # 格式不对，L1 淘汰
        self.assertFalse(nodes[1].valid)
        self.assertEqual(nodes[0].stage, "L3")
        self.assertTrue(nodes[0].valid)                 # 无内核模式：L3 通过 = 初判可用

    def test_wireguard_skips_tcp_probe(self):
        wg = NodeSpec(type="wireguard", address="127.0.0.1", port=self.listener.port,
                      private_key="k", public_key="p", wg_address="172.16.0.2/32")
        wg.raw = "wireguard://k@127.0.0.1:1?publickey=p#wg"
        events = []
        run_funnel([wg], kernel=None, workers=2, tcp_timeout=1.0,
                   on_progress=lambda d, t, s: events.append(s))
        self.assertEqual(wg.stage, "L3")
        self.assertFalse(wg.tcp_ok)
        self.assertEqual(len(events), 1)

    def test_stop_flag_marks_remaining_nodes(self):
        nodes = [parse_uri(f"vless://{UUID}@127.0.0.1:{self.listener.port}?security=none#n{i}") for i in range(4)]
        events = []
        run_funnel(nodes, kernel=None, workers=1, tcp_timeout=1.0, stop_flag=_Stopped(),
                   on_progress=lambda d, t, s: events.append(s))
        self.assertEqual(len(events), 4)
        self.assertTrue(all("用户中止" in n.reason for n in nodes))

    def test_tcp_failure_marked_l2(self):
        port = self.listener.port
        self.listener.close()                 # 关掉监听，端口不可连
        nodes = [parse_uri(f"vless://{UUID}@127.0.0.1:{port}?security=none#dead")]
        run_funnel(nodes, kernel=None, workers=2, tcp_timeout=0.3)
        self.assertEqual(nodes[0].stage, "L2")
        self.assertIn("TCP不通", nodes[0].reason)


class _Stopped:
    def is_set(self) -> bool:
        return True


if __name__ == "__main__":
    unittest.main()
