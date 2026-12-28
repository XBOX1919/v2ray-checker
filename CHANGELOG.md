# 变更历史

格式参考 [Keep a Changelog](https://keepachangelog.com/)，版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

---

## [3.0.1] — 2026-12-29

### 修复

- **启动脚本不再弹出浏览器错误**：`start.bat` 由 Python 的 `os.startfile` 严格调用
  Windows 默认浏览器（不再走 `webbrowser` 的浏览器列表 —— 它可能直接拉起其它
  Chromium 内核浏览器，如便携版 Helium 的 `chrome.exe`，该浏览器自身崩溃时会弹错误框）。
  打不开时只提示手动复制地址，不影响服务启动。
- **去重升级为「连接身份」比较**（`pipeline.identity_key` / `dedupe_nodes`）：
  同一节点只是换了备注名、参数顺序不同、多了无效参数（例如 tcp 节点上的
  `host=/?Telegram`）、或者同一服务器既有 IP 写法又有域名写法（域名会 DNS 解析成 IP 再比），
  都视为同一个节点只检测一次。只比较真正影响连接的字段（协议、端口、认证信息、
  该传输真正用到的 host/path/mode、TLS/REALITY 参数、SS 方法、插件等），
  忽略备注、评分、`fp`、`alpn`、`allowInsecure`、`mtu`、上下行速率等客户端偏好项。
  ws / h2 / xhttp 等传输的 host、path 不同仍算不同节点。
- **导出前再兜底去重一次**（`dedupe_valid`）：被合并的重复节点标记为
  「重复节点（连接信息与另一节点相同）」，结果 / 报告 / 导出文件里的可用数保持一致。
- **节点名不再越叠越长**：导出前先清除备注末尾叠加的旧评分标签（支持多层
  `[23分 2786ms] [66分 120ms]`），备注名最长 63 字符 + 省略号，再追加新的评分标签。
  把导出结果再次导入检查 / 导出，名字里始终只有一个评分标签。
- 格式检查（`/api/validate`）的重复统计不联网（不做 DNS 解析），保持纯本地快速响应；
  真正开始检测时会做 DNS 解析后的身份去重。

### 测试

- 新增 11 个单元测试（共 60 个）：备注不同 / 参数顺序不同 / tcp 无效 host / ws host 不同 /
  域名与 IP 同服务器 / `dedupe_valid` 标记 / 评分标签幂等 / 超长备注截断 /
  默认浏览器打开（os.startfile 优先）。

---

## [3.0.0] — 2026-12-28

**项目结构重整 + 批量内核验证 + 内核切换 / 下载 + 全协议解析 + 取消节点数量上限**

### 新增

- **批量内核验证**（`kernel_probe.verify_nodes`）：多个节点共享一个 sing-box / xray 实例
  （每个节点一个本地 SOCKS 入站 + 出站，按入站路由），批内节点并发验证；某一批配置让内核
  启动失败时自动退回逐节点单实例验证。
  实测 2800+ 节点的 L4 阶段从「每节点起一个内核」的约 6 分钟降到几十秒。
- **内核切换**：检测请求与界面新增 `kernel: auto | sing-box | xray`；按内核 + 版本维护能力矩阵
  （协议、传输），不支持的节点给出明确原因并提示可切换的另一个内核。
- **界面下载 / 更新内核**：「内核管理」卡片列出已安装版本、协议支持、SHA-256；
  一键从 GitHub Releases 下载最新版，流式进度，SHA-256（asset digest）校验，
  白名单解压（防 Zip Slip），`version` 冒烟验证失败自动回滚，安装前只回收本工具自己的内核进程。
  新增接口：`GET /api/kernels`、`POST /api/kernels/download`、`GET /api/kernels/download`。
- **格式检查**：`POST /api/validate` 按 v2rayN / Xray 共享链接规范逐行检查（协议级：
  uuid、flow、REALITY 的 `pbk`/`sid`、SS 加密方式、端口、SNI…），返回协议分布、
  问题分布与脱敏示例；界面输入区新增「格式检查」按钮与结果面板。
- **补齐协议解析**：`hysteria://`（v1）、`anytls://`、`shadowtls://`、`socks://` / `socks5://`、
  `http(s)://` 代理、Shadowsocks 插件（`plugin` / `plugin_opts`）；`ssr://` 可解析并明确提示
  「SSR 不受 sing-box / xray 支持」。
  xray 侧新增 WireGuard、SOCKS、HTTP 出站；sing-box 侧支持 Shadowsocks 插件、Hysteria1、TUIC 参数等。
- **修复 xray 26.x 兼容**：xray v26 移除了 `settings.vnext/servers`（改为平铺 `settings`）、
  移除 `allowInsecure`、移除 H2 / QUIC 传输（迁移到 XHTTP）。现在按版本生成新 / 旧两套配置。
- **取消 3000 节点上限**：移除 `MAX_NODES`；请求体上限提升到 64 MB；进度回调 0.25s 节流；
  逐节点日志只保留前 40 条（其余在 JSON 报告里）；批量验证参数可在界面调整。
- 新增单元测试 `tests/`（解析 / 校验 / 导出 / 能力矩阵 / 配置生成 / 漏斗 / Web API），
  以及 GitHub Actions CI。

### 变更

- 包名 `v2ray_checker_1_0_0` → `v2ray_checker`；入口统一为 `python -m v2ray_checker`（Web）、
  `python -m v2ray_checker.cli`（CLI）；模板与静态资源收进包内。
- 模块拆分：`parsing.py`（URI 解析）、`netutil.py`（拉取）、`kernels.py`（内核管理）、
  `concurrency.py`（eventlet / 线程池适配）、`funnel.py`（统一漏斗，合并原 `cli.run_funnel`
  与 `web_funnel.py` 两份实现）。
- 内核版本显示改为短版本号（`sing-box 1.14.12` / `xray 26.12.22`）。
- README 重写；新增 `LICENSE`（MIT）、`CONTRIBUTING.md`、`.github/workflows/ci.yml`；
  `uv.lock` 重新生成。

### 删除（历史遗留文件）

- 1.0 版遗留：`app.py`、`check_subscription.py`（只做端口检测，假阳性严重）
- 旧启动脚本：`start_20260822_*.bat`、`stop_20260822_*.bat`、`start_v2_clean.bat`、`start_v2.bat`、`stop_v2.bat`；
  `wait_port.py` 的端口探测并入 `launcher.py`（批处理不再直接输出中文，避免 cmd.exe 的 UTF-8 解析缺陷）
- 脚手架示例：`src/main.py`、`v2ray_checker_1_0_0` 旧包目录、`OPTIMIZATION.md`、`订阅检测脚本.lnk`
- 重复内核副本：`bin/sing_box/`、`bin/xray/`（与 `bin/*.exe` 重复；内核二进制本身已 gitignore）
- 根目录下旧版 `templates/`、`static/` 副本（已移入包内）

---

## [2.2.0] — 2026-12-28

- 重做 Web 界面（节点 / 订阅分栏、KPI、排行、失败原因分布、结果文件下载复制、日志、移动端适配）
- 修复「刷新 / 清空全部」失效、进度可超过 100%、异常时任务卡在运行中
- 修复导出 URI 丢参数（WireGuard / REALITY 等）——只替换 `#fragment`，写入前 base64 自检
- 修复 ss / hysteria2 / tuic 的 sing-box 配置为空
- 内核进程登记与临时目录回收；默认只监听 127.0.0.1；防目录穿越；CSP；订阅 URL 脱敏

## [2.1.1] — 2026-10-08

- 启动脚本体验：就绪后自动打开浏览器、显示启动耗时、自动清理端口残留进程、独立后台进程
- 新增 `launcher.py`、`wait_port.py`

## [2.0.0] — 2026-10-08

- 引入真实内核端到端验证（sing-box 优先、xray 兜底）与五级漏斗、综合评分排序

[3.0.1]: https://github.com/taylormao/v2ray-checker/releases/tag/v3.0.1
[3.0.0]: https://github.com/taylormao/v2ray-checker/releases/tag/v3.0.0
[2.2.0]: https://github.com/taylormao/v2ray-checker/releases/tag/v2.2.0
[2.1.1]: https://github.com/taylormao/v2ray-checker/releases/tag/v2.1.1
[2.0.0]: https://github.com/taylormao/v2ray-checker/releases/tag/v2.0.0
