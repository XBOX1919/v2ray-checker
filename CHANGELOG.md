# 变更历史

格式参考 [Keep a Changelog](https://keepachangelog.com/)，版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

---

## [3.4.2] — 2026-12-29

### 问题修复

- **vmess 节点导出后客户端只识别出极少几条**：`NodeSpec.with_score_tag()` 对所有协议统一在
  `vmess://<base64>` 后追加 `#备注`，而 vmess 链接是 base64(JSON)，v2rayN 等客户端会把整段
  （含 `#...`）拿去 base64 解码导致失败并丢弃该行；一批结果里只有 vless/socks 等 2 条能被导入。
  现在 vmess 改为只更新 JSON 内的 `ps` 字段（保留 `fp`/`alpn` 等原始字段）后重新 base64，
  不再追加 `#`；备注旧评分标签仍会被清理，重复导入导出不会叠加。
- 新增 `tests/test_pipeline.py::VmessExportTest`（5 个用例）：ps 写入评分标签且无 `#`、
  兼容旧输入 `vmess://...#备注`、重复导出不叠标签、明文与订阅一致、无 raw 时重建 JSON 也正确。

---

## [3.4.1] — 2026-12-29

### 问题修复

- **修复 v3.4.0 导致 L4 全部节点验证失败**：`funnel.run_funnel` 新增的 `probe`（ProbeTarget）参数
  被同函数内 L2/L3 探测闭包 `def probe(node)` 遮蔽，`verify_nodes(probe=probe)` 实际传进去的是函数对象，
  所有进入 L4 的节点都报 `检测异常: AttributeError: 'function' object has no attribute 'host'`，最终可用数为 0。
  已将内部探测函数改名为 `probe_node`，并新增回归测试 `test_l4_receives_parsed_probe_target`。

---

## [3.4.0] — 2026-12-29

### 新增

- **可配置 204 检测目标**：默认仍为 `http://www.gstatic.com/generate_204`；新增 Web「检测设置 → 204 检测地址」、
  CLI `--probe-url`、环境变量 `V2CHECKER_PROBE_URL` 三种覆盖方式，留空即用默认。
- 内置 7 个公开且实测返回 HTTP 204 的探测地址（gstatic、connectivitycheck.gstatic.com、cp.cloudflare.com、
  connect.rom.miui.com、edge-http.microsoft.com、wifi.vivo.com.cn、conn1.oppomobile.com），
  在界面里可直接从候选下拉选择；也支持自行填写任意返回 204 的 `http(s)://` 地址（HTTPS 走隧道内端到端 TLS）。
- `kernel_probe.parse_probe_url()` 统一解析与校验：仅允许 http/https，禁止用户名密码与空白字符，非法端口报错；
  Web 接口返回 400，CLI 退出码 2。
- 自定义目标同时作用于 L4 节点验证、测速降级的 RTT 探测、CLI 拉订阅前的代理预检；Web 任务日志与 CLI 输出会显示当前检测目标。

### 问题修复

- **CLI 启动即崩溃**：v3.3.1 的 `cli.py` 调用了 `config.ensure_utf8_stdio()` 却没有导入 `config`，
  运行 `python -m v2ray_checker.cli` 会直接抛 `NameError`；已补上导入并新增 CLI 回归测试。

### 测试

- 新增 `tests/test_probe_target.py`：默认 / 环境变量 / http / https 解析、非法地址拒绝、公开候选清单有效性、
  `_check_via_port` 透传自定义目标与非 204 状态拒绝、CLI `--probe-url` 帮助与非法值退出码 2。
- `tests/test_web_api.py` 增加 `/api/health` 候选清单、`probe_url` 透传与非法值 400 校验。

---

## [3.3.1] — 2026-12-29

### 安全与隐私

- **修复脱敏泄漏**：`mask_uri` 对旧版 SS（`ss://base64(method:password@host:port)`）与 SSR 会把
  「主机」位置整段 base64 原样显示出来（可解码出密码 / 服务器），现统一整体打码为 `ss://***` / `ssr://***`。
- **Web API 防 CSRF / DNS rebinding**：`/api/*` 新增统一守卫 —— Host 只允许回环地址
  （`localhost` / `127.0.0.1` / `::1` / 配置的监听地址，可用 `V2CHECKER_ALLOWED_HOSTS` 追加）；
  非只读请求若带跨站 `Origin` 或 `Sec-Fetch-Site: cross-site` 一律 403。
  此前任意网页都能悄悄 POST `/api/shutdown`、`/api/clear_results` 或覆盖订阅收藏。
- **内核下载重定向校验**：`download_to_file` 新增 `url_guard`，GitHub Release 302 到 CDN 的每一次跳转
  都重新校验域名仍属于 GitHub 官方域名；`_verify_url` 对畸形 URL 给出明确错误。
- 服务端日志写入 `logs/server.log`（滚动保留 3 份），500 提示指向的文件不再是空的。

### 问题修复

- **`--no-kernel` / 无内核回退模式输出为空**：L3 初筛通过的节点虽计入进度，但导出 / 报告 / 排名只认
  `kernel_ok`，最终可用数为 0、不写任何结果文件。新增 `NodeSpec.accepted`（通过内核验证，或回退模式下 L3 通过），
  导出、报告、评分、去重、TOP 测速统一按它判断；CLI / Web / 报告文案区分「真实可用」与「初判可用」。
- **v2rayN JSON 订阅里的 Shadowsocks 出站被丢弃**：`protocol: "shadowsocks"` 不在协议表里被直接跳过，现已归一化。
- **畸形 URL 触发 500**：`/api/check`、`/api/subscriptions`、`/api/kernels/download`、代理地址、订阅收藏读取
  遇到 `http://[::1`、非数字端口等会抛 `ValueError`，现在统一按校验失败处理（400 或跳过该条）。
- **TOP N 测速名不副实**：之前取输入顺序的前 N 个节点测速；现在先按当前评分（延迟 / 稳定性）排序再取前 N。
- **任务早期异常会让按钮卡在运行中**：`_run_by_url` / `_run_by_nodes` 的异常统一由 `_fail_job` 收尾并恢复状态。
- **本机出口 IP 检测受环境代理影响**：`_local_public_ip` 改为强制直连（忽略 `http_proxy` / `https_proxy`）。
- 布尔参数（如 `speed: "false"`）解析更稳健；`hysteria://` 重建 URI 时不再出现多余 `&`。
- **Windows 非 UTF-8 控制台 / 重定向输出下打印中文崩溃**：launcher / cli / web 入口统一
  `config.ensure_utf8_stdio()` 把 stdout / stderr 重配为 UTF-8（修复 Windows CI `test_stop_when_not_running` 失败）。

### 工程

- `concurrency.parallel_foreach` 线程池分支同样改为固定工作线程共享下标取任务（不再为每个节点预提交 Future），
  eventlet 分支用 `try/finally` 保证 `on_done` 与完成计数一定执行。
- 新增 `tests/test_version.py` 校验 `config.__version__` 与 `pyproject.toml` / `README.md` / `index.html` / `CHANGELOG.md` 一致。
- 仓库地址更新为 `github.com/hsghsgsg276/v2ray-checker`。

---

## [3.3.0] — 2026-12-29

### 性能（几千个节点的订阅）

- **L2/L3 默认并发 30 → 64、默认连接超时 4s → 3s**（`web._extract_opts` / `funnel` / `cli` 同步；
  界面设置里如果存的还是旧默认值 30 / 4 会自动升级一次；并发上限 128 → 256）。
  实测 200 个不可达地址：30/4s ≈ 7.1 节点/秒 → 64/3s ≈ 16.6 节点/秒 → 128/3s ≈ 33 节点/秒
  （4824 个节点从约 11 分钟降到约 5 分钟）。
- **协程工作池**：`concurrency.parallel_foreach` 的 eventlet 分支改为固定数量工作协程从共享队列取任务，
  不再为每个节点各 spawn 一个 greenlet（上万节点时少建上万个协程）。
- **去重 DNS 不再阻塞**：`_norm_addr` 只用 `_prefetch_hosts` 预取到的结果，没解析出来的域名按原域名比较；
  预取超时 8s → 5s。之前预取超时后会在去重循环里逐条阻塞解析，几千个域名能卡几分钟。
- 解析本身很快（5000 行 URI 约 0.1s），未改动。

### 订阅拉取：统一为「自动」链路

- 每条订阅不再需要选「拉取方式 / 代理地址」。统一按顺序尝试：
  **① 直连 → ② 订阅代理（设置里填了才试）→ ③ 已验证节点（通道节点 / 最近检测到的可用节点）**；
  某一步拉不到内容、或拉到但解析不出节点，都自动走下一步；三级都失败则该订阅不可用，日志给出每一步原因。
- `netutil.fetch_bytes / fetch_subscription` 新增 `strict` 参数：只用指定的那一种方式，不回退到环境代理 / 直连。
- `subscriptions` 数据只保留 `{id, name, url, enabled}`（旧的 `mode` / `proxy` 字段自动丢弃）；
  `save_store()` 覆盖前把上一版留成 `subscriptions.json.bak`；`POST /api/subscriptions` 会在日志里记一行。
- `/api/check` 的 `subscriptions` 只需 `{url}`（旧的 mode/proxy 字段忽略）；`GET /api/subscriptions` 不再返回 `modes`。

### 兼容性修复（订阅里大量节点被误杀）

- **`type=raw` / `type=none`**：xray v25+ 把 `tcp` 传输改名为 `raw`，旧校验当成「未知传输方式」直接判死
  （用户 4824 个节点里 280 个因此被丢弃）→ `parsing.norm_network()` 统一规范成 `tcp`（vless/vmess/trojan/ss/JSON 订阅）。
- **TLS 节点没写 SNI**：按 v2rayN 规则用节点地址当 SNI（`validate_spec` 里补默认值），不再判「未提供 SNI/Host」。

### 界面

- 添加订阅表单精简为一行：`备注`（96px）+ `订阅链接`（占满剩余）+ `＋ 添加订阅`；下面一行说明自动链路。
- 订阅卡片只保留：勾选框 + 备注名/域名 + 完整链接 + 删除；不再有拉取方式下拉框和代理地址输入框。
- 「检测设置」里「全局订阅代理」改名「订阅代理（自动拉取第 ② 步，可留空）」。

---

## [3.2.0] — 2026-12-29

### 修复

- **订阅修改「不生效」**：`saveSubs()` 之前把 `state.subs` 换成服务端返回的新数组，
  而列表里每个 DOM 事件的闭包还持有旧对象引用 —— 第二次修改改在旧对象上，保存时带的还是旧值。
  现在改为**原地回填**（只补服务端生成的 id，对象保持同一个），连续修改都生效。
- **改完立刻点「开始检测订阅」用的是旧配置**：新增 `flushSubs()`，开始检测前先 `await` 把未落盘的
  订阅改动（含通道节点）保存完，再发 `/api/check`。
- **保存时机**：勾选 / 下拉切换 / 删除 / 改通道节点 → 立即保存；文本框输入 300ms 防抖，
  失焦即保存；页面关闭前用 `fetch(keepalive)` 补发；右上角显示「未保存… / 保存中… / 已保存 ✓ / 保存失败」，
  并加了「立即保存」按钮。
- **内核临时目录残留**：服务被强杀 / 关窗时 `finally` 来不及删，`temp/` 下会留下含节点凭据的
  `fetchcfg_*` 等目录。现在服务启动时 `cleanup_stale_tmpdirs()` 统一清理；
  `_cleanup_dir()` 重试从 8×50ms 加到 20×100ms。

### 界面

- **内核切换移入「内核管理」卡片**：顶部加 `自动 / sing-box / xray` 分段按钮 + 当前内核说明；
  内核行上标「当前验证内核」/「自动使用」。检测设置里不再重复放内核下拉框。
- **订阅区重排**：
  - 添加订阅：`备注`（96px 小框）+ `订阅链接`（占满剩余宽度）一行，`拉取方式` + `代理地址` + `＋ 添加订阅` 一行；
    每个字段都有文字标签，不再只靠 placeholder；窄屏自动竖排。
  - 已保存的订阅：标题行（数量 + 保存状态 + 立即保存 / 全选 / 全不选）+ 卡片列表；
    每张卡片 = 勾选框 + 备注名/域名 + 完整链接 + 删除按钮，第二行是拉取方式与代理地址（仅「走代理」时显示）。
  - 支持 `#urls` 深链直接打开「订阅链接」标签，切标签会更新地址栏 hash（刷新后停在同一个标签）。

---

## [3.1.0] — 2026-12-29

### 新增

- **订阅收藏**（`subscriptions.py` + `GET/POST /api/subscriptions`）：
  订阅链接保存在服务端 `data/subscriptions.json`（已 gitignore），下次打开页面还在；
  每条订阅可单独选择拉取方式：`直连` / `走代理`（可填自己的代理地址，留空用全局代理）/
  `走已验证节点`。界面「订阅链接」标签页重做为订阅列表（勾选参与检测、行内切换方式、删除）。
- **走已验证节点拉订阅（不需要本地 v2rayN / Clash）**：`subscriptions.fetch_via_node()` 启动一个
  临时内核（sing-box 用 `mixed` 入站、xray 用 `http` 入站）+ 一个已验证可用的节点做本地代理来拉订阅；
  通道节点优先用收藏里手动填写的 URI，否则自动取最近一次检测结果 `valid_*.txt` 里评分最高的几个依次尝试。
  `POST /api/check` 新增 `subscriptions: [{url, mode, proxy}]` 请求体（旧的 `urls` 仍兼容）。
- **关闭窗口即停止服务**：`start.bat` 改为在当前窗口里运行服务（launcher 起子进程并等待），
  关闭窗口（或 Ctrl+C）→ 服务收到控制台关闭事件 → 结束登记的内核 → 进程退出 → 端口释放。
  另外内核进程全部挂到带 `KILL_ON_JOB_CLOSE` 的 Windows 作业对象上，服务被强杀时内核也会跟着结束。
- **界面重排**：左列 = 操作区（检测输入 / 订阅管理 / 开始停止 / 检测设置），
  右列 = 状态区（检测进度 / 内核管理 / 实时日志），下方为检测结果与结果文件。

### 修复

- **默认浏览器为 Chrome++ 便携版（如便携版 Helium）时弹「chrome.exe - 应用程序错误」**：
  根因是该浏览器被系统关联（`--single-argument`）拉起时会自己崩溃（`0x80000003`，
  实测 `chrome.exe --portable <url>` 即复现），不是本工具的问题。
  现在 `launcher.default_browser_info()` 读取注册表默认浏览器，检测到同目录有
  `version.dll` / `chrome++.ini` 的便携版补丁就**跳过自动打开**并给出提示，不再触发崩溃弹框；
  可用 `V2CHECKER_OPEN_BROWSER=msedge|chrome|firefox|<exe 路径>|off` 指定其它浏览器或关闭自动打开。

### 变更

- 移除订阅拉取前的「代理可用性预检」：每条订阅按自己的通道拉取，失败原因逐条写进日志（含修复建议）。
- `start.bat` / `stop.bat` 保持纯 ASCII；`start.bat` 不再 `pause`（服务运行时窗口本身就是「开关」）。
- 依赖不变；测试从 64 项增加到 76 项（新增订阅收藏、通道节点、默认浏览器探测、作业对象等）。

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

[3.4.2]: https://github.com/hsghsgsg276/v2ray-checker/releases/tag/v3.4.2
[3.4.1]: https://github.com/hsghsgsg276/v2ray-checker/releases/tag/v3.4.1
[3.4.0]: https://github.com/hsghsgsg276/v2ray-checker/releases/tag/v3.4.0
[3.3.1]: https://github.com/hsghsgsg276/v2ray-checker/releases/tag/v3.3.1
[3.3.0]: https://github.com/hsghsgsg276/v2ray-checker/releases/tag/v3.3.0
[3.2.0]: https://github.com/hsghsgsg276/v2ray-checker/releases/tag/v3.2.0
[3.1.0]: https://github.com/hsghsgsg276/v2ray-checker/releases/tag/v3.1.0
[3.0.1]: https://github.com/hsghsgsg276/v2ray-checker/releases/tag/v3.0.1
[3.0.0]: https://github.com/hsghsgsg276/v2ray-checker/releases/tag/v3.0.0
[2.2.0]: https://github.com/hsghsgsg276/v2ray-checker/releases/tag/v2.2.0
[2.1.1]: https://github.com/hsghsgsg276/v2ray-checker/releases/tag/v2.1.1
[2.0.0]: https://github.com/hsghsgsg276/v2ray-checker/releases/tag/v2.0.0
