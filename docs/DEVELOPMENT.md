# 开发者文档

面向二次开发者。建议先读 `../README.md` 了解工具定位与使用方式。

---

## 1. 总体架构

```text
入口层        web.py（Flask + Socket.IO）      cli.py（命令行）
                 │                                │
编排层        funnel.py —— 五级漏斗（L1 校验 → L2 TCP → L3 TLS → L4 内核 → L5 测速）
                 │
核心层        pipeline.py    NodeSpec / 格式校验 / 评分 / 导出
              parsing.py     URI / base64 / JSON 订阅解析 + 格式检查
              kernel_probe.py  sing-box / xray 配置生成、批量端到端验证、测速
              kernels.py     内核探测、能力矩阵、下载安装
                 │
基础层        concurrency.py（eventlet 绿线程 / 线程池）
              netutil.py（代理感知 HTTP 拉取）
              subscriptions.py（订阅收藏 + 走已验证节点拉订阅）
              config.py（路径与环境变量）
                 │
外部进程      bin/sing-box(.exe) 、bin/xray(.exe)
```

## 2. 五级漏斗

| 层级 | 干什么 | 成本 | 淘汰条件 |
|---|---|---|---|
| L1 解析校验 | `validate_spec`：地址 / 端口 / uuid / flow / REALITY 参数 / SS 加密方式 / SNI | ~0ms，本地 | 格式不符合 v2rayN 共享链接规范 |
| L2 TCP | `socket.create_connection` | ~1–4s | 端口不可达 |
| L3 TLS | 对 `tls=True` 的节点做 TLS 握手 | ~1–5s | 握手失败 |
| L4 内核 | 真实隧道拿 HTTP 204 + 出口 IP 防假阳性 | ~1–8s/批 | 唯一权威判据 |
| L5 测速 | 只对 TOP N 做隧道下载 / RTT 抖动 | ~6s/节点 | 不影响可用性判定 |

- WireGuard 是纯 UDP，跳过 L2/L3 直接进 L4。
- 进度口径：**每个节点恰好计数一次**，最终 `done == total`。

## 3. 批量内核验证（v3.0 关键提效点）

旧实现：每个节点起一个内核进程（50–70 MB，启动 1–3s）→ 500 个存活节点要 6 分钟以上。

新实现（`kernel_probe.verify_nodes`）：

1. 先按能力矩阵剔除当前内核不支持的节点（协议 / 传输），直接给出原因；
2. 其余节点按 `batch_size`（默认 24）分块；
3. 每块生成**一个**内核配置：
   - sing-box：每节点一个 `socks` 入站 `in{i}` + 一个出站 `out{i}`（WireGuard 是 `endpoints`），
     `route.rules` 把 `in{i}` 路由到 `out{i}`，`final=direct`；
   - xray：每节点一个 `socks` 入站 + 出站，`routing.rules` 按 `inboundTag → outboundTag`；
4. 等待全部本地端口就绪后，**块内节点并发**（`parallel_foreach`，eventlet 绿线程或线程池）通过各自端口做
   HTTP 204 验证（目标可由 `parse_probe_url()` 自定义，默认 `http://www.gstatic.com/generate_204`）+ 出口 IP 校验；
5. 如果整块配置让内核启动失败（某个节点参数让内核拒绝），**自动退回逐节点单实例验证**，保证结果完整；
6. 块与块之间也并发（`l4_concurrency = clamp(workers // 8, 2, 8)`）。

> `verify_nodes` 不修改节点字段，只回调 `on_result(node, KernelResult)`，由 `funnel.apply_kernel_result` 落库。

## 4. 内核能力矩阵与切换

`kernels.py`：

- `KERNEL_PROTOCOLS`：`sing-box` 支持 vless/vmess/trojan/ss/hysteria/hysteria2/tuic/wireguard/anytls/shadowtls/socks/http；
  `xray` 支持 vless/vmess/trojan/ss/wireguard/socks/http。
- `KERNEL_TRANSPORTS`：`sing-box` 为 tcp/ws/grpc/http/h2/httpupgrade/quic；
  `xray` 为 tcp/ws/grpc/http/h2/xhttp/splithttp/httpupgrade/kcp/quic（quic 仅 v26 以前）。
- `node_support(kernel, node)` 综合协议、传输与版本（`kernel["major"]`）判断，返回原因。
- 切换：Web 请求体 / CLI `--kernel` 传 `auto | sing-box | xray`；`find_kernel(prefer)` 解析成
  `{"kind","path","version","major"}`，随漏斗传入。

### xray 版本差异（重要）

| | xray < 26 | xray ≥ 26（当前捆绑 26.12.22） |
|---|---|---|
| 出站 settings | `vnext/servers` 旧结构 | 平铺 `settings`（`address`/`port`/`id`…） |
| TLS | 支持 `allowInsecure` | 已移除 `allowInsecure` |
| HTTP/2 传输 | `network: h2` | 映射为 `xhttp`（附 `mode`） |
| QUIC 传输 | `network: quic` | 已移除（能力矩阵拒绝） |

`build_xray_config(node, port, major=...)` 会按 major 输出两套格式。

## 5. 启停脚本（`launcher.py`）与退出清理

- `start.bat` / `stop.bat` 只做 ASCII 的最小包装（设置 `PYTHONPATH=src` 后调用 `python -m v2ray_checker.launcher [--stop]`），
  中文提示全部由 Python 打印 —— 避免 cmd.exe 在 `chcp 65001` 下解析多字节字符的已知缺陷。
- `start_service`（v3.1）：服务作为**子进程**运行在当前控制台窗口里并 `proc.wait()` 等它退出。
  - 关闭窗口 / Ctrl+C → Windows 给同控制台的进程发 `CTRL_CLOSE_EVENT` / `CTRL_C_EVENT`；
  - 服务端 `web.install_exit_handlers()` 用 `SetConsoleCtrlHandler` 捕获后 `cleanup_active_kernels()` + `os._exit(0)`；
  - 内核进程还全部挂在带 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 的作业对象上（`kernel_probe._kernel_job()`），
    服务进程无论怎么死（包括 `taskkill /F`），内核都随之结束 → 不留内核、不留监听端口。
- `stop_service`：先 POST `/api/shutdown`，等待端口退出；不响应时用 `netstat` 找监听 PID 再 `taskkill /F /T` 兜底。
- 打开页面 `open_in_default_browser()` 返回状态字符串：`opened` / `off` / `portable-crash` / `failed`。
  - `default_browser_info()` 读注册表 `UserChoiceLatest\ProgId` → `UserChoice\ProgId` → `<ProgId>\shell\open\command`；
  - `is_chromium_portable_patched(exe)`：浏览器同目录有 `chrome++.ini`（或 `version.dll` 且 exe 名为 `chrome.exe`）
    视为 Chrome++ 便携版 —— 这类浏览器被系统关联（`--single-argument`）拉起时会自己崩溃（`0x80000003`），
    所以返回 `portable-crash` 并跳过 `os.startfile`，避免弹错误框；
  - `V2CHECKER_OPEN_BROWSER=auto|off|msedge|chrome|firefox|<exe 路径>` 可覆盖。

## 5.1 订阅收藏与「自动」拉取链路（`subscriptions.py` + `web._fetch_auto`）

- 存储：`<项目根>/data/subscriptions.json`（`config.DATA_DIR`，已 gitignore）——
  `{items: [{id, name, url, enabled}], channel_node}`，原子写（tmp + `os.replace`），
  覆盖前把上一版留成 `subscriptions.json.bak`。旧数据里的 `mode` / `proxy` 会被忽略并丢弃。
- **自动链路**（`web._fetch_auto(url, proxy, store, kernel)`）：每步都要求「拿到内容 + 解析出 ≥1 个节点」才算成功：
  1. 直连：`fetch_subscription(url, proxy=None, strict=True)`
  2. 订阅代理：`fetch_subscription(url, proxy=opts["proxy"], strict=True)`（没配代理就跳过）
  3. 已验证节点：`subs_store.fetch_with_channel(url, store, RESULT_DIR, kernel=...)`
  三级都失败 → 抛 `FetchError`，消息里带每一步的原因（日志 `❌ 订阅不可用：三种方式都失败 → 直连: …；代理: …；已验证节点: …`）。
- `netutil.fetch_bytes / fetch_subscription` 的 `strict=True`：只用显式指定的那一种方式，不回退到环境代理 / 直连。
- `fetch_via_node(url, node_uri, kernel)`：起一个临时内核（sing-box：`mixed` 入站；xray：`http` 入站）
  把节点当本地 HTTP 代理，用 `fetch_subscription(url, proxy=http://127.0.0.1:<port>, strict=True)` 拉订阅。
- `channel_candidates(store, result_dir)`：手动 `channel_node` 优先，其次最近一次 `valid_*.txt` 里的 TOP 节点（最多 4 个）。
- `/api/check` 的 `subscriptions` 只需 `{url}`；旧格式 `{urls: [...]}` 仍然兼容（同样走自动链路）。

### 性能相关（v3.3）

- L2/L3 默认 `workers=64`、`timeout=3.0`（`web._extract_opts` 上限 256；`funnel.run_funnel` / `cli --workers/--timeout` 同）。
  实测 200 个不可达地址：30/4s ≈ 7.1 节点/秒、64/3s ≈ 16.6、128/3s ≈ 33。
- `concurrency.parallel_foreach` 的 eventlet 分支：固定数量工作协程 + 共享游标（不再每个 item 一个 greenlet）。
- 去重：`_prefetch_hosts` 并发预取（≤5s），`_norm_addr` **只用** `_DNS_CACHE`，未解析的域名按原样比较（不阻塞）。
- `parsing.norm_network()`：`raw` / `none` → `tcp`（xray v25+ 把 tcp 传输改名为 raw）。
- `validate_spec`：TLS 节点缺 `sni`/`host` 时用 `node.address` 补上（v2rayN 规则），不再判死。

前端保存语义（`templates/index.html`）：

- `state.subs` 里的对象**不能被整体替换**（列表 DOM 的事件闭包持有对象引用）——
  `saveSubs()` 成功后只原地回填服务端生成的 `id`，否则会出现「改了第二次不生效」。
- `scheduleSaveSubs(true)` 立即保存（勾选/下拉/删除/通道节点），`scheduleSaveSubs(false)` 300ms 防抖（文本输入）；
  `flushSubs()` 在点「开始检测订阅」前 await，确保 `/api/check` 读到的 `subscriptions.json` 是最新的。
- 内核选择存在 `localStorage['v2checker.kernel']`（`auto | sing-box | xray`），由「内核管理」卡片里的分段按钮维护。

## 6. 内核下载与安装（`kernels.download_kernel`）

1. `GET {GITHUB_API}/repos/{repo}/releases/latest`（或 `/releases/tags/{tag}`）取发布信息；
2. 按平台 / 架构匹配资产文件名后缀（见 `_ASSET_SUFFIX`），只接受 GitHub 域名下的 https 地址；
3. 流式下载到 `temp/.kernel_dl_<kind>.part`（进度回调 → Web `socketio.emit("kernel_download")`），
   中途断开用 `Range: bytes=已下载-` 续传（`netutil.download_to_file`，最多 3 次）；
   传入 `url_guard=_verify_url`：Release 302 到 CDN 的每一次重定向都重新校验域名仍在官方白名单内；
4. 若 API 提供了 `digest: sha256:...`，校验安装包字节；
5. 白名单解压（只取 exe / dll / LICENSE），拒绝任何路径（防 Zip Slip）与超大文件；
6. 安装前 `kernel_probe.stop_all_kernels()`（只结束本工具登记的内核），旧文件备份为 `.old`，
   写入新文件后运行 `<exe> version` 验证；失败自动回滚；
7. 结果写入 `bin/`，清空版本缓存；下次 `find_kernel` 即可见。

## 7. 解析与格式检查

- `parse_uri_checked(uri) -> (NodeSpec | None, error)`：返回 `error == ""` 且 `node is None` 表示应忽略（空行、普通 http 链接）。
- 支持 scheme：`vless vmess trojan ss ssr hysteria hysteria2/hy2 tuic wireguard/wg anytls shadowtls socks/socks5 http/https`。
- `parse_subscription_checked(content) -> (nodes, errors, stats)`：自动识别 base64 / JSON（v2rayN 或 sing-box `outbounds`）/ 纯文本。
- `analyze_input(text)`：给 UI 的格式检查，两层检查（能否解析 + `validate_spec` 协议级校验），
  所有输出都经过 `mask_uri` 脱敏。
- `validate_spec` 的检查项见 `pipeline.py`：地址（IPv4 / 域名 / IPv6）、端口范围、传输名、
  uuid、flow、REALITY `pbk`（43 位 base64url）/`sid`（偶数 hex ≤16）、SS 加密方式白名单、
  VMess 加密方式、Hysteria2 obfs、ShadowTLS 版本、TLS 节点必须有 SNI/Host、SSR 明确拒绝等。

### 去重与备注名（v3.0.1）

- `pipeline.identity_key(node, resolve=True)`：节点的「连接身份」。比较协议 / 地址（域名解析成 IP）/ 端口 /
  认证信息 / 传输方式及该传输真正用到的 host、path、mode、header / TLS 与 REALITY 参数 / SS 方法 / 插件 / obfs；
  忽略备注、评分、参数顺序、`fp`、`alpn`、`allowInsecure`、`mtu`、上下行速率等客户端偏好。
- `dedupe_nodes(nodes, resolve=True)`：输入去重，先并发预取域名 DNS（`_prefetch_hosts`，总超时 8s，可用缓存 `_DNS_CACHE`）。
  格式检查（`analyze_input`）用 `resolve=False`，保持离线。
- `dedupe_valid(nodes)`：导出前对已验证节点再按身份去重一次，被合并者标为「重复节点」。
- `strip_score_tags` / `display_name`：去掉备注末尾叠加的 `[66分 120ms …]` 评分标签（可多层），
  >64 字符截断；`with_score_tag()` 写入前先调用它，所以重复导出名字不会越来越长。
## 8. 如何新增一个协议

1. `pipeline.py`：`SCHEME_TO_TYPE`、`KNOWN_PROTOCOLS`、`NodeSpec` 字段（如有）、`validate_spec` 校验分支、`to_uri()` 兜底分支；
2. `parsing.py`：写 `parse_xxx(uri) -> NodeSpec`，注册到 `_PARSERS`；
3. `kernels.py`：`KERNEL_PROTOCOLS` / `KERNEL_TRANSPORTS` 加能力；
4. `kernel_probe.py`：`_singbox_outbound` / `_xray_settings` + `_xray_stream` 生成对应配置；
5. `tests/test_parsing.py` 加样例；`tests/test_kernel_configs.py` 的 `_samples()` 加节点，
   跑一遍真实内核 `check` 校验。

## 9. Web 接口契约

| 接口 | 说明 |
|---|---|
| `GET /api/health` | `{ok, version, pid, kernel_pids, is_running}` |
| `GET /api/status` | 状态 + `log_messages`（前端增量补齐日志）；Socket `status` / `log` 事件为低延迟通道 |
| `POST /api/check` | `{subscriptions: [{url, mode, proxy}], ...opts}` 或旧格式 `{urls: [...], proxy, ...opts}` |
| `GET /api/subscriptions` | 订阅收藏：`{items, channel_node, modes}` |
| `POST /api/subscriptions` | 整份保存：`{items: [...], channel_node}`（逐条校验，返回规范化后的 items） |
| `POST /api/check_nodes` | `{nodes: "多行文本" | [...], ...同上}` |
| `POST /api/stop` | 请求停止（幂等） |
| `GET /api/results` | 最近一次结果（`has_result=false` 时结构完整）；Socket `results` 事件同步 |
| `GET /api/result_files` / `GET /api/result/<name>` | 文件列表 / 下载（防目录穿越，只允许 result 目录内单层文件名） |
| `POST /api/clear_results` / `POST /api/clear_logs` | 清空（运行中拒绝清结果） |
| `POST /api/validate` | 格式检查（`analyze_input` 的输出） |
| `GET /api/kernels` | 内核清单（installed / version / protocols / transports / sha256） |
| `POST /api/kernels/download` / `GET` | 启动下载 / 查询进度（同一时刻只允许一个下载；检测运行中拒绝） |
| `POST /api/shutdown` | 关闭服务（回收自己的内核进程） |

前端状态机：`state.running` 由每 1.5s 的 `/api/status` 轮询与 Socket `status` 共同驱动；
按钮可用性统一在 `updateButtons()` 里根据 `running / starting / shutdown / kernelDl.running` 计算。

### 9.1 `/api/*` 访问守卫（防 CSRF / DNS rebinding）

`web._guard_local_api`（`@app.before_request`）对所有 `/api/*` 请求统一检查，不通过返回 403 JSON：

- **Host 白名单**：`localhost` / `127.0.0.1` / `::1` / `V2CHECKER_HOST`（非通配时）/ `V2CHECKER_ALLOWED_HOSTS`
  （逗号分隔）。`V2CHECKER_HOST=0.0.0.0` 或 `::` 表示用户主动暴露到局域网 → 跳过 Host 白名单；
- **跨站写请求**：非 GET/HEAD/OPTIONS 且 `Sec-Fetch-Site: cross-site`，或 `Origin` 主机不在白名单内
  （含 `Origin: null`）→ 403。同源 `Origin` 与无 `Origin`（curl / CLI）正常放行；
- 页面 `/` 与 Socket.IO 不受此守卫影响（Socket.IO 自身仅同源）。

### 9.2 可用性判据 `NodeSpec.accepted`

- 正常模式：`kernel_ok == True`（真实内核端到端验证通过）；
- 回退模式（`--no-kernel` / 没有安装内核）：`valid == True` 且 `stage == "L3"`（仅 TCP+TLS 初筛，含假阳性）；
- 导出（`to_plain_list` / `to_v2rayn_subscription`）、报告 `summary.kernel_ok` 与节点 `valid`、评分（`score_node`）、
  `dedupe_valid`、TOP N 测速都按 `accepted` 判断；结果文案在回退模式下改为「初判可用」。

## 10. 测试

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

| 文件 | 覆盖 |
|---|---|
| `test_parsing.py` | 全部协议解析 / 校验失败分支 / base64 / JSON 订阅（含 shadowsocks 出站）/ 格式检查 / 脱敏（含旧版 SS / SSR） |
| `test_pipeline.py` | 评分、排序、去重、导出 URI 主体一致性、订阅与明文一致、回退模式 L3 节点计入结果 |
| `test_kernel_configs.py` | 用真实 sing-box / xray 对单节点与批量配置做 `check`（无二进制自动跳过） |
| `test_kernels.py` | 能力矩阵、资产匹配、URL 校验、白名单解压、安装失败回滚 |
| `test_funnel.py` | 进度计数、停止信号、WireGuard 跳过 TCP、L2 失败归因、无内核回退、TOP N 测速顺序 |
| `test_probe_target.py` | 204 检测目标解析（默认 / 环境变量 / http / https）、非法地址拒绝、公开候选清单、自定义目标透传与非 204 拒绝 |
| `test_web_api.py` | 全部 HTTP 接口、安全响应头、Host/Origin 守卫、畸形 URL 400、目录穿越拦截、清空 |
| `test_netutil.py` | 本地 HTTP 服务模拟 CDN 断线：Range 断点续传、max_bytes、空响应、重定向域名校验 |
| `test_subscriptions.py` | 订阅收藏校验/存取、通道节点候选、通道拉取回退 |
| `test_launcher.py` | netstat 解析、端口探测、默认浏览器探测、Chrome++ 便携版跳过、V2CHECKER_OPEN_BROWSER、UTF-8 stdio |
| `test_version.py` | `config.__version__` 与 pyproject / README / index.html / CHANGELOG 一致 |

> 注意：`test_web_api.py` 导入 `web` 时会执行 `eventlet.monkey_patch()`。因此测试里不要用
> `os.fdopen`（Windows 下 eventlet 的 green fdopen 不可用），临时文件用 `open()` 读写。

## 11. 已知限制与注意事项

- xray v26 移除了 `allowInsecure`：自签证书节点用 xray 验证可能失败（sing-box 不受影响）。
- sing-box 不支持 `xhttp` / `kcp`；xray 不支持 `hysteria2` / `tuic` / `anytls` / `shadowtls` / `hysteria`。
  选错内核时会给出「可切换 xxx 内核」的提示。
- SSR 仅能解析与提示，无法做真实内核验证。
- 出口 IP 防假阳性依赖 `www.cloudflare.com/cdn-cgi/trace`；若该地址不可达则跳过对比（不影响 204 判定）。
- 204 检测目标默认 `http://www.gstatic.com/generate_204`，可通过 `V2CHECKER_PROBE_URL` / CLI `--probe-url` / Web 设置切换；
  自定义地址必须返回 HTTP 204（重定向、登录页、缓存页都会判失败），且不携带 Cookie / 鉴权信息。
- 进程回收只针对本进程启动的内核（`_ACTIVE_PROCS`）；旧版本或手工启动的进程请用 `stop.bat` 处理。
- 服务被强杀 / 关窗时 `finally` 来不及删的临时目录（`nodecfg_*`、`batch_*`、`fetchcfg_*` 等，含节点凭据）
  会在下次启动时由 `kernel_probe.cleanup_stale_tmpdirs()` 清理。
