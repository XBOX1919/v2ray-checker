# v2ray-checker 3.4.2 — 真实内核验证版节点检测

> 端口能通 ≠ 节点能用。本工具用 **sing-box / xray 真实代理内核**建隧道，拿到目标站的真实响应才算通过。

[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](https://www.python.org/)
[![Version](https://img.shields.io/badge/version-3.4.2-blue.svg)](CHANGELOG.md)
[![License MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

订阅节点检测工具：输入订阅链接或节点列表，输出**真正能用**的节点并按综合评分排序。
提供 **Web UI**（浏览器图形界面）与 **CLI**（命令行）两种入口。

---

## 为什么需要它

只做 `TCP 连接 + TLS 握手` 的检测会把「端口开着但根本不能用」的节点误判为有效（实测假阳性率可以到 90% 以上）。
本工具的判据是：

> 启动真实内核 → 通过节点自己的隧道 → 拿到检测目标（默认 `www.gstatic.com/generate_204`）的 HTTP 204 → 并且出口 IP 与本机直连不同。

只有满足上述条件才会被写进结果文件。检测目标可改用其他公开 204 地址或自定义 204 URL（见「204 检测目标」）。

## 核心特性

| 特性 | 说明 |
|---|---|
| **批量内核验证** | 一个内核实例里放几十个节点的本地 SOCKS 入站，共享同一个进程并发验证；几千个节点从几分钟降到几十秒 |
| **内核可切换** | 「内核管理」卡片里直接点 `自动 / sing-box / xray`；两者能力互补（xray 支持 XHTTP / kcp，sing-box 协议最全） |
| **界面一键下载内核** | 「内核管理」卡片直接从 GitHub Releases 下载最新版，校验 SHA-256 并运行 `version` 冒烟验证，失败自动回滚 |
| **节点数量不设上限** | 取消旧版 3000 个节点的上限；进度回调节流 + 日志防刷屏，上万条粘贴也不会卡住界面 |
| **智能去重** | 同一节点只是换了名字 / 参数顺序不同 / 多了无效参数 / 同服务器既有 IP 写法又有域名写法 → 视为同一节点只检测一次（详见下文「去重规则」） |
| **节点名不越叠越长** | 导出前先清除备注末尾的旧评分标签再写入新标签，备注名最长 63 字符 + `…`；导出结果再次导入检测，名字不会叠加变长 |
| **格式检查** | 按 v2rayN / Xray 共享链接规范逐行检查，给出协议分布与不合格原因（不泄露凭据） |
| **协议覆盖全** | VLESS（含 REALITY）、VMess、Trojan、Shadowsocks（含插件）、Hysteria、Hysteria2、TUIC、WireGuard、AnyTLS、ShadowTLS、SOCKS、HTTP；SSR 可识别并明确提示内核不支持 |
| **导出真实可用** | 导出的 URI 主体与通过验证的原始输入逐字节一致（非 vmess 只替换 `#备注+评分`；vmess 只改写 base64 JSON 的 `ps` 备注字段，不追加 `#`，兼容 v2rayN）；写入前做 base64 自检 |
| **安全默认** | 只监听 `127.0.0.1`；下载接口防目录穿越；CSP / nosniff / 同源 Socket.IO；关闭服务只回收本工具启动的内核 |
| **204 目标可配置** | 默认 gstatic，界面 / CLI / 环境变量可切换为内置公开 204 地址或自定义 http(s) 地址；内置地址均经并发可用性验证 |
| **资源回收** | 内核进程登记 + finally 回收 + 临时目录重试删除，检测完不留垃圾目录、不残留进程 |

## 协议支持矩阵

| 协议 | sing-box | xray | 说明 |
|---|:---:|:---:|---|
| VLESS（TCP / WS / gRPC / HTTP(H2) / HTTPUpgrade / QUIC） | ✅ | ✅（H2 映射为 XHTTP） | 支持 REALITY（`pbk`/`sid`/`fp`）与 `flow=xtls-rprx-vision` |
| VLESS + XHTTP / Splithttp | ❌ | ✅ | sing-box 不支持 xhttp，会提示切换 xray |
| VLESS + kcp | ❌ | ✅ | 仅 xray |
| VMess / Trojan | ✅ | ✅ | |
| Shadowsocks（AEAD、2022、v2ray-plugin / obfs-local） | ✅ | ✅ | |
| Hysteria（v1）/ Hysteria2 / TUIC | ✅ | ❌ | 这三个只有 sing-box 能验证 |
| AnyTLS / ShadowTLS(v3) | ✅ | ❌ | 同上 |
| WireGuard（URI） | ✅ | ✅ | 纯 UDP，跳过 TCP 预筛直接进内核验证 |
| SOCKS5 / HTTP(S) 代理 | ✅ | ✅ | |
| ShadowsocksR（ssr://） | ❌ | ❌ | 可解析并在格式检查里提示「内核不支持」 |

> 能力矩阵定义在 `src/v2ray_checker/kernels.py`，所选内核不支持某节点时会给出明确原因（例如「sing-box 内核不支持 xhttp 传输（可切换 xray 内核）」）。

## 快速开始

### 方式一：Windows 一键启动（推荐）

```bat
:: 首次：安装依赖（二选一）
uv sync                 :: 推荐
pip install -e .        :: 或用 pip

:: 启动（服务运行在当前窗口里）
start.bat

:: 停止（另一个方式：直接关闭 start.bat 那个窗口）
stop.bat
```

- 访问地址：<http://localhost:5000>
- **关闭 `start.bat` 的窗口 = 停止服务**：服务收到控制台关闭事件后先结束它启动的内核进程，再退出，端口一并释放；
  内核进程还挂在带 `KILL_ON_JOB_CLOSE` 的 Windows 作业对象上，即使服务被强杀也不会残留。
- 首次使用请到界面 **内核管理** → 点击 `sing-box` 的「下载最新版」（也可以同时下载 xray 备用）。
- 若 `.venv` 不存在，`start.bat` 会提示先执行 `uv sync`。

### 方式二：命令行直接运行

```bash
uv sync
uv run python -m v2ray_checker          # 前台启动 Web 服务
uv run python -m v2ray_checker.cli --help
```

Linux / macOS 没有 `.bat` 脚本，直接 `python -m v2ray_checker` 启动即可；内核下载同样支持 Linux / macOS 对应平台的发布包。

## 使用说明

### Web 界面

1. **检测输入**：两种模式
   - `节点列表`：每行一个节点 URI（支持上万行，无数量上限）
   - `订阅链接`：**收藏式管理**（保存在服务端 `data/subscriptions.json`，下次打开页面还在）。
     添加订阅只需 备注（可选）+ 链接；拉取统一走**自动**链路（见下文「订阅自动拉取链路」）。
     勾选要检测的订阅后点「开始检测订阅」即可。
2. **格式检查**：粘贴后点「格式检查」，立即看到总行数、可解析数、格式合格数、重复数、协议分布以及不合格原因（例如 `VLESS uuid 格式非法`、`REALITY 缺少 pbk 公钥`、`SS 加密方式不受支持`）。
3. **检测设置**：并发数（默认 64）、连接超时（默认 3s）、内核超时、批量验证节点数、订阅代理、隧道测速、204 检测地址等，修改后自动保存到浏览器。
   验证内核的切换在「内核管理」卡片里（分段按钮 `自动 / sing-box / xray`）。
4. **开始检测**：实时进度条、阶段（L1 解析 / L2 TCP / L3 TLS / L4 内核验证 / L5 测速）、日志和统计。
5. **检测结果**：可用率、TOP 节点排行、失败原因分布、未解析行提示。
6. **结果文件**：
   - `sub_*.txt`：base64 编码的 v2rayN 订阅（复制时自动解码为明文）
   - `valid_*.txt`：明文 URI 列表（备注里带评分 / 延迟 / 抖动 / 速度）
   - `report_*.json`：完整结构化报告（包含所有节点的阶段与原因）
7. **内核管理**：切换验证内核（`自动 / sing-box / xray` 分段按钮，当前选中的会标「当前验证内核」/「自动使用」）、查看已安装内核版本与协议支持、一键下载 / 更新最新内核（进度实时显示）。

> 订阅列表的改动是**即时保存**的：勾选 / 切换拉取方式 / 删除 / 改通道节点都是立刻落盘；
> 文本框输入 300ms 防抖后自动保存；右上角会显示「未保存… / 保存中… / 已保存 ✓」，
> 旁边还有「立即保存」按钮；点「开始检测订阅」前会先把未保存的改动存完再发起检测。

### 204 检测目标

检测节点是否真的能出网，靠的是「经隧道请求一个返回 HTTP 204 的地址」。默认目标是
`http://www.gstatic.com/generate_204`，也可以在「检测设置 → 204 检测地址」里改用其他地址：

| 地址 | 说明 |
|---|---|
| `http://www.gstatic.com/generate_204` | 默认 |
| `http://connectivitycheck.gstatic.com/generate_204` | Google 连通性检测备用域名 |
| `http://cp.cloudflare.com/generate_204` | Cloudflare 连通性检测 |
| `http://connect.rom.miui.com/generate_204` | 小米 ROM 连通性检测 |
| `http://edge-http.microsoft.com/captiveportal/generate_204` | Microsoft 强制门户探测 |
| `http://wifi.vivo.com.cn/generate_204` | vivo 连通性检测 |
| `http://conn1.oppomobile.com/generate_204` | 中国移动连通性检测 |

- 输入框留空 = 使用默认（优先环境变量 `V2CHECKER_PROBE_URL`，否则 gstatic）；候选项来自 `/api/health`，也可直接填写任意返回 HTTP 204 的 `http(s)://` 地址；
- 自定义地址只接受 `http://` / `https://`，不允许携带用户名密码；返回非 204（含 3xx 跳转、门户劫持页）一律判失败，避免假阳性；
- 同一地址同时用于 L4 节点验证、测速降级时的 RTT 探测（连发 6 次）以及 CLI 拉订阅前的代理预检；登录态 / 需要 Cookie 的地址不适用；
- 若部分节点到 gstatic 不通但到 Cloudflare / 国内检测地址可达，可切换目标后重测对比，不用改代码。

### 内核切换

在「内核管理」卡片顶部的分段按钮里选择：

- `自动`：sing-box 优先，没有则用 xray
- `sing-box`：协议最全（Anytls / Hysteria / Hysteria2 / TUIC / ShadowTLS…）
- `xray`：支持 sing-box 不支持的 `xhttp` / `kcp` 传输；对 VLESS / VMess / Trojan / SS / WireGuard 同样适用

> 如果在「自动」模式下两个内核都没有安装，会提示并回退到「仅 TCP+TLS」模式（结果含假阳性，仅供参考）。
> 明确选择了某个内核但未安装时，任务会直接报错提示去下载，不会悄悄换内核。

#### 去重规则

连接身份由 `pipeline.identity_key()` 计算，**与备注名无关**：

- 比较：协议、地址（域名先 DNS 解析成 IP 再比较）、端口、uuid / 密码 / 用户名、
  WireGuard 私钥 / 公钥 / 地址、传输方式（tcp/ws/grpc/h2/xhttp/kcp/…）、
  该传输方式**实际会用到**的 host / path / mode / header、TLS 与 REALITY 参数
  （sni、pbk、sid）、SS 加密方式、插件、Hysteria obfs、ShadowTLS 版本；
- 忽略：备注名、评分、参数顺序、客户端偏好项（`fp`、`alpn`、`allowInsecure`、`mtu`、
  上下行速率、tuic 拥塞控制等）；
- 例如 `type=tcp` 节点上的 `host=/?Telegram` 这类多余参数不算区别；
  但 `type=ws` 的 host / path 不同就是两个不同节点。
- 输入去重之后，导出前还会再兜底去重一次；被合并的节点在结果里显示为
  「重复节点（连接信息与另一节点相同）」，保证统计、报告、导出文件数字一致。
- 格式检查（`/api/validate`）的「重复」统计不联网（不做 DNS 解析）；开始检测时才会解析域名。

### 订阅自动拉取链路（v3.3 起统一，无需逐条设置）

每条订阅按顺序尝试，**上一步失败或没解析到节点就自动走下一步**：

| 步骤 | 方式 | 说明 |
|---|---|---|
| ① | 直连 | 不走任何代理（境内可达的订阅源） |
| ② | 订阅代理 | 「检测设置 → 订阅代理」里填的地址（`http://127.0.0.1:10808` 之类）；没填就跳过 |
| ③ | 已验证节点 | 本工具自己起内核 + 一个已验证可用的节点做本地代理拉订阅，**无需本地 v2rayN / Clash** |
| — | 都失败 | 该订阅判定为不可用，日志里给出每一步的原因 |

- ③ 的通道节点：优先用「通道节点」里手动填的 URI；留空则自动取最近一次检测结果（`result/valid_*.txt`）
  里评分最高的可用节点，依次尝试前 4 个。
- 用 `sing-box` 时是 `mixed` 入站（HTTP+SOCKS），用 `xray` 时是 `http` 入站，两种内核都可用。
- 「成功」的标准是：拿到内容 **且** 解析出至少 1 个节点。

### 性能（几千个节点的订阅）

- 解析/校验是纯本地字符串处理：5000 行 URI 解析约 0.1s、格式校验约 0.01s，不是瓶颈；
- 真正耗时的是 L2/L3 的 TCP/TLS 探测：默认 **并发 64 + 连接超时 3s**（实测 200 个不可达地址：
  旧默认 30/4s ≈ 7.1 节点/秒 → 新默认 64/3s ≈ 16.6 节点/秒；调到 128 并发约 33 节点/秒）。
  想更快可在「检测设置 → 并发数」里调到 128/256；
- 去重时的域名解析只并发预取一次（最多 5s），不会在去重循环里逐条阻塞；
- 并发实现是 eventlet 协程工作池（固定数量工作协程从队列取任务），几万节点也不会为每个节点单开协程。

### 启动后自动打开页面

`start.bat` 启动后会打开 <http://localhost:5000/>，逻辑在 `launcher.open_in_default_browser()`：

- 正常浏览器（Edge / Chrome / Firefox…）→ 走 Windows「默认应用」（`os.startfile`）；
- 如果默认浏览器是 **Chrome++ 便携版**（同目录有 `version.dll` / `chrome++.ini`，例如便携版 Helium）：
  这类浏览器被系统关联拉起时会自己崩溃（`0x80000003`「应用程序错误」弹框），所以**跳过自动打开**并打印提示，
  不再弹错误框 —— 手动复制地址打开即可；
- 可用环境变量 `V2CHECKER_OPEN_BROWSER` 覆盖：`auto`（默认）/ `off` / `msedge` / `chrome` / `firefox` / exe 完整路径。

## 导出文件为什么是真实有效的？

- 只导出**通过内核端到端验证**的节点；
- 导出的 URI 只替换备注（非 vmess 为 `#fragment`，**vmess 写入 base64(JSON) 的 `ps` 字段，不追加 `#`**，否则 v2rayN 等客户端会把整行当坏节点丢弃），**连接参数与验证时输入的原始 URI 逐字节一致**——REALITY 的 `pbk/sid/fp`、WireGuard 的私钥/公钥/address/mtu、SS 插件参数等都不会丢；
- 写入前会先清掉备注里旧的评分标签（`name [23分 2786ms]` → `name`），再追加最新标签；所以把导出的文件原样再检测、再导出，名字不会越来越长；
- 写入 `sub_*.txt` 前自检 `base64(valid 明文) == sub 内容`，不一致就不写出坏文件。

## CLI 用法

```bash
# 从订阅链接（--proxy 填本地代理端口，none 表示直连）
python -m v2ray_checker.cli --url "https://example.com/sub?token=..." --proxy http://127.0.0.1:10808

# 从文件 / 标准输入（不需要任何代理）
python -m v2ray_checker.cli --file nodes.txt --speed
python -m v2ray_checker.cli --paste < nodes.txt

# 选择内核 / 调整批量
python -m v2ray_checker.cli --file nodes.txt --kernel xray --batch-size 24 --workers 30

# 自定义 204 检测地址（也可用环境变量 V2CHECKER_PROBE_URL）
python -m v2ray_checker.cli --file nodes.txt --probe-url http://cp.cloudflare.com/generate_204
```

常用选项：`--kernel auto|sing-box|xray`、`--no-kernel`（只跑到 L3，快但有假阳性）、`--speed`、`--top N`、`--speed-seconds`、`--workers`、`--kernel-timeout`、`--batch-size`、`--probe-url`、`--out result`、`--json report.json`、`--proxy`。

## 节点 URI 格式

每行一个 v2rayN / Xray 共享链接，例如：

```text
vless://uuid@host:443?encryption=none&security=reality&sni=www.apple.com&fp=chrome&pbk=<43位公钥>&sid=abcd&type=tcp&flow=xtls-rprx-vision#我的节点
vmess://<base64 JSON>
trojan://password@host:443?sni=host&type=ws&path=/ws#trojan
ss://<base64(method:password)>@host:8388#ss
hysteria2://password@host:443?sni=host&insecure=1#hy2
tuic://uuid:password@host:443?sni=host&alpn=h3#tuic
wireguard://<private_key>@host:903?publickey=<公钥>&address=172.16.0.2/32&mtu=1280#wg
socks5://user:pass@host:1080#socks
http://user:pass@host:8080#http
```

也支持粘贴整段 base64 订阅内容、v2rayN / sing-box JSON 配置片段（`outbounds`）。

## 项目结构

```text
v2ray-checker/
├── start.bat / stop.bat          Windows 启停脚本
├── pyproject.toml               打包与依赖（uv / pip 均可）
├── CHANGELOG.md / LICENSE
├── docs/DEVELOPMENT.md          开发者文档（架构、测试、扩展协议）
├── src/v2ray_checker/
│   ├── __main__.py              python -m v2ray_checker → Web 服务
│   ├── config.py                路径与全局配置
│   ├── pipeline.py              NodeSpec 数据模型 / 格式校验 / 评分 / 导出
│   ├── parsing.py               URI、base64、JSON 订阅解析 + 格式检查
│   ├── netutil.py               代理感知的 HTTP 拉取
│   ├── subscriptions.py         订阅收藏 + 通道节点候选 + 走已验证节点拉订阅
│   ├── kernels.py               内核探测 / 能力矩阵 / 下载安装 / 切换
│   ├── kernel_probe.py          sing-box / xray 配置生成、批量端到端验证、测速
│   ├── concurrency.py           eventlet 绿线程 / 线程池并发适配
│   ├── funnel.py                五级漏斗编排
│   ├── cli.py                   命令行入口
│   ├── web.py                   Flask + Socket.IO Web 服务
│   ├── launcher.py              启动 / 停止服务（当前窗口运行、等待就绪、打开浏览器）
│   ├── templates/index.html     Web 界面
│   └── static/js/socket.io.min.js
├── tests/                       单元测试（unittest）
└── bin/                         内核放置目录（已 gitignore，可由界面下载）
```

## 配置（环境变量）

见 `.env.example`：

| 变量 | 默认 | 说明 |
|---|---|---|
| `V2CHECKER_HOST` | `127.0.0.1` | 监听地址，改为 `0.0.0.0` 会暴露到局域网 |
| `V2CHECKER_PORT` | `5000` | 监听端口 |
| `V2CHECKER_ALLOWED_HOSTS` | 空 | 追加允许访问 `/api/*` 的 Host 名（逗号分隔，如内网 IP / 机器名）；默认只允许 `localhost` / `127.0.0.1` / `::1` |
| `V2CHECKER_SECRET_KEY` | 随机生成 | Flask 会话密钥（本项目不依赖 session） |
| `V2CHECKER_OPEN_BROWSER` | `auto` | 启动后打开页面：`auto` / `off` / `msedge` / `chrome` / `firefox` / exe 路径 |
| `V2CHECKER_PROBE_URL` | `http://www.gstatic.com/generate_204` | 默认 204 检测地址（界面 / CLI 未单独指定时生效） |
| `V2CHECKER_BIN_DIR` / `RESULT_DIR` / `TEMP_DIR` / `LOG_DIR` / `DATA_DIR` | 项目根下对应目录 | 自定义目录（`DATA_DIR` 存订阅收藏） |

## 开发与测试

```bash
uv sync
PYTHONPATH=src python -m unittest discover -s tests -v
```

- CI 在 Ubuntu 与 Windows 上运行同一套测试（GitHub Actions，见 `.github/workflows/ci.yml`）。
- 更详细的架构说明、批量验证原理与「如何新增一个协议」见 [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)。

## 安全与隐私

- 服务默认只监听 `127.0.0.1`，并带 CSP / `X-Content-Type-Options` / `X-Frame-Options` 等响应头；
- `/api/*` 带防 CSRF / DNS rebinding 守卫：Host 只允许回环地址（`localhost` / `127.0.0.1` / `::1`，
  局域网访问用 `V2CHECKER_ALLOWED_HOSTS` 追加），浏览器带跨站 `Origin` 或 `Sec-Fetch-Site: cross-site`
  的写请求一律 403 —— 其它网页无法偷偷调用本机的 `/api/shutdown`、`/api/clear_results` 等接口；
- 检测时使用的内核临时配置放在 `temp/`（已 gitignore），日志（`logs/`）、结果目录（`result/`）、订阅收藏（`data/`）同样不会进版本库；
- 下载内核只允许 GitHub 官方域名（`github.com` / `api.github.com` / `objects.githubusercontent.com` 等），
  且下载过程中的每一次 302 重定向都会重新校验域名；校验 SHA-256（若发布 API 提供 digest），
  解压时只取白名单文件（防 Zip Slip），安装失败自动回滚；
- 日志与格式检查结果里的 URI 会脱敏（`vless://***@host:port`），旧版 SS / SSR（凭据整体编码在 base64 里）
  整体打码为 `ss://***` / `ssr://***`，不显示 uuid / 密码 / 订阅 token；
- 关闭服务或安装内核时只结束本工具自己登记的进程（PID 级），不会误杀你本机的 v2rayN / Clash。

## 免责声明

本项目仅用于自查自用的节点可用性验证，不提供任何节点，也不用于对外提供服务。请遵守所在地法律法规。

## License

[MIT](LICENSE)
