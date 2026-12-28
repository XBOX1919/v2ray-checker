# 贡献指南

感谢愿意改进 v2ray-checker！提交代码前请先读一遍本文。

## 开发环境

```bash
git clone https://github.com/hsghsgsg276/v2ray-checker.git
cd v2ray-checker
uv sync                                    # 或 pip install -e .
PYTHONPATH=src python -m unittest discover -s tests -v
```

- Python 3.12+
- 运行 Web 界面：`PYTHONPATH=src python -m v2ray_checker`
- 内核二进制不随仓库提交：可在界面「内核管理」下载，或手动放到 `bin/`。

## 代码规范

- 保持现有分层：`parsing`（解析）→ `pipeline`（模型/校验/导出）→ `kernels`（内核能力/安装）→
  `kernel_probe`（配置/验证）→ `funnel`（编排）→ `web` / `cli`（入口）。
- 所有新增协议 / 传输：必须同时在 `tests/test_parsing.py` 与 `tests/test_kernel_configs.py` 补样例，
  保证真实内核 `check` 通过。
- 注释与文档用中文，面向用户的中文提示尽量写清楚「为什么」和「怎么办」。
- 不要新增不必要的依赖；测试只用标准库 `unittest`。

## 提交前检查

1. `python -m unittest discover -s tests -v` 全部通过；
2. 没有把 `.env`、真实订阅链接、节点凭据、内核二进制、`result/`、`temp/`、`logs/` 加入提交；
3. 新增的环境变量写进 `.env.example` 并更新 README；
4. 行为变更写进 `CHANGELOG.md` 的 Unreleased / 新版本段落。

## 安全

- 节点凭据属于敏感数据：日志、报错、界面里一律用 `mask_uri` / `mask_url` 脱敏；
- 任何对外请求（订阅拉取、内核下载）都要经过 `netutil` 的代理策略与 GitHub 域名白名单；
- 下载 / 解压 / 安装路径必须做白名单与路径穿越校验，并保留「校验失败自动回滚」逻辑；
- 不要按进程名批量 `taskkill`，只回收本工具登记的 PID。

## 提交 PR

- 一个 PR 只做一件事，说明动机、改动点与验证方式；
- 涉及界面改动请附截图（脱敏后）。
