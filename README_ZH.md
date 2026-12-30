# proxydoc — 开发代理与本机回环冲突体检工具

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[English README](README.md) · [同系列 Linux 工具：`imedoc`（输入法）](https://github.com/haonan-ai/imedoc) · [`crispdesk`（高分屏与中文字体）](https://github.com/haonan-ai/crispdesk) · [`dualbootdoc`（双系统与休眠）](https://github.com/haonan-ai/dualbootdoc)

零第三方依赖 Python 3 命令行工具，30 毫秒一次性只读排查 **`env`、Shell 启动脚本、`git`（全局+当前仓库）、`pip`/`uv`、`npm`、`conda`、`Docker`（客户端+Daemon+systemd drop-in）、`apt`、`cargo`、`curl`、`wget`、Gradle、Maven、GNOME 系统代理、SSH `ProxyCommand` 与 WSL2 共 17 类代理配置存储的 24 项冲突（`PD001`–`PD024`）**：

1. **死端口秒定位 + 协议指纹（`PD001`/`PD010`/`PD022`/`PD023`）**：自动识别 `~/.gitconfig` / `~/.npmrc` / Docker systemd drop-in / `/etc/apt/apt.conf.d/` / `wgetrc` / Gradle / Maven 指向的已关闭死端口（如 `7890`），并顺手探测本机真正活着的 HTTP / SOCKS5 代理端口（如 `7897`）；
2. **根治 `pip` 报 `Unknown scheme for proxy URL socks5://`（`PD005`）与 `https_proxy=https://127.0.0.1` 双重 TLS 报错（`PD006`）**；
3. **根治访问本地 Ollama (`11434`) / vLLM (`8000`) / `localhost` 报 `502 Bad Gateway`（`PD003`/`PD004`/`PD020`）**：检查 `NO_PROXY` 缺失与空格/`*.local`/CIDR 语法坑，并支持 `proxydoc explain <URL>` 离线解释路由去向；
4. **大小写冲突、TUN 双重代理与跨工具打架（`PD002`/`PD007`–`PD009`/`PD011`/`PD019`/`PD021`）**：一屏看清为什么 `curl` 通了但 `git` / `docker pull` / WSL2 不通，以及国内镜像误绕代理与 TUN 双重路由；
5. **强脱敏 + TLS 关闭预警 + 无损回滚（`PD012`/`PD013`/`PD024`）**：自动告警全局关闭 TLS 证书校验，所有终端/JSON/Markdown/HTML 输出自动把代理密码打码为 `***`，`proxydoc fix` 仅清理用户态死端口且附带 SHA-256 原子备份（`proxydoc restore latest` 随时回滚）。

## 三步上手

```bash
# 1. 只读 24 项代理冲突体检（不改任何文件、不发任何外网请求）
uvx proxydoc doctor --lang zh

# 2. 离线解释任意 URL 的代理命中与绕过规则
uvx proxydoc explain https://pypi.org/simple/ --lang zh

# 3. 一键清理或统一当前终端环境变量
eval "$(uvx proxydoc env --clear)"
eval "$(uvx proxydoc env --use http://127.0.0.1:7897)"
eval "$(uvx proxydoc env --fix-noproxy)"

# 4. 预览并无损清理 ~/.gitconfig / ~/.npmrc / ~/.curlrc 中的失效死端口
uvx proxydoc fix --dry-run
uvx proxydoc fix
```
