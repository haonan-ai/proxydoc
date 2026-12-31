"""Structured 17-rule developer proxy & localhost conflict diagnostic engine + HTML/Markdown renderers."""

from __future__ import annotations

import html

from proxydoc import __version__
from proxydoc.i18n import pick
from proxydoc.models import Finding, ProxySnapshot


def _has_loopback_exclusions(no_proxy_val: str) -> bool:
    tokens = {t.strip().lower() for t in no_proxy_val.replace(";", ",").split(",") if t.strip()}
    return "localhost" in tokens and "127.0.0.1" in tokens


def run_diagnostics(snapshot: ProxySnapshot) -> list[Finding]:
    """Evaluate all 17 developer proxy & localhost conflict diagnostic rules."""
    findings: list[Finding] = []

    # PD001: Dead local loopback proxy port(s)
    dead_entries = [e for e in snapshot.entries if e.is_loopback and e.reachable is False]
    if dead_entries:
        desc = ", ".join(f"{e.tool}:{e.key}->{e.redacted_url}" for e in dead_entries[:6])
        live_hint_en = (
            f" Detected LIVE local proxy port(s) on 127.0.0.1: {', '.join(str(p) for p in snapshot.live_local_ports)} — "
            f"switch with `eval \"$(proxydoc env --use http://127.0.0.1:{snapshot.live_local_ports[0]})\"`."
            if snapshot.live_local_ports
            else ' Clear stale session vars with `eval "$(proxydoc env --clear)"` or run `proxydoc fix --dry-run` to clean dead user configs.'
        )
        live_hint_zh = (
            f" 本机检测到正在监听的代理端口：127.0.0.1:{', '.join(str(p) for p in snapshot.live_local_ports)}，可用 "
            f"`eval \"$(proxydoc env --use http://127.0.0.1:{snapshot.live_local_ports[0]})\"` 一键切齐。"
            if snapshot.live_local_ports
            else ' 可执行 `eval "$(proxydoc env --clear)"` 清理当前终端代理，或运行 `proxydoc fix --dry-run` 预览清理失效的用户态配置。'
        )
        user_fixable = any(e.tool in {"git-global", "npm", "curl"} for e in dead_entries)
        findings.append(
            Finding(
                code="PD001",
                severity="ERROR",
                title_en=f"{len(dead_entries)} proxy config(s) point to a DEAD local port ({desc})",
                title_zh=f"检测到 {len(dead_entries)} 处配置指向已关闭的本地代理死端口（{desc}）",
                detail_en=(
                    "TCP connect to the configured loopback proxy refused immediately. Tools reading these configs "
                    "(e.g. `git clone`, `pip`, `npm`, `curl`) will fail with `Failed to connect to 127.0.0.1`."
                ),
                detail_zh=(
                    "对应本地回环代理端口未监听（Connection refused），读取这些配置的 `git` / `pip` / `npm` / `curl` 将直接报错断网。"
                ),
                suggestion_en=live_hint_en.strip(),
                suggestion_zh=live_hint_zh.strip(),
                category="socket",
                auto_fixable=user_fixable,
            )
        )

    # PD002: Uppercase vs lowercase env variable mismatch
    case_conflicts: list[str] = []
    for low_k, up_k in (("http_proxy", "HTTP_PROXY"), ("https_proxy", "HTTPS_PROXY"), ("all_proxy", "ALL_PROXY")):
        lv = snapshot.env_proxy_vars.get(low_k, "")
        uv = snapshot.env_proxy_vars.get(up_k, "")
        if lv and uv and lv != uv:
            case_conflicts.append(f"{low_k}={lv} vs {up_k}={uv}")
    np_low = snapshot.env_no_proxy.get("no_proxy", "")
    np_up = snapshot.env_no_proxy.get("NO_PROXY", "")
    if np_low and np_up and np_low != np_up:
        case_conflicts.append("no_proxy != NO_PROXY")
    if case_conflicts:
        joined = "; ".join(case_conflicts)
        findings.append(
            Finding(
                code="PD002",
                severity="ERROR",
                title_en=f"Case-sensitivity mismatch between lowercase and UPPERCASE proxy env vars ({joined})",
                title_zh=f"检测到大小写代理环境变量互相冲突（{joined}）",
                detail_en="`curl` prefers lowercase `http_proxy`, while many Go/Python/Node libraries check `HTTP_PROXY` first, causing erratic split routing.",
                detail_zh="`curl` 优先读小写 `http_proxy`，而不少 Go/Python/Node 库优先读大写 `HTTP_PROXY`，两者不一致会导致同一个终端里有的通有的挂。",
                suggestion_en='Synchronize both cases cleanly with `eval "$(proxydoc env --use <proxy_url>)"` or `eval "$(proxydoc env --clear)"`.',
                suggestion_zh='用 `eval "$(proxydoc env --use <代理地址>)"` 统一大小写，或 `eval "$(proxydoc env --clear)"` 一键清空。',
                category="env",
            )
        )

    # PD003: Active proxy set without localhost/127.0.0.1 in NO_PROXY (502 Bad Gateway trap)
    if snapshot.env_proxy_vars:
        merged_np = ",".join(v for v in (np_low, np_up) if v)
        if not merged_np or not _has_loopback_exclusions(merged_np):
            findings.append(
                Finding(
                    code="PD003",
                    severity="WARN",
                    title_en="Active proxy env vars set, but `NO_PROXY`/`no_proxy` is missing `localhost,127.0.0.1`",
                    title_zh="已开启终端代理，但 `NO_PROXY`/`no_proxy` 缺少 `localhost,127.0.0.1`（极易引发本地服务 502）",
                    detail_en=(
                        "Without `localhost,127.0.0.1,::1` in `NO_PROXY`, requests to local Ollama (`:11434`), vLLM (`:8000`), "
                        "Jupyter, MCP servers, or dev APIs get routed into your proxy and fail with `502 Bad Gateway`."
                    ),
                    detail_zh=(
                        "缺少本机豁免时，访问本地 Ollama (`:11434`)、vLLM (`:8000`)、Jupyter 或本地后端接口会被强行送进代理，直接报 `502 Bad Gateway`。"
                    ),
                    suggestion_en='Run `eval "$(proxydoc env --fix-noproxy)"` to export `no_proxy=localhost,127.0.0.1,::1,.local` + `NO_PROXY`.',
                    suggestion_zh='运行 `eval "$(proxydoc env --fix-noproxy)"` 立即补全大小写 `no_proxy` / `NO_PROXY` 本机豁免。',
                    category="no_proxy",
                )
            )

    # PD004: Malformed NO_PROXY syntax (whitespace or leading `*` wildcards)
    bad_np_reasons_en: list[str] = []
    bad_np_reasons_zh: list[str] = []
    for k, v in snapshot.env_no_proxy.items():
        if " " in v or ";" in v:
            bad_np_reasons_en.append(f"`{k}` contains spaces or semicolons (must be comma-separated)")
            bad_np_reasons_zh.append(f"`{k}` 含有空格或分号（必须使用纯英文逗号分隔）")
        if any(tok.strip().startswith("*.") for tok in v.split(",")):
            bad_np_reasons_en.append(f"`{k}` uses `*.domain` wildcard (use `.domain` for Python/Go/curl compatibility)")
            bad_np_reasons_zh.append(f"`{k}` 使用了 `*.domain` 通配符（Python/Go/curl 需写成 `.domain`）")
    if bad_np_reasons_en:
        findings.append(
            Finding(
                code="PD004",
                severity="WARN",
                title_en="Malformed `NO_PROXY` syntax may be silently ignored by Python/Go/Rust clients",
                title_zh="检测到不规范的 `NO_PROXY` 语法（Python / Go / Rust 客户端可能静默失效）",
                detail_en="; ".join(bad_np_reasons_en) + ".",
                detail_zh="；".join(bad_np_reasons_zh) + "。",
                suggestion_en='Use compact comma-separated format without `*`: `NO_PROXY="localhost,127.0.0.1,::1,.local"`.',
                suggestion_zh='改为无空格、无星号的逗号格式：`NO_PROXY="localhost,127.0.0.1,::1,.local"`。',
                category="no_proxy",
            )
        )

    # PD005: socks5:// / socks5h:// proxy in env without PySocks installed (pip/httpx crash)
    socks_entries = [e for e in snapshot.entries if e.tool == "env" and e.scheme in {"socks5", "socks5h", "socks4"}]
    if socks_entries and not snapshot.pysocks_installed:
        keys = ", ".join(f"{e.key}={e.redacted_url}" for e in socks_entries)
        findings.append(
            Finding(
                code="PD005",
                severity="ERROR",
                title_en=f"SOCKS proxy in env ({keys}) without `PySocks` installed (causes `Unknown scheme for proxy URL`)",
                title_zh=f"终端配置了 SOCKS 代理（{keys}），但当前 Python 缺少 `PySocks`（`pip`/`httpx` 会直接报错崩溃）",
                detail_en=(
                    "Python `pip`, `requests`, and `httpx` crash with `ValueError: Unknown scheme for proxy URL socks5://...` "
                    "when `all_proxy`/`ALL_PROXY` uses SOCKS without `pysocks`/`socksio`."
                ),
                detail_zh=(
                    "未装 `pysocks` 时，终端残留 `all_proxy=socks5://...` 会让 `pip` / `requests` / `httpx` 直接抛 `Unknown scheme for proxy URL` 崩溃。"
                ),
                suggestion_en="Switch `http_proxy`/`https_proxy` to your proxy's HTTP mixed-port (`http://127.0.0.1:<port>`) and unset `all_proxy`/`ALL_PROXY`, or `pip install pysocks`.",
                suggestion_zh="建议改用代理软件的 HTTP 混合端口（`http://127.0.0.1:<端口>`）并取消 `all_proxy`/`ALL_PROXY`，或安装 `pysocks`。",
                category="scheme",
            )
        )

    # PD006: `https_proxy=https://127.0.0.1:...` double-TLS handshake trap
    https_lb = [e for e in snapshot.entries if e.scheme == "https" and e.is_loopback]
    if https_lb:
        items = ", ".join(f"{e.tool}:{e.key}={e.redacted_url}" for e in https_lb[:4])
        findings.append(
            Finding(
                code="PD006",
                severity="ERROR",
                title_en=f"Local proxy configured with `https://` scheme instead of `http://` ({items})",
                title_zh=f"本地代理误填了 `https://` 协议头而非 `http://`（{items}）",
                detail_en=(
                    "Local proxies (Clash, v2ray, Privoxy) speak plain HTTP CONNECT on loopback even when tunneling HTTPS traffic. "
                    "Setting `https_proxy=https://127.0.0.1:...` causes `SSLError: WRONG_VERSION_NUMBER`."
                ),
                detail_zh=(
                    "即便是代理 HTTPS 流量，与本地代理端口（Clash/v2ray）握手也必须写 `http://127.0.0.1:...`；写成 `https://` 会立刻触发 `SSLError: WRONG_VERSION_NUMBER`。"
                ),
                suggestion_en="Change `https://127.0.0.1:...` to `http://127.0.0.1:...`.",
                suggestion_zh="将 `https://127.0.0.1:...` 改为 `http://127.0.0.1:...`。",
                category="scheme",
            )
        )

    # PD007: Split-brain cross-tool proxy divergence
    tool_targets: dict[str, set[str]] = {}
    for e in snapshot.entries:
        if e.tool == "shell":
            continue
        tool_targets.setdefault(e.tool, set()).add(e.normalized_target())
    distinct_targets = {t for ts in tool_targets.values() for t in ts}
    if len(tool_targets) >= 2 and len(distinct_targets) >= 2:
        summary = "; ".join(f"{k}=>{','.join(sorted(v))}" for k, v in sorted(tool_targets.items()))
        findings.append(
            Finding(
                code="PD007",
                severity="WARN",
                title_en=f"Split-brain proxy configs across {len(tool_targets)} tools ({len(distinct_targets)} different endpoints)",
                title_zh=f"检测到 {len(tool_targets)} 个开发工具代理指向互相打架（存在 {len(distinct_targets)} 个不同端点）",
                detail_en=f"Conflicting endpoints detected: {summary}.",
                detail_zh=f"各工具当前实际生效端点不一致：{summary}。",
                suggestion_en="Align tool configs to a single live proxy endpoint or clear stale per-tool overrides (`git`/`npm`/`pip`/`conda`).",
                suggestion_zh="建议统一收敛到同一个活跃代理端口，或清理 `git` / `npm` / `pip` / `conda` 中的陈旧独立配置。",
                category="split_brain",
            )
        )

    # PD008: Repo-local `.git/config` pins a proxy overriding global/env
    local_git_entries = [e for e in snapshot.entries if e.tool == "git-local"]
    if local_git_entries:
        desc = ", ".join(f"{e.key}={e.redacted_url}" for e in local_git_entries)
        findings.append(
            Finding(
                code="PD008",
                severity="WARN",
                title_en=f"Current repository `.git/config` hardcodes a local proxy override ({desc})",
                title_zh=f"当前仓库的 `.git/config` 硬编码了局部代理覆盖（{desc}）",
                detail_en="Repo-local `.git/config` overrides both `~/.gitconfig` and terminal `http_proxy`, causing confusing failures only inside this directory.",
                detail_zh="局部 `.git/config` 优先级高于 `~/.gitconfig` 与终端环境变量，容易造成「别的仓库都能推，唯独这个仓库报错」。",
                suggestion_en="Remove it if unintended: `git config --local --unset http.proxy` / `--unset https.proxy`.",
                suggestion_zh="如非刻意固定，可运行 `git config --local --unset http.proxy` 与 `--unset https.proxy` 清除。",
                category="split_brain",
            )
        )

    # PD009: Docker installed + active shell proxy, but Docker daemon has no proxy configured
    if snapshot.docker_installed and snapshot.env_proxy_vars and not snapshot.has_docker_daemon_proxy:
        findings.append(
            Finding(
                code="PD009",
                severity="INFO",
                title_en="Terminal proxy is active, but Docker Daemon has no proxy configured (`docker pull` ignores shell env)",
                title_zh="终端已设代理，但 Docker Daemon 未配置代理（`docker pull` 默认不读终端环境变量）",
                detail_en=(
                    "Because `dockerd` runs under systemd, `export http_proxy=...` in your shell does NOT apply to `docker pull`. "
                    "Only `/etc/systemd/system/docker.service.d/*.conf` or `/etc/docker/daemon.json` configures daemon pulls."
                ),
                detail_zh=(
                    "`dockerd` 由 systemd 独立托管，终端里 `export http_proxy` 对 `docker pull` 无效，必须在 `/etc/docker/daemon.json` 或 systemd drop-in 中配置。"
                ),
                suggestion_en="Configure `proxies` in `/etc/docker/daemon.json` (Docker 23+) or `/etc/systemd/system/docker.service.d/http-proxy.conf`, then `sudo systemctl restart docker`.",
                suggestion_zh="如需让 `docker pull` 走代理，请在 `/etc/docker/daemon.json` 的 `proxies` 字段配置并重启 `docker` 服务。",
                category="docker",
            )
        )

    # PD010: Stale `/etc/apt/apt.conf.d/` proxy pointing to dead loopback
    dead_apt = [e for e in snapshot.entries if e.tool == "apt" and e.is_loopback and e.reachable is False]
    if dead_apt:
        srcs = ", ".join(sorted({e.source for e in dead_apt}))
        findings.append(
            Finding(
                code="PD010",
                severity="ERROR",
                title_en=f"APT proxy config points to a dead local port ({srcs})",
                title_zh=f"APT 代理配置文件指向已关闭的本地端口（{srcs}）",
                detail_en="`sudo apt update` / `apt install` will hang or fail with `Could not connect to 127.0.0.1` until this APT proxy entry is updated or removed.",
                detail_zh="`sudo apt update` / `apt install` 会因该文件残留的死端口而持续报错失败。",
                suggestion_en=f"Inspect and remove/update the stale `Acquire::*::Proxy` line in `{srcs}`.",
                suggestion_zh=f"请检查并删除或更新 `{srcs}` 中的过期 `Acquire::*::Proxy` 配置。",
                category="apt",
            )
        )

    # PD011: WSL2 loopback proxy isolation trap
    if snapshot.is_wsl2 and any(e.is_loopback and e.reachable is False for e in snapshot.entries):
        findings.append(
            Finding(
                code="PD011",
                severity="WARN",
                title_en="WSL2 detected with unreachable `127.0.0.1` proxy (Windows host loopback isolation)",
                title_zh="检测到 WSL2 环境下 `127.0.0.1` 代理不可达（Windows 宿主机回环网络隔离）",
                detail_en=(
                    "Under default WSL2 NAT networking, `127.0.0.1` inside Linux does not reach proxies running on Windows unless "
                    "`networkingMode=mirrored` is enabled in `%UserProfile%\\.wslconfig` or you point to the Windows host IP."
                ),
                detail_zh=(
                    "WSL2 默认 NAT 模式下，Linux 里的 `127.0.0.1` 无法直连 Windows 宿主机上的 Clash/v2ray；需在 `.wslconfig` 开启镜像网络或改连宿主机网关 IP。"
                ),
                suggestion_en="Enable `networkingMode=mirrored` in `%UserProfile%\\.wslconfig` (Win 11 22H2+) or enable Allow LAN on your Windows proxy and use the Windows host IP.",
                suggestion_zh="推荐在 Windows `%UserProfile%\\.wslconfig` 的 `[wsl2]` 下开启 `networkingMode=mirrored`，或在代理软件开启允许局域网并改连宿主机 IP。",
                category="wsl2",
            )
        )

    # PD012: Plaintext proxy credentials embedded in URLs on disk / env
    cred_entries = [e for e in snapshot.entries if e.has_credentials]
    if cred_entries:
        srcs = ", ".join(sorted({f"{e.tool} ({e.source})" for e in cred_entries}))
        findings.append(
            Finding(
                code="PD012",
                severity="WARN",
                title_en=f"Plaintext proxy credentials embedded in {len(cred_entries)} config(s) (redacted in output)",
                title_zh=f"检测到 {len(cred_entries)} 处代理配置包含明文账号密码（报告已自动打码脱敏）",
                detail_en=f"Found in: {srcs}. Storing passwords in shell rc / `.gitconfig` / `.npmrc` risks accidental leaks in screenshots, dotfiles, or AI coding sessions.",
                detail_zh=f"位置：{srcs}。在明文配置文件中写死代理密码极易在同步 dotfiles、贴报错或 AI 读文件时泄露。",
                suggestion_en="Use a local authenticating forwarder (e.g. `cntlm`/`px`) or short-lived session prompts instead of storing plaintext passwords on disk.",
                suggestion_zh="建议改用本地认证转发器（如 `px`/`cntlm`）或按会话临时注入，避免将明文密码落盘。",
                category="security",
            )
        )

    # PD013: Broken custom CA bundle path in env
    if snapshot.broken_ca_vars:
        desc = ", ".join(f"{k}={v}" for k, v in snapshot.broken_ca_vars)
        findings.append(
            Finding(
                code="PD013",
                severity="ERROR",
                title_en=f"Custom TLS CA bundle env var points to a missing file ({desc})",
                title_zh=f"自定义 TLS 证书环境变量指向不存在的文件（{desc}）",
                detail_en="A missing `SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE` / `NODE_EXTRA_CA_CERTS` breaks HTTPS calls in Python, pip, uv, and Node even when the network works.",
                detail_zh="指向不存在路径的 `SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE` 会导致 Python/pip/uv/Node 所有 HTTPS 请求直接失败。",
                suggestion_en="Unset the stale CA variable or point it to an existing PEM bundle (e.g. `/etc/ssl/certs/ca-certificates.crt`).",
                suggestion_zh="请取消该过期变量，或改为指向真实存在的系统证书文件（如 `/etc/ssl/certs/ca-certificates.crt`）。",
                category="tls",
            )
        )

    # PD014: Single-case env variable only (e.g. HTTP_PROXY set without http_proxy)
    single_case: list[str] = []
    for low_k, up_k in (("http_proxy", "HTTP_PROXY"), ("https_proxy", "HTTPS_PROXY")):
        has_l = low_k in snapshot.env_proxy_vars
        has_u = up_k in snapshot.env_proxy_vars
        if has_l ^ has_u:
            single_case.append(low_k if has_l else up_k)
    if single_case:
        findings.append(
            Finding(
                code="PD014",
                severity="INFO",
                title_en=f"Only single-case proxy env var(s) exported ({', '.join(single_case)})",
                title_zh=f"仅导出了单侧大小写代理变量（{', '.join(single_case)}）",
                detail_en="Some CLI tools only read lowercase (`http_proxy`) while others only read uppercase (`HTTP_PROXY`). Exporting both prevents silent bypasses.",
                detail_zh="部分工具只认小写而另一部分只认大写，成对导出可避免「curl 走了代理但某 CLI 没走」的怪现象。",
                suggestion_en='Run `eval "$(proxydoc env --use <proxy_url>)"` to export both lowercase and uppercase pairs.',
                suggestion_zh='可用 `eval "$(proxydoc env --use <代理地址>)"` 一次性成对导出。',
                category="env",
            )
        )

    # PD015: Bare proxy URL missing explicit scheme (`127.0.0.1:7890`)
    no_scheme = [e for e in snapshot.entries if not e.has_scheme]
    if no_scheme:
        desc = ", ".join(f"{e.tool}:{e.key}={e.redacted_url}" for e in no_scheme[:4])
        findings.append(
            Finding(
                code="PD015",
                severity="INFO",
                title_en=f"Proxy URL missing explicit `http://` scheme ({desc})",
                title_zh=f"代理地址缺少显式 `http://` 协议前缀（{desc}）",
                detail_en="Strict URL parsers in `uv`, `httpx`, `cargo`, and Go reject bare `host:port` values without `http://`.",
                detail_zh="`uv`、`httpx`、`cargo` 等严格 URL 解析器会直接拒绝不带 `http://` 前缀的裸 `IP:端口` 写法。",
                suggestion_en="Always prefix local proxies with `http://` (e.g. `http://127.0.0.1:7897`).",
                suggestion_zh="请始终补全协议前缀（例如 `http://127.0.0.1:7897`）。",
                category="scheme",
            )
        )

    # PD016: Shell rc persists proxy vars that are NOT active in current env (or dead in rc)
    shell_only = [
        e for e in snapshot.entries if e.tool == "shell" and e.key not in snapshot.env_proxy_vars
    ]
    if shell_only:
        srcs = ", ".join(sorted({e.source for e in shell_only}))
        findings.append(
            Finding(
                code="PD016",
                severity="INFO",
                title_en=f"Shell startup file(s) contain persisted proxy exports not active in current shell ({srcs})",
                title_zh=f"Shell 启动脚本中残留了代理导出语句（{srcs}，下次新开终端会自动生效）",
                detail_en="New terminal tabs or cron/SSH shells will unexpectedly inherit these proxy exports even if your current terminal looks clean.",
                detail_zh="虽然当前终端看似没开代理，但下次新开终端或重登时这些配置会自动加载，容易引发莫名断网。",
                suggestion_en=f"Review `{srcs}` and remove stale `export *_proxy=...` lines if no longer needed.",
                suggestion_zh=f"请检查 `{srcs}`，如不再需要固定代理请清理过时的 `export *_proxy=...` 行。",
                category="env",
            )
        )

    # PD017: GNOME Desktop System Proxy stuck on `manual` pointing to a dead loopback port
    dead_gnome = [e for e in snapshot.entries if e.tool == "gnome" and e.is_loopback and e.reachable is False]
    if snapshot.gnome_proxy_mode == "manual" and dead_gnome:
        desc = ", ".join(f"{e.key}={e.redacted_url}" for e in dead_gnome[:3])
        findings.append(
            Finding(
                code="PD017",
                severity="ERROR",
                title_en=f"GNOME System Proxy is stuck on `manual` pointing to a DEAD local port ({desc})",
                title_zh=f"GNOME 桌面系统代理卡在 `manual` 模式且指向已关闭的死端口（{desc}）",
                detail_en=(
                    "When a proxy GUI (Clash/v2ray) exits unexpectedly, GNOME `org.gnome.system.proxy` stays in `manual` mode, "
                    "breaking Chrome, Firefox, GNOME Software, and every newly opened terminal."
                ),
                detail_zh=(
                    "代理客户端异常退出后，GNOME `org.gnome.system.proxy` 会残留在 `manual` 模式，导致 Chrome、Firefox 以及所有新开终端全部断网。"
                ),
                suggestion_en="Reset GNOME System Proxy cleanly: `gsettings set org.gnome.system.proxy mode 'none'`.",
                suggestion_zh="一行重置 GNOME 系统代理：`gsettings set org.gnome.system.proxy mode 'none'`。",
                category="desktop",
            )
        )

    # PD018: `~/.ssh/config` ProxyCommand points to a DEAD loopback proxy port
    dead_ssh = [e for e in snapshot.entries if e.tool == "ssh" and e.is_loopback and e.reachable is False]
    if dead_ssh:
        desc = ", ".join(f"{e.key} -> {e.redacted_url}" for e in dead_ssh[:3])
        findings.append(
            Finding(
                code="PD018",
                severity="ERROR",
                title_en=f"`~/.ssh/config` ProxyCommand points to a DEAD local proxy port ({desc})",
                title_zh=f"`~/.ssh/config` 中的 ProxyCommand 指向已关闭的本地代理端口（{desc}）",
                detail_en=(
                    "A dead local `ProxyCommand` causes `git push`/`ssh` to fail immediately with "
                    "`kex_exchange_identification: Connection closed by remote host`."
                ),
                detail_zh=(
                    "指向死端口的 SSH `ProxyCommand` 会让 `git push` / `ssh` 瞬间报 "
                    "`kex_exchange_identification: Connection closed by remote host`。"
                ),
                suggestion_en="Start the matching local proxy, update the port in `~/.ssh/config`, or comment out the stale `ProxyCommand` line.",
                suggestion_zh="请启动对应端口的代理客户端、更正 `~/.ssh/config` 端口号，或注释掉过时的 `ProxyCommand`。",
                category="ssh",
            )
        )

    # PD019: Domestic PyPI/npm/HF mirror routed through active proxy without NO_PROXY exemption
    if snapshot.env_proxy_vars and snapshot.configured_mirrors:
        np_tokens = {
            tok.strip().lstrip(".").lower()
            for v in snapshot.env_no_proxy.values()
            for tok in v.split(",")
            if tok.strip()
        }
        unexempted = [
            (src, host)
            for src, host in snapshot.configured_mirrors
            if "*" not in np_tokens and not any(host == t or host.endswith("." + t) for t in np_tokens)
        ]
        if unexempted:
            hosts = sorted({h for _, h in unexempted})
            srcs = ", ".join(f"{h} ({s})" for s, h in unexempted[:4])
            findings.append(
                Finding(
                    code="PD019",
                    severity="WARN",
                    title_en=f"Domestic mirror(s) routed through active proxy without `NO_PROXY` exemption: {', '.join(hosts)}",
                    title_zh=f"国内镜像源未加入 `NO_PROXY`，正被迫绕道代理访问：{', '.join(hosts)}",
                    detail_en=(
                        f"Detected {srcs} alongside active proxy env vars. Many regional mirrors (e.g. Tsinghua/Aliyun/USTC) "
                        "return HTTP 403 or slow down dramatically when accessed through overseas proxy exits."
                    ),
                    detail_zh=(
                        f"检测到 {srcs} 且当前终端开启了代理。许多国内高校/云镜像（如清华、中科大、阿里云）对海外代理出口直接返回 HTTP 403 或极慢绕路。"
                    ),
                    suggestion_en=f"Append `{','.join(hosts)}` to `NO_PROXY` and `no_proxy` so domestic mirrors bypass the proxy.",
                    suggestion_zh=f"请将 `{','.join(hosts)}` 追加到 `NO_PROXY` / `no_proxy` 中，让国内镜像走直连。",
                    category="mirror",
                )
            )

    # PD020: Malformed or non-portable NO_PROXY syntax (spaces, CIDR subnets, or `*.` wildcards)
    if snapshot.env_no_proxy:
        bad_tokens: list[str] = []
        for raw_val in snapshot.env_no_proxy.values():
            for raw_tok in raw_val.split(","):
                if not raw_tok:
                    continue
                if raw_tok != raw_tok.strip():
                    bad_tokens.append(f"leading/trailing space in {raw_tok!r}")
                tok = raw_tok.strip()
                if "/" in tok and any(c.isdigit() for c in tok):
                    bad_tokens.append(f"CIDR `{tok}` (ignored by Python urllib/requests & Node)")
                elif tok.startswith("*."):
                    bad_tokens.append(f"wildcard `{tok}` (prefer `{tok[1:]}` for curl/Python portability)")
        if bad_tokens:
            uniq = list(dict.fromkeys(bad_tokens))[:4]
            findings.append(
                Finding(
                    code="PD020",
                    severity="WARN",
                    title_en=f"Non-portable `NO_PROXY` syntax detected ({'; '.join(uniq)})",
                    title_zh=f"`NO_PROXY` 存在跨工具不兼容写法（{'；'.join(uniq)}）",
                    detail_en=(
                        "Whitespace after commas breaks exact host matching in `curl`/Python `urllib`, CIDR blocks like `10.0.0.0/8` "
                        "are ignored by Python `requests`/`urllib` and Node, and `*.domain` fails in several parsers expecting `.domain`."
                    ),
                    detail_zh=(
                        "逗号后的空格会导致 `curl`/Python 匹配失败；`10.0.0.0/8` 这类 CIDR 网段会被 Python `requests`/`urllib` 与 Node 直接忽略；`*.domain` 写法在部分工具中不生效。"
                    ),
                    suggestion_en='Run `eval "$(proxydoc env --fix-noproxy)"` and use comma-separated hostnames / `.domain` suffixes without spaces.',
                    suggestion_zh='建议去掉逗号后空格，域名后缀改用 `.example.com`，必要时运行 `eval "$(proxydoc env --fix-noproxy)"`。',
                    category="no_proxy",
                )
            )

    # PD021: Active proxy TUN interface (Clash/Mihomo/Sing-box) + explicit HTTP_PROXY env vars simultaneously set
    if snapshot.active_tun_interfaces and snapshot.env_proxy_vars:
        ifaces = ", ".join(snapshot.active_tun_interfaces[:3])
        findings.append(
            Finding(
                code="PD021",
                severity="INFO",
                title_en=f"Proxy TUN interface active ({ifaces}) while explicit `HTTP_PROXY`/`ALL_PROXY` env vars are also exported",
                title_zh=f"检测到 TUN 虚拟网卡（{ifaces}）已开启，同时终端仍导出了显式 `HTTP_PROXY`/`ALL_PROXY` 环境变量",
                detail_en=(
                    "Running TUN mode alongside shell proxy variables can cause double-routing, fake-IP DNS mismatches, "
                    "or unexpected failures when switching off the HTTP port while leaving TUN on."
                ),
                detail_zh=(
                    "同时开启 TUN 模式与环境变量代理可能触发二次绕路、Fake-IP DNS 错乱，或关闭系统代理端口后终端却继续报错。"
                ),
                suggestion_en='When relying on TUN mode, clear shell proxy vars cleanly: `eval "$(proxydoc env --clear)"`.',
                suggestion_zh='若打算纯走 TUN 透明代理，建议清理终端代理变量：`eval "$(proxydoc env --clear)"`。',
                category="tun",
            )
        )

    # PD022: Docker systemd drop-in (`/etc/systemd/system/docker.service.d/*.conf`) points to a dead loopback port
    dead_docker_sd = [e for e in snapshot.entries if e.tool == "docker-systemd" and e.is_loopback and e.reachable is False]
    if dead_docker_sd:
        srcs = ", ".join(sorted({e.source for e in dead_docker_sd}))
        findings.append(
            Finding(
                code="PD022",
                severity="ERROR",
                title_en=f"Docker systemd drop-in proxy points to a DEAD local port ({srcs})",
                title_zh=f"Docker systemd 代理配置文件指向已关闭的死端口（{srcs}）",
                detail_en=(
                    "`/etc/systemd/system/docker.service.d/*.conf` overrides `/etc/docker/daemon.json` and causes "
                    "`docker pull` / `docker build` to fail with `proxyconnect tcp: dial tcp 127.0.0.1:...: connection refused`."
                ),
                detail_zh=(
                    "`/etc/systemd/system/docker.service.d/*.conf` 会覆盖 `daemon.json`，残留死端口会导致 `docker pull` / `docker build` 持续报 `connection refused`。"
                ),
                suggestion_en=f"Update or remove `{srcs}`, then run `sudo systemctl daemon-reload && sudo systemctl restart docker`.",
                suggestion_zh=f"请修改或删除 `{srcs}`，再执行 `sudo systemctl daemon-reload && sudo systemctl restart docker`。",
                category="docker",
            )
        )

    # PD023: Stale dead loopback proxy in ~/.wgetrc, ~/.gradle/gradle.properties, or ~/.m2/settings.xml
    dead_build_wget = [
        e for e in snapshot.entries if e.tool in {"wget", "gradle", "maven"} and e.is_loopback and e.reachable is False
    ]
    if dead_build_wget:
        srcs = ", ".join(sorted({e.source for e in dead_build_wget}))
        desc = ", ".join(f"{e.tool}({e.redacted_url})" for e in dead_build_wget[:3])
        findings.append(
            Finding(
                code="PD023",
                severity="ERROR",
                title_en=f"Stale dead local proxy in build/CLI tool config ({desc})",
                title_zh=f"构建/下载工具配置中存在失效死端口代理（{desc}）",
                detail_en=(
                    f"Detected closed loopback proxy entries in `{srcs}`. Even when terminal `env` and `curl` work cleanly, "
                    "`wget`, `./gradlew`, or `mvn` will keep failing against the dead port."
                ),
                detail_zh=(
                    f"在 `{srcs}` 中检测到指向死端口的代理配置；即使当前终端环境变量与 `curl` 都正常，`wget` / Gradle / Maven 仍会持续连接失败。"
                ),
                suggestion_en=f"Update the port or remove the stale proxy block inside `{srcs}`.",
                suggestion_zh=f"请更新 `{srcs}` 中的端口号，或清理过时的代理配置段落。",
                category="build_tools",
            )
        )

    # PD024: TLS certificate verification disabled globally in env or Git config
    if snapshot.insecure_tls_settings:
        items = ", ".join(snapshot.insecure_tls_settings[:4])
        findings.append(
            Finding(
                code="PD024",
                severity="WARN",
                title_en=f"TLS certificate verification is globally disabled ({items})",
                title_zh=f"检测到全局关闭了 TLS 证书校验（{items}）",
                detail_en=(
                    "Disabling TLS verification (`NODE_TLS_REJECT_UNAUTHORIZED=0`, `GIT_SSL_NO_VERIFY=true`, `http.sslVerify=false`) "
                    "as a quick proxy workaround silently exposes package installs and credentials to MITM attacks."
                ),
                detail_zh=(
                    "排障代理证书时临时关闭 `NODE_TLS_REJECT_UNAUTHORIZED=0` / `GIT_SSL_NO_VERIFY` / `http.sslVerify=false` 若忘记恢复，"
                    "会导致所有包拉取与凭据传输暴露在中间人劫持风险下。"
                ),
                suggestion_en="Re-enable TLS verification and trust your proxy CA properly via `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS` / `git config --global http.sslCAInfo`.",
                suggestion_zh="请恢复 TLS 校验，改用 `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS` / `git config --global http.sslCAInfo` 正确信任企业或代理 CA 证书。",
                category="security",
            )
        )

    # PD025: `socks5://` (local DNS resolution) instead of `socks5h://` (remote proxy DNS)
    plain_socks5 = [e for e in snapshot.entries if e.scheme == "socks5"]
    if plain_socks5:
        keys = ", ".join(sorted({f"{e.tool}:{e.key}" for e in plain_socks5})[:4])
        findings.append(
            Finding(
                code="PD025",
                severity="INFO",
                title_en=f"`socks5://` resolves DNS locally instead of through the proxy ({keys})",
                title_zh=f"检测到使用 `socks5://`（本地解析 DNS）而非 `socks5h://`（代理端解析 DNS）（{keys}）",
                detail_en=(
                    "`socks5://` sends DNS lookups to your local ISP/resolver before tunneling traffic, "
                    "causing DNS poisoning/NXDOMAIN failures for restricted or internal corporate domains even when the proxy works."
                ),
                detail_zh=(
                    "`socks5://` 会先在本地做 DNS 解析再走代理，遇到污染域名或内网域名时即便代理畅通仍会报超时或连接重置。"
                ),
                suggestion_en="Switch `socks5://` to `socks5h://` (or use `http://` on a Clash/Mihomo mixed-port) so hostnames resolve on the proxy side.",
                suggestion_zh="将 `socks5://` 改为 `socks5h://`（或改用 Clash/Mihomo mixed-port 的 `http://` 协议），让代理端完成 DNS 解析。",
                category="scheme",
            )
        )

    # PD026: Active SOCKS proxy in env while `httpx` is installed without `socksio` (crashes openai/anthropic/httpx SDKs)
    env_socks = [e for e in snapshot.entries if e.tool == "env" and e.scheme.startswith("socks")]
    if env_socks and snapshot.httpx_installed and not snapshot.socksio_installed:
        keys = ", ".join(sorted({e.key for e in env_socks}))
        findings.append(
            Finding(
                code="PD026",
                severity="ERROR",
                title_en=f"SOCKS proxy active ({keys}) with `httpx` installed but `socksio` missing",
                title_zh=f"环境变量启用了 SOCKS 代理（{keys}），当前 Python 装有 `httpx` 却缺少 `socksio`",
                detail_en=(
                    "Modern Python AI/HTTP SDKs (`httpx`, `openai`, `anthropic`, `huggingface_hub`) raise "
                    "`ImportError: Using SOCKS proxy, but the 'socksio' package is not installed` when `ALL_PROXY=socks5://...` is exported."
                ),
                detail_zh=(
                    "`httpx`、`openai`、`anthropic` 等现代 Python SDK 遇到 `ALL_PROXY=socks5://...` 且缺少 `socksio` 时会直接抛出 `ImportError` 崩溃。"
                ),
                suggestion_en="Install `socksio` (`uv pip install 'httpx[socks]'` or `pip install socksio`), or unset `ALL_PROXY` and use `http://` mixed-port.",
                suggestion_zh="执行 `uv pip install 'httpx[socks]'`（或 `pip install socksio`），或取消 `ALL_PROXY` 改用 `http://` 混合端口。",
                category="scheme",
            )
        )

    if not findings:
        findings.append(
            Finding(
                code="PD000",
                severity="OK",
                title_en="Developer proxy & localhost configuration looks clean!",
                title_zh="开发代理与本地回环配置完全健康！",
                detail_en="No dead loopback ports, case mismatches, missing NO_PROXY exclusions, SOCKS crashes, or cross-tool conflicts detected.",
                detail_zh="未检测到死端口、大小写冲突、缺少 NO_PROXY 本机豁免、SOCKS 崩溃或跨工具配置打架。",
            )
        )
    return findings


def _no_proxy_matches(host: str, no_proxy_val: str, *, supports_cidr: bool = False) -> str | None:
    """Return the matching NO_PROXY token if `host` bypasses proxy, else None."""
    import ipaddress

    h = host.strip().lower().rstrip(".")
    if not h or not no_proxy_val.strip():
        return None
    ip_obj = None
    try:
        ip_obj = ipaddress.ip_address(h)
    except ValueError:
        ip_obj = None

    for raw in no_proxy_val.split(","):
        tok = raw.strip().lower()
        if not tok:
            continue
        if tok == "*":
            return "*"
        # Strip optional :port suffix in NO_PROXY entry
        tok_host = tok.split(":", 1)[0] if (":" in tok and not tok.startswith("[") and "/" not in tok) else tok
        if "/" in tok_host and supports_cidr and ip_obj is not None:
            try:
                if ip_obj in ipaddress.ip_network(tok_host, strict=False):
                    return raw.strip()
            except ValueError:
                pass
            continue
        clean = tok_host.lstrip("*").lstrip(".")
        if not clean:
            continue
        if h == clean or h.endswith("." + clean):
            return raw.strip()
    return None


def explain_url_routing(snapshot: ProxySnapshot, url: str) -> dict[str, object]:
    """Explain 100% offline how `curl`, `python/pip/uv`, `git`, and `npm` will route `url`."""
    from urllib.parse import urlsplit

    raw_url = url.strip()
    probe_url = raw_url if "://" in raw_url else f"https://{raw_url}"
    parsed = urlsplit(probe_url)
    scheme = (parsed.scheme or "https").lower()
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError(f"Could not parse hostname from URL: {url!r}")

    no_proxy_val = snapshot.env_no_proxy.get("NO_PROXY") or snapshot.env_no_proxy.get("no_proxy") or ""

    def _pick_env(keys: tuple[str, ...]) -> tuple[str, str] | None:
        for k in keys:
            if k in snapshot.env_proxy_vars:
                return k, snapshot.env_proxy_vars[k]
        return None

    env_keys = (
        ("https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY")
        if scheme == "https"
        else ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY")
    )
    env_match = _pick_env(env_keys)

    def _port_status_for_url(proxy_url: str) -> str:
        for e in snapshot.entries:
            if e.redacted_url == proxy_url and e.is_loopback and e.reachable is not None:
                return "live" if e.reachable else "DEAD"
        return "remote"

    routes: list[dict[str, str]] = []

    # 1. curl (supports CIDR NO_PROXY, prefers lowercase env, honors ~/.curlrc)
    curl_rc = next((e for e in snapshot.entries if e.tool == "curl"), None)
    curl_np = _no_proxy_matches(host, no_proxy_val, supports_cidr=True)
    if curl_np:
        routes.append({"tool": "curl", "decision": "DIRECT", "target": "", "status": "ok", "reason": f"NO_PROXY matched `{curl_np}`"})
    elif curl_rc:
        st = "DEAD" if (curl_rc.is_loopback and curl_rc.reachable is False) else ("live" if curl_rc.reachable else "remote")
        routes.append({"tool": "curl", "decision": "PROXY", "target": curl_rc.redacted_url, "status": st, "reason": f"~/.curlrc ({curl_rc.source})"})
    elif env_match:
        routes.append({"tool": "curl", "decision": "PROXY", "target": env_match[1], "status": _port_status_for_url(env_match[1]), "reason": f"env `{env_match[0]}`"})
    else:
        routes.append({"tool": "curl", "decision": "DIRECT", "target": "", "status": "ok", "reason": "no proxy configured"})

    # 2. python / pip / uv (does NOT support CIDR in urllib/requests!)
    pip_cfg = next((e for e in snapshot.entries if e.tool == "pip"), None)
    py_np = _no_proxy_matches(host, no_proxy_val, supports_cidr=False)
    cidr_note = ""
    if not py_np and _no_proxy_matches(host, no_proxy_val, supports_cidr=True):
        cidr_note = " (WARN: CIDR in NO_PROXY ignored by Python urllib/requests!)"
    if py_np:
        routes.append({"tool": "python/pip/uv", "decision": "DIRECT", "target": "", "status": "ok", "reason": f"NO_PROXY matched `{py_np}`"})
    elif pip_cfg:
        st = "DEAD" if (pip_cfg.is_loopback and pip_cfg.reachable is False) else ("live" if pip_cfg.reachable else "remote")
        routes.append({"tool": "python/pip/uv", "decision": "PROXY", "target": pip_cfg.redacted_url, "status": st, "reason": f"pip.conf ({pip_cfg.source}){cidr_note}"})
    elif env_match:
        routes.append({"tool": "python/pip/uv", "decision": "PROXY", "target": env_match[1], "status": _port_status_for_url(env_match[1]), "reason": f"env `{env_match[0]}`{cidr_note}"})
    else:
        routes.append({"tool": "python/pip/uv", "decision": "DIRECT", "target": "", "status": "ok", "reason": "no proxy configured"})

    # 3. git (repo .git/config > ~/.gitconfig > env)
    git_cfg = next((e for e in snapshot.entries if e.tool == "git-local"), None) or next(
        (e for e in snapshot.entries if e.tool == "git-global"), None
    )
    if curl_np and not git_cfg:
        routes.append({"tool": "git", "decision": "DIRECT", "target": "", "status": "ok", "reason": f"NO_PROXY matched `{curl_np}`"})
    elif git_cfg:
        st = "DEAD" if (git_cfg.is_loopback and git_cfg.reachable is False) else ("live" if git_cfg.reachable else "remote")
        routes.append({"tool": "git", "decision": "PROXY", "target": git_cfg.redacted_url, "status": st, "reason": f"{git_cfg.tool} ({git_cfg.source})"})
    elif env_match:
        routes.append({"tool": "git", "decision": "PROXY", "target": env_match[1], "status": _port_status_for_url(env_match[1]), "reason": f"env `{env_match[0]}`"})
    else:
        routes.append({"tool": "git", "decision": "DIRECT", "target": "", "status": "ok", "reason": "no proxy configured"})

    # 4. npm (.npmrc > env)
    npm_cfg = next((e for e in snapshot.entries if e.tool == "npm"), None)
    if py_np:
        routes.append({"tool": "npm/node", "decision": "DIRECT", "target": "", "status": "ok", "reason": f"NO_PROXY matched `{py_np}`"})
    elif npm_cfg:
        st = "DEAD" if (npm_cfg.is_loopback and npm_cfg.reachable is False) else ("live" if npm_cfg.reachable else "remote")
        routes.append({"tool": "npm/node", "decision": "PROXY", "target": npm_cfg.redacted_url, "status": st, "reason": f".npmrc ({npm_cfg.source})"})
    elif env_match:
        routes.append({"tool": "npm/node", "decision": "PROXY", "target": env_match[1], "status": _port_status_for_url(env_match[1]), "reason": f"env `{env_match[0]}`{cidr_note}"})
    else:
        routes.append({"tool": "npm/node", "decision": "DIRECT", "target": "", "status": "ok", "reason": "no proxy configured"})

    return {"url": probe_url, "scheme": scheme, "host": host, "routes": routes}


def render_doctor_report(snapshot: ProxySnapshot, findings: list[Finding], *, lang: str = "en") -> str:
    live_str = ", ".join(f"127.0.0.1:{p}" for p in snapshot.live_local_ports) or "none"
    lines = [
        "=" * 70,
        pick(lang, "  proxydoc — Developer Proxy & Localhost Conflict Report", "  proxydoc — 开发代理与本机回环冲突体检报告"),
        "=" * 70,
        "",
        pick(lang, "[Environment Summary]", "[环境概览]"),
        f"  OS          : {snapshot.os_name} (WSL2={snapshot.is_wsl2})",
        f"  Live Local  : {live_str}",
        f"  Tracked Cfg : {len(snapshot.entries)} proxy entry/entries across env/git/pip/npm/conda/docker/apt/cargo/curl",
        f"  NO_PROXY    : {snapshot.env_no_proxy or '(unset)'}",
        f"  PySocks     : {snapshot.pysocks_installed} | Docker: {snapshot.docker_installed} (daemon_proxy={snapshot.has_docker_daemon_proxy})",
        "",
        pick(lang, f"[Diagnostic Findings ({len(findings)})]", f"[诊断结果（共 {len(findings)} 项）]"),
    ]
    for f in findings:
        title = f.title_zh if lang == "zh" else f.title_en
        detail = f.detail_zh if lang == "zh" else f.detail_en
        sug = f.suggestion_zh if lang == "zh" else f.suggestion_en
        lines.append(f"  [{f.severity:<5}] {f.code}: {title}")
        lines.append(f"          {detail}")
        if sug:
            lines.append(f"          -> {sug}")
    return "\n".join(lines)


def render_doctor_markdown(snapshot: ProxySnapshot, findings: list[Finding], *, lang: str = "en") -> str:
    live_str = ", ".join(f"`127.0.0.1:{p}`" for p in snapshot.live_local_ports) or "`none`"
    lines = [
        pick(lang, "## proxydoc Proxy & Localhost Conflict Report", "## proxydoc 开发代理冲突体检报告"),
        "",
        f"- **OS**: `{snapshot.os_name}` (WSL2=`{snapshot.is_wsl2}`)",
        f"- **Live Local Proxy Ports**: {live_str}",
        f"- **Proxy Entries Scanned**: `{len(snapshot.entries)}` (passwords automatically redacted)",
        "",
        "| Code | Severity | Finding | Category |",
        "| :--- | :---: | :--- | :---: |",
    ]
    for f in findings:
        title = (f.title_zh if lang == "zh" else f.title_en).replace("|", "\\|")
        lines.append(f"| `{f.code}` | `{f.severity}` | {title} | `{f.category or 'ok'}` |")
    return "\n".join(lines)


def render_doctor_html(snapshot: ProxySnapshot, findings: list[Finding], *, lang: str = "en") -> str:
    """Render a zero-dependency, strict-CSP, XSS-safe offline HTML5 diagnostic report."""
    e = html.escape
    counts = {"ERROR": 0, "WARN": 0, "INFO": 0, "OK": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    title_txt = pick(lang, "proxydoc — Developer Proxy Conflict Report", "proxydoc — 开发代理冲突体检报告")
    cards = []
    for f in findings:
        t = f.title_zh if lang == "zh" else f.title_en
        d = f.detail_zh if lang == "zh" else f.detail_en
        s = f.suggestion_zh if lang == "zh" else f.suggestion_en
        sev = f.severity.lower()
        sug = f'<div class="sug"><strong>{e(pick(lang, "Fix:", "修复建议："))}</strong> {e(s)}</div>' if s else ""
        cards.append(
            f'<article class="card sev-{sev}"><div class="head"><span class="badge sev-{sev}">{e(f.severity)}</span>'
            f'<code>{e(f.code)}</code><span class="chip">{e(f.category or "ok")}</span></div>'
            f'<h3>{e(t)}</h3><p>{e(d)}</p>{sug}</article>'
        )
    live_str = ", ".join(f"127.0.0.1:{p}" for p in snapshot.live_local_ports) or "none"
    return f"""<!DOCTYPE html>
<html lang="{e('zh-CN' if lang == 'zh' else 'en')}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
<title>{e(title_txt)}</title>
<style>
  :root {{ --bg:#f8fafc; --fg:#0f172a; --muted:#475569; --card:#fff; --border:#e2e8f0; --err:#dc2626; --warn:#d97706; --info:#2563eb; --ok:#16a34a; }}
  @media (prefers-color-scheme:dark) {{ :root {{ --bg:#0b1220; --fg:#e2e8f0; --muted:#94a3b8; --card:#111a2e; --border:#1e293b; --err:#f87171; --warn:#fbbf24; --info:#60a5fa; --ok:#4ade80; }} }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:system-ui,-apple-system,"Noto Sans CJK SC",sans-serif; background:var(--bg); color:var(--fg); line-height:1.55; }}
  .wrap {{ max-width:920px; margin:0 auto; padding:26px 18px 54px; }}
  .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(140px,1fr)); gap:10px; margin:14px 0 18px; }}
  .kpi,.meta,.card {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:13px 15px; }}
  .kpi .n {{ font-size:1.45rem; font-weight:800; }}
  .meta {{ margin-bottom:18px; font-size:0.9rem; display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:6px 14px; }}
  .card {{ border-left:4px solid var(--border); margin-bottom:12px; }}
  .card.sev-error {{ border-left-color:var(--err); }} .card.sev-warn {{ border-left-color:var(--warn); }}
  .card.sev-info {{ border-left-color:var(--info); }} .card.sev-ok {{ border-left-color:var(--ok); }}
  .head {{ display:flex; align-items:center; gap:8px; margin-bottom:5px; }}
  .badge {{ font-size:0.72rem; font-weight:700; padding:2px 8px; border-radius:999px; color:#fff; }}
  .badge.sev-error {{ background:var(--err); }} .badge.sev-warn {{ background:var(--warn); }}
  .badge.sev-info {{ background:var(--info); }} .badge.sev-ok {{ background:var(--ok); }}
  .chip {{ font-size:0.72rem; border:1px solid var(--border); padding:1px 7px; border-radius:999px; color:var(--muted); }}
  .card h3 {{ margin:4px 0 6px; font-size:1.02rem; }} .card p {{ margin:0 0 8px; color:var(--muted); font-size:0.92rem; }}
  .sug {{ background:rgba(37,99,235,0.08); border-radius:8px; padding:8px 10px; font-size:0.88rem; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>{e(title_txt)}</h1>
  <p style="color:var(--muted)">proxydoc v{e(__version__)} · passwords automatically redacted · zero external network calls</p>
  <section class="kpis">
    <div class="kpi"><div class="n" style="color:var(--err)">{counts['ERROR']}</div><div>ERROR</div></div>
    <div class="kpi"><div class="n" style="color:var(--warn)">{counts['WARN']}</div><div>WARN</div></div>
    <div class="kpi"><div class="n" style="color:var(--info)">{counts['INFO']}</div><div>INFO</div></div>
    <div class="kpi"><div class="n" style="color:var(--ok)">{counts['OK']}</div><div>OK</div></div>
  </section>
  <section class="meta">
    <div><strong>OS:</strong> {e(snapshot.os_name)} (WSL2={e(str(snapshot.is_wsl2))})</div>
    <div><strong>Live Local Ports:</strong> {e(live_str)}</div>
    <div><strong>Entries Scanned:</strong> {len(snapshot.entries)}</div>
  </section>
  <main>{''.join(cards)}</main>
</div>
</body>
</html>
"""
