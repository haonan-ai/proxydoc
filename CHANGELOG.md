# Changelog

All notable changes to `proxydoc` will be documented in this file.

## [0.10.0] - 2026-12-31

### Added
- **`socks5://` local DNS leak check (`PD025`)**: Flags `socks5://` entries that resolve hostnames locally before tunneling, recommending `socks5h://` (or mixed-port `http://`) for remote proxy DNS resolution.
- **`httpx` + SOCKS proxy missing `socksio` crash check (`PD026`)**: Detects active `ALL_PROXY`/`HTTPS_PROXY=socks5*` when `httpx` is installed without `socksio`, catching the #1 `openai`/`anthropic`/`httpx` SDK startup `ImportError` ahead of time.

## [0.9.0] - 2026-12-30

### Added
- **`~/.config/uv/uv.toml` & `/etc/uv/uv.toml` domestic mirror hairpinning detection (`PD019`)**: Parses `uv` TOML index configs alongside `pip.conf`, `.npmrc`, and `UV_DEFAULT_INDEX`/`HF_ENDPOINT` so `uv` mirror traffic routed through overseas proxies without `NO_PROXY` exemptions is caught automatically.
- **Globally disabled TLS verification detector (`PD024`)**: Flags `NODE_TLS_REJECT_UNAUTHORIZED=0`, `PYTHONHTTPSVERIFY=0`, `GIT_SSL_NO_VERIFY=true`, and `http.sslVerify = false` in `~/.gitconfig` / `.git/config` left behind after proxy troubleshooting.

## [0.8.0] - 2026-12-29

### Added
- **Expanded config store coverage (`13 → 16` stores) & `PD023` (wget/Gradle/Maven dead proxy check)**: Added read-only parsers for `~/.wgetrc`, `~/.gradle/gradle.properties` (`systemProp.{http,https,socks}.proxyHost/Port/User/Password`), and `~/.m2/settings.xml` (`<proxies><proxy>`), with automatic plaintext credential redaction (`PD012`) and dead loopback port alerting (`PD023`).

## [0.7.0] - 2026-12-28

### Added
- **Active TUN + explicit proxy double-routing check (`PD021`)**: Scans `/sys/class/net` (read-only, `< 0.1 ms`) for active proxy TUN interfaces (`Meta`, `mihomo`, `clash`, `singbox`, `utun`, `tun*`) coexisting with exported `HTTP_PROXY`/`ALL_PROXY` env vars.
- **Docker `systemd` drop-in dead loopback proxy check (`PD022`)**: Scans `/etc/systemd/system/docker.service.d/*.conf` for stale `Environment="HTTP_PROXY=..."` rules pointing to closed loopback ports (which silently break `docker pull` even when `/etc/docker/daemon.json` is empty).

## [0.6.0] - 2026-12-28

### Added
- **Offline per-tool URL routing explainer (`proxydoc explain <URL> [--json]`)**: Evaluates `NO_PROXY`, `~/.curlrc`, `pip.conf`, `.git/config`/`~/.gitconfig`, `.npmrc`, and process env **100% offline** to show exactly whether `curl`, `python/pip/uv`, `git`, and `npm/node` will go `DIRECT` or through a `live`/`DEAD` proxy — including flagging `NO_PROXY` CIDR entries that `curl` honors while Python `urllib`/`requests` silently ignores.

## [0.5.0] - 2026-12-28

### Added
- **PowerShell shell export support (`proxydoc env --shell powershell`)**: Emits clean `$env:HTTP_PROXY` / `Remove-Item Env:*` snippets for Windows & WSL2 workflows alongside `sh` and `fish`.
- **Auto-detecting live proxy env helper (`proxydoc env --auto`)**: Probes loopback ports via `probe-local` and automatically emits synchronized lowercase/UPPERCASE + `NO_PROXY` exports for the first live local proxy listener.
- **Backup snapshot listing (`proxydoc restore --list [--json]`)**: Matches `imedoc` / `crispdesk` / `weightsweep` rollback UX parity.

## [0.4.0] - 2026-12-28

### Added
- **SSH `ProxyCommand` dead loopback port detection (`PD018`)**: Scans `~/.ssh/config` for `ProxyCommand` rules pointing at `127.0.0.1:<port>` / `localhost:<port>` (`nc`, `connect`, `socat`) to catch `kex_exchange_identification: Connection closed by remote host` before `git push` fails.
- **Domestic mirror proxy hairpinning check (`PD019`)**: Detects China/domestic mirrors (`pypi.tuna.tsinghua.edu.cn`, `mirrors.aliyun.com`, `mirrors.cloud.tencent.com`, `pypi.mirrors.ustc.edu.cn`, `registry.npmmirror.com`, `hf-mirror.com`, etc.) in env / `pip.conf` / `.npmrc` routed through an active proxy without `NO_PROXY` exemption (preventing HTTP 403 and overseas hairpinning).
- **Non-portable `NO_PROXY` syntax check (`PD020`)**: Flags spaces after commas, CIDR subnets like `10.0.0.0/8` (ignored by Python `urllib`/`requests` & Node), and `*.domain` wildcards.

## [0.3.0] - 2026-12-28

### Added
- **Local-only proxy protocol fingerprinter (`proxydoc probe-local`)**: Safely probes loopback (`127.0.0.1`) proxy ports (strictly refusing non-loopback hosts, zero outbound internet traffic) to detect real TCP RTT and distinguish `mixed-http-socks5`, `http`, `socks5`, and `tcp-other` listeners.

## [0.2.0] - 2026-12-28

### Added
- **GNOME Desktop System Proxy stuck-manual detection (`PD017`)**: Queries `gsettings org.gnome.system.proxy` (`mode` + `http`/`https`/`socks` host/port) and alerts when an exited proxy client leaves GNOME System Proxy stuck in `'manual'` pointing at a dead local port.
- **Native Ubuntu/Debian `.deb` builder (`scripts/build_deb.py`)** and terminal showcase SVG (`assets/demo.svg`).

## [0.1.0] - 2026-12-28

### Added
- **16-rule zero-dependency developer proxy & localhost conflict diagnostic engine (`proxydoc doctor`)**:
  - Scans 11 independent proxy config stores (`process env`, shell rc / `environment.d`, `~/.gitconfig` + repo `.git/config`, `pip.conf`, `.npmrc`, `.condarc`, `~/.docker/config.json`, Docker systemd drop-ins & `/etc/docker/daemon.json`, `/etc/apt/apt.conf.d/*`, `~/.cargo/config.toml`, `~/.curlrc`).
  - Fast local-only loopback TCP reachability checks (120 ms, zero external internet requests) to flag dead proxy ports (`PD001`/`PD010`) and surface live local proxy ports.
  - Detects uppercase/lowercase mismatches (`PD002`), missing/malformed `NO_PROXY` localhost 502 traps (`PD003`/`PD004`), `socks5://` without `PySocks` (`PD005`), `https://127.0.0.1` double-TLS bug (`PD006`), cross-tool split-brain (`PD007`/`PD008`), Docker Daemon proxy gap (`PD009`), WSL2 loopback isolation (`PD011`), plaintext passwords on disk (`PD012`), broken CA bundle paths (`PD013`), single-case env vars (`PD014`), bare schemeless proxies (`PD015`), and persisted shell rc proxies (`PD016`).
  - Automatic password redaction across text, `--json`, `--markdown`, and strict-CSP offline `--html` reports.
- **Auditable shell env generator (`proxydoc env --clear | --use <URL> | --fix-noproxy [--shell sh|fish]`)**.
- **Safe user-local dead-proxy cleanup (`proxydoc fix --dry-run | fix`) with SHA-256 verified rollback (`proxydoc restore latest`)**.
