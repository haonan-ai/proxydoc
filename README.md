# proxydoc

[![CI](https://github.com/haonan-ai/proxydoc/actions/workflows/ci.yml/badge.svg)](https://github.com/haonan-ai/proxydoc/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776ab.svg)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](pyproject.toml)

**Zero-dependency developer proxy & localhost conflict doctor (`Linux`, `macOS`, `WSL2`) — audits 17 config stores in 30 ms (26 rules), explains URL routing offline, fingerprints live loopback HTTP/SOCKS5 ports, strictly redacts passwords, and cleans stale user configs with SHA-256 rollback.**

[简体中文文档 (README_ZH.md)](README_ZH.md) · [Linux Day-1 Suite: `imedoc`](https://github.com/haonan-ai/imedoc) · [`crispdesk`](https://github.com/haonan-ai/crispdesk) · [`dualbootdoc`](https://github.com/haonan-ai/dualbootdoc)

---

## Why `proxydoc`?

Every developer behind a local proxy (Clash, v2ray, SSH tunnel) or corporate proxy hits the exact same maddening split-brain failures:

1. **`git clone` fails with `Failed to connect to 127.0.0.1 port 7890` (`PD001`/`PD008`)**: Stale `~/.gitconfig` or repo `.git/config` still points to a closed port while your proxy moved to `7897`.
2. **`pip` / `httpx` crashes with `Unknown scheme for proxy URL socks5://` (`PD005`)**: `all_proxy=socks5://...` is active without `PySocks`.
3. **`localhost:11434` (Ollama) / `127.0.0.1:8000` returns `502 Bad Gateway` (`PD003`/`PD004`)**: `NO_PROXY` omits `localhost,127.0.0.1` or uses `*.local` / spaces that Python/Go ignore.
4. **`SSLError: WRONG_VERSION_NUMBER` (`PD006`)**: `https_proxy` was mistakenly set to `https://127.0.0.1:...` instead of `http://127.0.0.1:...`.
5. **Silent cross-tool split-brain (`PD002`/`PD007`/`PD009`/`PD010`/`PD011`)**: `HTTP_PROXY` vs `http_proxy` mismatch, `docker pull` ignoring shell env, stale `/etc/apt/apt.conf.d/*proxy*`, WSL2 NAT loopback isolation, or missing `SSL_CERT_FILE` (`PD013`).

**Security & Privacy First**: `proxydoc doctor` is **100% read-only**, makes **zero external internet requests** (only 120ms local loopback TCP checks), and **automatically redacts embedded credentials (`user:***@host:port`)** across CLI, JSON, Markdown, and HTML outputs.

---

## QuickStart (≤ 3 steps)

> Requires **Python 3.10+** (zero third-party pip dependencies).

```bash
# 1. Instant read-only 24-rule proxy conflict check across 17 config stores (touches nothing)
uvx proxydoc doctor

# 2. Offline URL routing trace (why does curl / pip / git / Ollama hit or bypass a proxy?)
uvx proxydoc explain https://pypi.org/simple/
uvx proxydoc explain http://127.0.0.1:11434

# 3. Export redacted Markdown or offline HTML report
uvx proxydoc doctor --markdown
uvx proxydoc doctor --html ./proxy-report.html

# 4. Fix current terminal env cleanly (clear, sync, or fix NO_PROXY)
eval "$(uvx proxydoc env --clear)"
eval "$(uvx proxydoc env --use http://127.0.0.1:7897)"
eval "$(uvx proxydoc env --fix-noproxy)"

# 5. Preview & clean dead loopback proxy lines in ~/.gitconfig, ~/.npmrc, ~/.curlrc (with SHA-256 rollback)
uvx proxydoc fix --dry-run
uvx proxydoc fix
uvx proxydoc restore latest
```

---

## 24 Diagnostic Rules (`PD001`–`PD024`)

| Code | Category | What it detects |
| :--- | :---: | :--- |
| `PD001` | Socket | Configured loopback proxy port is DEAD (`Connection refused`) + detects live local proxy port |
| `PD002` | Env | Uppercase vs lowercase mismatch (`HTTP_PROXY != http_proxy`, `NO_PROXY != no_proxy`) |
| `PD003` | NO_PROXY | Active proxy set without `localhost,127.0.0.1` in `NO_PROXY` (`502 Bad Gateway` trap) |
| `PD004` | NO_PROXY | Spaces, semicolons, or `*.domain` wildcards in `NO_PROXY` ignored by Python/Go/curl |
| `PD005` | Scheme | `socks5://` / `socks5h://` active in env without `PySocks` (`pip`/`httpx` crash) |
| `PD006` | Scheme | `https://127.0.0.1:...` double-TLS handshake bug (`WRONG_VERSION_NUMBER`) |
| `PD007` | Split-Brain | Conflicting proxy endpoints across `env`, `git`, `pip`, `npm`, `conda`, `docker`, `apt`, `cargo`, `curl` |
| `PD008` | Split-Brain | Repo-local `.git/config` pins a proxy overriding global & shell settings |
| `PD009` | Docker | Shell proxy active while Docker Daemon (`daemon.json` / systemd drop-in) has no proxy |
| `PD010` | APT | Stale `/etc/apt/apt.conf.d/*` proxy pointing to a dead local port |
| `PD011` | WSL2 | WSL2 NAT loopback isolation (`127.0.0.1` unreachable from WSL2) |
| `PD012` | Security | Plaintext `user:password@host` proxy credentials stored on disk (redacted in reports) |
| `PD013` | TLS | `SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE` / `NODE_EXTRA_CA_CERTS` points to missing file |
| `PD014` | Env | Only single-case proxy variable set (`HTTP_PROXY` without `http_proxy`, or vice versa) |
| `PD015` | Scheme | Bare `host:port` missing `http://` scheme (rejected by `uv`/`httpx`/`cargo`) |
| `PD016` | Env | Shell rc file persists proxy exports not active in current shell |
| `PD017` | Desktop | GNOME System Proxy (`org.gnome.system.proxy`) stuck on `manual` pointing to a dead port |
| `PD018` | SSH | `~/.ssh/config` `ProxyCommand` pointing to a dead loopback proxy port |
| `PD019` | Mirror | Domestic PyPI/npm/HF mirror routed through active proxy without `NO_PROXY` exemption |
| `PD020` | NO_PROXY | Non-portable `NO_PROXY` syntax (spaces after commas, CIDR subnets, or `*.` wildcards) |
| `PD021` | TUN | Proxy TUN interface active alongside explicit `HTTP_PROXY`/`ALL_PROXY` env vars (double-routing) |
| `PD022` | Docker | Docker systemd drop-in proxy points to a dead local port |
| `PD023` | Build/CLI | Stale dead local proxy in `wgetrc`, Gradle (`gradle.properties`), or Maven (`settings.xml`) |
| `PD024` | Security | TLS certificate verification globally disabled (`NODE_TLS_REJECT_UNAUTHORIZED=0`, `git sslVerify=false`, etc.) |

## License

MIT — see [LICENSE](LICENSE).
