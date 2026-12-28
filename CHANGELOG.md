# Changelog

All notable changes to `proxydoc` will be documented in this file.

## [0.1.0] - 2026-12-28

### Added
- **16-rule zero-dependency developer proxy & localhost conflict diagnostic engine (`proxydoc doctor`)**:
  - Scans 11 independent proxy config stores (`process env`, shell rc / `environment.d`, `~/.gitconfig` + repo `.git/config`, `pip.conf`, `.npmrc`, `.condarc`, `~/.docker/config.json`, Docker systemd drop-ins & `/etc/docker/daemon.json`, `/etc/apt/apt.conf.d/*`, `~/.cargo/config.toml`, `~/.curlrc`).
  - Fast local-only loopback TCP reachability checks (120 ms, zero external internet requests) to flag dead proxy ports (`PD001`/`PD010`) and surface live local proxy ports.
  - Detects uppercase/lowercase mismatches (`PD002`), missing/malformed `NO_PROXY` localhost 502 traps (`PD003`/`PD004`), `socks5://` without `PySocks` (`PD005`), `https://127.0.0.1` double-TLS bug (`PD006`), cross-tool split-brain (`PD007`/`PD008`), Docker Daemon proxy gap (`PD009`), WSL2 loopback isolation (`PD011`), plaintext passwords on disk (`PD012`), broken CA bundle paths (`PD013`), single-case env vars (`PD014`), bare schemeless proxies (`PD015`), and persisted shell rc proxies (`PD016`).
  - Automatic password redaction across text, `--json`, `--markdown`, and strict-CSP offline `--html` reports.
- **Auditable shell env generator (`proxydoc env --clear | --use <URL> | --fix-noproxy [--shell sh|fish]`)**.
- **Safe user-local dead-proxy cleanup (`proxydoc fix --dry-run | fix`) with SHA-256 verified rollback (`proxydoc restore latest`)**.
