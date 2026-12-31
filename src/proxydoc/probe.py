"""Read-only, dependency-injectable prober across 11 developer proxy config stores + local loopback ports."""

from __future__ import annotations

import configparser
import importlib.util
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable
from pathlib import Path
from typing import Any

from proxydoc.models import (
    COMMON_LOCAL_PROXY_PORTS,
    LOOPBACK_HOSTS,
    ProxyEntry,
    ProxySnapshot,
    parse_proxy_endpoint,
    redact_proxy_url,
)

PortChecker = Callable[[str, int], bool]
CmdRunner = Callable[[list[str]], tuple[int, str]]


def default_run_cmd(cmd: list[str]) -> tuple[int, str]:
    try:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=2, check=False)
        return proc.returncode, proc.stdout
    except (OSError, subprocess.TimeoutExpired):
        return 127, ""

PROXY_ENV_KEYS = ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY", "PIP_PROXY")
NO_PROXY_ENV_KEYS = ("no_proxy", "NO_PROXY")
CA_BUNDLE_ENV_KEYS = ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS")


def _safe_is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def _safe_is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError:
        return False


def _safe_read_text(path: Path) -> str:
    if not _safe_is_file(path):
        return ""
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def parse_wgetrc_proxies(text: str) -> list[tuple[str, str]]:
    """Parse `http_proxy = ...` / `https_proxy = ...` / `ftp_proxy = ...` from `~/.wgetrc`."""
    out: list[tuple[str, str]] = []
    use_proxy = True
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        key = k.strip().lower()
        val = v.strip().strip('"').strip("'")
        if key == "use_proxy" and val.lower() in {"off", "0", "false", "no"}:
            use_proxy = False
        elif key in {"http_proxy", "https_proxy", "ftp_proxy"} and val:
            out.append((key, val))
    return out if use_proxy else []


def parse_gradle_properties_proxies(text: str) -> list[tuple[str, str]]:
    """Parse `systemProp.{http,https}.proxyHost/Port` from `~/.gradle/gradle.properties`."""
    props: dict[str, str] = {}
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith("!"):
            continue
        if "=" in s:
            k, v = s.split("=", 1)
        elif ":" in s:
            k, v = s.split(":", 1)
        else:
            continue
        props[k.strip()] = v.strip()

    out: list[tuple[str, str]] = []
    for proto in ("http", "https", "socks"):
        host = props.get(f"systemProp.{proto}.proxyHost", "").strip()
        port = props.get(f"systemProp.{proto}.proxyPort", "").strip()
        if not host:
            continue
        user = props.get(f"systemProp.{proto}.proxyUser", "").strip()
        pwd = props.get(f"systemProp.{proto}.proxyPassword", "").strip()
        auth = f"{user}:{pwd}@" if user and pwd else (f"{user}@" if user else "")
        scheme = "socks5" if proto == "socks" else "http"
        url = f"{scheme}://{auth}{host}:{port}" if port else f"{scheme}://{auth}{host}"
        out.append((f"systemProp.{proto}.proxy", url))
    return out


def parse_maven_settings_proxies(text: str) -> list[tuple[str, str]]:
    """Parse active `<proxy>` entries from `~/.m2/settings.xml`."""
    if not text.strip():
        return []
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return []

    def _local_tag(el: ET.Element) -> str:
        return el.tag.rsplit("}", 1)[-1].lower()

    out: list[tuple[str, str]] = []
    for elem in root.iter():
        if _local_tag(elem) != "proxy":
            continue
        fields: dict[str, str] = {}
        for child in elem:
            fields[_local_tag(child)] = (child.text or "").strip()
        if fields.get("active", "true").lower() == "false":
            continue
        host = fields.get("host", "")
        if not host:
            continue
        proto = fields.get("protocol", "http").lower() or "http"
        port = fields.get("port", "")
        user = fields.get("username", "")
        pwd = fields.get("password", "")
        auth = f"{user}:{pwd}@" if user and pwd else (f"{user}@" if user else "")
        pid = fields.get("id", proto)
        url = f"{proto}://{auth}{host}:{port}" if port else f"{proto}://{auth}{host}"
        out.append((f"maven:{pid}", url))
    return out


def default_check_loopback_port(host: str, port: int) -> bool:
    """Fast local-only TCP reachability check (120ms timeout; refuses non-loopback hosts)."""
    low = host.lower()
    if low not in LOOPBACK_HOSTS:
        return False
    target = "127.0.0.1" if low in {"localhost", "0.0.0.0"} else low
    try:
        with socket.create_connection((target, port), timeout=0.12):
            return True
    except OSError:
        return False


def fingerprint_loopback_port(port: int, *, host: str = "127.0.0.1", timeout: float = 0.25) -> dict[str, Any]:
    """Safely fingerprint a local loopback port (`127.0.0.1` / `::1` only) for SOCKS5 vs HTTP proxy support.

    Never connects to remote hosts; strictly limited to loopback sockets.
    """
    low = host.lower()
    if low not in LOOPBACK_HOSTS:
        raise ValueError(f"Refusing non-loopback host: {host!r}")
    target = "127.0.0.1" if low in {"localhost", "0.0.0.0"} else low

    t0 = time.perf_counter()
    try:
        with socket.create_connection((target, port), timeout=timeout) as sock:
            rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            sock.settimeout(timeout)
            # 1. Test 3-byte SOCKS5 no-auth greeting (0x05 0x01 0x00 -> expects 0x05 <method>)
            socks5 = False
            try:
                sock.sendall(b"\x05\x01\x00")
                resp = sock.recv(2)
                socks5 = len(resp) == 2 and resp[0] == 0x05
            except OSError:
                socks5 = False
    except OSError:
        return {"host": target, "port": port, "open": False, "rtt_ms": None, "protocols": []}

    # 2. Test HTTP response on a fresh loopback socket
    http_ok = False
    try:
        with socket.create_connection((target, port), timeout=timeout) as sock2:
            sock2.settimeout(timeout)
            sock2.sendall(b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            resp2 = sock2.recv(16)
            http_ok = resp2.startswith(b"HTTP/")
    except OSError:
        http_ok = False

    protos: list[str] = []
    if http_ok:
        protos.append("http")
    if socks5:
        protos.append("socks5")
    if http_ok and socks5:
        kind = "mixed-http-socks5"
    elif http_ok:
        kind = "http"
    elif socks5:
        kind = "socks5"
    else:
        kind = "tcp-other"
    return {"host": target, "port": port, "open": True, "rtt_ms": rtt_ms, "protocols": protos, "kind": kind}


def _strip_quotes(val: str) -> str:
    s = val.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in {'"', "'"}:
        return s[1:-1].strip()
    if " #" in s:
        s = s.split(" #", 1)[0].strip()
    return s


def parse_git_config_proxies(text: str) -> list[tuple[str, str]]:
    """Parse `[http]` / `[https]` / `[http "url"]` `proxy = ...` entries from git config."""
    out: list[tuple[str, str]] = []
    section = ""
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith(("#", ";")):
            continue
        if s.startswith("[") and s.endswith("]"):
            section = s[1:-1].strip()
            continue
        if "=" not in s:
            continue
        k, v = s.split("=", 1)
        k_low = k.strip().lower()
        sec_head = section.split()[0].strip('"').lower() if section else ""
        if k_low == "proxy" and sec_head in {"http", "https"}:
            val = _strip_quotes(v)
            if val:
                out.append((f"{section}.proxy", val))
    return out


def parse_shell_rc_proxies(text: str) -> list[tuple[str, str]]:
    """Parse `export http_proxy=...` or `http_proxy=...` lines from shell rc / environment.d files."""
    out: list[tuple[str, str]] = []
    valid = set(PROXY_ENV_KEYS)
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$", s)
        if not m:
            continue
        k, raw_v = m.group(1), _strip_quotes(m.group(2))
        if k in valid and raw_v and not raw_v.startswith("$"):
            out.append((k, raw_v))
    return out


def parse_npmrc_proxies(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith(("#", ";")) or "=" not in s:
            continue
        k, v = s.split("=", 1)
        kl = k.strip().lower()
        if kl in {"proxy", "https-proxy", "http-proxy"}:
            val = _strip_quotes(v)
            if val and val.lower() not in {"null", "false"}:
                out.append((kl, val))
    return out


def parse_condarc_proxies(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    in_block = False
    block_indent: int | None = None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        s = line.strip()
        if indent == 0:
            in_block = s.startswith("proxy_servers:")
            block_indent = None
            continue
        if in_block:
            if block_indent is None:
                block_indent = indent
            if indent < block_indent:
                in_block = False
                continue
            if ":" in s:
                k, v = s.split(":", 1)
                val = _strip_quotes(v)
                if k.strip().lower() in {"http", "https"} and val:
                    out.append((f"proxy_servers.{k.strip().lower()}", val))
    return out


def parse_apt_proxy_conf(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith(("#", "//")):
            continue
        m = re.match(r'^Acquire::(https?|ftp)::Proxy(?:::[^\s"]+)?\s+"([^"]+)"', s, re.IGNORECASE)
        if m:
            val = m.group(2).strip()
            if val and val.upper() != "DIRECT":
                out.append((f"Acquire::{m.group(1).lower()}::Proxy", val))
    return out


def parse_docker_systemd_dropin(text: str) -> list[tuple[str, str]]:
    """Parse `Environment="HTTP_PROXY=..."` proxy settings from Docker systemd drop-in `.conf` files."""
    out: list[tuple[str, str]] = []
    valid = {"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"}
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith(("#", ";")) or not s.lower().startswith("environment="):
            continue
        rhs = s.split("=", 1)[1].strip()
        for m in re.finditer(r'([A-Za-z_][A-Za-z0-9_]*)=([^\s"]+)', rhs):
            k, v = m.group(1), m.group(2).strip().strip('"').strip("'")
            if k in valid and v:
                out.append((k, v))
    return out


_PROXY_TUN_PREFIXES = ("mihomo", "clash", "meta", "singbox", "sing-box", "utun", "nekoray", "v2ray", "tun")


def detect_proxy_tun_interfaces(sys_class_net: Path) -> tuple[str, ...]:
    """Detect active proxy-like TUN virtual interfaces via `/sys/class/net` (read-only, <0.1ms)."""
    if not _safe_is_dir(sys_class_net):
        return ()
    found: list[str] = []
    try:
        for child in sorted(sys_class_net.iterdir()):
            name = child.name
            low = name.lower()
            if not any(low == p or low.startswith(p) for p in _PROXY_TUN_PREFIXES):
                continue
            # Ignore generic tailscale/docker/wg bridges; only flag proxy TUN interfaces that are up/unknown
            oper = _safe_read_text(child / "operstate").strip().lower()
            if oper in {"", "up", "unknown"}:
                found.append(name)
    except OSError:
        return ()
    return tuple(found)


def parse_curlrc_proxies(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"^(?:--)?proxy(?:\s*=\s*|\s+)(.+)$", s)
        if m:
            val = _strip_quotes(m.group(1))
            if val:
                out.append(("proxy", val))
    return out


def parse_cargo_proxy(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    in_http = False
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("[") and s.endswith("]"):
            in_http = s.strip("[] ").lower() == "http"
            continue
        if in_http and "=" in s:
            k, v = s.split("=", 1)
            if k.strip().lower() == "proxy":
                val = _strip_quotes(v)
                if val:
                    out.append(("http.proxy", val))
    return out


def parse_systemd_docker_proxy(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith(("#", ";")):
            continue
        if s.startswith("Environment="):
            rhs = s.split("=", 1)[1].strip()
            # Extract quoted or unquoted KEY=VALUE tokens
            for m in re.finditer(r'(?:"([^"]+)"|\'([^\']+)\'|([^\s"]+))', rhs):
                tok = m.group(1) or m.group(2) or m.group(3) or ""
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    if k in PROXY_ENV_KEYS and v.strip():
                        out.append((k, v.strip()))
    return out


DOMESTIC_MIRROR_HOSTS: frozenset[str] = frozenset(
    {
        "pypi.tuna.tsinghua.edu.cn",
        "mirrors.tuna.tsinghua.edu.cn",
        "mirrors.bfsu.edu.cn",
        "mirrors.aliyun.com",
        "mirrors.cloud.tencent.com",
        "pypi.mirrors.ustc.edu.cn",
        "mirrors.ustc.edu.cn",
        "registry.npmmirror.com",
        "repo.huaweicloud.com",
        "mirrors.huaweicloud.com",
        "hf-mirror.com",
    }
)


def parse_ssh_proxy_commands(text: str) -> list[tuple[str, str]]:
    """Extract loopback proxy endpoints from `~/.ssh/config` `ProxyCommand` lines."""
    out: list[tuple[str, str]] = []
    cur_host = "*"
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        low = s.lower()
        if low.startswith("host "):
            cur_host = s.split(None, 1)[1].strip()
            continue
        if low.startswith("proxycommand"):
            # Match `127.0.0.1:7890`, `localhost:7897`, or `PROXY:127.0.0.1:...proxyport=7890`
            m_hp = re.search(r"(127\.0\.0\.1|localhost):(\d{2,5})\b", s, flags=re.IGNORECASE)
            if m_hp:
                scheme = "socks5" if re.search(r"(?:-X\s*5|-S\b|socks)", s, flags=re.IGNORECASE) else "http"
                out.append((f"Host {cur_host}", f"{scheme}://{m_hp.group(1)}:{m_hp.group(2)}"))
                continue
            m_soc = re.search(
                r"PROXY:(127\.0\.0\.1|localhost):[^,\s]+,proxyport=(\d{2,5})", s, flags=re.IGNORECASE
            )
            if m_soc:
                out.append((f"Host {cur_host}", f"http://{m_soc.group(1)}:{m_soc.group(2)}"))
    return out


def extract_mirror_host(raw_url: str) -> str:
    """Return lowercase hostname if `raw_url` points to a known domestic mirror."""
    from urllib.parse import urlsplit

    val = raw_url.strip().strip('"').strip("'")
    if not val:
        return ""
    if "://" not in val:
        val = f"https://{val}"
    try:
        host = (urlsplit(val).hostname or "").lower()
    except ValueError:
        return ""
    return host if host in DOMESTIC_MIRROR_HOSTS else ""


class SystemProbe:
    """Read-only proxy environment and developer tool config collector."""

    def __init__(
        self,
        *,
        root_dir: Path | None = None,
        home_dir: Path | None = None,
        cwd: Path | None = None,
        env: dict[str, str] | None = None,
        check_port: PortChecker | None = None,
        run_cmd: CmdRunner | None = None,
        pysocks_override: bool | None = None,
        docker_installed_override: bool | None = None,
    ) -> None:
        self.root_dir = Path("/") if root_dir is None else root_dir
        self.home_dir = Path.home() if home_dir is None else home_dir
        self.cwd = Path.cwd() if cwd is None else cwd
        self.env = dict(os.environ) if env is None else dict(env)
        self.check_port: PortChecker = default_check_loopback_port if check_port is None else check_port
        self.run_cmd: CmdRunner = default_run_cmd if run_cmd is None else run_cmd
        self.pysocks_override = pysocks_override
        self.docker_installed_override = docker_installed_override
        self._port_cache: dict[tuple[str, int], bool] = {}

    def _sys(self, abs_posix: str) -> Path:
        return self.root_dir / abs_posix.lstrip("/")

    def _is_port_live(self, host: str, port: int) -> bool:
        key = (host.lower(), port)
        if key not in self._port_cache:
            self._port_cache[key] = bool(self.check_port(host, port))
        return self._port_cache[key]

    def _make_entry(self, tool: str, key: str, raw_url: str, source: str) -> ProxyEntry:
        redacted, has_creds = redact_proxy_url(raw_url)
        scheme, host, port, has_scheme = parse_proxy_endpoint(raw_url)
        is_lb = host in LOOPBACK_HOSTS
        reachable: bool | None = None
        if is_lb and port is not None:
            reachable = self._is_port_live(host, port)
        return ProxyEntry(
            tool=tool,
            key=key,
            redacted_url=redacted,
            scheme=scheme,
            host=host,
            port=port,
            has_scheme=has_scheme,
            source=source,
            has_credentials=has_creds,
            is_loopback=is_lb,
            reachable=reachable,
        )

    def _read_os_and_wsl2(self) -> tuple[str, bool]:
        os_rel = _safe_read_text(self._sys("/etc/os-release"))
        os_name = platform.platform()
        for ln in os_rel.splitlines():
            if ln.startswith("PRETTY_NAME="):
                os_name = _strip_quotes(ln.split("=", 1)[1])
                break
        proc_ver = _safe_read_text(self._sys("/proc/version")).lower()
        is_wsl2 = ("microsoft" in proc_ver and "wsl2" in proc_ver) or bool(self.env.get("WSL_DISTRO_NAME"))
        return os_name, is_wsl2

    def _collect_pip_entries(self) -> list[ProxyEntry]:
        out: list[ProxyEntry] = []
        candidates = [
            self.home_dir / ".config/pip/pip.conf",
            self.home_dir / ".pip/pip.conf",
            self._sys("/etc/pip.conf"),
        ]
        for p in candidates:
            txt = _safe_read_text(p)
            if not txt:
                continue
            cp = configparser.ConfigParser(interpolation=None)
            try:
                cp.read_string(txt)
            except configparser.Error:
                continue
            for sec in cp.sections():
                if cp.has_option(sec, "proxy"):
                    val = cp.get(sec, "proxy").strip()
                    if val:
                        out.append(self._make_entry("pip", f"{sec}.proxy", val, str(p)))
        return out

    def _collect_docker_entries(self) -> tuple[list[ProxyEntry], bool]:
        out: list[ProxyEntry] = []
        has_daemon = False
        # Client config ~/.docker/config.json
        dc = self.home_dir / ".docker/config.json"
        txt = _safe_read_text(dc)
        if txt:
            try:
                data = json.loads(txt)
                default_p = (data.get("proxies") or {}).get("default") or {}
                for k in ("httpProxy", "httpsProxy", "ftpProxy"):
                    val = str(default_p.get(k) or "").strip()
                    if val:
                        out.append(self._make_entry("docker-client", k, val, str(dc)))
            except (json.JSONDecodeError, AttributeError):
                pass
        # Daemon systemd drop-ins
        d_dir = self._sys("/etc/systemd/system/docker.service.d")
        if _safe_is_dir(d_dir):
            try:
                for p in sorted(d_dir.glob("*.conf")):
                    for k, v in parse_systemd_docker_proxy(_safe_read_text(p)):
                        has_daemon = True
                        out.append(self._make_entry("docker-daemon", k, v, str(p)))
            except OSError:
                pass
        # Daemon /etc/docker/daemon.json
        dj = self._sys("/etc/docker/daemon.json")
        dj_txt = _safe_read_text(dj)
        if dj_txt:
            try:
                ddata = json.loads(dj_txt)
                pobj = ddata.get("proxies") or {}
                for k in ("http-proxy", "https-proxy"):
                    val = str(pobj.get(k) or "").strip()
                    if val:
                        has_daemon = True
                        out.append(self._make_entry("docker-daemon", k, val, str(dj)))
            except (json.JSONDecodeError, AttributeError):
                pass
        return out, has_daemon

    def _collect_gnome_proxy_entries(self) -> tuple[str, list[ProxyEntry]]:
        if self.run_cmd is default_run_cmd and not shutil.which("gsettings"):
            return "", []
        rc, out = self.run_cmd(["gsettings", "get", "org.gnome.system.proxy", "mode"])
        if rc != 0 or not out.strip():
            return "", []
        mode = _strip_quotes(out.strip()).lower()
        if mode != "manual":
            return mode, []
        entries: list[ProxyEntry] = []
        for proto, scheme in (("http", "http"), ("https", "http"), ("socks", "socks5")):
            rc_h, h_out = self.run_cmd(["gsettings", "get", f"org.gnome.system.proxy.{proto}", "host"])
            rc_p, p_out = self.run_cmd(["gsettings", "get", f"org.gnome.system.proxy.{proto}", "port"])
            host = _strip_quotes(h_out.strip()) if rc_h == 0 else ""
            try:
                port = int(p_out.strip()) if rc_p == 0 else 0
            except ValueError:
                port = 0
            if host and port > 0:
                entries.append(
                    self._make_entry(
                        "gnome",
                        f"org.gnome.system.proxy.{proto}",
                        f"{scheme}://{host}:{port}",
                        "gsettings:org.gnome.system.proxy",
                    )
                )
        return mode, entries

    def collect(self) -> ProxySnapshot:
        os_name, is_wsl2 = self._read_os_and_wsl2()
        entries: list[ProxyEntry] = []
        env_proxy_vars: dict[str, str] = {}
        env_no_proxy: dict[str, str] = {}

        # 1. Process environment
        for k in PROXY_ENV_KEYS:
            val = self.env.get(k, "").strip()
            if val:
                e = self._make_entry("env", k, val, "process-env")
                entries.append(e)
                env_proxy_vars[k] = e.redacted_url
        for k in NO_PROXY_ENV_KEYS:
            val = self.env.get(k, "").strip()
            if val:
                env_no_proxy[k] = val

        # 2. Shell profiles & environment.d
        rc_files: list[Path] = [
            self.home_dir / ".bashrc",
            self.home_dir / ".zshrc",
            self.home_dir / ".profile",
        ]
        env_d = self.home_dir / ".config/environment.d"
        if _safe_is_dir(env_d):
            try:
                rc_files.extend(sorted(env_d.glob("*.conf")))
            except OSError:
                pass
        for p in rc_files:
            for k, v in parse_shell_rc_proxies(_safe_read_text(p)):
                entries.append(self._make_entry("shell", k, v, str(p)))

        # 3. Git global & repo-local
        for p in (self.home_dir / ".gitconfig", self.home_dir / ".config/git/config"):
            for k, v in parse_git_config_proxies(_safe_read_text(p)):
                entries.append(self._make_entry("git-global", k, v, str(p)))
        local_git = self.cwd / ".git/config"
        if _safe_is_file(local_git):
            for k, v in parse_git_config_proxies(_safe_read_text(local_git)):
                entries.append(self._make_entry("git-local", k, v, str(local_git)))

        # 4. Pip
        entries.extend(self._collect_pip_entries())

        # 5. npm / pnpm
        for p in (self.home_dir / ".npmrc", self.cwd / ".npmrc"):
            for k, v in parse_npmrc_proxies(_safe_read_text(p)):
                entries.append(self._make_entry("npm", k, v, str(p)))

        # 6. Conda / Mamba
        condarc = self.home_dir / ".condarc"
        for k, v in parse_condarc_proxies(_safe_read_text(condarc)):
            entries.append(self._make_entry("conda", k, v, str(condarc)))

        # 7. Docker client & daemon
        docker_entries, has_docker_daemon = self._collect_docker_entries()
        entries.extend(docker_entries)

        # 8. APT proxy configs
        apt_paths: list[Path] = [self._sys("/etc/apt/apt.conf")]
        apt_d = self._sys("/etc/apt/apt.conf.d")
        if _safe_is_dir(apt_d):
            try:
                apt_paths.extend(sorted(apt_d.iterdir()))
            except OSError:
                pass
        for p in apt_paths:
            for k, v in parse_apt_proxy_conf(_safe_read_text(p)):
                entries.append(self._make_entry("apt", k, v, str(p)))

        # 9. Cargo
        for p in (self.home_dir / ".cargo/config.toml", self.home_dir / ".cargo/config"):
            for k, v in parse_cargo_proxy(_safe_read_text(p)):
                entries.append(self._make_entry("cargo", k, v, str(p)))

        # 10. Curl
        curlrc = self.home_dir / ".curlrc"
        for k, v in parse_curlrc_proxies(_safe_read_text(curlrc)):
            entries.append(self._make_entry("curl", k, v, str(curlrc)))

        # 10b. Wget (`~/.wgetrc`)
        wgetrc = self.home_dir / ".wgetrc"
        for k, v in parse_wgetrc_proxies(_safe_read_text(wgetrc)):
            entries.append(self._make_entry("wget", k, v, str(wgetrc)))

        # 10c. Gradle (`~/.gradle/gradle.properties`) & Maven (`~/.m2/settings.xml`)
        gradle_props = self.home_dir / ".gradle/gradle.properties"
        for k, v in parse_gradle_properties_proxies(_safe_read_text(gradle_props)):
            entries.append(self._make_entry("gradle", k, v, str(gradle_props)))
        maven_xml = self.home_dir / ".m2/settings.xml"
        for k, v in parse_maven_settings_proxies(_safe_read_text(maven_xml)):
            entries.append(self._make_entry("maven", k, v, str(maven_xml)))

        # 11. GNOME Desktop System Proxy (gsettings)
        gnome_mode, gnome_entries = self._collect_gnome_proxy_entries()
        entries.extend(gnome_entries)

        # 12. SSH config ProxyCommand loopback proxies (`~/.ssh/config`)
        ssh_cfg = self.home_dir / ".ssh/config"
        for k, v in parse_ssh_proxy_commands(_safe_read_text(ssh_cfg)):
            entries.append(self._make_entry("ssh", k, v, str(ssh_cfg)))

        # 12b. Docker systemd drop-in proxy files (`/etc/systemd/system/docker.service.d/*.conf`)
        docker_dropin_dir = self._sys("/etc/systemd/system/docker.service.d")
        if _safe_is_dir(docker_dropin_dir):
            try:
                for conf in sorted(docker_dropin_dir.glob("*.conf")):
                    for k, v in parse_docker_systemd_dropin(_safe_read_text(conf)):
                        entries.append(self._make_entry("docker-systemd", k, v, str(conf)))
                        has_docker_daemon = True
            except OSError:
                pass

        # 12c. Active proxy TUN interfaces (`/sys/class/net`)
        active_tuns = detect_proxy_tun_interfaces(self._sys("/sys/class/net"))

        # 13. Domestic mirror URLs in env / pip.conf / .npmrc (for proxy hairpinning check)
        mirrors: list[tuple[str, str]] = []
        seen_mirrors: set[tuple[str, str]] = set()

        def _add_mirror(src: str, url_val: str) -> None:
            host = extract_mirror_host(url_val)
            if host and (src, host) not in seen_mirrors:
                seen_mirrors.add((src, host))
                mirrors.append((src, host))

        for env_k in ("PIP_INDEX_URL", "UV_INDEX_URL", "UV_DEFAULT_INDEX", "HF_ENDPOINT", "NPM_CONFIG_REGISTRY"):
            if self.env.get(env_k):
                _add_mirror(f"env:{env_k}", self.env[env_k])
        for pip_p in (self.home_dir / ".config/pip/pip.conf", self.home_dir / ".pip/pip.conf", self._sys("/etc/pip.conf")):
            ptxt = _safe_read_text(pip_p)
            if ptxt:
                cp = configparser.ConfigParser(interpolation=None)
                try:
                    cp.read_string(ptxt)
                    for sec in cp.sections():
                        if cp.has_option(sec, "index-url"):
                            _add_mirror(str(pip_p), cp.get(sec, "index-url"))
                except configparser.Error:
                    pass
        for npm_p in (self.home_dir / ".npmrc", self.cwd / ".npmrc"):
            for ln in _safe_read_text(npm_p).splitlines():
                s = ln.strip()
                if s.lower().startswith("registry="):
                    _add_mirror(str(npm_p), s.split("=", 1)[1])
        for uv_p in (self.home_dir / ".config/uv/uv.toml", self._sys("/etc/uv/uv.toml")):
            utxt = _safe_read_text(uv_p)
            if utxt:
                for m_url in re.findall(r'(?:index-url|url)\s*=\s*["\']([^"\']+)["\']', utxt):
                    _add_mirror(str(uv_p), m_url)

        # 13b. Permanently disabled TLS verification footguns (env / ~/.gitconfig / .git/config)
        insecure_tls: list[str] = []
        if self.env.get("NODE_TLS_REJECT_UNAUTHORIZED", "").strip() == "0":
            insecure_tls.append("env:NODE_TLS_REJECT_UNAUTHORIZED=0")
        if self.env.get("PYTHONHTTPSVERIFY", "").strip() == "0":
            insecure_tls.append("env:PYTHONHTTPSVERIFY=0")
        if self.env.get("GIT_SSL_NO_VERIFY", "").strip().lower() in {"1", "true", "yes"}:
            insecure_tls.append(f"env:GIT_SSL_NO_VERIFY={self.env['GIT_SSL_NO_VERIFY'].strip()}")
        for gpath in (self.home_dir / ".gitconfig", self.cwd / ".git/config"):
            gtxt = _safe_read_text(gpath)
            if gtxt and re.search(r"^\s*sslverify\s*=\s*(?:false|0|no)\b", gtxt, re.I | re.M):
                insecure_tls.append(f"{gpath}:http.sslVerify=false")

        # 14. Scan common local loopback proxy ports (127.0.0.1 only, zero outbound internet)
        live_ports = tuple(p for p in COMMON_LOCAL_PROXY_PORTS if self._is_port_live("127.0.0.1", p))

        # 15. Broken custom CA bundle env vars
        broken_ca: list[tuple[str, str]] = []
        for k in CA_BUNDLE_ENV_KEYS:
            p_str = self.env.get(k, "").strip()
            if p_str:
                cand = self._sys(p_str) if (self.root_dir != Path("/") and p_str.startswith("/")) else Path(p_str)
                if not _safe_is_file(cand):
                    broken_ca.append((k, p_str))

        pysocks = (
            self.pysocks_override
            if self.pysocks_override is not None
            else (importlib.util.find_spec("socks") is not None)
        )
        httpx_inst = importlib.util.find_spec("httpx") is not None if self.root_dir == Path("/") else False
        socksio_inst = importlib.util.find_spec("socksio") is not None if self.root_dir == Path("/") else False
        docker_inst = (
            self.docker_installed_override
            if self.docker_installed_override is not None
            else bool(shutil.which("docker") if self.root_dir == Path("/") else _safe_is_file(self._sys("/usr/bin/docker")))
        )

        return ProxySnapshot(
            os_name=os_name,
            is_wsl2=is_wsl2,
            env_proxy_vars=env_proxy_vars,
            env_no_proxy=env_no_proxy,
            entries=entries,
            live_local_ports=live_ports,
            pysocks_installed=pysocks,
            httpx_installed=httpx_inst,
            socksio_installed=socksio_inst,
            docker_installed=docker_inst,
            has_docker_daemon_proxy=has_docker_daemon,
            broken_ca_vars=tuple(broken_ca),
            gnome_proxy_mode=gnome_mode,
            configured_mirrors=tuple(mirrors),
            active_tun_interfaces=active_tuns,
            insecure_tls_settings=tuple(insecure_tls),
            home_dir=self.home_dir,
        )
