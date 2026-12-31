"""Data models and strict credential redaction for proxydoc."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "0.0.0.0"})
COMMON_LOCAL_PROXY_PORTS: tuple[int, ...] = (7897, 7890, 7891, 10808, 10809, 20171, 1080, 8080, 8118, 3128)


def redact_proxy_url(raw: str) -> tuple[str, bool]:
    """Redact any embedded password in a proxy URL (`http://u:p@h:80` -> `http://u:***@h:80`).

    Returns `(redacted_url, had_credentials)`.
    """
    val = raw.strip()
    if not val:
        return "", False
    # Handle URLs with scheme or schemeless user:pass@host:port
    probe_val = val if "://" in val else f"http://{val}"
    try:
        parsed = urlsplit(probe_val)
    except ValueError:
        return val, False

    if parsed.username is None and parsed.password is None:
        return val, False

    had_secret = parsed.password is not None or parsed.username is not None
    # Replace userinfo before `@` inside authority cleanly
    m = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*://)?([^/@\s]+@)(.*)$", val)
    if not m:
        return val, had_secret
    scheme_prefix = m.group(1) or ""
    userinfo = m.group(2)[:-1]  # strip trailing '@'
    rest = m.group(3)
    if ":" in userinfo:
        user_part = userinfo.split(":", 1)[0]
        redacted_userinfo = f"{user_part}:***@"
    else:
        redacted_userinfo = "***@"
    return f"{scheme_prefix}{redacted_userinfo}{rest}", True


def parse_proxy_endpoint(raw: str) -> tuple[str, str, int | None, bool]:
    """Return `(scheme, host, port, has_explicit_scheme)` for a proxy URL."""
    val = raw.strip()
    has_scheme = "://" in val
    probe_val = val if has_scheme else f"http://{val}"
    try:
        parsed = urlsplit(probe_val)
    except ValueError:
        return "", "", None, has_scheme
    scheme = parsed.scheme.lower() if has_scheme else ""
    host = (parsed.hostname or "").lower()
    try:
        port = parsed.port
    except ValueError:
        port = None
    return scheme, host, port, has_scheme


@dataclass(frozen=True)
class ProxyEntry:
    tool: str  # env | shell | git-global | git-local | pip | npm | conda | docker-client | docker-daemon | apt | cargo | curl
    key: str
    redacted_url: str
    scheme: str
    host: str
    port: int | None
    has_scheme: bool
    source: str
    has_credentials: bool = False
    is_loopback: bool = False
    reachable: bool | None = None  # True/False for loopback sockets; None for remote hosts

    def normalized_target(self) -> str:
        if not self.host:
            return self.redacted_url.lower()
        sch = self.scheme or "http"
        return f"{sch}://{self.host}:{self.port}" if self.port else f"{sch}://{self.host}"


@dataclass
class ProxySnapshot:
    os_name: str = "Unknown OS"
    is_wsl2: bool = False
    env_proxy_vars: dict[str, str] = field(default_factory=dict)  # redacted!
    env_no_proxy: dict[str, str] = field(default_factory=dict)
    entries: list[ProxyEntry] = field(default_factory=list)
    live_local_ports: tuple[int, ...] = ()
    pysocks_installed: bool = False
    httpx_installed: bool = False
    socksio_installed: bool = False
    docker_installed: bool = False
    has_docker_daemon_proxy: bool = False
    broken_ca_vars: tuple[tuple[str, str], ...] = ()  # (VAR_NAME, missing_path)
    gnome_proxy_mode: str = ""  # none | manual | auto | ""
    configured_mirrors: tuple[tuple[str, str], ...] = ()  # (source, host)
    active_tun_interfaces: tuple[str, ...] = ()  # e.g. ("Meta", "mihomo", "singbox_tun")
    insecure_tls_settings: tuple[str, ...] = ()  # e.g. ("env:NODE_TLS_REJECT_UNAUTHORIZED=0", "git:sslVerify=false")
    home_dir: Path = field(default_factory=Path.home)

    def to_dict(self) -> dict[str, Any]:
        return {
            "os_name": self.os_name,
            "is_wsl2": self.is_wsl2,
            "env_proxy_vars": dict(self.env_proxy_vars),
            "env_no_proxy": dict(self.env_no_proxy),
            "live_local_ports": list(self.live_local_ports),
            "pysocks_installed": self.pysocks_installed,
            "httpx_installed": self.httpx_installed,
            "socksio_installed": self.socksio_installed,
            "docker_installed": self.docker_installed,
            "has_docker_daemon_proxy": self.has_docker_daemon_proxy,
            "broken_ca_vars": [{"var": k, "path": v} for k, v in self.broken_ca_vars],
            "gnome_proxy_mode": self.gnome_proxy_mode,
            "configured_mirrors": [{"source": s, "host": h} for s, h in self.configured_mirrors],
            "active_tun_interfaces": list(self.active_tun_interfaces),
            "insecure_tls_settings": list(self.insecure_tls_settings),
            "entries": [asdict(e) for e in self.entries],
        }


@dataclass(frozen=True)
class Finding:
    code: str  # PD000..PD020
    severity: str  # ERROR | WARN | INFO | OK
    title_en: str
    title_zh: str
    detail_en: str
    detail_zh: str
    suggestion_en: str = ""
    suggestion_zh: str = ""
    category: str = ""  # socket | env | no_proxy | scheme | split_brain | docker | apt | security | wsl2 | tls
    auto_fixable: bool = False

    def to_dict(self, lang: str = "en") -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "title": self.title_zh if lang == "zh" else self.title_en,
            "detail": self.detail_zh if lang == "zh" else self.detail_en,
            "suggestion": self.suggestion_zh if lang == "zh" else self.suggestion_en,
            "category": self.category,
            "auto_fixable": self.auto_fixable,
        }


@dataclass(frozen=True)
class FileCleanupAction:
    action_id: str
    tool: str
    target_path: Path
    description_en: str
    description_zh: str
    original_content: str
    new_content: str

    @property
    def is_noop(self) -> bool:
        return self.original_content == self.new_content
