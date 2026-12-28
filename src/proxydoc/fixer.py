"""Safe shell env snippet generator, user-local dead-proxy cleanup planner, and SHA-256 atomic rollback."""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import shlex
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from proxydoc.models import FileCleanupAction, ProxySnapshot

DEFAULT_NO_PROXY = "localhost,127.0.0.1,::1,.local"


def render_shell_env_snippet(
    *,
    mode: str,  # "clear" | "use" | "fix-noproxy"
    proxy_url: str = "",
    shell: str = "sh",  # "sh" | "fish" | "powershell"
) -> str:
    """Render eval-safe shell commands to clear, synchronize, or fix NO_PROXY in the active terminal."""
    if mode == "clear":
        keys = ("http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "PIP_PROXY")
        if shell == "fish":
            return "\n".join(f"set -e {k}" for k in keys) + "\n"
        if shell == "powershell":
            return "\n".join(f"Remove-Item Env:{k} -ErrorAction SilentlyContinue" for k in keys) + "\n"
        return f"unset {' '.join(keys)}\n"

    if mode == "fix-noproxy":
        if shell == "fish":
            return f"set -gx no_proxy {shlex.quote(DEFAULT_NO_PROXY)}\nset -gx NO_PROXY {shlex.quote(DEFAULT_NO_PROXY)}\n"
        if shell == "powershell":
            return f'$env:no_proxy = "{DEFAULT_NO_PROXY}"\n$env:NO_PROXY = "{DEFAULT_NO_PROXY}"\n'
        return f"export no_proxy={shlex.quote(DEFAULT_NO_PROXY)}\nexport NO_PROXY={shlex.quote(DEFAULT_NO_PROXY)}\n"

    if mode == "use":
        url = proxy_url.strip()
        if url and "://" not in url:
            url = f"http://{url}"
        q_url = shlex.quote(url)
        q_np = shlex.quote(DEFAULT_NO_PROXY)
        if shell == "fish":
            return (
                f"set -gx http_proxy {q_url}\n"
                f"set -gx https_proxy {q_url}\n"
                f"set -gx HTTP_PROXY {q_url}\n"
                f"set -gx HTTPS_PROXY {q_url}\n"
                f"set -e all_proxy\n"
                f"set -e ALL_PROXY\n"
                f"set -gx no_proxy {q_np}\n"
                f"set -gx NO_PROXY {q_np}\n"
            )
        if shell == "powershell":
            ps_url = url.replace('"', '`"')
            return (
                f'$env:http_proxy = "{ps_url}"\n'
                f'$env:https_proxy = "{ps_url}"\n'
                f'$env:HTTP_PROXY = "{ps_url}"\n'
                f'$env:HTTPS_PROXY = "{ps_url}"\n'
                "Remove-Item Env:all_proxy -ErrorAction SilentlyContinue\n"
                "Remove-Item Env:ALL_PROXY -ErrorAction SilentlyContinue\n"
                f'$env:no_proxy = "{DEFAULT_NO_PROXY}"\n'
                f'$env:NO_PROXY = "{DEFAULT_NO_PROXY}"\n'
            )
        return (
            f"export http_proxy={q_url}\n"
            f"export https_proxy={q_url}\n"
            f"export HTTP_PROXY={q_url}\n"
            f"export HTTPS_PROXY={q_url}\n"
            f"unset all_proxy ALL_PROXY\n"
            f"export no_proxy={q_np}\n"
            f"export NO_PROXY={q_np}\n"
        )
    raise ValueError(f"Unsupported env mode: {mode}")


def _remove_dead_lines_from_gitconfig(text: str, dead_ports: set[int]) -> str:
    out: list[str] = []
    in_http = False
    for line in text.splitlines(keepends=True):
        s = line.strip()
        if s.startswith("[") and s.endswith("]"):
            head = s[1:-1].strip().split()[0].strip('"').lower()
            in_http = head in {"http", "https"}
            out.append(line)
            continue
        if in_http and "=" in s and not s.startswith(("#", ";")):
            k, v = s.split("=", 1)
            if k.strip().lower() == "proxy" and any(f":{p}" in v for p in dead_ports):
                continue
        out.append(line)
    return "".join(out)


def _remove_dead_lines_from_npmrc(text: str, dead_ports: set[int]) -> str:
    out: list[str] = []
    for line in text.splitlines(keepends=True):
        s = line.strip()
        if "=" in s and not s.startswith(("#", ";")):
            k, v = s.split("=", 1)
            if k.strip().lower() in {"proxy", "https-proxy", "http-proxy"} and any(f":{p}" in v for p in dead_ports):
                continue
        out.append(line)
    return "".join(out)


def _remove_dead_lines_from_curlrc(text: str, dead_ports: set[int]) -> str:
    out: list[str] = []
    for line in text.splitlines(keepends=True):
        s = line.strip()
        if re.match(r"^(?:--)?proxy(?:\s*=\s*|\s+)", s) and any(f":{p}" in s for p in dead_ports):
            continue
        out.append(line)
    return "".join(out)


def plan_dead_cleanup(snapshot: ProxySnapshot) -> list[FileCleanupAction]:
    """Plan safe user-local removals for dead loopback proxy lines (`~/.gitconfig`, `~/.npmrc`, `~/.curlrc`)."""
    dead_by_source: dict[tuple[str, Path], set[int]] = {}
    for e in snapshot.entries:
        if e.tool in {"git-global", "npm", "curl"} and e.is_loopback and e.reachable is False and e.port is not None:
            p = Path(e.source)
            if p.is_file():
                dead_by_source.setdefault((e.tool, p), set()).add(e.port)

    actions: list[FileCleanupAction] = []
    for (tool, path), ports in sorted(dead_by_source.items(), key=lambda x: str(x[0][1])):
        orig = path.read_text(encoding="utf-8", errors="ignore")
        if tool == "git-global":
            new_txt = _remove_dead_lines_from_gitconfig(orig, ports)
        elif tool == "npm":
            new_txt = _remove_dead_lines_from_npmrc(orig, ports)
        else:
            new_txt = _remove_dead_lines_from_curlrc(orig, ports)
        if new_txt != orig:
            port_s = ", ".join(str(p) for p in sorted(ports))
            actions.append(
                FileCleanupAction(
                    action_id=f"clean:{tool}:{path.name}",
                    tool=tool,
                    target_path=path,
                    description_en=f"Remove dead loopback proxy port(s) ({port_s}) from {path}",
                    description_zh=f"从 {path} 移除失效的本地代理死端口（{port_s}）",
                    original_content=orig,
                    new_content=new_txt,
                )
            )
    return actions


def render_cleanup_diff(actions: list[FileCleanupAction]) -> str:
    chunks: list[str] = []
    for act in actions:
        diff = difflib.unified_diff(
            act.original_content.splitlines(keepends=True),
            act.new_content.splitlines(keepends=True),
            fromfile=f"a/{act.target_path}",
            tofile=f"b/{act.target_path}",
            n=2,
        )
        chunks.append("".join(diff))
    return "\n".join(chunks)


def _backup_root(home_dir: Path) -> Path:
    return home_dir / ".local" / "share" / "proxydoc" / "backups"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def apply_cleanup(actions: list[FileCleanupAction], *, home_dir: Path) -> dict[str, Any]:
    """Snapshot original files with SHA-256 verification and atomically apply cleanup edits."""
    if not actions:
        return {"applied": False, "files_written": 0, "snapshot_id": None}

    snap_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    snap_dir = _backup_root(home_dir) / snap_id
    files_dir = snap_dir / "files"
    files_dir.mkdir(parents=True, exist_ok=True)

    manifest_files: list[dict[str, str]] = []
    for idx, act in enumerate(actions):
        raw = act.target_path.read_bytes()
        blob_name = f"{idx:02d}_{act.target_path.name}"
        (files_dir / blob_name).write_bytes(raw)
        manifest_files.append(
            {
                "target": str(act.target_path),
                "blob": blob_name,
                "sha256": _sha256(raw),
            }
        )

    manifest = {"snapshot_id": snap_id, "created_at": snap_id, "files": manifest_files}
    (snap_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    for act in actions:
        tmp = act.target_path.with_name(f".{act.target_path.name}.proxydoc_{os.getpid()}")
        tmp.write_text(act.new_content, encoding="utf-8")
        os.replace(tmp, act.target_path)

    return {"applied": True, "files_written": len(actions), "snapshot_id": snap_id, "snapshot_path": str(snap_dir)}


def list_snapshots(*, home_dir: Path) -> list[dict[str, Any]]:
    """List available SHA-256 backup snapshots newest-first."""
    root = _backup_root(home_dir)
    if not root.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for p in sorted(root.iterdir(), reverse=True):
        mf = p / "manifest.json"
        if not p.is_dir() or not mf.is_file():
            continue
        try:
            data = json.loads(mf.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        out.append(
            {
                "snapshot_id": str(data.get("snapshot_id", p.name)),
                "created_at": str(data.get("created_at", p.name)),
                "file_count": len(data.get("files") or []),
            }
        )
    return out


def restore_snapshot(snapshot_id: str, *, home_dir: Path) -> dict[str, Any]:
    """Restore backed-up user config files after verifying SHA-256 integrity."""
    root = _backup_root(home_dir)
    if not root.is_dir():
        raise FileNotFoundError("No proxydoc backup snapshots found.")
    snaps = sorted(p.name for p in root.iterdir() if p.is_dir() and (p / "manifest.json").is_file())
    if not snaps:
        raise FileNotFoundError("No proxydoc backup snapshots found.")
    chosen = snaps[-1] if snapshot_id == "latest" else snapshot_id
    snap_dir = root / chosen
    manifest = json.loads((snap_dir / "manifest.json").read_text(encoding="utf-8"))

    # Verify all SHA-256 digests before touching any target file
    verified: list[tuple[Path, bytes]] = []
    for entry in manifest["files"]:
        blob = snap_dir / "files" / entry["blob"]
        raw = blob.read_bytes()
        if _sha256(raw) != entry["sha256"]:
            raise ValueError(f"Backup integrity check failed for {entry['target']} (SHA-256 mismatch)")
        verified.append((Path(entry["target"]), raw))

    for target, raw in verified:
        tmp = target.with_name(f".{target.name}.proxydoc_rst_{os.getpid()}")
        tmp.write_bytes(raw)
        os.replace(tmp, target)

    return {"restored": True, "snapshot_id": chosen, "restored_files": len(verified)}
