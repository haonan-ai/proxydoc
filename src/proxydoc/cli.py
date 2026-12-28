"""Command-line interface for proxydoc."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from proxydoc import __version__
from proxydoc.doctor import (
    explain_url_routing,
    render_doctor_html,
    render_doctor_markdown,
    render_doctor_report,
    run_diagnostics,
)
from proxydoc.fixer import (
    apply_cleanup,
    list_snapshots,
    plan_dead_cleanup,
    render_cleanup_diff,
    render_shell_env_snippet,
    restore_snapshot,
)
from proxydoc.i18n import detect_default_lang, pick
from proxydoc.models import COMMON_LOCAL_PROXY_PORTS
from proxydoc.probe import SystemProbe, fingerprint_loopback_port


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="proxydoc",
        description="Zero-dependency developer proxy & localhost conflict doctor across env, git, pip/uv, npm, conda, Docker, apt, cargo, curl, and WSL2.",
    )
    p.add_argument("--version", action="version", version=f"proxydoc {__version__}")
    p.add_argument("--lang", choices=("en", "zh"), default=None, help="Output language (en|zh)")

    sub = p.add_subparsers(dest="cmd")

    p_doc = sub.add_parser("doctor", help="Run read-only 20-rule proxy & localhost conflict check.")
    p_doc.add_argument("--lang", choices=("en", "zh"), default=None, help="Output language (en|zh)")
    p_doc.add_argument("--json", action="store_true", help="Output redacted JSON report")
    p_doc.add_argument("--markdown", "--md", action="store_true", help="Output GitHub-Flavored Markdown table")
    p_doc.add_argument("--html", default="", help="Write self-contained offline HTML report to PATH")

    p_env = sub.add_parser("env", help="Print eval-ready shell exports/unsets (never mutates files).")
    p_env.add_argument("--shell", choices=("sh", "fish", "powershell"), default="sh", help="Shell syntax (sh|fish|powershell)")
    grp = p_env.add_mutually_exclusive_group(required=True)
    grp.add_argument("--clear", action="store_true", help="Print unset commands for all proxy env vars")
    grp.add_argument("--use", default="", help="Print synchronized lowercase+UPPERCASE exports + NO_PROXY for URL")
    grp.add_argument("--auto", action="store_true", help="Auto-detect the first live local loopback proxy port and print exports")
    grp.add_argument("--fix-noproxy", action="store_true", help="Print clean localhost/127.0.0.1 NO_PROXY exports")

    p_fix = sub.add_parser("fix", help="Clean dead loopback proxy entries from user-local git/npm/curl configs with SHA-256 backup.")
    p_fix.add_argument("--lang", choices=("en", "zh"), default=None, help="Output language (en|zh)")
    p_fix.add_argument("--dry-run", action="store_true", help="Preview unified diffs without modifying files")

    p_rst = sub.add_parser("restore", help="List or restore a previous SHA-256 backup snapshot.")
    p_rst.add_argument("snapshot_id", nargs="?", default="latest", help="Snapshot ID or 'latest'")
    p_rst.add_argument("--list", action="store_true", help="List available backup snapshots")
    p_rst.add_argument("--json", action="store_true", help="Output snapshot list as JSON")
    p_rst.add_argument("--lang", choices=("en", "zh"), default=None, help="Output language (en|zh)")

    p_pl = sub.add_parser("probe-local", help="Safely fingerprint local 127.0.0.1 proxy ports (HTTP vs SOCKS5 vs mixed, zero outbound traffic).")
    p_pl.add_argument("--port", type=int, action="append", default=None, help="Specific loopback port(s) to probe (default: common proxy ports)")
    p_pl.add_argument("--json", action="store_true", help="Output structured JSON")
    p_pl.add_argument("--lang", choices=("en", "zh"), default=None, help="Output language (en|zh)")

    p_ex = sub.add_parser("explain", help="Explain offline (zero network) how curl, python/pip/uv, git, and npm route a URL.")
    p_ex.add_argument("url", help="Target URL or hostname (e.g. https://pypi.org/simple or http://127.0.0.1:8000)")
    p_ex.add_argument("--json", action="store_true", help="Output structured JSON")
    p_ex.add_argument("--lang", choices=("en", "zh"), default=None, help="Output language (en|zh)")

    return p


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if not args.cmd:
        parser.print_help()
        return 0

    lang = detect_default_lang(args.lang)

    if args.cmd == "doctor":
        snap = SystemProbe().collect()
        findings = run_diagnostics(snap)
        if args.html:
            hp = Path(args.html)
            hp.parent.mkdir(parents=True, exist_ok=True)
            hp.write_text(render_doctor_html(snap, findings, lang=lang), encoding="utf-8")
            print(pick(lang, f"Wrote redacted offline HTML report: {hp}", f"已生成脱敏离线 HTML 报告：{hp}"))
            return 0
        if args.json:
            print(
                json.dumps(
                    {
                        "version": __version__,
                        "system": snap.to_dict(),
                        "findings": [f.to_dict(lang=lang) for f in findings],
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 0
        if args.markdown:
            print(render_doctor_markdown(snap, findings, lang=lang))
            return 0
        print(render_doctor_report(snap, findings, lang=lang))
        return 0

    if args.cmd == "env":
        if args.clear:
            print(render_shell_env_snippet(mode="clear", shell=args.shell), end="")
        elif args.fix_noproxy:
            print(render_shell_env_snippet(mode="fix-noproxy", shell=args.shell), end="")
        elif args.auto:
            live = [fingerprint_loopback_port(p) for p in COMMON_LOCAL_PROXY_PORTS]
            chosen = next((r for r in live if r["open"]), None)
            if chosen is None:
                print("# No live local loopback proxy port detected (127.0.0.1).")
                return 1
            scheme = "socks5" if chosen["kind"] == "socks5" else "http"
            url = f"{scheme}://127.0.0.1:{chosen['port']}"
            print(render_shell_env_snippet(mode="use", proxy_url=url, shell=args.shell), end="")
        else:
            print(render_shell_env_snippet(mode="use", proxy_url=args.use, shell=args.shell), end="")
        return 0

    if args.cmd == "fix":
        snap = SystemProbe().collect()
        actions = plan_dead_cleanup(snap)
        if not actions:
            print(
                pick(
                    lang,
                    "No dead user-local proxy entries found in ~/.gitconfig, ~/.npmrc, or ~/.curlrc.",
                    "未在 ~/.gitconfig、~/.npmrc 或 ~/.curlrc 中发现可清理的本地死端口代理项。",
                )
            )
            return 0
        diff_txt = render_cleanup_diff(actions)
        if args.dry_run:
            print(diff_txt, end="")
            return 0
        res = apply_cleanup(actions, home_dir=snap.home_dir)
        print(
            pick(
                lang,
                f"Cleaned {res['files_written']} file(s). Snapshot {res['snapshot_id']} saved (undo via `proxydoc restore latest`).",
                f"已安全清理 {res['files_written']} 个文件并保存 SHA-256 备份 {res['snapshot_id']}（可随时用 `proxydoc restore latest` 一键回滚）。",
            )
        )
        return 0

    if args.cmd == "restore":
        if args.list:
            snaps = list_snapshots(home_dir=Path.home())
            if args.json:
                print(json.dumps(snaps, indent=2, ensure_ascii=False))
            elif not snaps:
                print(pick(lang, "No proxydoc backup snapshots found.", "暂无 proxydoc 备份快照。"))
            else:
                for s in snaps:
                    print(f"  {s['snapshot_id']}  |  {s['file_count']} file(s)")
            return 0
        try:
            res = restore_snapshot(args.snapshot_id, home_dir=Path.home())
        except (FileNotFoundError, ValueError) as exc:
            print(f"Error: {exc}")
            return 1
        print(
            pick(
                lang,
                f"Restored {res['restored_files']} file(s) from snapshot {res['snapshot_id']}.",
                f"已从备份 {res['snapshot_id']} 完整还原 {res['restored_files']} 个文件。",
            )
        )
        return 0

    if args.cmd == "explain":
        snap = SystemProbe().collect()
        try:
            plan = explain_url_routing(snap, args.url)
        except ValueError as exc:
            print(f"Error: {exc}")
            return 1
        if args.json:
            print(json.dumps(plan, indent=2, ensure_ascii=False))
            return 0
        print(pick(lang, f"Offline routing plan for: {plan['url']}", f"离线路由解析结果：{plan['url']}"))
        routes = plan["routes"]
        if isinstance(routes, list):
            for r in routes:
                tgt = f" -> {r['target']} [{r['status']}]" if r["target"] else ""
                print(f"  {r['tool']:14s} : {r['decision']:6s}{tgt}  ({r['reason']})")
        return 0

    if args.cmd == "probe-local":
        ports = tuple(args.port) if args.port else COMMON_LOCAL_PROXY_PORTS
        results = [fingerprint_loopback_port(p) for p in ports]
        live = [r for r in results if r["open"]]
        if args.json:
            print(json.dumps({"ports_probed": list(ports), "live": live, "results": results}, indent=2))
            return 0
        if not live:
            print(
                pick(
                    lang,
                    f"No live local proxy ports detected on 127.0.0.1 ({', '.join(str(p) for p in ports)}).",
                    f"本机 127.0.0.1 未检测到正在监听的常见代理端口（已探：{', '.join(str(p) for p in ports)}）。",
                )
            )
            return 0
        for r in live:
            protos = "+".join(r["protocols"]) or "unknown"
            print(f"  127.0.0.1:{r['port']:<5d} | {r['kind']:<18s} | protos={protos:<12s} | rtt={r['rtt_ms']}ms")
        return 0

    return 0
