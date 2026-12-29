"""Comprehensive unit, adversarial, security-redaction, and E2E tests for proxydoc."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from proxydoc import __version__
from proxydoc.cli import main
from proxydoc.doctor import (
    render_doctor_html,
    render_doctor_markdown,
    render_doctor_report,
    run_diagnostics,
)
from proxydoc.fixer import (
    apply_cleanup,
    plan_dead_cleanup,
    render_cleanup_diff,
    render_shell_env_snippet,
    restore_snapshot,
)
from proxydoc.models import ProxySnapshot, parse_proxy_endpoint, redact_proxy_url
from proxydoc.probe import (
    SystemProbe,
    parse_apt_proxy_conf,
    parse_cargo_proxy,
    parse_condarc_proxies,
    parse_curlrc_proxies,
    parse_git_config_proxies,
    parse_npmrc_proxies,
    parse_shell_rc_proxies,
    parse_systemd_docker_proxy,
)


class ProxyDocTests(unittest.TestCase):
    def test_redaction_and_endpoint_parser(self) -> None:
        red, has_c = redact_proxy_url("http://alice:Sup3rS3cret!@proxy.corp.local:8080")
        self.assertTrue(has_c)
        self.assertEqual(red, "http://alice:***@proxy.corp.local:8080")
        self.assertNotIn("Sup3rS3cret!", red)

        red2, has_c2 = redact_proxy_url("http://127.0.0.1:7897")
        self.assertFalse(has_c2)
        self.assertEqual(red2, "http://127.0.0.1:7897")

        sch, host, port, has_sch = parse_proxy_endpoint("socks5h://127.0.0.1:10808")
        self.assertEqual((sch, host, port, has_sch), ("socks5h", "127.0.0.1", 10808, True))

        sch2, host2, port2, has_sch2 = parse_proxy_endpoint("127.0.0.1:7890")
        self.assertEqual((sch2, host2, port2, has_sch2), ("", "127.0.0.1", 7890, False))

    def test_all_config_parsers(self) -> None:
        git_txt = '[user]\n\tname = dev\n[http]\n\tproxy = http://127.0.0.1:7890\n[http "https://github.com"]\n\tproxy = socks5://127.0.0.1:1080\n'
        self.assertEqual(len(parse_git_config_proxies(git_txt)), 2)

        rc_txt = '# comment\nexport http_proxy="http://127.0.0.1:7890"\nHTTPS_PROXY=http://127.0.0.1:7890\nexport http_proxy=$OLD\n'
        self.assertEqual(len(parse_shell_rc_proxies(rc_txt)), 2)

        self.assertEqual(
            parse_npmrc_proxies("proxy=http://127.0.0.1:7890\nhttps-proxy=null\n"),
            [("proxy", "http://127.0.0.1:7890")],
        )
        self.assertEqual(
            parse_condarc_proxies("channels:\n  - defaults\nproxy_servers:\n  http: http://127.0.0.1:7890\n  https: http://127.0.0.1:7890\n"),
            [("proxy_servers.http", "http://127.0.0.1:7890"), ("proxy_servers.https", "http://127.0.0.1:7890")],
        )
        self.assertEqual(
            parse_apt_proxy_conf('Acquire::http::Proxy "http://127.0.0.1:7890";\nAcquire::https::Proxy "DIRECT";\n'),
            [("Acquire::http::Proxy", "http://127.0.0.1:7890")],
        )
        self.assertEqual(parse_curlrc_proxies("proxy = http://127.0.0.1:7890\n"), [("proxy", "http://127.0.0.1:7890")])
        self.assertEqual(parse_cargo_proxy('[http]\nproxy = "127.0.0.1:7890"\n'), [("http.proxy", "127.0.0.1:7890")])
        self.assertEqual(
            parse_systemd_docker_proxy('[Service]\nEnvironment="HTTP_PROXY=http://127.0.0.1:7897" "NO_PROXY=localhost"\n'),
            [("HTTP_PROXY", "http://127.0.0.1:7897")],
        )

    def test_all_16_rules_trigger_and_passwords_are_strictly_redacted(self) -> None:
        secret_pw = "UltraSecretCorpPass98765"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            home = Path(tmp) / "home"
            cwd = Path(tmp) / "repo"
            (root / "etc/apt/apt.conf.d").mkdir(parents=True)
            (root / "proc").mkdir(parents=True)
            (home / ".config/pip").mkdir(parents=True)
            (home / ".cargo").mkdir(parents=True)
            (home / ".docker").mkdir(parents=True)
            (cwd / ".git").mkdir(parents=True)

            (root / "etc/os-release").write_text('PRETTY_NAME="Ubuntu 24.04 LTS"\n', encoding="utf-8")
            (root / "proc/version").write_text("Linux version 5.15.153.1-microsoft-standard-WSL2\n", encoding="utf-8")
            (root / "etc/apt/apt.conf.d/99proxy").write_text(
                'Acquire::http::Proxy "http://127.0.0.1:7890";\n', encoding="utf-8"
            )
            (home / ".bashrc").write_text("export PIP_PROXY=http://127.0.0.1:7890\n", encoding="utf-8")
            (home / ".gitconfig").write_text(
                f"[http]\n\tproxy = http://devuser:{secret_pw}@127.0.0.1:7890\n", encoding="utf-8"
            )
            (cwd / ".git/config").write_text("[http]\n\tproxy = http://127.0.0.1:8888\n", encoding="utf-8")
            (home / ".npmrc").write_text("proxy=127.0.0.1:7890\n", encoding="utf-8")
            (home / ".cargo/config.toml").write_text('[http]\nproxy = "127.0.0.1:7890"\n', encoding="utf-8")
            (home / ".curlrc").write_text("proxy = https://127.0.0.1:7890\n", encoding="utf-8")
            (home / ".docker/config.json").write_text(
                json.dumps({"proxies": {"default": {"httpProxy": "http://127.0.0.1:7897"}}}), encoding="utf-8"
            )

            env = {
                "http_proxy": "http://127.0.0.1:7890",
                "HTTP_PROXY": "http://127.0.0.1:7897",
                "https_proxy": "https://127.0.0.1:7890",
                "all_proxy": "socks5://127.0.0.1:7890",
                "no_proxy": "*.local, 10.0.0.1",
                "SSL_CERT_FILE": "/nonexistent/corp-ca.pem",
            }
            # Simulate port 7897 alive, 7890 and 8888 dead
            snap = SystemProbe(
                root_dir=root,
                home_dir=home,
                cwd=cwd,
                env=env,
                check_port=lambda _h, p: p == 7897,
                pysocks_override=False,
                docker_installed_override=True,
            ).collect()

            self.assertTrue(snap.is_wsl2)
            self.assertEqual(snap.live_local_ports, (7897,))
            findings = run_diagnostics(snap)
            codes = {f.code for f in findings}
            for expected in (
                "PD001", "PD002", "PD003", "PD004", "PD005", "PD006", "PD007", "PD008",
                "PD009", "PD010", "PD011", "PD012", "PD013", "PD014", "PD015", "PD016",
            ):
                self.assertIn(expected, codes, f"Expected {expected} in {codes}")

            # Password must NEVER leak in text, JSON, Markdown, or HTML!
            txt_en = render_doctor_report(snap, findings, lang="en")
            txt_zh = render_doctor_report(snap, findings, lang="zh")
            md = render_doctor_markdown(snap, findings, lang="zh")
            doc_html = render_doctor_html(snap, findings, lang="en")
            json_str = json.dumps(snap.to_dict())
            for surface in (txt_en, txt_zh, md, doc_html, json_str):
                self.assertNotIn(secret_pw, surface)
            self.assertIn("127.0.0.1:7897", txt_en)

    def test_healthy_clean_host_reports_pd000(self) -> None:
        snap = ProxySnapshot(os_name="Ubuntu 24.04", live_local_ports=(7897,))
        findings = run_diagnostics(snap)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].code, "PD000")
        self.assertEqual(findings[0].severity, "OK")

    def test_fix_cleanup_sha256_tamper_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            home = Path(tmp) / "home"
            (root / "etc").mkdir(parents=True)
            home.mkdir()
            gitconfig = home / ".gitconfig"
            npmrc = home / ".npmrc"
            orig_git = "[user]\n\tname = haonan\n[http]\n\tproxy = http://127.0.0.1:7890\n"
            orig_npm = "registry=https://registry.npmjs.org/\nproxy=http://127.0.0.1:7890\n"
            gitconfig.write_text(orig_git, encoding="utf-8")
            npmrc.write_text(orig_npm, encoding="utf-8")

            snap = SystemProbe(root_dir=root, home_dir=home, cwd=home, env={}, check_port=lambda _h, _p: False).collect()
            actions = plan_dead_cleanup(snap)
            self.assertEqual(len(actions), 2)
            diff_txt = render_cleanup_diff(actions)
            self.assertIn("-proxy=http://127.0.0.1:7890", diff_txt)

            res = apply_cleanup(actions, home_dir=home)
            self.assertTrue(res["applied"])
            self.assertNotIn("7890", gitconfig.read_text(encoding="utf-8"))
            self.assertIn("name = haonan", gitconfig.read_text(encoding="utf-8"))
            self.assertNotIn("7890", npmrc.read_text(encoding="utf-8"))
            self.assertIn("registry=", npmrc.read_text(encoding="utf-8"))

            # Idempotent re-plan
            snap2 = SystemProbe(root_dir=root, home_dir=home, cwd=home, env={}, check_port=lambda _h, _p: False).collect()
            self.assertEqual(plan_dead_cleanup(snap2), [])

            # Restore byte-for-byte
            rst = restore_snapshot("latest", home_dir=home)
            self.assertEqual(rst["restored_files"], 2)
            self.assertEqual(gitconfig.read_text(encoding="utf-8"), orig_git)
            self.assertEqual(npmrc.read_text(encoding="utf-8"), orig_npm)

            # Corrupt backup blob -> tamper check must refuse restore
            snap_dir = Path(str(res["snapshot_path"]))
            blob = next((snap_dir / "files").iterdir())
            blob.write_bytes(b"CORRUPTED")
            with self.assertRaises(ValueError):
                restore_snapshot("latest", home_dir=home)

    def test_shell_snippets_xss_escaping_and_cli_e2e(self) -> None:
        self.assertIn("unset http_proxy", render_shell_env_snippet(mode="clear", shell="sh"))
        self.assertIn("set -e http_proxy", render_shell_env_snippet(mode="clear", shell="fish"))
        use_sh = render_shell_env_snippet(mode="use", proxy_url="127.0.0.1:7897", shell="sh")
        self.assertIn("export http_proxy=http://127.0.0.1:7897", use_sh)
        self.assertIn("export NO_PROXY=", use_sh)

        evil_snap = ProxySnapshot(os_name='Linux <script>alert("xss")</script>')
        doc_html = render_doctor_html(evil_snap, run_diagnostics(evil_snap), lang="en")
        self.assertNotIn("<script>alert(", doc_html)
        self.assertIn("&lt;script&gt;", doc_html)

        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(main(["doctor", "--json", "--lang", "en"]), 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["version"], __version__)

        with tempfile.TemporaryDirectory() as tmp:
            hp = Path(tmp) / "p.html"
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                self.assertEqual(main(["doctor", "--html", str(hp), "--lang", "zh"]), 0)
            self.assertTrue(hp.is_file())

    def test_v020_pd017_gnome_stuck_manual_proxy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            home = Path(tmp) / "home"
            (root / "etc").mkdir(parents=True)
            home.mkdir()

            def fake_cmd(cmd: list[str]) -> tuple[int, str]:
                if cmd == ["gsettings", "get", "org.gnome.system.proxy", "mode"]:
                    return 0, "'manual'\n"
                if cmd == ["gsettings", "get", "org.gnome.system.proxy.http", "host"]:
                    return 0, "'127.0.0.1'\n"
                if cmd == ["gsettings", "get", "org.gnome.system.proxy.http", "port"]:
                    return 0, "7890\n"
                return 1, ""

            snap = SystemProbe(
                root_dir=root,
                home_dir=home,
                cwd=home,
                env={},
                check_port=lambda _h, _p: False,
                run_cmd=fake_cmd,
            ).collect()
            self.assertEqual(snap.gnome_proxy_mode, "manual")
            codes = {f.code for f in run_diagnostics(snap)}
            self.assertIn("PD017", codes)
            self.assertIn("PD001", codes)

    def test_v030_live_loopback_socket_fingerprinter(self) -> None:
        import socketserver
        import threading

        from proxydoc.probe import default_check_loopback_port, fingerprint_loopback_port

        class MixedMockHandler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                data = self.request.recv(64)
                if data.startswith(b"\x05"):
                    self.request.sendall(b"\x05\x00")
                elif data.startswith(b"OPTIONS"):
                    self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")

        class ReusableTCPServer(socketserver.TCPServer):
            allow_reuse_address = True

        with ReusableTCPServer(("127.0.0.1", 0), MixedMockHandler) as srv:
            port = srv.server_address[1]
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                self.assertTrue(default_check_loopback_port("127.0.0.1", port))
                fp = fingerprint_loopback_port(port)
                self.assertTrue(fp["open"])
                self.assertEqual(fp["kind"], "mixed-http-socks5")
                self.assertIn("http", fp["protocols"])
                self.assertIn("socks5", fp["protocols"])
            finally:
                srv.shutdown()

        # Non-loopback host MUST be rejected strictly
        with self.assertRaises(ValueError):
            fingerprint_loopback_port(80, host="8.8.8.8")

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["probe-local", "--port", "1", "--json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["ports_probed"], [1])

    def test_v040_ssh_proxycommand_domestic_mirror_and_noproxy_syntax(self) -> None:
        from proxydoc.probe import extract_mirror_host, parse_ssh_proxy_commands

        ssh_txt = (
            "Host github.com\n"
            "  HostName ssh.github.com\n"
            "  Port 443\n"
            "  ProxyCommand nc -X 5 -x 127.0.0.1:7890 %h %p\n"
        )
        self.assertEqual(parse_ssh_proxy_commands(ssh_txt), [("Host github.com", "socks5://127.0.0.1:7890")])
        self.assertEqual(extract_mirror_host("https://pypi.tuna.tsinghua.edu.cn/simple"), "pypi.tuna.tsinghua.edu.cn")
        self.assertEqual(extract_mirror_host("https://pypi.org/simple"), "")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            home = Path(tmp) / "home"
            (home / ".ssh").mkdir(parents=True)
            (home / ".config/pip").mkdir(parents=True)
            (home / ".ssh/config").write_text(ssh_txt, encoding="utf-8")
            (home / ".config/pip/pip.conf").write_text(
                "[global]\nindex-url = https://pypi.tuna.tsinghua.edu.cn/simple\n",
                encoding="utf-8",
            )
            snap = SystemProbe(
                root_dir=root,
                home_dir=home,
                cwd=home,
                env={
                    "HTTP_PROXY": "http://127.0.0.1:7897",
                    "http_proxy": "http://127.0.0.1:7897",
                    "NO_PROXY": "localhost, 127.0.0.1,10.0.0.0/8,*.corp.local",
                },
                check_port=lambda _h, p: p == 7897,
                run_cmd=lambda _c: (1, ""),
            ).collect()
            codes = {f.code for f in run_diagnostics(snap)}
            self.assertIn("PD018", codes)
            self.assertIn("PD019", codes)
            self.assertIn("PD020", codes)

            # When mirror is exempted and NO_PROXY is clean, PD019 and PD020 disappear
            snap_clean = SystemProbe(
                root_dir=root,
                home_dir=home,
                cwd=home,
                env={
                    "HTTP_PROXY": "http://127.0.0.1:7897",
                    "http_proxy": "http://127.0.0.1:7897",
                    "NO_PROXY": "localhost,127.0.0.1,::1,pypi.tuna.tsinghua.edu.cn,.corp.local",
                },
                check_port=lambda _h, p: p in (7890, 7897),
                run_cmd=lambda _c: (1, ""),
            ).collect()
            clean_codes = {f.code for f in run_diagnostics(snap_clean)}
            self.assertNotIn("PD018", clean_codes)
            self.assertNotIn("PD019", clean_codes)
            self.assertNotIn("PD020", clean_codes)

    def test_v050_powershell_env_and_list_snapshots(self) -> None:
        from proxydoc.fixer import list_snapshots

        ps_use = render_shell_env_snippet(mode="use", proxy_url="127.0.0.1:7897", shell="powershell")
        self.assertIn('$env:HTTP_PROXY = "http://127.0.0.1:7897"', ps_use)
        self.assertIn('$env:NO_PROXY = "localhost,127.0.0.1,::1,.local"', ps_use)
        ps_clr = render_shell_env_snippet(mode="clear", shell="powershell")
        self.assertIn("Remove-Item Env:HTTP_PROXY", ps_clr)

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            self.assertEqual(list_snapshots(home_dir=home), [])
            gc = home / ".gitconfig"
            gc.write_text("[http]\n\tproxy = http://127.0.0.1:7890\n", encoding="utf-8")
            snap = SystemProbe(
                root_dir=home / "root",
                home_dir=home,
                cwd=home,
                env={},
                check_port=lambda _h, _p: False,
                run_cmd=lambda _c: (1, ""),
            ).collect()
            acts = plan_dead_cleanup(snap)
            apply_cleanup(acts, home_dir=home)
            snaps = list_snapshots(home_dir=home)
            self.assertEqual(len(snaps), 1)
            self.assertEqual(snaps[0]["file_count"], 1)

    def test_v060_offline_explain_url_routing_and_cidr_divergence(self) -> None:
        from proxydoc.doctor import explain_url_routing

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            (home / ".gitconfig").write_text("[http]\n\tproxy = http://127.0.0.1:7890\n", encoding="utf-8")
            snap = SystemProbe(
                root_dir=home / "root",
                home_dir=home,
                cwd=home,
                env={
                    "HTTP_PROXY": "http://127.0.0.1:7897",
                    "HTTPS_PROXY": "http://127.0.0.1:7897",
                    "NO_PROXY": "localhost,127.0.0.1,10.0.0.0/8",
                },
                check_port=lambda _h, p: p == 7897,
                run_cmd=lambda _c: (1, ""),
            ).collect()

            p_cidr = explain_url_routing(snap, "http://10.1.2.3:8080/api")
            routes = p_cidr["routes"]
            assert isinstance(routes, list)
            by_tool = {r["tool"]: r for r in routes}
            self.assertEqual(by_tool["curl"]["decision"], "DIRECT")
            self.assertEqual(by_tool["python/pip/uv"]["decision"], "PROXY")
            self.assertIn("CIDR", by_tool["python/pip/uv"]["reason"])
            self.assertEqual(by_tool["git"]["status"], "DEAD")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["explain", "https://pypi.org/simple", "--json"])
            self.assertEqual(rc, 0)
            parsed = json.loads(buf.getvalue())
            self.assertEqual(parsed["host"], "pypi.org")
            self.assertEqual(len(parsed["routes"]), 4)

    def test_v070_tun_double_routing_and_docker_systemd_dropin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            home = Path(tmp) / "home"
            home.mkdir(parents=True)
            tun_dir = root / "sys/class/net/mihomo"
            tun_dir.mkdir(parents=True)
            (tun_dir / "operstate").write_text("unknown\n", encoding="utf-8")
            sd_dir = root / "etc/systemd/system/docker.service.d"
            sd_dir.mkdir(parents=True)
            (sd_dir / "http-proxy.conf").write_text(
                '[Service]\nEnvironment="HTTP_PROXY=http://127.0.0.1:7890" "HTTPS_PROXY=http://127.0.0.1:7890"\n',
                encoding="utf-8",
            )
            snap = SystemProbe(
                root_dir=root,
                home_dir=home,
                cwd=home,
                env={"HTTP_PROXY": "http://127.0.0.1:7897", "NO_PROXY": "localhost,127.0.0.1"},
                check_port=lambda _h, p: p == 7897,
                run_cmd=lambda _c: (1, ""),
            ).collect()
            self.assertEqual(snap.active_tun_interfaces, ("mihomo",))
            codes = {f.code for f in run_diagnostics(snap)}
            self.assertIn("PD021", codes)
            self.assertIn("PD022", codes)

    def test_v080_wget_gradle_maven_parsers_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            home = Path(tmp) / "home"
            (home / ".gradle").mkdir(parents=True)
            (home / ".m2").mkdir(parents=True)
            (home / ".wgetrc").write_text("use_proxy = on\nhttps_proxy = http://127.0.0.1:7890\n", encoding="utf-8")
            (home / ".gradle/gradle.properties").write_text(
                "systemProp.https.proxyHost=127.0.0.1\n"
                "systemProp.https.proxyPort=7890\n"
                "systemProp.https.proxyUser=dev\n"
                "systemProp.https.proxyPassword=TOPSECRET_GRADLE_PWD\n",
                encoding="utf-8",
            )
            (home / ".m2/settings.xml").write_text(
                "<settings><proxies><proxy><id>local</id><active>true</active><protocol>http</protocol>"
                "<host>127.0.0.1</host><port>7890</port><username>mvn</username><password>TOPSECRET_MVN_PWD</password>"
                "</proxy></proxies></settings>\n",
                encoding="utf-8",
            )
            snap = SystemProbe(
                root_dir=root,
                home_dir=home,
                cwd=home,
                env={},
                check_port=lambda _h, _p: False,
                run_cmd=lambda _c: (1, ""),
            ).collect()
            tools = {e.tool for e in snap.entries}
            self.assertTrue({"wget", "gradle", "maven"}.issubset(tools))
            # Passwords must NEVER leak into redacted URLs
            joined = " ".join(e.redacted_url for e in snap.entries)
            self.assertNotIn("TOPSECRET_GRADLE_PWD", joined)
            self.assertNotIn("TOPSECRET_MVN_PWD", joined)
            codes = {f.code for f in run_diagnostics(snap)}
            self.assertIn("PD012", codes)
            self.assertIn("PD023", codes)


if __name__ == "__main__":
    unittest.main()
