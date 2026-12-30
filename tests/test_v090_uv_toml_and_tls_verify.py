"""Tests for proxydoc v0.9.0: uv.toml mirror detection (PD019) and disabled TLS verification (PD024)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from proxydoc.doctor import run_diagnostics
from proxydoc.probe import SystemProbe as ProxyProbe


class TestV090UvTomlAndTlsVerify(unittest.TestCase):
    def test_uv_toml_domestic_mirror_triggers_pd019_and_insecure_tls_triggers_pd024(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "root"
            home = Path(td) / "home"
            (home / ".config/uv").mkdir(parents=True)
            (home / ".config/uv/uv.toml").write_text(
                '[[index]]\nurl = "https://mirrors.cloud.tencent.com/pypi/simple"\ndefault = true\n',
                encoding="utf-8",
            )
            (home / ".gitconfig").write_text(
                "[http]\n\tsslVerify = false\n",
                encoding="utf-8",
            )
            probe = ProxyProbe(
                root_dir=root,
                home_dir=home,
                cwd=home,
                env={
                    "HOME": str(home),
                    "HTTP_PROXY": "http://127.0.0.1:7897",
                    "http_proxy": "http://127.0.0.1:7897",
                    "NO_PROXY": "localhost,127.0.0.1",
                    "no_proxy": "localhost,127.0.0.1",
                    "NODE_TLS_REJECT_UNAUTHORIZED": "0",
                },
                check_port=lambda _h, p: p == 7897,
                run_cmd=lambda _cmd: (1, ""),
                pysocks_override=True,
                docker_installed_override=False,
            )
            snap = probe.collect()
            self.assertTrue(any("mirrors.cloud.tencent.com" in h for _, h in snap.configured_mirrors))
            self.assertEqual(len(snap.insecure_tls_settings), 2)

            by_code = {f.code: f for f in run_diagnostics(snap)}
            self.assertIn("PD019", by_code)
            self.assertIn("PD024", by_code)
            self.assertIn("NODE_TLS_REJECT_UNAUTHORIZED=0", by_code["PD024"].title_en)
            self.assertIn("http.sslVerify=false", by_code["PD024"].title_en)


if __name__ == "__main__":
    unittest.main()
