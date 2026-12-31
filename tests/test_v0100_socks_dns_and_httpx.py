"""Tests for proxydoc v0.10.0: PD025 socks5->socks5h DNS leak & PD026 httpx missing socksio."""

from __future__ import annotations

import unittest

from proxydoc.doctor import run_diagnostics
from proxydoc.models import ProxyEntry, ProxySnapshot


class TestV0100SocksRules(unittest.TestCase):
    def test_pd025_plain_socks5_vs_socks5h(self) -> None:
        entry = ProxyEntry(
            tool="env",
            key="ALL_PROXY",
            redacted_url="socks5://127.0.0.1:7897",
            scheme="socks5",
            host="127.0.0.1",
            port=7897,
            has_scheme=True,
            source="env:ALL_PROXY",
            is_loopback=True,
            reachable=True,
        )
        snap = ProxySnapshot(entries=[entry], pysocks_installed=True)
        self.assertIn("PD025", {f.code for f in run_diagnostics(snap)})

        entry_h = ProxyEntry(
            tool="env",
            key="ALL_PROXY",
            redacted_url="socks5h://127.0.0.1:7897",
            scheme="socks5h",
            host="127.0.0.1",
            port=7897,
            has_scheme=True,
            source="env:ALL_PROXY",
            is_loopback=True,
            reachable=True,
        )
        snap_h = ProxySnapshot(entries=[entry_h], pysocks_installed=True)
        self.assertNotIn("PD025", {f.code for f in run_diagnostics(snap_h)})

    def test_pd026_httpx_missing_socksio(self) -> None:
        entry = ProxyEntry(
            tool="env",
            key="ALL_PROXY",
            redacted_url="socks5h://127.0.0.1:7897",
            scheme="socks5h",
            host="127.0.0.1",
            port=7897,
            has_scheme=True,
            source="env:ALL_PROXY",
            is_loopback=True,
            reachable=True,
        )
        snap_bad = ProxySnapshot(entries=[entry], pysocks_installed=True, httpx_installed=True, socksio_installed=False)
        self.assertIn("PD026", {f.code for f in run_diagnostics(snap_bad)})

        snap_ok = ProxySnapshot(entries=[entry], pysocks_installed=True, httpx_installed=True, socksio_installed=True)
        self.assertNotIn("PD026", {f.code for f in run_diagnostics(snap_ok)})


if __name__ == "__main__":
    unittest.main()
