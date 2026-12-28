#!/usr/bin/env python3
"""Build an architecture-independent Ubuntu/Debian package (dist/proxydoc_<ver>_all.deb)."""

from __future__ import annotations

import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"


def _load_version() -> str:
    sys.path.insert(0, str(ROOT / "src"))
    from proxydoc import __version__

    return __version__


def build_deb() -> Path:
    version = _load_version()
    DIST.mkdir(parents=True, exist_ok=True)
    deb_path = DIST / f"proxydoc_{version}_all.deb"

    with tempfile.TemporaryDirectory() as td:
        pkg_root = Path(td) / "pkg"
        debian_dir = pkg_root / "DEBIAN"
        lib_dir = pkg_root / "usr/lib/proxydoc/proxydoc"
        bin_dir = pkg_root / "usr/bin"
        doc_dir = pkg_root / "usr/share/doc/proxydoc"

        debian_dir.mkdir(parents=True)
        bin_dir.mkdir(parents=True)
        doc_dir.mkdir(parents=True)

        shutil.copytree(
            ROOT / "src/proxydoc",
            lib_dir,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        shutil.copy2(ROOT / "LICENSE", doc_dir / "copyright")
        if (ROOT / "README.md").is_file():
            shutil.copy2(ROOT / "README.md", doc_dir / "README.md")

        launcher = bin_dir / "proxydoc"
        launcher.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "sys.path.insert(0, '/usr/lib/proxydoc')\n"
            "from proxydoc.cli import main\n"
            "raise SystemExit(main())\n",
            encoding="utf-8",
        )
        launcher.chmod(0o755)

        control = (
            "Package: proxydoc\n"
            f"Version: {version}\n"
            "Section: net\n"
            "Priority: optional\n"
            "Architecture: all\n"
            "Depends: python3 (>= 3.10)\n"
            "Maintainer: haonan-ai <100451453+haonan-ai@users.noreply.github.com>\n"
            "Homepage: https://github.com/haonan-ai/proxydoc\n"
            "Description: Zero-dependency developer proxy and localhost conflict doctor\n"
            " Audits 11 developer proxy config stores (env, shell, git, pip, npm, conda,\n"
            " Docker, apt, cargo, curl, GNOME gsettings) and local loopback ports in 30ms\n"
            " with strict credential redaction and SHA-256 verified cleanup rollback.\n"
        )
        (debian_dir / "control").write_text(control, encoding="utf-8")
        subprocess.run(
            ["dpkg-deb", "--build", "--root-owner-group", str(pkg_root), str(deb_path)],
            check=True,
        )
    deb_path.chmod(deb_path.stat().st_mode | stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
    return deb_path


if __name__ == "__main__":
    p = build_deb()
    print(f"Built deb: {p} ({p.stat().st_size} bytes)")
