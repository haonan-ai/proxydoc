"""Lightweight EN/ZH locale selection for proxydoc."""

from __future__ import annotations

import os


def detect_default_lang(override: str | None = None) -> str:
    if override in {"en", "zh"}:
        return override
    for var in ("LC_ALL", "LC_MESSAGES", "LANG"):
        val = (os.environ.get(var) or "").lower()
        if val.startswith("zh"):
            return "zh"
        if val:
            return "en"
    return "en"


def pick(lang: str, en: str, zh: str) -> str:
    return zh if lang == "zh" else en
