# Contributing to `proxydoc`

Contributions, bug reports, and new tool-config adapters are very welcome!

## Local Development

```bash
git clone https://github.com/haonan-ai/proxydoc.git
cd proxydoc
PYTHONPATH=src python3 -W error -m unittest discover -s tests
ruff check src tests
```

## Safety Guidelines

- Zero third-party runtime dependencies (`pyproject.toml` `dependencies = []`).
- `proxydoc doctor` must remain **100% read-only** and **zero external network calls**.
- All proxy URLs rendered in text, JSON, Markdown, or HTML MUST strip credentials (`user:***@host:port`).
