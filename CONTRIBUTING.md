# Contributing

Issues and pull requests are welcome.

- Development uses [uv](https://docs.astral.sh/uv/): `uv sync`, `uv run pytest`,
  `uvx ruff check .`. CI runs both on every push and pull request.
- Please add tests for behaviour changes. Unit tests must not need a running DSpace;
  `scripts/e2e.py` and `scripts/e2e_write.py` check a real instance (see the README).
- Keep tool results compact and documented in the tool's docstring: the model reads
  them.
- User-visible page strings live in `src/dspace_mcp/i18n.py` (English and Polish);
  add both when you add a string.
- Error handling: catch the specific exceptions you expect; no bare
  `except:` / `except Exception: pass`. A broad handler must log the traceback.
- Commit messages and code comments in English.

Releases: bump the version in `pyproject.toml` and `src/dspace_mcp/__init__.py`,
update `CHANGELOG.md`, tag `v<version>` and push the tag; the release workflow
builds and publishes the image.

Security issues: see [SECURITY.md](SECURITY.md), not the public issue tracker.
