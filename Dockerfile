# SPDX-License-Identifier: BSD-3-Clause
# DSpace MCP server: OAuth 2.1 authorization server + Streamable HTTP MCP endpoint.
# Every DSpace REST call is made with the authorizing user's own DSpace token.

ARG PYTHON_VERSION=3.13

FROM docker.io/python:${PYTHON_VERSION}-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.13 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_PYTHON=python3
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project
COPY README.md LICENSE ./
COPY src ./src
RUN uv sync --locked --no-dev --no-editable

FROM docker.io/python:${PYTHON_VERSION}-slim
# Set by the release workflow (from pyproject.toml / the git tag); "dev" for local builds.
ARG VERSION=dev
ARG REVISION=
LABEL org.opencontainers.image.title="dspace-mcp" \
      org.opencontainers.image.description="Remote MCP server for DSpace 7+, acting as the logged-in DSpace user (OAuth 2.1)" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.source="https://github.com/iplweb/dspace-mcp" \
      org.opencontainers.image.url="https://github.com/iplweb/dspace-mcp" \
      org.opencontainers.image.licenses="BSD-3-Clause" \
      org.opencontainers.image.vendor="IPLweb Michał Pasternak"
RUN useradd --system --uid 999 --home-dir /data mcp \
 && mkdir /data && chown mcp:mcp /data
COPY --from=build /app/.venv /app/.venv
ENV PATH=/app/.venv/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    MCP_DB_PATH=/data/mcp.sqlite3 \
    MCP_PORT=8000
USER mcp
VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://localhost:8000/healthz')"]
CMD ["dspace-mcp"]
