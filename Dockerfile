# MCP server for DSpace: OAuth 2.1 authorization server + Streamable HTTP MCP endpoint.
# Every DSpace REST call is made with the authorizing user's own DSpace token.

ARG PYTHON_VERSION=3.13

FROM docker.io/python:${PYTHON_VERSION}-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.13 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_PYTHON=python3
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project
COPY src ./src
RUN uv sync --locked --no-dev --no-editable

FROM docker.io/python:${PYTHON_VERSION}-slim
ARG DSPACE_VERSION
ARG STACK_VERSION
LABEL org.opencontainers.image.title="dspace-iplweb mcp" \
      org.opencontainers.image.version="${STACK_VERSION}-dspace${DSPACE_VERSION}" \
      pl.iplweb.dspace.version="${DSPACE_VERSION}"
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
CMD ["dspace-mcp"]
