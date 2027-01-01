# MCPZ: pinned multi-platform base; update digest through a reviewed issue PR.
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS builder
WORKDIR /build
COPY requirements.lock .
RUN python -m venv /opt/mcpz && \
    /opt/mcpz/bin/pip install --no-cache-dir --require-hashes --only-binary=:all: -r requirements.lock

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
RUN useradd -m -u 1000 -s /usr/sbin/nologin mcpuser && \
    mkdir -p /home/mcpuser/.local/share /home/mcpuser/.ssh && \
    chown -R mcpuser:mcpuser /home/mcpuser/.local /home/mcpuser/.ssh && \
    chmod 700 /home/mcpuser/.ssh
WORKDIR /app
COPY --from=builder /opt/mcpz /opt/mcpz
COPY --chown=root:root src/ /app/src/
COPY --chown=root:root examples/ /app/examples/
COPY --chown=root:root README.md LICENSE /app/
ENV PYTHONPATH=/app/src PATH=/opt/mcpz/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER mcpuser
ENTRYPOINT ["python", "-m", "ssh_mcp_bridge"]
CMD ["config.yaml"]
