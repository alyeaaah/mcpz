# MCPZ: pinned multi-platform Ubuntu base; signed Ubuntu security updates
# applied during each build. Python wheels remain pinned by artifact hashes.
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS runtime
RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3.12 ca-certificates && \
    rm -rf /var/lib/apt/lists/*

FROM runtime AS builder
RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3.12-venv && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY requirements.lock .
RUN python3.12 -m venv /opt/mcpz && \
    /opt/mcpz/bin/pip install --no-cache-dir --require-hashes --only-binary=:all: -r requirements.lock && \
    /opt/mcpz/bin/pip check && \
    /opt/mcpz/bin/pip uninstall -y setuptools wheel pip

FROM runtime
RUN if getent passwd ubuntu >/dev/null; then userdel ubuntu; fi && \
    useradd -m -u 1000 -s /usr/sbin/nologin mcpuser && \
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
