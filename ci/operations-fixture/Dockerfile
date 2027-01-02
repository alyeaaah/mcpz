# Disposable Ubuntu target with real apt, dpkg, nginx, git and OpenSSH. Extends the
# reviewed SSH fixture; all packages it installs at run time are synthetic.
FROM mcpz-ci-fixture:local
RUN apt-get update && apt-get install -y --no-install-recommends \
      nginx git gnupg python3-yaml apt-utils dpkg-dev curl certbot pebble && rm -rf /var/lib/apt/lists/*
COPY ci/operations-fixture/build-repo.sh /tmp/build-repo.sh
RUN bash /tmp/build-repo.sh && rm /tmp/build-repo.sh
COPY deploy/target/ /usr/local/libexec/mcpz-src/
RUN for f in /usr/local/libexec/mcpz-src/*.py; do \
      install -m 0755 "$f" "/usr/local/libexec/mcpz/$(basename "$f")"; done && \
    install -m 0755 /usr/local/libexec/mcpz-src/dispatch.py /usr/local/libexec/mcpz/dispatch && \
    install -m 0755 /usr/local/libexec/mcpz-src/privileged.py /usr/local/libexec/mcpz/privileged && \
    rm -rf /usr/local/libexec/mcpz-src
# Unprivileged Git account, plus a private SSH Git server that only offers upload-pack.
RUN useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin mcpz-git && \
    useradd --create-home --shell /bin/sh git && passwd -d git
COPY ci/operations-fixture/git-server.sh /usr/local/bin/git-server
COPY ci/operations-fixture/systemctl.py /usr/bin/systemctl
COPY ci/operations-fixture/operations.json /etc/mcpz/operations.json
RUN chmod 0755 /usr/bin/systemctl && chmod 0600 /etc/mcpz/operations.json && \
    sed -i "s/@FINGERPRINT@/$(cat /etc/mcpz/fixture-fingerprint)/" /etc/mcpz/operations.json
