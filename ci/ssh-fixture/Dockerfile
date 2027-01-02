FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server sudo python3 openssl && \
    rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* && \
    useradd --create-home --shell /bin/bash fixture && \
    passwd -d fixture && mkdir -p /run/sshd /home/fixture/.ssh && \
    chmod 700 /home/fixture/.ssh && chown fixture:fixture /home/fixture/.ssh
RUN useradd --create-home --shell /bin/sh mcpz-agent && passwd -d mcpz-agent && \
    install -d -m 0755 /usr/local/libexec/mcpz /etc/mcpz /etc/ssh/authorized_keys /etc/systemd/system && \
    install -d -m 0700 /var/lib/mcpz-target && \
    printf '1\n' > /var/lib/mcpz-target/fixture-counter && \
    touch /etc/systemd/system/mcpz-managed.service && \
    printf 'privileged-fixture\n' > /etc/mcpz/target-alias
COPY deploy/target/dispatch.py /usr/local/libexec/mcpz/dispatch
COPY deploy/target/privileged.py /usr/local/libexec/mcpz/privileged
COPY deploy/target/read_logs.py /usr/local/libexec/mcpz/read_logs.py
COPY deploy/target/system_inventory.py /usr/local/libexec/mcpz/system_inventory.py
COPY deploy/target/read_files.py /usr/local/libexec/mcpz/read_files.py
COPY deploy/target/write_files.py /usr/local/libexec/mcpz/write_files.py
COPY deploy/target/mcpz-agent.sudoers /etc/sudoers.d/mcpz-agent
COPY deploy/target/mcpz-agent.sshd /tmp/mcpz-agent-match
COPY ci/ssh-fixture/systemctl-fixture /usr/bin/systemctl
RUN chmod 0755 /usr/local/libexec/mcpz/* /usr/bin/systemctl && \
    chmod 0440 /etc/sudoers.d/mcpz-agent && visudo -cf /etc/sudoers && \
    install -d -m 0755 /var/log/nginx && \
    printf 'fixture access line\n' > /var/log/nginx/access.log && \
    printf 'fixture error line\n' > /var/log/nginx/error.log && \
    install -d -m 0755 /srv/mcpz-fixture && \
    printf 'bounded fixture content\n' > /srv/mcpz-fixture/readme.txt && \
    printf '{"read_roots":["/srv/mcpz-fixture"],"write_roots":["/srv/mcpz-fixture"]}\n' > /etc/mcpz/file-roots.json && \
    chmod 0600 /etc/mcpz/file-roots.json && \
    cat /tmp/mcpz-agent-match >> /etc/ssh/sshd_config && rm /tmp/mcpz-agent-match
COPY ci/ssh-fixture/start.sh /usr/local/bin/start-fixture
ENTRYPOINT ["/bin/bash", "/usr/local/bin/start-fixture"]
