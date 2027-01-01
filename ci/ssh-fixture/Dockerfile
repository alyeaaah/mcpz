FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server && \
    rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* && \
    useradd --create-home --shell /bin/bash fixture && \
    passwd -d fixture && mkdir -p /run/sshd /home/fixture/.ssh && \
    chmod 700 /home/fixture/.ssh && chown fixture:fixture /home/fixture/.ssh
COPY start.sh /usr/local/bin/start-fixture
ENTRYPOINT ["/bin/bash", "/usr/local/bin/start-fixture"]
