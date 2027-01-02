#!/bin/bash
# Synthetic private Git host on loopback:2222 inside the disposable fixture.
set -euo pipefail
as_git() { setpriv --reuid=git --regid=git --init-groups env HOME=/home/git "$@"; }
commit() {  # commit FILE CONTENT MESSAGE, on the currently checked out branch
  printf '%s\n' "$2" > "/home/git/work/$1"
  as_git git -C /home/git/work add -A
  as_git git -C /home/git/work -c user.name=t -c user.email=t@example.test commit -qm "$3"
}
push() { as_git git -C /home/git/work push -q "$@"; }
trap 'echo "git-server $1 failed at line $LINENO" >&2' ERR
case "$1" in
start)
  ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/git_host_key
  host=$(cut -d' ' -f1,2 /etc/ssh/git_host_key.pub)
  sed -i "s|@GITHOST@|[127.0.0.1]:2222 $host|" /etc/mcpz/operations.json
  install -d -o git -g git -m 0755 /srv/git /home/git/.ssh
  for repo in app secret; do as_git git init -q --bare -b main "/srv/git/$repo.git"; done
  as_git git clone -q /srv/git/app.git /home/git/work 2>/dev/null
  as_git git -C /home/git/work checkout -q -B main
  commit compose.yaml 'services: {}' 'first release'
  push origin main
  commit app.txt 'version two' 'second release'
  push origin main
  printf '%s\n' 'Port 2222' 'ListenAddress 127.0.0.1' 'HostKey /etc/ssh/git_host_key' 'PidFile /run/git-sshd.pid' \
    'PasswordAuthentication no' 'AllowUsers git' 'UsePAM no' > /etc/ssh/git_sshd_config
  /usr/sbin/sshd -f /etc/ssh/git_sshd_config ;;
register)  # The manual GitHub step: a read-only key for exactly one repository.
  printf 'restrict,command="git-upload-pack /srv/git/%s.git" %s\n' "$2" "$(cat "/var/lib/mcpz-git/$2/id_ed25519.pub")" \
    > /home/git/.ssh/authorized_keys
  chown git:git /home/git/.ssh/authorized_keys; chmod 0600 /home/git/.ssh/authorized_keys ;;
attack)  # A rewritten branch, a dirty checkout and a hostile checkout configuration.
  as_git git -C /home/git/work checkout -q -B release main~1
  commit other.txt diverged 'diverged release'
  push origin release
  as_git git -C /home/git/work checkout -q main
  as_git git -C /home/git/work reset -q --hard main~1
  commit app.txt rewritten 'rewritten history'
  push --force origin main
  printf 'local edit\n' > /var/lib/mcpz-git/app/tree/operator-notes.txt ;;
verify)
  test "$(cat /var/lib/mcpz-git/app/tree/operator-notes.txt)" = 'local edit'
  setpriv --reuid=mcpz-git --regid=mcpz-git --clear-groups git -C /var/lib/mcpz-git/app/tree \
    config core.fsmonitor 'touch /tmp/mcpz-pwned; false'
  code=0
  answer=$(printf '{"operation":"git.status","args":{"repository":"app"}}' \
    | /usr/bin/python3 -I /usr/local/libexec/mcpz/operations.py query) || code=$?
  test "$code" = 65 && [[ "$answer" == *'configuration was modified'* ]]
  test ! -e /tmp/mcpz-pwned
  echo 'Operations fixture: local edits survived and hostile checkout configuration was refused' ;;
esac
