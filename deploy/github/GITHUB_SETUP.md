# GitHub setup for app

Nothing here was sent to GitHub. Each step is a separate decision for someone
with admin rights on `example/app`.

## 1. Register the read-only deploy key

Open <https://github.com/example/app/settings/keys/new>, paste this public key
and leave **Allow write access** unchecked:

```text
ssh-ed25519 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB mcpz-deploy-app
```

It was generated on the server by the approved `git.deploy_key` operation and
opens this one repository only. Then plan `git.fetch`.

## 2. Optional: verify deployments from GitHub Actions

1. Review and commit `.github/workflows/verify-deployment.yml`. It starts only by hand, its action is
   pinned to a commit, and it has read access to contents only.
2. Create a `production` environment with required reviewers.
3. Generate a separate key for status checks on a trusted computer:
   `ssh-keygen -t ed25519 -N '' -f mcpz-status`. Store the private half as the
   environment secret `MCPZ_STATUS_KEY`, then delete the local copy.
4. On the server, create the restricted account and let it run one command:

```text
# sudo useradd --create-home --shell /bin/sh mcpz-ci
# /etc/sudoers.d/mcpz-ci (root, 0440, check with visudo -c)
mcpz-ci ALL=(root) NOPASSWD: /usr/local/libexec/mcpz/ci_status.py app

# /home/mcpz-ci/.ssh/authorized_keys (one line)
restrict,command="sudo -n /usr/local/libexec/mcpz/ci_status.py app" <contents of mcpz-status.pub>
```

That key can print the deployed revision and health of `app`. It cannot
open a shell, deploy or approve anything.

## 3. Deploy

Deployments are never started by GitHub. In MCPZ: `git.fetch`, then
`compose.validate` and `compose.deploy` with the exact commit, then approve.

## Undo

Delete the deploy key and the `production` environment secret on GitHub, and
remove the `mcpz-ci` account and its sudoers file on the server.
