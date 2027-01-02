# Typed target operations

Every operation below goes through one path: gateway grant → typed arguments →
target-side plan → independent approval → signed single-use apply → recorded
outcome. Nothing accepts a shell fragment, flag or arbitrary path.

## How it works

1. A read tool (for example `services_list`) sends typed JSON to the fixed
   `mcpz-op-query-v1` command. Results are bounded, redacted and marked
   untrusted.
2. A write tool (always named `plan_*`) sends the same JSON to
   `mcpz-op-plan-v1`. The target validates it against its own policy file,
   computes the exact impact without changing anything, and returns a preview
   plus a SHA-256 digest over the operation, arguments, preview and current
   state.
3. The approver sees that preview in the plan. Approval binds its digest.
4. The gateway signs alias, digest, job, expiry, operation and arguments. The
   root helper verifies the signature, expiry, kill switch and single-use
   marker, recomputes the plan, and applies only if the digest is unchanged.

REST equivalents are `POST /api/v1/operations/query` and
`POST /api/v1/operations/plan` with `{"host", "operation", "args"}`. A refusal
explained by the target returns 409 with a fixed reason; a grant refusal is a
generic 403.

Job states stay honest. `failed` means a definite, reported end state.
`outcome_unknown` means a change may be partly applied: read
`/var/lib/mcpz-target/results/<job id without dashes>.json` as root on the
target, reconcile, then create a new plan. Cancelling a running write does not
stop the target helper; it finishes or rolls back and records the result there.

## Target policy file

`/etc/mcpz/operations.json`, root:root mode 0600, is the authority on each
server. Start from
[operations.example.json](../deploy/target/operations.example.json). A missing
file or section denies that whole area. The gateway cannot read or change it.
Operators edit it over their own SSH session.

Install all `deploy/target/*.py` files together (see
[least privilege](LEAST_PRIVILEGE.md)); upgrade the target helpers before the
gateway.

## Packages and services (#14)

| Operation | Tool | Notes |
| --- | --- | --- |
| `packages.list` | `packages_list` | Installed and approved packages, paginated |
| `packages.refresh` | `plan_packages_refresh` | `apt-get update` from sources already configured |
| `packages.change` | `plan_packages_change` | `install`, `upgrade`, `remove` of names in `packages` |
| `services.list` | `services_list` | State of units in `services` |
| `services.change` | `plan_services_change` | `start`, `stop`, `restart`, `reload` |

- The preview is apt's own simulation, listing every package and version.
  Installs pin exactly those versions.
- An install or upgrade that would remove anything is refused. A removal that
  reaches a package outside the policy is refused. SSH, sudo, systemd, Python,
  OpenSSL, libc, apt, the kernel and the firewall are always protected.
- There is no full upgrade, distribution upgrade, purge or autoremove.
- Packages are not rolled back automatically. A package left unconfigured is
  reported as `outcome_unknown`; run `dpkg --audit`.

## Docker Engine installation (#15)

`docker.install` (`plan_docker_install`, no arguments) installs five packages at
the exact versions in the policy's `docker_engine.versions`.

Before planning, the operator provisions Docker's public signing key on the
target as root-owned `/etc/mcpz/docker-archive-keyring.asc`, mode 0644, obtained
and checked out of band. MCPZ never downloads it. The helper requires the
fingerprint `9DC858229FC7DD38854AE2D88D81803C0EBFCD88` for the official
repository. A mirror must name its own `repository` and `fingerprint`.

- Ubuntu amd64 and arm64 only. Any existing container runtime, including Docker
  at another version, is preserved and the plan is refused, because an upgrade
  restarts every workload.
- A failed signature, missing version, removal or upgrade of any installed
  package stops the run and removes the added repository.
- Success requires the exact versions, an active `docker.service`, an engine
  response and a working Compose plugin.
- Rollback after installation is manual: stop workloads, then `apt-get remove`
  the five packages and delete `mcpz-docker.sources` and `mcpz-docker.asc`.
  `/var/lib/docker` is never deleted.

## Docker reads (#20)

`docker.list`, `docker.inspect`, `docker.stats` and `docker.logs` cover only
resources that belong to a project in the policy, carry the
`io.mcpz.managed=true` label, or (for images) come from an approved repository
prefix in `docker.registries`. Anything else is reported only as a count and
looks the same as a missing name.

Inspect returns selected fields. Environment **names** are shown, never values.
Commands, labels and host paths are omitted. Logs are limited to 200 lines,
seven days and 16 KiB, redacted, and are untrusted data.

`ci/docker_integration.py` checks these helpers against a real local engine.

## Networks, volumes and cleanup (#21)

- `docker.network`: create or remove one managed bridge network. Removal is
  refused while any container, running or stopped, references it.
- `docker.volume`: create or remove one managed local volume. Removal is refused
  for names in `docker.protected_volumes`, volumes used by any container, volumes
  with driver options, and volumes larger than `docker.max_backup_mb` (default
  1024) or than half the free space. A root-only archive is written to
  `/var/lib/mcpz-target/volume-backups/` and read back before removal. If the
  backup fails, the volume stays. Archives are capped at 128 files and 2 GiB total; a bounded tar stream stops before exceeding the remaining quota. Archives are not pruned automatically; delete
  them when no longer needed.
- `docker.cleanup`: lists exact stopped containers, untagged unused images or
  unused networks that MCPZ manages, then removes only those. Volumes are never
  included and there is no system prune.

Restore a volume as root, with its containers stopped:
`docker volume create --label io.mcpz.managed=true NAME`, then
`tar --numeric-owner --xattrs --acls -C /var/lib/docker/volumes/NAME/_data -xf ARCHIVE`.

Compose-owned networks and volumes are changed only through their project.

## Images and containers (#22)

`docker.image` actions:

- `pull`: a reference pinned by `@sha256:` whose repository matches a
  `docker.registries` prefix. Names are always fully qualified, for example
  `docker.io/library/nginx`.
- `build`: a context named in `docker.build_contexts`
  (`{"name": {"path": "/srv/app", "dockerfile": "Dockerfile"}}`), tagged
  `mcpz.local/<name>:<tag>`. The whole context is hashed in the plan, copied
  to a private directory and built from that copy.
- `tag` and `remove`: in-scope images only. An image used by any container, or
  an existing tag, is refused.

Dockerfiles must use a strict subset: pinned approved base images, no parser
directives, heredocs, `ADD`, `ONBUILD`, `RUN --` options or build arguments in
`FROM`. Build steps have no network unless the policy sets
`docker.build_network` to `default`.

`docker.create` starts one container from an image already on the target. Host
mounts, host namespaces, devices, privileged mode and socket access cannot be
expressed in its arguments. It always drops all capabilities (six common ones
can be added back), sets no-new-privileges, a process limit, memory and CPU
limits and log rotation, and publishes ports only on `127.0.0.1` within
`docker.ports`. Secrets come from a root-only file named in `docker.env_files`;
only variable names appear in the plan. A container that does not become healthy
is removed.

`docker.container` starts, stops, restarts or removes one in-scope container.
Removal requires it to be stopped and keeps named volumes.

## Compose projects (#23)

Each project is an entry under `projects` in the target policy:

```json
"projects": {
  "app": {
    "directory": "/srv/app",
    "file": "compose.yaml",
    "environment_file": "/etc/mcpz/env/app.env",
    "health_timeout": 90
  }
}
```

Use either `directory` or `repository` (see Git deployment). The target needs
the `python3-yaml` package.

`compose.validate` checks a file without deploying. `compose.deploy` parses the
file, validates it against a closed schema and renders a hardened JSON
release. At apply the target checks the signed digest against a fresh snapshot,
then uses exactly that verified snapshot without loading the source again.
The full diff must fit in the approval limit (8 KiB); larger changes are refused,
never silently clipped. Docker Compose only reads the verified rendered release.

Differences from ordinary Compose files:

- Images are pinned by digest from approved repositories, or built from a plain
  relative directory under the image rules above. Each build uses a fresh
  job-specific tag, refuses existing tags, and runs the fully immutable
  image ID. Build context reads reject symlinks, hard links and concurrent
  file changes. Release metadata binds every image ID; rollback verifies
  them again before starting services.
- Only named volumes declared in the file. No host paths, external volumes,
  driver options, secrets, configs, `env_file`, `extends`, `include`, anchors,
  labels, profiles or host namespaces.
- Ports are `host:container`, within `docker.ports`, and always bind to
  `127.0.0.1`. Put Nginx in front for public access.
- `command`, `entrypoint` and health checks are lists. Only `environment` values
  may use `${NAME}`, and the name must exist in the root-only environment file.
  Values that look like secrets must use a complete such reference. Credential
  material is rejected in approval arguments or previews. Exact environment
  bytes are hashed and captured in memory for approval verification at apply.
  A root-only temporary env file is used for the command and removed on normal
  exit. If environment values changed since the running release, deployment
  and rollback are refused until an operator reconciles the baseline; this
  avoids claiming to restore a known-good release using different secrets.
- Every service gets dropped capabilities, no-new-privileges, process, memory
  and CPU limits, and log rotation.

A release is accepted only when every service is running, healthy where it
defines a health check, and unchanged for five seconds. Otherwise the previous
release is restored and the job is `failed` with `rolled_back_to`. If the
restore is also unhealthy, the job is `outcome_unknown` and needs manual
recovery. The first release has nothing to return to, so its containers are
removed.

`compose.rollback` returns to the previous healthy release. `compose.down`
removes containers and networks. Neither deletes volumes. Database changes made
by a release are not reverted. Older pre-stabilization target release records lack image IDs/environment digests and fail closed; reconcile existing synthetic fixtures manually rather than rewriting them. Five releases are kept under
`/var/lib/mcpz-target/compose/`.

## Nginx sites (#16)

Install Nginx with `packages.change` and start it with `services.change`. The
`nginx` policy section lists the allowed domains (exact, or `*.example.com` for
one extra label) and upstreams (`host:port` or `host:first-last`).

`nginx.sites` lists MCPZ-managed sites and whether the whole configuration is
valid. `nginx.site` puts, enables or disables one site. The plan shows the
complete diff; there is no free-form configuration input.

MCPZ writes only `/etc/nginx/sites-available/mcpz-<site>.conf` and its link. It
refuses a file it did not create, a domain another enabled site serves, a
missing certificate, and any change while the existing configuration is already
invalid. Certificate keys never appear in a plan, only their paths.

An apply runs `nginx -t`, reloads, and waits until the exact new revision is
the one answering locally on `/.well-known/mcpz-site`. Reloads return before old
workers stop, so a successful reload alone is not evidence. If `health_path` is
set, it must then answer below 400. Any failure restores the previous state and
reports `failed`; if the restore cannot be confirmed, the job is
`outcome_unknown`. Without `health_path`, success says nothing about the
application behind the proxy.

## TLS certificates (#19)

`tls.certificates` lists name, domains, issuer, validity and SHA-256 for
approved domains. Nothing in MCPZ reads or returns a private key.

One-time operator steps on the target, which MCPZ will not do for you:

1. Plan an approved install of `certbot` (add it to `packages`).
2. Set the `tls` policy: `ca` is `staging` or `production`, and
   `public_addresses` lists this server's own addresses.
3. Read the CA's terms and register exactly one account for that CA with
   `sudo certbot register --server https://acme-staging-v02.api.letsencrypt.org/directory`.
   For production use `https://acme-v02.api.letsencrypt.org/directory`.
4. Point the domain at the server and allow inbound TCP 80 and 443.

Then put a site with `tls: false`, plan `tls.certificate` with `issue`, and put
the site again with `tls: true`. Start with `staging`; its certificates are
stored separately as `staging-<domain>` and browsers reject them by design.

A plan is denied unless the domain is approved, resolves only to approved
addresses and has an enabled managed site. Before contacting the CA, the apply
checks that the challenge path is served locally. It cannot check reachability
from the Internet, so a blocked port 80 appears as a failed challenge. A failed
challenge leaves Nginx and the current certificate unchanged. After a renewal
the new certificate must actually be served, otherwise the previous one is
restored.

Approving a certificate also covers automatic renewal by Ubuntu's
`certbot.timer`, which reloads Nginx after `nginx -t`. The plan says so. Mask
the timer if each renewal needs its own approval; manual `renew` is accepted
from 30 days before expiry. Production CAs limit failed attempts per hour.

Proxy access and error logs are available through the existing bounded
`logs.read` operation when its policy allows those files.

## Git repositories (#18)

One-time operator steps on the target:

1. Plan an approved install of `git`, then create the unprivileged account:
   `sudo useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin mcpz-git`.
2. Add the repository to the `repositories` policy: an SSH URL, the allowed
   branches and the server's host key. Verify the host key through a second
   channel; [GitHub publishes its keys](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints).
3. Approve `git.deploy_key` with `create` and register the returned public key
   on that one repository as a read-only deploy key.

Then:

- `git.fetch` clones or downloads one approved branch. Working files do not change.
- `git.advance` moves a clean checkout to one exact fetched commit. The plan
  lists the commits and files.
- `git.status` shows the revision, local changes, fetched branches and public key.

Refused: HTTPS, local and helper URLs, unlisted branches, revisions that are not
on a fetched approved branch, rewritten remote history, anything but a
fast-forward, and a checkout with local changes, which are never overwritten or
stashed. A checkout whose `.git/config` contains anything beyond the expected
settings is refused until an operator reviews it.

Git runs as `mcpz-git` without system or user configuration. Hooks, submodules,
filters, credential helpers and prompts are disabled, so Git LFS files stay as
pointers. The private key stays under `/var/lib/mcpz-git/<name>/`, readable only
by that account. Rotation replaces the key immediately: fetches fail until the
new public key is registered, and you should then remove the old one. To undo an
advance, deploy an earlier revision; the checkout itself only moves forward.

## Git to Compose, and GitHub setup (#24)

Give a project `repository` instead of `directory`:

```json
"projects": {"app": {"repository": "app", "environment_file": "/etc/mcpz/env/app.env"}}
```

Then `git.fetch`, `compose.validate` and `compose.deploy` with the exact commit.
`git.advance` is not needed: the release is built from a root-only copy of that
commit, so edits in the checkout cannot reach it. The plan shows the revision,
images, build inputs, environment names, health timeout and the rollback
release. Commits containing symbolic links or submodules, or over 200 MiB or
10,000 files, are refused. Secrets stay in the environment file on the target;
the repository only holds `${NAME}` references.

Generate the GitHub steps offline, from public values only:

```bash
python -m ssh_mcp_bridge.github_setup --repository example/app --project app --host vps.example.com --host-key "ssh-ed25519 AAAA..." --deploy-key "ssh-ed25519 AAAA..." --output ./github-setup
```

It writes instructions and a manual workflow
([example](../deploy/github/GITHUB_SETUP.md)). Nothing is sent to GitHub: MCPZ has
no GitHub credential or integration, and each GitHub change is made by you. The
workflow validates the Compose file and compares the deployed revision through a
key limited to `ci_status.py`. It cannot deploy, because that would bypass
approval.
