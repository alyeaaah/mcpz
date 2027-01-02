# Deployment and staged rollout

For one gateway host (4 GB) and up to three servers. **Get the owner's explicit
approval before running any of this on a real VPS or publishing an image.** Every
name below is a placeholder; keep real addresses and keys out of the repository.

`bash ci/rollout/rehearse.sh` rehearses steps 1–3, upgrades, rollback and restore
locally with this Compose file and synthetic keys. The exact staging batch
[53179696842](https://github.com/alyeaaah/mcpz/actions/runs/53179696842)
rehearsed this on an ephemeral GitHub Actions runner and passed. See
[release evidence](RELEASE_EVIDENCE.md) for the commit and measured limits;
that is not an approval to access or deploy to a real VPS.

## Initial private rollout and off-host image transfer (Refs #27)

Use an approved test-only scope first; do **not** configure an existing public
proxy, DNS record, real identity provider, target key or grant until the owner
separately approves those changes. If the intended gateway already hosts other
workloads, preserve them. Check RAM/disk, existing Docker networks and containers,
occupied ports and memory pressure without printing credentials. Prefer building
on the disposable CI runner rather than adding build load to a shared host.

The reviewed one-time staging batch can export the same already-tested,
Trivy-scanned image without a registry or plaintext artifact. It is restricted to
the first push attempt from the reviewed predecessor. The final owner-authorized
batch is limited to that single attempt; no rerun or fresh marker is authorized
by this runbook. The committed recipient
certificate is public; its matching one-time private key is generated separately
and must never be committed, uploaded or printed. The export writes only an
RSA-OAEP/AES-256-GCM CMS-encrypted gzip stream, metadata and SHA-256 checksums;
artifact retention is one day. Never use an expired or mismatched certificate.
The operations fixture must reuse the recorded immutable CI image ID; the scan,
private probe, and export verify the tag and OCI revision. A mismatched ID or
label means stop before artifact creation.

Before transfer, verify the exact successful batch, main release gate, identical
validated staging/main trees, image revision label, image ID and ciphertext
checksum against the trusted workflow log (not only the downloaded manifest).
Download the matching encrypted artifact with an authorized account. On the
recipient machine, in a new private temporary directory, authenticate and decrypt
the whole file before loading it. Do not pipe an unverified/decrypting stream into
Docker. For example, using OpenSSL 3 and a separately stored one-time recipient
certificate and key:

```bash
umask 077
# Confirm checksums and manifest values against the exact CI job log first.
sha256sum -c sha256.txt  # macOS: shasum -a 256 -c sha256.txt
openssl cms -decrypt -binary -inform DER -in image.tar.gz.cms \
  -recip /private/path/recipient.pem -inkey /private/path/recipient.key \
  -out image.tar.gz
gzip -t image.tar.gz
```

On any checksum, decryption or gzip failure, discard the output and stop. On the
authorized gateway, ensure the export tag is not already used; transfer the
verified gzip via existing SSH into `docker load`, verify the loaded Docker
image ID and `org.opencontainers.image.revision` label against the exact CI log,
then tag it locally by the verified revision. Never push this image. Remove the
one-time private material and temporary archives after the verified transfer;
delete the encrypted artifact when appropriate. No persistent build credentials
or changes to existing workload images are needed.

For a private signed-token smoke check, run the loaded, verified image as a
separate **disposable** container with no network, no host ports or targets,
read-only filesystem, a disposable `/tmp` tmpfs of 128 MiB, and the same
CPU, memory (512 MiB), swap and PID caps as the gateway. State readiness
requires at least 64 MiB free after SQLite and TLS fixtures are created; a
64 MiB tmpfs therefore fails readiness even with a fresh database. Do not
relax the readiness threshold or widen production mounts. Mount
only the reviewed test fixtures read-only, e.g. the checkout's `ci/` directory
at `/probe`; set `PYTHONPATH=/app/src:/probe` and run
`python /probe/rollout/private_probe.py`. This starts the fixture inside the
container, substitutes only the synthetic verification public-key lookup, and
uses real TLS, RS256 signature and claim verification, plus the actual MCP
transport. It proves empty inventory, rejected unauthenticated/invalid tokens,
and no write plan or job. It is **not** real JWKS/IdP acceptance; do not weaken
SSRF protection to access a private JWKS URL, and never keep the fixture running.

After the probe exits, a harmless **inert** initial service can be prepared with
`deploy/gateway/compose.bootstrap.yml`: locally loaded image only, no network,
no ports, no build/pull, no target/key mounts, no dashboard or grants. Copy
`bootstrap.example.yaml` to a new private runtime directory as `config.yaml`,
create private state and backup directories, and keep `writes_enabled: false`.
The reserved `.invalid` issuer deliberately does not provide sign-in, so this is
not a usable remote MCP service. Readiness runs inside the container only. For
example, set `MCPZ_IMAGE` to the verified local revision tag, `MCPZ_DIR` to a
separate new runtime directory and `MCPZ_UID`/`MCPZ_GID` to its non-root owner:

```bash
export MCPZ_IMAGE MCPZ_DIR MCPZ_UID MCPZ_GID
# Confirm capacity and ensure the directory and Compose project are new.
docker compose -p mcpz-private -f deploy/gateway/compose.bootstrap.yml config --quiet
docker compose -p mcpz-private -f deploy/gateway/compose.bootstrap.yml up --detach --wait
docker compose -p mcpz-private -f deploy/gateway/compose.bootstrap.yml exec -T mcpz python -m ssh_mcp_bridge.admin ready
```

Verify actual engine isolation (network none, no published port, no Docker socket,
read-only root, non-root, CPU/RAM/swap/PID/log rotation caps) and existing workload
health. Test an initial state backup and verify it. To undo only this isolated
installation, use its own Compose project `down` without deleting backup/state
files, then confirm existing services are unchanged. No production service
restart or firewall change is part of this bootstrap. Real IdP configuration,
TLS ingress and staged read-only target enrollment remain separate reviewed
steps below; a healthy inert container is **not** a successful remote client
connection or approval for real management operations.

## 1. Prepare the gateway host

Keep a second, separate SSH login to every server open during rollout. MCPZ is
never the only way in: do not remove your own key or your provider's console.

| Direction | Allow |
| --- | --- |
| Inbound | 443 (clients, operators); 80 only for certificate renewal; 22 only from your own addresses |
| Outbound | 443 to the identity provider; SSH to the registered servers; DNS |

Port 8080 is bound to loopback. Do not publish it on another address: ports
published by Docker bypass `ufw`. Test the firewall rules from another machine.

```bash
install -d -m 0700 -o 1000 -g 1000 runtime runtime/ssh runtime/state runtime/backups
```

The container runs as UID 1000; set `MCPZ_UID` and `MCPZ_GID` to change that.

- `runtime/ssh/`: one dedicated key per server and the separate approval signing
  key, mode 0600, owned by that UID. In `config.yaml` they are
  `/run/mcpz/ssh/<name>`.
- `config.yaml`: [inventory and pinned host keys](SSH_INVENTORY.md),
  [remote authentication](REMOTE_AUTH.md), [approval](APPROVAL_GATE.md) and
  [dashboard](DASHBOARD.md). Start with `writes_enabled: false`, only `viewer`
  grants, `host: 0.0.0.0` (inside the container) and
  `trusted_proxy_ips: [172.30.87.1]`. It must be readable by the container user.
- TLS: adapt `deploy/gateway/nginx.example.conf`. If that subnet is taken, set
  `MCPZ_SUBNET` and change `trusted_proxy_ips` to its first address.

## 2. Check and start

```bash
deploy/gateway/preflight.sh .
```

It changes nothing. It fails on less than 768 MiB available memory, less than 3 GiB
free disk, an occupied port, or readable keys. Existing services take precedence:
if it fails, do not stop them to make room.

```bash
docker compose build
```

```bash
docker compose up --detach --wait
```

`--wait` succeeds only when MCPZ can write its state and run jobs. Limits are
512 MiB memory without swap, one CPU, 128 processes and 30 MB of logs. Check from
another machine: `/health` is 200, `/mcp` without a token is 401, `/ready` is 404.

## 3. Roll out in stages

Move on only when every check in the stage has passed.

1. **Isolated.** One disposable server with nothing on it. Install the
   [target helpers](LEAST_PRIVILEGE.md) and a small
   [target policy](TARGET_OPERATIONS.md). Try reads, one approved change, a
   rejected plan, `STOP_WRITES`, and a backup with restore.
2. **Read-only.** Register real servers with `viewer` grants and writes off. Run
   for at least a week. Check memory, disk, and that the audit shows only expected
   people and operations.
3. **Approved writes.** One server and one low-risk operation at a time: add it to
   that server's `/etc/mcpz/operations.json`, grant `operator` and `approver` to
   different people, then set `writes_enabled: true`.

Leave anything you do not need out of the target policy. A missing section denies
that whole area.

## Backups

```bash
docker compose exec -T mcpz python -m ssh_mcp_bridge.admin backup "/var/backups/mcpz/$(date -u +%Y%m%dT%H%M%SZ).db"
```

Run it daily and before every upgrade. It is a consistent online copy, verified
after writing. Copy it off the host encrypted, and delete old copies yourself.
Back up `config.yaml` and `runtime/ssh` separately and encrypted: they hold
credentials and are not part of this file.

```bash
docker compose exec -T mcpz python -m ssh_mcp_bridge.admin export-audit
```

```bash
docker compose exec -T mcpz python -m ssh_mcp_bridge.admin prune --days 90
```

Export before pruning. Jobs with an unknown outcome are never pruned.

## Upgrade and roll back

1. Read the release notes, take a backup, and keep the running version:
   `docker tag mcpz:local mcpz:previous`.
2. Install newer target helpers first if the notes say so; old helpers reject
   operations they do not know.
3. Build, then start with `--wait`. If it fails or a check fails:

```bash
MCPZ_IMAGE=mcpz:previous docker compose up --detach --wait
```

If the new version migrated the database, the old one refuses to start. Restore
the backup as well. Recent approvals and history are then lost, so check running
work on the servers first.

## Restore

1. `docker compose stop mcpz`
2. Move `runtime/state/state.db*` to a private directory. Do not delete it yet.
3. `install -m 0600 -o 1000 -g 1000 runtime/backups/FILE.db runtime/state/state.db`
4. Start with `--wait`. Interrupted jobs become `outcome_unknown`, and queued ones
   are cancelled. Nothing is replayed.

## Emergency stop and manual recovery

| Need | Do |
| --- | --- |
| Stop all changes now | `touch runtime/state/STOP_WRITES` as the container user |
| Stop changes on one server | As root there: `touch /etc/mcpz/STOP_WRITES` |
| Cut MCPZ off from a server | Empty `/etc/ssh/authorized_keys/mcpz-agent` there, then end its sessions |
| Stop MCPZ | `docker compose stop mcpz`; workloads on the servers keep running |
| Stolen client token | Remove the grant and restart; revoke it at the identity provider |

For a job in `outcome_unknown`, log in over your own SSH access, compare the server
with the plan shown in the dashboard, and fix it by hand. Target backups are under
`/var/lib/mcpz-target/`. Do not approve the same change again until you know.

## Owner rollout acceptance record (Refs #27)

Record the following without hostnames, IPs, credentials, key fingerprints,
tokens or private audit contents in GitHub. Use an isolated non-production
gateway and disposable target with no existing workloads first. If any check
fails or the environment cannot be isolated, stop and leave production alone.

| Gate | Required evidence |
| --- | --- |
| Authorization | Owner approval for this specific environment and scope; separate approval for production and publishing |
| Release | Exact validated staging SHA, main merge SHA, reviewed release notes and image identifier |
| Capacity | Preflight passes: at least 768 MiB memory headroom, 3 GiB disk, dedicated port, no conflicts; record resource numbers only |
| Isolation | Private directory/keys, non-root, no privileged mode or Docker socket, loopback app port; existing services unchanged |
| Network | Verify TLS/certificate, firewall and egress from independent client; /health 200, unauthenticated /mcp 401, external /ready 404 |
| Read-only | Verify expected aliases only, valid read, denied write; check resource and audit during observation window |
| Approved write | Distinct human approves one reversible disposable-target operation; before approval/rejection/replay produce no side effect |
| Recovery | Emergency stop, direct SSH recovery path, encrypted off-site backup and restore tested; rollback to prior healthy image/state |
| Sign-off | Any failures/limitations noted, test-only grants revoked, no production access until owner separately approves |

The fixture rehearses capacity, private directories, container limits, TLS entry,
bad upgrade rejection, rollback, restore and clean stop. Actual host capacity,
network/firewall, real provider authentication, off-site backup, and staged
observation cannot be inferred from that test. Keep the release candidate
version from [release notes](releases/3.0.0rc1.md) until release approval.
