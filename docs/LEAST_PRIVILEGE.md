# Target least-privilege bootstrap (manual, not deployed)

The gateway is never remotely root and must never mount the Docker
socket, join a Docker group, share a whole host SSH directory, run a
privileged container or obtain broad sudo. Arbitrary scripts, `docker exec`,
host mounts/namespaces and unlisted packages, services or projects are not
supported operations. Privileged adapters are approved SSH key
enrollment/revocation, a fixed restart of mcpz-managed.service, scoped file
replacement, and the closed [typed operation catalog](TARGET_OPERATIONS.md),
which each target allowlists in `/etc/mcpz/operations.json`. Every target must
independently opt in.

## Install offline as the VPS operator

Review `deploy/target/` from a validated release. On each disposable
or subsequently authorized target:
- Prepare a dedicated non-root user `mcpz-agent`, no sudo/docker or
  other supplemental privileged groups, key-only SSH and a shell
  suitable for ForceCommand (e.g. /bin/sh). Do not grant root login.
- Install the reviewed Python scripts as root:root 0755 at
  /usr/local/libexec/mcpz/dispatch, /usr/local/libexec/mcpz/privileged,
  /usr/local/libexec/mcpz/read_logs.py, and
  /usr/local/libexec/mcpz/system_inventory.py, and
  /usr/local/libexec/mcpz/read_files.py and
  /usr/local/libexec/mcpz/write_files.py, plus operations.py and every
  ops_*.py file in the same directory, with root-owned non-writable
  parent directories. Ubuntu needs Python 3,
  OpenSSL, sudo and systemd on the destination. Do not install the CI
  systemctl fixture stub on any real server.
  For upgrades, install the reviewed helpers and roots config before the
  gateway release; older target helpers reject new fixed operations. Rollback
  by reverting the gateway release and removing only the corresponding newer
  sudoers entries and dispatcher mappings; no database migration is used.
- Install mcpz-agent.sudoers as root:root 0440 at
  /etc/sudoers.d/mcpz-agent; validate via visudo -cf /etc/sudoers.
  Exact allowed arguments are state, restart, key-state, key-enroll,
  key-revoke, read-logs, system-inventory, read-file, stage-file, file-write, op-query, op-plan and op-apply, all to this fixed helper, no shell or generic
  commands. `read-logs` accepts only bounded JSON selectors and reads
  fixed log sources; it never accepts a path or unit name from the caller.
  `read-file` accepts paths only under `/etc/mcpz/file-roots.json` read roots.
  Install that file root:root 0600 with exact absolute, canonical directories.
  `write_roots` are only for existing regular files that MCPZ may replace after
  approval; create no broad root such as `/`, `/etc`, or a home directory.
  Never include credential, key, environment, or secret paths in either list.
  The gateway's `writes_enabled` kill switch, an operator `files.write` grant,
  a separate approver grant, and the independent signing key are all required.
  The file plan binds the source digest, remote path, and current target digest;
  the source is rechecked before staging and the root helper rechecks the target
  immediately before atomic replacement. A root-only backup is retained, and
  failed replacement restores the previous bytes.
  Use a clean user without
  other sudo rules; validate with sudo -l -U mcpz-agent.
- Add the provided sshd Match block at the **end** of reviewed
  sshd_config (not ahead of global-only directives); ensure global
  PermitRootLogin no, PermitUserEnvironment no and no unsafe AcceptEnv
  patterns. Use root-owned /etc/ssh/authorized_keys/mcpz-agent with
  mode 0644 and an independently provisioned public key using restrict.
  Check sshd -t and effective sshd -T -C user=mcpz-agent,host=fixture,addr=127.0.0.1,
  then reload only through an established operator recovery channel.
  ForceCommand is not enough on its own: explicitly disable forwarding,
  PTY, user RC, passwords and tunnel. Consult the OpenSSH sshd_config
  and Ubuntu sudoers manuals.
- Root creates /etc/mcpz (0755) and /var/lib/mcpz-target (0700).
  Store exact enrolled alias in root-owned /etc/mcpz/target-alias, and
  a separately provisioned Ed25519 approval **public** key as
  /etc/mcpz/approval-public.pem. Keep private signing key only in the
  gateway's private runtime (owner-only 0600, separate from target SSH
  private keys). Only public material is copied to targets.
- Independently review /etc/systemd/system/mcpz-managed.service
  and every executable/config referenced by it: root-controlled,
  no user-writable scripts/config/paths; no drop-ins. The helper
  refuses other unit paths, unloaded/inactive units and unexpected
  state. Do not rename an arbitrary privileged service to fit this
  interface. The root-owned helper serializes its own restarts;
  external root/systemd actions are outside its lock, so reconcile
  concurrent operational changes rather than assuming atomic systemd CAS.

## Gateway config & approval

Set `privileged_operations: true` only for the enrolled alias using
username mcpz-agent, versioned pin, and its dedicated SSH key.
Security config `approval_signing_key_path` names the absolute path
of the separate owner-only Ed25519 PKCS8 PEM private key, for example
/home/mcpuser/.ssh/approval-signer.pem; no material is committed.
Provision its public counterpart via the independent operator channel.
Use the separate approval audience, grants, and default-deny
`writes_enabled: false` in [approval gate](APPROVAL_GATE.md).

The gateway checks durable consumed approval and target baseline again
before signing a short-lived capability binding exact alias, baseline,
job UUID, expiry and fixed operation. It is sent on bounded SSH stdin,
not argv or logs. Stolen SSH key alone cannot mint an approval proof.
Root helper independently verifies Ed25519, expiry, alias, baseline,
and a root-owned durable single-use marker before restarting the fixed
unit. Replaying after success or uncertainty is rejected. This is not a
defense against a fully compromised gateway process or malicious root;
protect both credential types and operator identities.

## Revocation & rollback

Keep writes disabled until final validated release and operator review.
For emergency stop create STOP_WRITES in gateway state and/or root
/etc/mcpz; revoke the authorized SSH key and signer public key, close
gateway sessions, terminate existing target user sessions via the
operator console, and reconcile outstanding jobs. Removing a key
does not kill an existing SSH session. Restore previous verified
sshd/sudo rules only through the operator channel, never enable broad
root access as rollback. Retain target replay markers at least through
their proof validity window; safely remove expired markers under
operator-controlled retention (prefer >=24 h). Never delete active
markers or restore a stale replay store while old proofs are valid. The helper
refuses new mutations at 4096 replay markers and key changes at 256 key backups;
export and prune expired markers and old backups via the independent operator
channel. File staging is serialized to enforce aggregate quotas. Do not purge
uncertain operation evidence.

## Verification

Local tests exercise exact dispatcher and real OpenSSL signature
verification with synthetic key pairs; root ownership/actual sudo
and SSH revocation require the disposable Ubuntu fixture. Batch CI
installs the same root helper, sudoers and SSH match rules in an
internal Docker network, a **synthetic** systemctl implementation
and ephemeral keys. Assert approved restart changes counter once,
reject injection, raw sudo/Docker/SFTP/forwarding, invalid/replayed
proof and revoked credential. Approved key rotation additionally tests a fresh new-key connection before revoke; see [key lifecycle](KEY_LIFECYCLE.md). No real VPS, workload or production
deployment is used.
