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
