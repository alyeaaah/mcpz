# Version 1 SSH inventory (MCPZ)

The examples intentionally start with zero targets. Only an operator may
enroll a target in the private runtime config (never commit this config).
Use a lowercase alias that does not encode host addresses or secrets.
For each target, generate a different key outside the repository, install
only its public key on that target, and give the MCPZ process owner a
regular, non-linked private key file with mode 0600. Do not mount a shared
host SSH directory or Docker socket. The Compose runtime SSH mount is
read-only. A self-hosted target uses its own dedicated key and an explicit
inventory address reachable from the container; localhost in the container
is not the host OS. Do not use host network or privileged mode.

Example shape (replace both placeholders offline before starting):

```yaml
inventory_version: 1
hosts:
  - name: example-target
    host: server.example.invalid
    username: mcpz
    private_key_path: /home/mcpuser/.ssh/example-target
    host_key_fingerprint: SHA256:REPLACE_WITH_VERIFIED_PIN
    execution_mode: exec
```

Obtain the SSH server's public host key via an independently authenticated
operator channel (for example, physical/VM console), and use
`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256` there.
Never treat unauthenticated network discovery as trust. MCPZ checks the
exact pin before sending authentication; mismatch, missing pin and unknown
alias fail closed. No fallback to password, agent, ambient key, TOFU or
unverified key. The application does not request SSH forwarding; require
`DisableForwarding yes`, `PermitTTY no`, key-only authentication and a
non-root dedicated account on the remote sshd (further constrained by #12).
Discovery returns aliases only. Treat legacy interactive shell and file
transfer as unavailable for deployment until the remaining policy issues
are accepted.

Migration: stop MCPZ, back up the operator-only config and host keys
securely, set inventory_version, replace password entries with distinct
key paths, verify fingerprints out of band, and restart. For host-key
rotation, stop MCPZ (close existing pooled sessions), verify the new pin
independently, replace it in the private config and restart. Rollback means
restoring a previously verified key and matching pin, never disabling
verification. Run `python -m pytest tests/test_ssh_inventory.py` with the
locked environment and `ci/ssh-fixture/run.sh` (Docker, synthetic keys)
for verification.
