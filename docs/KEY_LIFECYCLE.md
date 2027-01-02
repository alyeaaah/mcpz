# Ed25519 key lifecycle (operator controlled)

Keys are generated in the private gateway state directory, under keys/
with UUID file names, owner-only mode 0600 and private parent directory.
Only public key, SHA256 fingerprint, key ID, purpose, scope, state and
timestamps are stored in SQLite schema v3. No private SSH, deployment,
CI, or approval-signing key is ever stored in the database or returned
to MCP. Keep the signing key separately provisioned as described in
[least privilege](LEAST_PRIVILEGE.md).

Operator-local CLI (locked Python environment, service owner UID):
```bash
python -m ssh_mcp_bridge.storage.keys --state /var/lib/mcpz/state.db generate ssh example-target
python -m ssh_mcp_bridge.storage.keys --state /var/lib/mcpz/state.db generate repository example/repository
python -m ssh_mcp_bridge.storage.keys --state /var/lib/mcpz/state.db generate ci example/repository
python -m ssh_mcp_bridge.storage.keys --state /var/lib/mcpz/state.db list
```

Separate keys by purpose and exact alias or repository. Only SSH-scoped
keys can enter the authorized_keys rotation workflow. Repository and CI
public keys are provisioned separately by the operator into the
appropriate scoped provider settings; Git deployment/CI feature work
remains outside this security batch. Never configure a repository/CI
private key as an SSH target credential.

## Bootstrap and rotation

1. Bootstrap a generated SSH public key through the independent operator
   console following the least-privilege guide. An existing owner-only
   Ed25519 key may explicitly be adopted with `adopt-ssh ALIAS PATH`.
   This creates a managed copy; protect and retire the old filesystem
   copy after verified migration. Set inventory private_key_path to
   /var/lib/mcpz/keys/<key ID> (actual state directory as configured).
   Use local `verify-enrolled KEY_ID --config /app/config.yaml` to
   perform an independent fresh pinned SSH handshake, then mark active.
2. Generate a new scoped key, with status pending. Explicit operator
   and approver grants for key.enroll/key.revoke are required. A client
   can only create a typed plan via plan_key_rotation or REST
   /api/v1/key-plans using key IDs. Independently approve key.enroll.
   Root target helper verifies signed proof, exact alias, authorized-key
   file digest and expiry, creates a root-only backup, then atomically
   adds only the restricted public key. No private data is transmitted.
3. The worker opens a **new SSH connection** with the new private key
   and performs a fixed read-only check against the independently pinned
   target. Mark new active/verified only on success. If verification
   fails, keep old access; report outcome_unknown, stop and inspect
   public key metadata/target backup via operator channel. Never revoke
   the old key automatically.
4. Stop gateway and select new key ID in private inventory, restart and
   verify. Prepare a separate key.revoke plan with old and replacement
   IDs. Gateway requires same host/purpose, distinct active/tested
   replacement and inventory actually selecting it; retest replacement
   before sending signed proof. Target refuses removing the last key
   or revoking if replacement is absent. Backup prior authorized_keys,
   atomically remove old restricted key, mark old revoked on success.
   Existing old SSH sessions require operator termination; never assume
   deleting a key disconnects a session. Confirm fresh old auth fails.
5. Keep verified private rollback backup outside repo, encrypted and
   time-limited; retain target root-only authorized key backups and
   replay markers until approval proof expiry plus recovery window.
   Explicit operator restoration only; do not automatically roll back
   over unexpected external changes. Never re-enable revoked keys
   implicitly. Retire old private file via operator-controlled secure
   storage/retention, not a model tool.

## Host fingerprint rotation

Obtain host public key and expected fingerprint through an independently
authenticated console or trusted control plane. The offline
`verify-host-pin PUBLIC_FILE EXPECTED_SHA256_PIN` CLI checks those inputs
without network discovery or modifying trust. Stop gateway, independently
verify the new host key, update private inventory pin, restart and test.
Never trust ssh-keyscan output alone, auto-add unknown hosts or disable
verification. An unknown fingerprint fails before authentication.
Rollback only to a separately verified previous host key/pin.

## Verification

Local tests use synthetically generated keys for ownership, distinct
purposes/scopes, private-material exclusion, offline pin match/mismatch,
untested replacement denial, signed authorized-key update and backup.
The disposable Ubuntu CI fixture exercises actual approved key enrollment,
new pinned login, switch, approved revoke and old-key failure. No live
VPS, provider keys or repository deployment is used.
