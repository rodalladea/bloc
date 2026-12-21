# Realm OIDC signing operations

The v0.8.0 issuer remains evaluation only. Do not expose this issuer to relying
parties until integrated authentication, MFA, rotation, recovery, protocol conformance,
and the maintainer's security review have passed. The procedures below describe the
current operator interface; they are not a production-readiness claim.

A realm's issuer is the configured canonical HTTPS origin followed by
`/realms/{realm_id}`. Relying parties persist the issuer and pairwise subject as
account identifiers. Preserve the canonical origin and back up the database,
including the realm subject mappings and signing registry. Changing the origin or
losing mappings can disconnect external accounts.

## Interpreting the v0.11.0 comparison

The static discovery Basic run on PostgreSQL 17 covered 35 module names.
Two passed, three were skipped, one failed after finishing and 27 were
interrupted with a failure. Two more were interrupted without a result
after a local HTTP 400. Authorization denial does not exercise later token,
code reuse or UserInfo checks. The [client profile](oidc-client-setup.md)
explains the PKCE and client authentication differences. Preserve admission
limits and exact callback checks when diagnosing failures.

Use the [local test instructions](../README.md) for separate controls.
The live issuer exercise includes MFA, both approval modes, guarded rotation,
restore and simulated compromise notifications. These controls do not grant
official plan acceptance or substitute for the maintainer's live review.

## Mounted keys and operator access

Issuer signing keys are separate from MFA encryption keys. Supply an operator-owned,
read-only UTF-8 file through `BLOC_OIDC_KEYRING_FILE` to both serving replicas and
operator commands. Its format is an object with `format_version: 1` and a `keys`
array; each entry has `realm_id`, `kid`, and `private_key_pem`. The PEM is an RSA
private key. Use distinct RSA keys for distinct key IDs. Protect the file and its
backups as secrets; never place private keys in source control, audit logs, tickets,
or screenshots. Deploy matching key files to all serving replicas before activation.

The operator command also needs the existing `BLOC_DATABASE_URL_FILE` and
`BLOC_DATABASE_CA_FILE`, with an operator database credential. Supply a public JWK
file containing `kty`, `kid`, `alg`, `use`, `n`, and `e` for the corresponding
key. The supported values are `RSA`, `RS256`, and `sig`; never include private JWK
fields. The command checks that the mounted private key signs a challenge that the
public JWK verifies. The registry stores the public JWK and a digest of the mounted
PEM, not the PEM itself. Treat the digest as sensitive and do not disclose it.

## Normal provisioning and rollover

1. Initialize a new realm's first key with the operator command below. Confirm that
   all serving replicas have loaded the matching keyring before setting the flag.
2. Stage the successor and deploy its private key to all replicas. Its public JWK
   appears in the realm JWKS alongside the active key. Wait at least 120 seconds
   after publication; relying parties with longer key-cache refresh intervals may
   require a longer window.
3. Activate using the current expected generation and the confirmation flag only
   after verifying every serving replica has matching material. A stale generation,
   missing confirmation, missing material, mismatched key or early activation is
   refused. Activation switches the key and increments the generation atomically.
4. Keep the predecessor public key available through the expiry of its last ID
   token plus 60 seconds. Writers without matching active private material fail
   issuance without consuming an otherwise valid authorization code. Remove old
   private material only after the transition and operational verification.

```sh
bloc oidc keys initialize --realm-id REALM_UUID --kid KEY_ID --jwk-file PUBLIC_JWK_FILE --expected-generation 0 --confirm-replicas-restarted
bloc oidc keys stage --realm-id REALM_UUID --kid NEXT_KEY_ID --jwk-file NEXT_PUBLIC_JWK_FILE --expected-generation CURRENT_GENERATION
bloc oidc keys activate --realm-id REALM_UUID --kid NEXT_KEY_ID --jwk-file NEXT_PUBLIC_JWK_FILE --expected-generation CURRENT_GENERATION --confirm-replicas-restarted
```

Run `bloc oidc keys status --realm-id REALM_UUID` to inspect the active kid,
generation, issuance fence and key status without exposing key fingerprints.
The generation and active kid are operator state, not client-supplied authority.
Record the transition in the installation's change procedure. The database audit
records the signing transition without private key material or bearer credentials.

## Restore

Follow the installation's existing backup and restore procedure and invoke
`bloc admin invalidate-access` before reopening access. This invalidates existing
sessions, forms, interactions, codes and access tokens. OIDC signing authority remains
fenced even after administrator recovery; subject mappings remain intact.

Reconcile the mounted active private key and registry after the installation recovery
fence is cleared. This command loads the keyring, signs and verifies a challenge
against the registry JWK, checks the stored key fingerprint and expected generation,
and only then reopens issuance at the next generation:

```sh
bloc oidc keys reconcile --realm-id REALM_UUID --expected-generation CURRENT_GENERATION
```

Distribute matching material to all serving replicas and verify issuance and JWKS
from each. A stale generation, a missing or mismatched key, a compromised active
key or an uncleared installation recovery fence prevents reconciliation. Never
restore an old database backup and resume issuance without the invalidation and
reconciliation steps.

Administrator recovery also advances the realm TOTP replay fence through the
current time step plus one. During verification, wait for a later authenticator
code before retrying realm MFA; do not reset the replay counter. Follow the
[administrator restore procedure](administrator-access.md#backup-and-restore)
and keep ingress fenced until recovery and replica checks are complete.

## Emergency signing-key compromise

Immediately disable issuance for the affected realm with the current generation:

```sh
bloc oidc keys compromise --realm-id REALM_UUID --expected-generation CURRENT_GENERATION
```

The command closes signing authority, advances its generation, marks the key
compromised and records an audit event. The compromised key is removed from the
published JWKS and cannot be returned to normal rollover as verify-only. Do not
reopen the issuer using the ordinary rollover or restore procedure. Escalate the
incident, preserve relevant evidence without copying private keys, and follow the
installation's incident response plan.

**Notify every affected relying party explicitly.** A relying party may cache the
compromised public key and may retain application sessions or already-issued ID
tokens. Ask each relying party to invalidate the affected cached key and evaluate
its own sessions. bloc cannot revoke a session already created by a relying party.
Coordinate replacement signing material and a reviewed recovery plan before
resuming service.
