# 0009 · Realm OIDC issuer identity and signing authority

Status: proposed for implementation, 2026-11-29.

## Context

The maintainer selected external realm sign-in as the next milestone and delegated
the subject and signing-profile decisions after agreeing the consent behavior.
Relying parties persist an account under the issuer and subject. Changing either
after integration can disconnect an application account from its owner. The
first consumer is a reference confidential web client. See the
[agreed behavior](../behaviors/realm-oidc-sign-in.md) and
[projects/bloc/.design/realm-oidc-sign-in.md](https://drive.catap.io/s/24c13732f9478655a99ae9cd3eac7dcbdf7ece27d9edd394?file=90428d089094b3710f0a96a28c85c7228fb267185dd6f16f).

## Decision

Use the canonical HTTPS origin plus `/realms/{realm_id}` as the issuer.
Select pairwise subjects. Store a randomly generated UUID once per immutable
realm-user identity and sector, with uniqueness for both the tuple and subject.
Use the canonical ASCII host of the registered redirect URIs as the sector.
Require one host per registration and freeze it on first enablement. The same
host can serve several clients. Each still has independent scopes and grants.
Preserve mappings through consent revocation, key rotation and restore.

For signing, use dedicated operator-provisioned keys, distinct from MFA
material. A per-realm PostgreSQL registry holds public keys, the active kid,
and a monotonic generation. During normal rollover publish the successor for
at least 120 seconds and confirm serving replicas have matching material before
activation. Fence issuance against the active generation. A missing active key
leaves the code redeemable on a ready writer. Retain the predecessor's public
key through its last issued token's expiry plus 60 seconds. Restore requires
reconciling mounted material and registry state before resuming issuance.

## Alternatives and consequences

A public realm-wide subject simplifies deliberate cross-application matching
and also enables unrelated applications to match accounts by default. The
first integration needs stable identity within its own sector. A stored
pairwise mapping meets that need without a long-lived derivation secret.
Backups must preserve mappings. Sharing an authorized email address can still
allow applications to associate accounts.

The test client cached a JWKS containing only the old key. After immediate
activation it failed to verify the successor. With a 120-second prepublication
guard it accepted the successor on the first attempt on both writers. Operator
deployments may need a longer window for other clients. A full provider
conformance run and the real bloc operator and restore procedures remain part
of implementation acceptance. See
[projects/bloc/.checks/realm-oidc-reference-report.md](https://drive.catap.io/s/24c13732f9478655a99ae9cd3eac7dcbdf7ece27d9edd394?file=2bb2019612da9ff576f8b5522475affdbfb51bfea15d8ff2)
and [OpenID Connect Core §8.1](https://openid.net/specs/openid-connect-core-1_0.html#PairwiseAlg).
