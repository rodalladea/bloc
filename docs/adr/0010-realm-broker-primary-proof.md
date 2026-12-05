# 0010. Primary proof for brokered realm sign-in

Status: accepted design, 2026-12-03. Implementation and interoperability proofs are tracked separately.

## Context

A realm user who signs in through a corporate provider may have no local password.
Earlier session and MFA operations require a credential version and password
verification time. The session seed trigger even supplies that time for a missing
value. The broker needs to preserve which method authenticated a user throughout
MFA, application sign-in and account maintenance.

The maintainer accepted supervised recovery and a separate primary-proof record.
[projects/bloc/.design/realm-broker-session-authority-rfc.md](https://drive.catap.io/s/24c13732f9478655a99ae9cd3eac7dcbdf7ece27d9edd394?file=53798fc23df590edc8e5cd56ff00a07e6586fe26f311ba93)
records the schema, populated upgrade, recovery alternatives and revocation matrix.
The [behavior record](../behaviors/realm-oidc-identity-brokering.md) maps the product agreement.

## Decision

A realm/user-owned primary proof records either a password verification with
its credential version or a broker authentication with its link incarnation and
provider revocation generation. The broker retains signed upstream freshness
evidence when available. Full sessions and restricted flows reference that proof.
Local factor evidence and purpose-bound fresh reauthentication remain distinct.
The source is rechecked in the same guarded transaction as each authority change.

Changes to a registration invalidate pending attempts. Disable also invalidates
issued authority from that provider across replicas. Unlink invalidates authority
from that link. Independent password and other-provider sessions retain their own
lifecycles. A pending application sign-in is bound to its exact interaction
through the provider return and any required MFA.

A user who loses the only provider and local factor may use supervised replacement
when assisted recovery is enabled. An administrator verifies the person against
an independent record bound to that local account, reauthenticates and authorizes
a designated replacement provider. The person proves fresh control at that provider
and enrolls and demonstrates a permitted local factor. A purpose-bound, one-time
recovery grant limits the flow. Completion revokes the old authority, records the
audit, and requires a new sign-in. A provider outage, matching email, lost factor
or ordinary first-activation link cannot authorize replacement.

## Alternatives and consequences

Copying the proof into every session and restricted flow saves a join, but each
child flow and session rotation must then replicate the source and its revocation
rules. A shared proof permits one current-source check across those transitions.

Restoring the original corporate identity is possible when its provider remains
available. Requiring that route strands users when a provider is retired. A factor
recovery code alone supplies insufficient evidence to replace a primary identity.

Historical password evidence keeps its original timestamps and versions. End
pending pre-upgrade restricted flows and temporary recovery grants and preserve
enrolled factors. Existing consent and stable pairwise subjects survive changes of
sign-in method. An issued ID token remains verifiable for its original lifetime.
The external application manages any session it has already established. Review the
two employee journeys and emergency disable with real Keycloak before enabling a pilot.
