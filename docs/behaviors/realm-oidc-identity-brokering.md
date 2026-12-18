# Realm OIDC identity brokering

Implemented for evaluation in v0.10.0. The maintainer confirmed the product scope and accepted
[ADR 0010](../adr/0010-realm-broker-primary-proof.md) on 2026-12-03.

## Agreement

The installation administrator can trust a corporate identity provider for one
realm and independently decide whether it may admit new employees. An existing
user controls linking to their own local account. A provider can authenticate a
primary method, while the realm retains control of local MFA, directory data,
application consent and revocation.

The precise acceptance examples, including the zero-effect rejection cases, are in
[projects/bloc/.tasks/realm-oidc-identity-brokering.md](https://drive.catap.io/s/24c13732f9478655a99ae9cd3eac7dcbdf7ece27d9edd394?file=2d95ccad925c66cbff8d425cc7c5506637483e0b0db2fa9d).
The binding interface and identity rules are in
[projects/bloc/.design/realm-oidc-identity-brokering.md](https://drive.catap.io/s/24c13732f9478655a99ae9cd3eac7dcbdf7ece27d9edd394?file=3242c6ef07913e46c727ad1c0dec4806e41ef6772e444c46).

## Scenarios

| ID | Given | When | Then |
| --- | --- | --- | --- |
| broker-provider | A realm has only local sign-in | Its administrator saves the first provider | The draft shows its exact callback, starts disabled and permits existing accounts only. |
| broker-return | A provider is enabled and the browser starts an authorization-code flow | The matching browser returns with valid state, nonce and signed identity | One exchange reaches the local continuation. A replay performs zero additional exchanges. |
| broker-ownership | Public registration is closed and the subject has no link | A validated provider is allowed to create users | A usable unique verified email permits one atomic user/link/audit commit. An existing email leads to independent proof and explicit confirmation. |
| broker-application | Two applications are pending and an enrolled factor is required | A linked user finishes the first application's provider return and local challenge | Only that interaction resumes under current application policy. A disable on another replica ends derived authority. |
| broker-linked-accounts | A user has an existing link | They request removal from My Account | Require fresh independent proof, applicable MFA and confirmation. Concurrent removals preserve a usable primary method. |
| broker-supervised-recovery | The sole provider and local factor are lost | An administrator independently verifies the owner and authorizes a specific replacement | The claimant proves the new primary and a permitted local factor in a restricted flow. Completion requires fresh sign-in. |

## Verification

The implementation checklist maps all 42 numbered criteria to individual fixture
proofs. Final acceptance also needs a maintainer review of both real Keycloak
journeys and emergency disable.
[projects/bloc/.checks/realm-oidc-identity-brokering.md](https://drive.catap.io/s/24c13732f9478655a99ae9cd3eac7dcbdf7ece27d9edd394?file=d4f2a8453828792ea5f5a4bb1ac321e87d164551a59d069b)

The [historical report at projects/bloc/.checks/realm-oidc-identity-brokering.verified.md](https://drive.catap.io/s/24c13732f9478655a99ae9cd3eac7dcbdf7ece27d9edd394?file=950e5965b16421def7cdd6b4234c0fc82d2bcaf280397159)
covers 42 of 42 automated checks on PostgreSQL 17 and 18 at
`743497a3117885cd485148646f4a439dbf9b067a`. Its verdict applies to that revision.

| Scenario | Fixture proof in the realm_oidc target | Coverage |
| --- | --- | --- |
| broker-provider | broker_c01–broker_c09 | Verified at 743497a3 |
| broker-return | broker_c10–broker_c19 | Verified at 743497a3 |
| broker-ownership | broker_c20–broker_c27 | Verified at 743497a3 |
| broker-application | broker_c28–broker_c37 | Verified at 743497a3 |
| broker-linked-accounts | broker_c39–broker_c42 | Verified at 743497a3 |
| broker-supervised-recovery | broker_c38 | Verified at 743497a3 |

## v0.11.0 interoperability controls

| Given | When | Then | Browser proof |
| --- | --- | --- | --- |
| Closed registration, first-login admission and required local MFA | A new employee signs in and an existing user proves ownership before linking | Only the new employee gets a new account. Matching email grants no access. Both applications verify their own code, state, tokens and UserInfo | `browser_oidc_two_clients` |
| Two tabs with different callback hosts | A finishes with individual approval or refuses and B proceeds separately | B uses administrative approval. Subjects remain stable within each sector and differ between sectors. Invalid or replayed provider returns yield no new codes | `browser_oidc_two_clients` |
| Live provider-derived authority and two serving replicas | An administrator disables an offline provider during exchange | Commit rechecks refuse issuance. An already issued bearer loses UserInfo access. Password and independent provider sessions survive. Re-enabling requires fresh authentication | `browser_oidc_provider_cutoff` |
