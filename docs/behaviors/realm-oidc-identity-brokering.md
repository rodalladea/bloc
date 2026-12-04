# Realm OIDC identity brokering

Status: agreed. The maintainer confirmed the product scope and accepted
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

| Scenario | Planned fixture proof in the realm_oidc target | Coverage |
| --- | --- | --- |
| broker-provider | broker_c01–broker_c09 | Pending verification |
| broker-return | broker_c10–broker_c19 | Pending verification |
| broker-ownership | broker_c20–broker_c27 | Pending verification |
| broker-application | broker_c28–broker_c37 | Pending verification |
| broker-linked-accounts | broker_c39–broker_c42 | Pending verification |
| broker-supervised-recovery | broker_c38 | Pending verification |
