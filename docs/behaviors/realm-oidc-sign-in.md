# Realm OIDC sign-in

The v0.8.0 issuer and v0.9.0 application setup remain under evaluation. The maintainer
confirmed per-application approval mode, scope limits, remembered consent,
self-service revocation and reuse of a compliant realm session on 2026-11-29.
Protocol and operator choices are proposed in [ADR 0009](../adr/0009-realm-oidc-issuer.md).

## Scope

A confidential web application recognizes a realm user after a code exchange
with S256 PKCE. The evaluation client runs on a separate origin. The initial
profile covers sign-in and UserInfo. Offline access, public clients and
federated logout remain later roadmap work.

## Scenarios and verification

Each row is a Given/When/Then example. The coverage column identifies author tests.
The [historical independent report at projects/bloc/.checks/realm-oidc-sign-in.verified.md](https://drive.catap.io/s/24c13732f9478655a99ae9cd3eac7dcbdf7ece27d9edd394?file=f6ae5a36902e6d40ffa2a541c43e4b5fb502f8ff1a56814d)
proved 40 of 43 criteria. Keep that count separate from the v0.11.0
candidate. Its `oidc_c38` exercises the integrated reference client on both
database majors. Official acceptance and running maintainer review remain open.

| ID | Given | When | Then | Integrated evidence |
|---|---|---|---|---|
| realm-oidc-01 | A newly registered client | The administrator opens settings | It starts disabled with individual consent and identifier-only access | `tests/realm_oidc.rs::oidc_c02` on PostgreSQL 17 and 18; `browser_oidc_applications` on PostgreSQL 17 verifies the live HTTPS flow and grouped controls at 1280 and 390 pixels |
| realm-oidc-02 | An enabled client with administrative approval | A compliant realm session requests permitted sign-in | The client receives a code without an individual prompt | `oidc_c10`; `browser_oidc_reference` admin mode |
| realm-oidc-03 | Individual consent is required | The user approves the first request and returns with the same scopes | The next ordinary request reuses the grant and session | `oidc_c16`, `oidc_c17` |
| realm-oidc-04 | Only the identifier is approved | The user refuses an additional email request | The client receives access_denied and the previous grant still works | `oidc_c18` |
| realm-oidc-05 | The administrator enables name and email | The client requests both and the user approves | UserInfo returns the subject, available name and email with the actual verification status | `oidc_c16`, `oidc_c30` |
| realm-oidc-06 | Email is disabled for a client | The client requests email | The client receives invalid_scope | `oidc_c09` |
| realm-oidc-07 | One account uses clients on two redirect hosts | Both clients authenticate it | Each sector has a stable, distinct subject. Two clients on the same host receive the same subject | `oidc_c32`; `browser_oidc_reference` restore (lifecycle coverage under review) |
| realm-oidc-08 | A grant, pending code and access token exist | The user revokes the grant in My Account | The old code and UserInfo token fail. The user stays signed in and can consent again | `oidc_c22`, `oidc_c23`, `oidc_c24` |
| realm-oidc-09 | No compliant session or grant is available | The client requests silent authorization | It receives login_required or consent_required according to the missing prerequisite | `oidc_c11` |
| realm-oidc-10 | Two serving replicas receive the same valid code | Both attempt redemption | Only one returns tokens | `oidc_c29` (two service processes) |
| realm-oidc-11 | An administrator changes mode or disables a client | An older consent form, code or token is presented | The new policy applies immediately and old authority cannot be restored by re-enabling | `oidc_c25`; `browser_oidc_applications` |
| realm-oidc-12 | A valid request needs password and MFA | The user completes realm authentication or cancels | Completion resumes the bound request exactly once. Cancellation yields no code | `oidc_c13`, `oidc_c14`; `browser_oidc_reference` |
| realm-oidc-13 | A callback is unregistered or belongs to another realm | The client starts authorization | The browser sees a local error without a redirect to that callback | `oidc_c08` |
| realm-oidc-14 | A successor signing key is staged | The operator activates it after the minimum window | A warm RP accepts the new signatures and can verify unexpired predecessor tokens | `oidc_c33`, `oidc_c35`; `browser_oidc_reference` warm RP |
| realm-oidc-15 | An administrator registers or edits an application | They add redirect URLs, remove a middle entry and save | Reopening settings shows the remaining exact addresses in order. A rejected host keeps the submitted list available for correction | `browser_oidc_applications` |
| realm-oidc-16 | An administrator edits sign-in permissions | They choose an approval mode or open client credentials | The workspace picker supports keyboard selection. Credential rotation has its own disclosure. Without JavaScript, URLs and approval can be edited using the labeled HTML controls | `browser_oidc_applications` |
| realm-oidc-17 | An administrator has registered a web application | They open Client setup after the one-time secret handoff or revisit it from Settings | They can find the realm issuer and discovery document, download the client's non-secret configuration and follow the instructions for the first login. Enablement guidance reflects the saved sign-in setting. | `browser_oidc_applications` |

The reproducible reference checks, per-major results, and official condition
names are in
[projects/bloc/.checks/realm-oidc-reference.zip](https://drive.catap.io/s/24c13732f9478655a99ae9cd3eac7dcbdf7ece27d9edd394?file=95886494e56fd48f508d3a91ca675b3c833450330cbdc46c).
The
[projects/bloc/.design/realm-oidc-screens.html](https://drive.catap.io/s/24c13732f9478655a99ae9cd3eac7dcbdf7ece27d9edd394?file=68ade57fc56b15a06271a119129819bdfa4f93f74b29f99d)
walkthrough covers application settings, consent and My Account with synthetic
data. The maintainer's review of the running bloc integration follows these
examples and the [security requirements](../security.md).

## Authorization entry · agreed for v0.11.0

The maintainer confirmed the interoperability profile on 2026-12-16.
[ADR 0011](../adr/0011-authorization-form-entry.md) records its transport boundary.
The original issuer acceptance scenarios 01–14 and setup scenarios 15–17 remain separate.

| ID | Given | When | Then | Integrated proof in the realm_oidc target |
|---|---|---|---|---|
| realm-oidc-18 | One enabled confidential client and an exact callback | The browser uses query GET or form POST | Both return the same query response semantics with a 303, issuer and state. Missing S256 fails before silent login or approval checks | oidc_form_equivalence |
| realm-oidc-19 | An untrusted callback or ambiguous input | The caller mixes fields, repeats a decoded name, sends bad encoding or exceeds 16,384 encoded bytes | Local 400 without redirect or interaction. Exactly 16,384 bytes reach protocol validation | oidc_form_rejection |
| realm-oidc-20 | A form arrives from another site without a cookie | The browser starts sign-in or later submits consent | Browser binding, MFA, CSRF, policy and single use apply. Refusal returns access_denied | oidc_form_interaction, oidc_c13, oidc_c25 |
| realm-oidc-21 | An existing session | The client requests fresh authentication or permits reuse | The ID token reflects the satisfying event and nonce | oidc_form_freshness, oidc_c12 |
| realm-oidc-22 | Two replicas share one source budget | The caller changes methods after 20 attempts within 60 seconds | 429 and Retry-After. Responses retain no-store | oidc_authorize_shared_admission |
