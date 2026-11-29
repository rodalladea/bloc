# Realm OIDC sign-in

Status: agreed product behavior, awaiting implementation. The maintainer
confirmed per-application approval mode, scope limits, remembered consent,
self-service revocation and reuse of a compliant realm session on 2026-11-29.
Protocol and operator choices are proposed in [ADR 0009](../adr/0009-realm-oidc-issuer.md).

## Scope

A confidential web application recognizes a realm user after a code exchange
with S256 PKCE. The evaluation client runs on a separate origin. The initial
profile covers sign-in and UserInfo. Offline access, public clients and
federated logout remain later roadmap work.

## Scenarios and verification

Each row is a Given/When/Then example. The coverage column refers exclusively
to the discovery artifacts. Every row still requires integrated bloc coverage.

| ID | Given | When | Then | Reference coverage |
|---|---|---|---|---|
| realm-oidc-01 | A newly registered client | The administrator opens settings | It starts disabled with individual consent and identifier-only access | Screen walkthrough |
| realm-oidc-02 | An enabled client with administrative approval | A compliant realm session requests permitted sign-in | The client receives a code without an individual prompt | Administrative approval scenario |
| realm-oidc-03 | Individual consent is required | The user approves the first request and returns with the same scopes | The next ordinary request reuses the grant and session | Existing grant scenario |
| realm-oidc-04 | Only the identifier is approved | The user refuses an additional email request | The client receives access_denied and the previous grant still works | Refusal scenario |
| realm-oidc-05 | The administrator enables name and email | The client requests both and the user approves | UserInfo returns the subject, available name and email with the actual verification status | Expansion scenario |
| realm-oidc-06 | Email is disabled for a client | The client requests email | The client receives invalid_scope | Scope allowlist scenario |
| realm-oidc-07 | One account uses clients on two redirect hosts | Both clients authenticate it | Each sector has a stable, distinct subject. Two clients on the same host receive the same subject | Pairwise subject scenario |
| realm-oidc-08 | A grant, pending code and access token exist | The user revokes the grant in My Account | The old code and UserInfo token fail. The user stays signed in and can consent again | Database revocation scenario and separate screen walkthrough |
| realm-oidc-09 | No compliant session or grant is available | The client requests silent authorization | It receives login_required or consent_required according to the missing prerequisite | Two silent-request scenarios |
| realm-oidc-10 | Two serving replicas receive the same valid code | Both attempt redemption | Only one returns tokens | Concurrent exchange scenario |
| realm-oidc-11 | An administrator changes mode or disables a client | An older consent form, code or token is presented | The new policy applies immediately and old authority cannot be restored by re-enabling | Pending product integration; preview covers confirmation |
| realm-oidc-12 | A valid request needs password and MFA | The user completes realm authentication or cancels | Completion resumes the bound request exactly once. Cancellation yields no code | Pending real realm integration |
| realm-oidc-13 | A callback is unregistered or belongs to another realm | The client starts authorization | The browser sees a local error without a redirect to that callback | Pending real realm integration |
| realm-oidc-14 | A successor signing key is staged | The operator activates it after the minimum window | A warm RP accepts the new signatures and can verify unexpired predecessor tokens | Guarded rotation and overlap scenarios |

The reproducible reference checks, per-major results, and official condition
names are in
[projects/bloc/.checks/realm-oidc-reference.zip](https://drive.catap.io/s/24c13732f9478655a99ae9cd3eac7dcbdf7ece27d9edd394?file=95886494e56fd48f508d3a91ca675b3c833450330cbdc46c).
The
[projects/bloc/.design/realm-oidc-screens.html](https://drive.catap.io/s/24c13732f9478655a99ae9cd3eac7dcbdf7ece27d9edd394?file=68ade57fc56b15a06271a119129819bdfa4f93f74b29f99d)
walkthrough covers application settings, consent and My Account with synthetic
data. The maintainer's review of the running bloc integration follows these
examples and the [security requirements](../security.md).
