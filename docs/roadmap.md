# roadmap

bloc is available for development and evaluation. The [changelog](../CHANGELOG.md)
tracks releases. The remaining work has no scheduled dates.

## Implemented for evaluation

The Rust and HTMX foundation includes installation administrator access,
PostgreSQL storage, container and Helm distribution, a realm directory,
realm credentials and sessions, My Account, recovery and local MFA. See the
[directory runbook](realm-user-management.md) and
[realm authentication acceptance](realm-user-authentication.md) for operational
requirements and open acceptance work.

- **v0.8.0** introduced the [realm OIDC issuer](behaviors/realm-oidc-sign-in.md)
  for confidential web clients. [ADR 0009](adr/0009-realm-oidc-issuer.md)
  remains proposed.
- **v0.9.0** added [per-application setup](oidc-client-setup.md), discovery
  guidance and a downloadable configuration without credentials.
- **v0.10.0** added [upstream OIDC brokering](behaviors/realm-oidc-identity-brokering.md),
  explicit linking and supervised recovery.

## v0.11.0 candidate

Evaluate GET and form POST authorization, compare the unmodified OpenID
Foundation Basic plan with the [supported profile](oidc-client-setup.md),
and exercise two applications and provider disable across replicas. Keep
official module outcomes separate from local controls. The current Basic
comparison has failures and missing results. There is no certification claim.

## Remaining work

- Resolve missing supported-profile evidence and obtain maintainer review of
  the running [issuer](realm-oidc-operations.md), both Keycloak journeys and
  [emergency disable](realm-oidc-broker-operations.md) before any pilot.
  Production approval requires separate security and operational acceptance,
  including recovery, capacity, accessibility and release support.
- Scope broader OAuth grants, refresh rotation and revocation, other provider
  types and SAML federation independently. SAML needs hardened XML and
  signature validation, metadata, replay prevention and certificate rotation.

Use the [BDD workflow](development-workflow.md) to record examples and open
questions before implementing further milestones. Security controls apply to
each shipped flow.
