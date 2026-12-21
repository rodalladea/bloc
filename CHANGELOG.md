# changelog

User-visible changes are recorded here. Released versions will use Semantic
Versioning; pre-1.0 APIs and configuration may change between minor releases.

## Unreleased

## 0.11.0 - 2026-12-21

### Added

- Accept OIDC authorization requests by GET or form POST. Both require S256
  PKCE and return query responses.

### Verification

- Independent verification passed all 52 candidate criteria, including two
  applications using Keycloak and provider disable across replicas on
  PostgreSQL 17 and 18.
- The OpenID Foundation Basic plan did not pass. The issuer and broker remain
  available for evaluation. The maintainer's review of the running integration
  is still pending before any pilot.

## 0.10.0 - 2026-12-15

### Added

- Add realm-scoped upstream OIDC sign-in, protected linked-account changes, and
  supervised recovery for broker-only accounts. Pilot enablement still requires
  separate maintainer review of Keycloak interoperability.

### Changed

- During upgrade, users with pending MFA challenges or temporary recovery forms
  and links must restart sign-in or recovery. The migration reports separate
  counts for each closed category in a PostgreSQL `NOTICE`. Save the migration
  output with the upgrade record.
- Update chart metadata to describe per-application OIDC evaluation and realm
  OIDC brokering accurately.

### Security

- Update `serde_json` to 1.0.157 and `p521` to 0.14.1 to address security
  advisories. Upgrade the WebAuthn dependency chain to `rsa` 0.10.0 and
  remove the previous audit exception.

## 0.9.0 - 2026-12-03

### Changed

- Guide administrators from the one-time client secret to per-application OIDC
  setup, discovery, downloadable configuration and first sign-in instructions.

- Add, edit and remove redirect URLs individually in application settings.
  Group sign-in permissions with the themed approval picker and keep credential
  rotation separate from saving settings. Clarify application lists and consent.

## 0.8.0 - 2026-12-01

### Added

- Add realm application registration and an OIDC sign-in implementation for
  evaluation, with consent, UserInfo and signing-key operations. Protocol
  conformance and maintainer security review remain pending.

## 0.7.5 - 2026-11-29

### Changed

- Organize server modules, templates, and tests by responsibility.

## 0.7.4 - 2026-11-29

### Added

- Show the bloc icon in browser tabs.

## 0.7.3 - 2026-11-28

### Fixed

- Align Authentication and My Account with the directory pages. Settings use a
  themed choice list and spacing above actions. Table menus open over the row,
  and navigation shows a slim progress line.

## 0.7.2 - 2026-11-28

### Changed

- Open realm creation from Installation and return to a user’s details from
  access and recovery. Directory lists show how many entries are on the page
  and offer a way back from subsequent pages.
- Place the creation action beside the directory title and keep tables
  scrollable by touch, trackpad and keyboard. Mobile navigation has a close button.
- Reveal passwords while typing and expand sign-in help when needed. Link and
  code handoffs offer copy actions when scripting is available.

### Fixed

- Keep all six authenticator digits visible during entry and editing, with a
  focus indicator inside the current slot.
- Improve verification method selection, confirmation checkbox alignment and
  authentication settings on narrow screens. Realm forms focus invalid fields
  and show progress on the submitted action.

## 0.7.1 - 2026-11-27

### Fixed

- Improve the layout of realm sign-in and security settings, including the
  factor actions menu and six-digit authenticator code entry.
- Label new authenticator entries with the realm name and account email.

### Changed

- Run Rust unit tests in CI and releases. Run integration and capacity suites
  separately when needed.
- Update url to 2.5.9, uuid to 1.29.3, and zeroize to 1.9.2.

## 0.7.0 - 2026-11-20

### Added

- Configure two-factor authentication per realm. Realm users can sign in with
  a passkey or authenticator code after their password, manage their factors,
  and regain access with saved codes or administrator-assisted recovery.

## 0.6.0 - 2026-10-29

### Changed

- Open administration at the last available realm's users, the sole realm's users,
  or the realm list when a choice is needed. Keep installation details explicitly
  accessible from the workspace menu.
- Switch realms from the shared workspace menu and navigate directly to Users,
  General settings and Authentication; add direct actions to the realm list.

### Fixed

- Align realm-account appearance controls with the administrator menu and keep
  public access screens on system appearance.
- Restore spacing around realm access links, confirmation actions and account
  form footers, including narrow layouts and long account details.

## 0.5.2 - 2026-10-29

### Changed

- Update Tokio from 1.53.3 to 1.54.1.

## 0.5.1 - 2026-10-29

### Changed

- Show a shared, theme-aware spinner inside submitting buttons with specific
  action labels and reduced-motion support, replacing visible loading messages.

- Refine shared error alerts with soft theme-aware surfaces and subtle, even
  borders, and strengthen invalid text input outlines.
- Show field validation inline across access, account and directory forms; move
  general errors above page content and focus the relevant feedback.

## 0.5.0 - 2026-10-29

### Added

- Realm authentication settings, optional self-registration, administrator-issued
  activation and password-reset links, and independent realm-user sign-in.
- My Account profile, password changes, and session management, backed by guarded
  PostgreSQL authority and migration 0005. Paired native capacity acceptance remains
  pending matching final-source native amd64 and arm64 evidence; functional
  verification passes.

### Upgrade and limitations

- Run explicit migration 0005 before starting the new binary. Mixed-version
  deployment and binary-only rollback are unsupported; recovery requires matching
  database/schema restoration. This release remains for development and evaluation;
  MFA and maintainer production-security approval remain required.

### Fixed

- Allow native administrator logout from realm Authentication and User access
  pages while retaining no-referrer, ingress and session-bound CSRF protections.

## 0.4.3 - 2026-10-26

### Changed

- Avoid exporting and replacing the native build cache on exact cache hits while
  preserving attested image generation and cache refreshes for partial/missing hits.
- Run cluster lifecycle/ingress, probes with automatic rollback, and disconnected
  recovery in three isolated groups, preserving every C9–C21 check and removing
  unrelated repeated rollouts from the failure scenarios.

## 0.4.2 - 2026-10-25

### Changed

- Build native release images once and run capacity measurements alongside source
  and Kubernetes validation, with final evidence bound to the exact platform
  manifests and source revision.
- Warm native build and disposable Kubernetes node caches from main, and reuse
  compatible Rust check caches during release validation.
- Use one-minute timeouts for deliberately failing upgrade/recovery fixtures while
  preserving five-minute waits for normal operations and operator procedures.

## 0.4.1 - 2026-10-24

### Changed

- Keep the bloc dropdown beside the mobile hamburger and open desktop-style
  navigation by sliding the page aside with a rounded edge and soft shadow,
  one continuous shadow over a matching background around both rounded corners,
  contained keyboard focus,
  page-strip/Escape dismissal and reduced-motion support. Navigation remains expanded
  when JavaScript is unavailable.

## 0.4.0 - 2026-10-24

### Changed

- Rename tenant directories to realms, including administration URLs
  (`/admin/realms`), forms and directory ownership terminology. Explicit migration 0004 must run before the new binary and
  preserves existing records and historical audit events;
  previous `/admin/tenants` URLs are no longer supported.

## 0.3.2 - 2026-10-24

### Fixed

- Offer tenant creation directly in the workspace dropdown and move Manage tenants
  into the sidebar Settings group.

- Remove page-heading dividers and restore the narrower Account security layout.

- Add placeholders to editable fields and remove field dividers from login and
  password recovery while preserving the internal settings form style.

- Simplify public access, enlarge its controls, and follow the system theme without
  a selector. Align workspace page widths, contain tables and menus, space sidebar
  links and form footers, and consolidate tenant creation in the Tenants list.

- Generate GitHub release descriptions from the matching dated changelog section
  and use version-specific titles instead of repeating administrator-access text.

## 0.3.1 - 2026-10-23

### Fixed

- Validate scoped administrator styles and the shared appearance assets in the
  packaged-container smoke test. Version 0.3.0 failed this gate before publication.

### Changed

- Round sidebar and workspace-menu icon geometry while retaining the shared
  outline weight and sizing.

- Remove the workspace header; move tenant/account navigation into the sidebar
  menu and appearance, feedback and help into its footer.

- Unify rounded components around the shared 12px radius, including navigation,
  panels, notices, badges and controls.
- Align dark controls and focus colours with the workspace's neutral graphite
  palette, preserving the approved light theme and existing green status badges.
- Make buttons and fields more compact and rounded, with cool neutral surfaces,
  clearer control borders and a translucent neutral field-focus ring.
- Add subtle raised edges to primary and secondary buttons in both themes.
- Soften separators and field borders in both themes, and indicate the active
  navigation item with a neutral fill instead of a border and green dot.
- Unify the administrator overview, tenant directories, and account security in a
  responsive dashboard with persistent navigation, clearer action hierarchy,
  compact account details, and shared neutral/lime styling.
- Redesign administration with a single theme-integrated navigation menu,
  compact controls, bordered settings rows, integrated directory tables and
  focused access screens. Add persistent
  light/dark/system appearance and reusable HTML/CSS/JavaScript UI assets that
  remain local to bloc and can be extracted later.

## 0.2.1 - 2026-10-23

### Security

- Update the transitive ctutils dependency to 0.4.4 to address
  [RUSTSEC-2026-0385](https://github.com/RustCrypto/utils/pull/1569), affecting
  constant-time mask generation and 128-bit comparisons.

### Changed

- Update Argon2 to 0.6.0 and base64 to 0.23.1, preserving existing
  administrator password hashes and password parameters.
- Reuse CI build caches, avoid repeated distribution builds and capacity checks,
  preserve binary/schema compatibility checks, and update actions/cache to 6.1.0.

## 0.2.0 - 2026-10-23

### Added

- Administrator-only tenant and tenant-user directory management with immutable
  identities, tenant-local email uniqueness, independent suspension/reactivation,
  version conflicts, guarded PostgreSQL authority and atomic targeted audit events.
  Directory records do not authenticate users. Requires explicit migration 0003;
  old and new binaries cannot share an incompatible schema contract.

## 0.1.1 - 2026-10-21

### Changed

- Reissue administrator access with cleaned release metadata. Runtime behavior
  and database migrations are unchanged.

## 0.1.0 - 2026-10-21

### Added

- Internal PostgreSQL setup storage, explicit migrations, restricted operator
  setup-code command, and atomic owner/audit transactions with live role and
  concurrency tests.
- Installation administrator setup, password sign-in and sign-out, server-side
  sessions, password changes, and operator-authorized recovery, with secure
  request handling, accessible server-rendered screens, and restore invalidation
  procedures. Native service capacity acceptance is required before release.

### Fixed

- Preserve administrator form CSRF tokens after throttled submissions so retries
  can succeed; offer a reload link when new form issuance is throttled.

- Update TLS certificate verification and trust roots for RUSTSEC-2026-0382 and
  RUSTSEC-2026-0381, and remove the unused Askama configuration dependency on
  unmaintained `basic-toml`.
- Verify anonymous Docker pulls using the reported registry digest when pulling
  a second platform clears the local image's `RepoDigests` metadata.

## 0.0.1 - 2026-10-15

### Added

- Rust HTTP server with local HTMX assets, development page, and liveness endpoint.
- Apache-2.0 licensing, contributor and agent documentation, and CI workflows.
- Container packaging and a digest-pinned Helm chart for the scaffold, with
  optional operator-owned ingress and documented upgrade/rollback procedures.
- Distribution validation and immutable-release automation targeting the initial
  unified version `0.0.1`; public availability remains gated on release verification.

Identity and federation protocols are not yet implemented.
