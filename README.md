# bloc

Open-source identity and access management, built with Rust and HTMX.

bloc aims to provide centralized login, configurable identity providers, OpenID
Connect, OAuth authorization for third-party applications, and SAML federation.

**Status: administrator access and OIDC evaluation flows are implemented.** Server-rendered
setup, sign-in, sessions, password change, operator recovery and administration
home use shared PostgreSQL. Realm-user authentication, My Account, and factors
remain under acceptance testing. Realm-scoped upstream OIDC sign-in, linked-account
management, and supervised recovery are implemented; maintainer review of Keycloak
interoperability remains required before pilot enablement. Production authentication
approval remains pending. See [provider provisioning](docs/realm-oidc-broker-operations.md).
SAML is planned.

Administrator entry opens the last available realm in this browser, the sole
realm, or the realm list. The workspace menu switches realms and exposes explicit
Installation details; each realm opens Users with General and Authentication
settings in its sidebar. See the [navigation behavior](docs/behaviors/realm-workspace-navigation.md).

Realm and realm-bound user directories are managed at `/admin/realms`; directory
records alone do not authenticate users. The realm authentication increment adds
opt-in registration, administrator activation/reset links, separate realm sessions
and profile/password/session controls. See [directory management](docs/realm-user-management.md)
and the [authentication runbook and pending acceptance](docs/realm-user-authentication.md).
Realm users also have policy-controlled TOTP and WebAuthn second factors,
recovery and personal factor management. These changes remain under validation;
see the [agreed behavior](docs/behaviors/realm-two-factor-authentication.md) and
[MFA operations runbook](docs/realm-mfa-operations.md) for the acceptance gates.
To connect a web application, follow the [OIDC application setup guide](docs/oidc-client-setup.md).
The [realm OIDC signing runbook](docs/realm-oidc-operations.md) describes key
provisioning, rotation, restore and incident procedures for the work in progress.

## Run locally

Install the pinned Rust toolchain and provision PostgreSQL 17 or 18 with separate
runtime/migrator/operator/maintenance roles and verified TLS. Follow the
[administrator operations runbook](docs/administrator-access.md), including the
local HTTPS proxy and required secret-file configuration. `.env.example` lists
variable names; bloc does not load `.env` files automatically.

Run explicit migrations with migrator credentials before starting runtime replicas:

```sh
cargo run --locked -- database migrate
```

Provision the operator-owned MFA keyring, configure `BLOC_MFA_KEYRING_FILE`, and
initialize its database registry with operator credentials before first startup:

```sh
cargo run --locked -- mfa keys initialize --key-id UUID
```

Use an ID from the provisioned keyring. Follow the
[MFA provisioning instructions](docs/realm-mfa-operations.md#provisioning-and-upgrade)
for its exact format, backup and permissions. Switch to runtime credentials and
run `cargo run --locked` to serve requests. Missing required keys or an
uninitialized registry refuse readiness.

The canonical root redirects to `/admin/login`. Initial ownership requires an
attached `bloc admin setup-code` invocation and explicit `/admin/setup` access.
`/healthz` is process liveness; `/readyz` checks compatible primary authority.
Ctrl-C/SIGTERM trigger graceful shutdown. Never use operator credentials to serve
HTTP traffic or expose operator code output through routine container logs.

## Development

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo doc --locked --no-deps
```

The test profile optimizes the Argon2 dependency to avoid repeating expensive
unoptimized password work. Password parameters, application debug assertions,
and release settings are unchanged.

PostgreSQL integration tests use disposable Docker fixtures:

```sh
docker pull postgres:17.11-bookworm
docker pull postgres:18.6-bookworm
python3 tests/run_storage.py --output /tmp/bloc-storage-new
```

Use `--major 17` or `--major 18` to run one database version. The runner pulls
only the selected images and cleans up its disposable containers. Each fixture
has a two-CPU limit. Test output streams to the console and the per-major log
in the output directory while tests run, including before a test completes.

PR and main CI use one Ubuntu runner for formatting, lint and Rust unit
tests (`cargo test --locked --lib --bins`). Integration tests, database fixtures
and distribution proofs are available as local commands. The [automation
policy](docs/releases.md#automation-boundaries-and-checks) also applies to releases.

Python CI and distribution policy tests require the pinned test-only YAML parser:

```sh
python3 -m venv /tmp/bloc-test-venv
. /tmp/bloc-test-venv/bin/activate
python3 -m pip install --requirement tests/requirements.txt
python3 -m unittest discover -s tests -p 'test_*.py' -v
python3 -m unittest discover -s tests/distribution -p 'test_*.py' -v
```

The distribution tests also require the pinned Helm executable described below.

The dependency audit runs for dependency/toolchain/auditor changes, weekly, or
manually. **Distribution** runs the same unit-test checks and builds the two
native OCI images in parallel before assembling the image index and chart. It
verifies artifact identities and can publish on a version tag. Run database,
browser, Kubernetes and capacity proofs separately when evidence is needed.

See the [storage runbook](docs/administrator-setup-storage.md#verification) for
fixture requirements. Previews and one-off experiments are kept outside this repository.

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, commits, pull requests, and review.
Use the [BDD workflow](docs/development-workflow.md) to define feature behavior
with examples and connect decisions to tests.

## Distribution

Container packaging and the Helm chart target Linux amd64 and arm64, with the
first unified release version `0.0.1`. See the [installation runbook](docs/install.md)
for configuration, optional ingress, upgrades, recovery, and uninstall, and the
[release procedure](docs/releases.md) for publication gates and retry rules.
Public package availability requires a completed GitHub release; the presence of
packaging source does not mean a release has been published. The source chart
requires an explicit image digest; release packaging supplies the verified digest.

The initial cluster exercise baseline is Helm 4.3.1 and Kubernetes 1.36.5.
Administrator acceptance requires the mapped integration proofs and native full-service
measurements. Check the current CI results and verification record before acceptance.
See [AGENTS.md](AGENTS.md) for the AI agent instruction index.

## Project guide

- [GitHub repository](https://github.com/rodalladea/bloc) and [issue tracker](https://github.com/rodalladea/bloc/issues)
- [Architecture](docs/architecture.md) and [decision records](docs/adr/0001-foundation.md)
- [Roadmap](docs/roadmap.md)
- [Security policy](SECURITY.md) and [security design requirements](docs/security.md)
- [Code of conduct](CODE_OF_CONDUCT.md) and [governance](GOVERNANCE.md)
- [Changelog](CHANGELOG.md) and [release process](docs/releases.md)

## License

bloc is licensed under [Apache-2.0](LICENSE). Contributions use the same license.
Vendored dependencies retain their own licenses; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

The chart proof requires Helm 4.3.1 on `PATH` (or set `BLOC_HELM` to its executable).
The explicit `native_service_capacity` proof deliberately fails without
`BLOC_NATIVE_SERVICE_EVIDENCE` containing real full-service records from **both**
native Linux architectures. Run
`python3 tests/support/native_service_capacity.py --output <new-external-directory>`
on each native architecture, retain raw records, and combine the two `record.json`
objects in one JSON array. Invoke the proof with
`cargo test --locked --test administrator_access native_service_capacity -- --ignored --exact`
and `BLOC_NATIVE_SERVICE_EVIDENCE` pointing to that array. The local proof validates
both records against the current application fingerprint; ordinary unit checks
do not run this heavyweight proof or establish capacity acceptance.

Live browser tests additionally require Playwright and a local pinned HTTPS proxy
at `https://bloc.example.test:4443` forwarding to two loopback service ports31001
and31002. Run `tests/run_storage.py` with `--browser-python <python>` and
`--tls-spki <synthetic-SPKI-pin>` to include the twelve named browser checks on both
database majors. The fixture suite requires local Docker and does not exercise a
production ingress certificate. Run service/browser suites serially to avoid
colliding with their fixed test ports. For focused directory iteration, add
`--target realm_user_management`; `--proof directory_c01` selects one exact proof.
Use `--cached-images` only when the pinned fixture images are already present and
registry access is unavailable; the evidence still records their image IDs/digests.

The broker Keycloak proof also needs the pinned reference client and the TLS
certificate material used by the local proxy. Install its test-only Node
dependencies with `npm ci --prefix tests/support/broker-reference`, then pass
that directory's `node_modules` as `--reference-modules` together with
`--tls-cert`, `--tls-key`, and its issuing `--tls-ca`. For example:

```sh
python3 tests/run_storage.py \
  --target realm_oidc --proof broker_c34 --major 17 \
  --output /tmp/bloc-broker-c34 \
  --browser-python <playwright-python> --tls-spki <synthetic-SPKI-pin> \
  --reference-modules tests/support/broker-reference/node_modules \
  --tls-cert <proxy-leaf.crt> --tls-key <proxy-leaf.key> --tls-ca <proxy-ca.crt>
```

The client pins `openid-client` 6.9.1 and `jose` 6.2.18; it verifies a
synthetic Keycloak realm through the local HTTPS proxy.

For the v0.11.0 evaluation use the same TLS and reference options, a fresh
external output directory per run and omit `--major` for PostgreSQL 17 and 18.
Use a synthetic certificate covering bloc, rp, a and b under `example.test`.
Run these selections separately with `--target realm_oidc` outside Actions.

- `--oidc-issuer` runs the 43 numbered issuer tests and seven controls.
  C35 and C38 share a live rollover and recovery journey in a batch. C38
  tests only the automated component of acceptance.
- `--proof browser_oidc_two_clients` uses two application origins and Keycloak.
- `--proof browser_oidc_provider_cutoff` adds a second provider and pauses
  only the disposable first provider. Both broker tests create their own
  proxy for service ports 31011 and 31012 and use RP ports 4454 and 4445.

For the separate unmodified Basic comparison, use a disposable local OIDF
development suite with a private database and a trusted loopback HTTPS proxy
at localhost port 18443 for `suite.example.test`. The suite must reach
`bloc.example.test:4443` and its own HTTPS callback. Supply the fixture CA
as `BLOC_TEST_TLS_CA`, set `BLOC_OIDF_HELPER=tests/support/oidf_basic.py`
and point `BLOC_OIDF_OBSERVATIONS` at a new private file. Run
`--proof oidc_oidf_provider_plan --major 17`. The helper runs the static
discovery plan then one replay per unresolved pattern. A nonzero result
requires inspecting the redacted inventory. A waiting module has no
verdict. Keep raw suite data private and discard the fixture database.
See the [comparison limits](docs/realm-oidc-operations.md).

To check both executable/schema upgrade directions, build the current binary and
run `python3 tests/directory_binary_compatibility.py --legacy-binary <retained-pre-directory-binary> --current-binary target/debug/bloc --output <new-external-directory>`.
This snapshots both executables and uses disposable PostgreSQL 17/18 fixtures.

Realm authentication proofs use `--target realm_authentication`; for example,
`--proof realm_auth_c08` checks password policy across all credential-setting
flows. The runner builds the pinned pre-authentication revision in a temporary
directory for the upgrade proof, or accepts `BLOC_REALM_LEGACY_BINARY` pointing
to a retained binary. A complete Git history is required for the automatic build.
The realm browser proof exercises 36 states using the same HTTPS fixture.

For mixed administrator/realm capacity, run
`python3 tests/support/native_service_capacity.py --realm-auth --output <new-external-directory>`
on each native architecture. Combine the two `record.json` objects into an array,
set `BLOC_REALM_NATIVE_SERVICE_EVIDENCE` to that file and run
`cargo test --locked --test realm_authentication realm_auth_native_capacity -- --ignored --exact`.
Run both native measurements outside GitHub Actions to establish capacity evidence.

For complete realm MFA capacity, use `--realm-mfa` instead of `--realm-auth`.
This measures a 50/50 mix of administrator passwords and complete TOTP sign-ins,
using 420 distinct synthetic users without resetting admission or replay state.
The collector builds a private pipe-only fixture helper locally; it is not part
of the service image. Combine the native amd64 and arm64 records, set
`BLOC_MFA_NATIVE_SERVICE_EVIDENCE`, and run
`cargo test --locked --test realm_authentication realm_mfa_native_capacity -- --ignored --exact`.
The local validator requires the current application and MFA workload fingerprints,
completed-factor latency witnesses and matching database session/audit counts.
A single architecture or an older password-only record does not establish C77.
This workload measures TOTP, not WebAuthn capacity.
