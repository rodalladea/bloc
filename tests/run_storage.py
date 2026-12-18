"""Run storage, operator CLI and TLS regression tests on PostgreSQL 17 and 18."""

import argparse
import json
import os
from contextlib import ExitStack
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

from support import broker_keycloak, broker_upstream
from support import postgres as fixtures
from support import mfa_legacy

ROOT = Path(__file__).resolve().parents[1]
REALM_BASELINE_REVISION = "acc8c5fa3a27fece3dec1c19d68bfdedc3d8477f"
REALM_AUTH_TESTS = tuple(f"realm_auth_c{i:02}" for i in range(1,64) if i not in (19,30,39,62)) + ("realm_auth_upgrade_roles",)
MFA_POLICY_TESTS = ('realm_mfa_c01', 'realm_mfa_c02', 'realm_mfa_c03', 'realm_mfa_c04_disallowed', 'realm_mfa_c05', 'realm_mfa_c06', 'realm_mfa_c09', 'realm_mfa_c10', 'realm_mfa_c11', 'realm_mfa_c13', 'realm_mfa_c14', 'realm_mfa_c15', 'realm_mfa_c16', 'realm_mfa_c18', 'realm_mfa_c19', 'realm_mfa_c20', 'realm_mfa_c22', 'realm_mfa_c24', 'realm_mfa_c25', 'realm_mfa_c26', 'realm_mfa_c27')
REALM_AUTH_TESTS += MFA_POLICY_TESTS + ("realm_mfa_c47", "realm_mfa_admission_contract", "realm_mfa_security_contract", "realm_mfa_cleanup_categories", "realm_mfa_owner_relations")
REALM_AUTH_TESTS += tuple(f"realm_mfa_c{i:02}" for i in range(49,59))
REALM_AUTH_TESTS += tuple(f"realm_mfa_c{i:02}" for i in range(36,49) if i != 47) + ("realm_mfa_saved_code_race",)
REALM_AUTH_TESTS += ("realm_mfa_c04", "realm_mfa_c17", "realm_mfa_c63", "realm_mfa_c07", "realm_mfa_c08", "realm_mfa_c12", "realm_mfa_c21", "realm_mfa_c23", "realm_mfa_operator_contract", "realm_mfa_c59", "realm_mfa_c60", "realm_mfa_c61", "realm_mfa_c62", "realm_mfa_c64", "realm_mfa_c65", "realm_mfa_c66", "realm_mfa_c67", "realm_mfa_privilege_audit_contract", "realm_mfa_rotation_races")
REALM_AUTH_BROWSER_TESTS = ("realm_mfa_screen_contract", "realm_mfa_browser_contract","realm_mfa_account_browser",) + tuple(f"realm_mfa_c{i:02}" for i in range(28,36)) + ("realm_auth_c19", "realm_auth_c30", "realm_auth_c39", "realm_auth_c62")
DIRECTORY_TESTS = tuple(f"directory_c{i:02}" for i in range(1,38)) + ("directory_input_refusals", "directory_response_policy", "directory_realm_upgrade", "directory_workspace_navigation")
DIRECTORY_BROWSER_TESTS = tuple("directory_screen_"+s for s in ("t1","t2","t3","u1","u2","u3")) + ("directory_browser_interactions", "directory_browser_workspace")
OIDC_TESTS = tuple(f"oidc_c{i:02}" for i in range(1, 12)) + ("oidc_c12", "oidc_c13", "oidc_c14", "oidc_csp_scope", "oidc_c15", "oidc_c16", "oidc_c17", "oidc_c18", "oidc_c19", "oidc_c20", "oidc_c21", "oidc_c22", "oidc_c23", "oidc_c24", "oidc_c25_approval_forms", "oidc_c25", "oidc_c26", "oidc_c27", "oidc_c28", "oidc_c29", "oidc_c30", "oidc_c31", "oidc_c32", "oidc_c33", "oidc_operator_keyproof", "oidc_operator_compromise", "oidc_c34", "oidc_overlap_partial", "oidc_c36_fence_partial", "oidc_c36", "oidc_c37_audit_partial", "oidc_c37", "oidc_c39", "oidc_c40", "oidc_c41", "oidc_c42", "oidc_limit_instances", "oidc_authorize_shared_admission", "oidc_login_continuation", "oidc_login_expiry", "oidc_prompt_login_fresh")
BROKER_RETURN_TESTS = tuple(f"broker_c{i:02}" for i in range(1, 20))
OIDC_TESTS += ("oidc_form_equivalence", "oidc_form_rejection", "oidc_form_interaction", "oidc_form_freshness")
ISSUER_TESTS = tuple(f"oidc_c{i:02}" for i in range(1, 44)) + (
    "oidc_c43_processes", "oidc_form_equivalence", "oidc_form_rejection", "oidc_form_interaction",
    "oidc_form_freshness", "oidc_authorize_shared_admission", "oidc_prompt_login_fresh",
)
OIDC_TESTS += BROKER_RETURN_TESTS + ("broker_upgrade_report",)
OIDC_TESTS += tuple(f"broker_c{i:02}" for i in (*range(20,34),35,36,37,38,39,40,41,42))
OIDC_BROWSER_TESTS = ("browser_oidc_applications", "browser_oidc_reference", "oidc_c35", "oidc_c38", "broker_c34")
INTEROP_BROWSER_TESTS = ("browser_oidc_two_clients", "browser_oidc_provider_cutoff")
OIDC_EXTERNAL_TESTS = INTEROP_BROWSER_TESTS + ("oidc_oidf_provider_plan", "oidc_c43_processes", "oidc_c43")

ADMIN_TESTS = (
    "throttled_post_forms_remain_usable", "throttled_form_issuance_requires_reload", "admission_full_contract", "admission_http_retry_capacity", "authority_http_matrix", "streaming_form_bounds",
    "credential_validation_http", "enhanced_success_navigation", "administration_home", "admission_capacity", "admission_races", "audit_data_bounds",
    "authority_outage", "authorization_matrix", "capability_roles_extended", "credential_atomicity",
    "credential_change_race", "csrf_capacity", "csrf_lifecycle", "email_semantics",
    "expiry_navigation", "hash_backpressure", "login_generic_failure", "login_recovery_race",
    "login_success_rotation", "logout_failure", "logout_replay", "maintenance_retention",
    "operator_code_boundaries", "origin_csrf", "password_change_refusal", "password_change_success",
    "readiness_liveness", "recovery_issue", "recovery_refusal", "recovery_success",
    "request_security_http", "restore_invalidation", "restore_two_instances", "root_navigation",
    "security_audit_atomicity", "session_activity_races", "session_cookie", "session_deadlines",
    "session_restart", "setup_abandonment", "setup_cli_contract", "setup_closed", "setup_code_refusal",
    "setup_http_race", "setup_page", "setup_success", "shared_admission", "two_instance_service",
)
OPERATIONS_TESTS = ("startup_outage", "runtime_log_secrecy", "restore_cli_atomicity", "restore_failure_fencing", "maintenance_failure", "deployment_assembly")
WORKER_TESTS = ("administrator::tests::dummy_work_equivalence", "administrator::tests::request_rejections_precede_password_work", "administrator::tests::http_worker_saturation_and_authority_order")
BROWSER_TESTS = ("browser_loading_network", "browser_no_javascript", "browser_preview", "browser_session_expiry", "browser_validation")

TESTS = (
    "migration_contract", "capability_roles", "issue_and_replace", "unusable_codes",
    "competing_claims", "audit_failure_rolls_back", "expiry_after_lock",
    "authority_failure", "durable_output_and_failures", "claim_and_replacement_serialize",
    "verified_tls_connects_to_expected_major", "untrusted_ca_is_rejected",
    "wrong_hostname_is_rejected", "plaintext_server_is_rejected",
)

ROLES = """
CREATE ROLE bloc_runtime NOLOGIN NOINHERIT;
CREATE ROLE bloc_operator NOLOGIN NOINHERIT;
CREATE ROLE bloc_maintenance NOLOGIN NOINHERIT;
CREATE ROLE migrator_user LOGIN PASSWORD 'synthetic-setup-only';
CREATE ROLE runtime_user LOGIN PASSWORD 'synthetic-setup-only';
CREATE ROLE operator_user LOGIN PASSWORD 'synthetic-setup-only';
CREATE ROLE maintenance_user LOGIN PASSWORD 'synthetic-setup-only';
CREATE ROLE public_user LOGIN PASSWORD 'synthetic-setup-only';
GRANT bloc_runtime TO runtime_user;
GRANT bloc_operator TO operator_user;
GRANT bloc_maintenance TO maintenance_user;
"""


def run_logged(command, output_path, *, cwd=None, env=None):
    with output_path.open("wb") as log, subprocess.Popen(
        command, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    ) as process:
        while chunk := process.stdout.read1(65536):
            log.write(chunk)
            log.flush()
            sys.stdout.buffer.write(chunk)
            sys.stdout.buffer.flush()
        returncode = process.wait()
    return subprocess.CompletedProcess(command, returncode, stdout=output_path.read_text())


def realm_legacy_binary(output):
    """Retain an independently built pre-migration executable for both directions."""
    supplied = os.environ.get("BLOC_REALM_LEGACY_BINARY")
    if supplied:
        return str(Path(supplied).resolve(strict=True))
    source = output.resolve() / "realm-baseline"
    source.mkdir()
    archive = source / "source.tar"
    subprocess.run(["git", "archive", "--format=tar", "--output", str(archive),
                    REALM_BASELINE_REVISION], cwd=ROOT, check=True)
    with tarfile.open(archive) as contents:
        contents.extractall(source, filter="data")
    archive.unlink()
    target = source / "target"
    run_logged(["cargo", "build", "--locked", "--bin", "bloc", "--target-dir", str(target)],
               output / "realm-baseline-build.txt", cwd=source).check_returncode()
    return str(target / "debug" / "bloc")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cached-images", action="store_true", help="Use already present pinned fixture images without pulling")
    parser.add_argument("--proof", choices=DIRECTORY_TESTS+DIRECTORY_BROWSER_TESTS+REALM_AUTH_TESTS+REALM_AUTH_BROWSER_TESTS+OIDC_TESTS+OIDC_BROWSER_TESTS+OIDC_EXTERNAL_TESTS, help="Run one exact proof with --target")
    parser.add_argument("--target", choices=("realm_user_management", "realm_authentication", "realm_oidc"), help="Run only the selected feature target")
    parser.add_argument("--major", type=int, choices=(17, 18), help="Run one database major; default runs both")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--browser-python", help="Playwright Python; requires a pinned local HTTPS proxy on4443")
    parser.add_argument("--tls-spki", help="Explicit synthetic local HTTPS SPKI pin; never disable verification globally")
    parser.add_argument("--reference-modules", type=Path, help="Node node_modules with the pinned broker reference client")
    parser.add_argument("--tls-cert", type=Path, help="Leaf certificate used by the pinned browser proxy and reference application")
    parser.add_argument("--tls-key", type=Path, help="Private key paired with --tls-cert")
    parser.add_argument("--tls-ca", type=Path, help="CA that issued --tls-cert, trusted by the Node reference client")
    parser.add_argument("--mfa-operations", action="store_true", help="Batch the named realm MFA operations proofs")
    parser.add_argument("--mfa-webauthn",action="store_true",help="Batch exact realm MFA WebAuthn browser proofs")
    parser.add_argument("--mfa-account", action="store_true", help="Batch exact realm MFA own-account proofs")
    parser.add_argument("--mfa-policy", action="store_true", help="Batch exact realm MFA policy, flow and TOTP proofs")
    parser.add_argument("--mfa-recovery",action="store_true",help="Batch exact factor recovery proofs")
    parser.add_argument("--mfa-security",action="store_true",help="Batch exact MFA lifecycle and security bounds proofs")
    parser.add_argument("--broker-returns", action="store_true", help="Run the 19 registration and browser-return proofs together")
    parser.add_argument("--oidc-issuer", action="store_true", help="Run issuer C01–43 and authorization controls, including real browser proofs")
    args = parser.parse_args()
    if args.oidc_issuer and (args.target != "realm_oidc" or args.proof or args.broker_returns or not args.browser_python):
        parser.error("--oidc-issuer requires --target realm_oidc and --browser-python without other selections")
    if args.broker_returns and (args.target != "realm_oidc" or args.proof):
        parser.error("--broker-returns requires --target realm_oidc without --proof")
    security_tests=("realm_mfa_c47", "realm_mfa_admission_contract", "realm_mfa_security_contract")
    if args.mfa_security and (args.proof or args.mfa_operations or args.mfa_webauthn or args.mfa_account or args.mfa_policy or args.mfa_recovery or args.target != "realm_authentication"):
        parser.error("--mfa-security requires realm_authentication target without other selections")
    recovery_tests=tuple(f"realm_mfa_c{i:02}" for i in range(36,49) if i != 47) + ("realm_mfa_saved_code_race", "realm_mfa_privilege_audit_contract")
    if args.mfa_recovery and (args.proof or args.mfa_operations or args.mfa_webauthn or args.mfa_account or args.mfa_policy or args.target != "realm_authentication"):
        parser.error("--mfa-recovery requires realm_authentication target without other selections")
    if args.mfa_policy and (args.proof or args.mfa_operations or args.mfa_webauthn or args.mfa_account or args.target != "realm_authentication"):
        parser.error("--mfa-policy requires realm_authentication target without other selections")
    if args.mfa_account and (args.proof or args.mfa_operations or args.mfa_webauthn or args.target != "realm_authentication"):
        parser.error("--mfa-account requires realm_authentication target without other selections")
    if args.mfa_webauthn and (args.proof or args.mfa_operations or args.target != "realm_authentication" or not args.browser_python):
        parser.error("--mfa-webauthn requires realm_authentication target and browser configuration, without other selections")
    if args.mfa_operations and (args.proof or args.target != "realm_authentication"):
        parser.error("--mfa-operations requires --target realm_authentication and no --proof")
    if bool(args.browser_python) != bool(args.tls_spki):
        parser.error("--browser-python and --tls-spki are required together")
    if args.proof and not args.target:
        parser.error("--proof requires --target")
    if args.proof in REALM_AUTH_BROWSER_TESTS + DIRECTORY_BROWSER_TESTS + OIDC_BROWSER_TESTS + INTEROP_BROWSER_TESTS and not args.browser_python:
        parser.error("this proof requires --browser-python and --tls-spki")
    needs_broker_browser = args.proof == "broker_c34" or (
        args.target == "realm_oidc" and args.browser_python and not args.broker_returns
    )
    if needs_broker_browser:
        reference_modules = args.reference_modules or (
            Path(os.environ["BLOC_REFERENCE_MODULES"])
            if os.environ.get("BLOC_REFERENCE_MODULES")
            else None
        )
        if reference_modules is None:
            parser.error("the reference browser requires --reference-modules or BLOC_REFERENCE_MODULES")
        for package, expected in (("openid-client", "6.9.1"), ("jose", "6.2.18")):
            manifest = reference_modules / package / "package.json"
            if not manifest.is_file() or json.loads(manifest.read_text()).get("version") != expected:
                parser.error(f"the reference browser requires {package} {expected} in --reference-modules")
        for option, variable, flag in ((args.tls_cert, "BLOC_TEST_TLS_CERT", "--tls-cert"),
                                       (args.tls_key, "BLOC_TEST_TLS_KEY", "--tls-key"),
                                       (args.tls_ca, "BLOC_TEST_TLS_CA", "--tls-ca")):
            if option is None and not os.environ.get(variable):
                parser.error(f"the reference browser requires {flag} or {variable}")
    args.output.mkdir(parents=True, exist_ok=False)
    legacy = None
    if args.target in (None, "realm_authentication") and args.proof in (None, "realm_auth_upgrade_roles") and not args.mfa_operations and not args.mfa_webauthn and not args.mfa_account and not args.mfa_policy and not args.mfa_recovery and not args.mfa_security:
        legacy = realm_legacy_binary(args.output)
    retained_mfa = None
    if args.target in (None,"realm_authentication") and (args.proof in ("realm_mfa_c59","realm_mfa_c65") or (not args.proof and not any((args.mfa_webauthn,args.mfa_account,args.mfa_policy,args.mfa_recovery,args.mfa_security)))):
        retained_mfa=mfa_legacy.ensure_binary(args.output)
    results = []
    for major, image in zip((17, 18), fixtures.IMAGES):
        if args.major and args.major != major:
            continue
        print(f"Preparing PostgreSQL {major} fixtures", flush=True)
        if not args.cached_images:
            subprocess.run(["docker", "pull", image], check=True)
        identity = json.loads(fixtures.command("docker", "image", "inspect", image))[0]
        containers = []
        try:
            with tempfile.TemporaryDirectory(prefix="bloc-setup-fixture-") as temporary, ExitStack() as services:
                directory = Path(temporary)
                fixtures.certificate(directory, "ca")
                fixtures.certificate(directory, "other-ca")
                fixtures.certificate(directory, "matching", "127.0.0.1")
                fixtures.certificate(directory, "wrong-name", "127.0.0.2")
                broker_origin = None
                if not args.oidc_issuer and args.target in (None, "realm_oidc") and (not args.proof or args.proof.startswith("broker_c")):
                    broker_origin = services.enter_context(broker_upstream.provider(directory))
                ports = [fixtures.start_fixture(identity["Id"], directory, name, containers)
                         for name in ("matching", "wrong-name", "plain")]
                subprocess.run(["docker", "exec", "-i", containers[0], "psql", "-U", "probe",
                                "-d", "probe", "-v", "ON_ERROR_STOP=1"],
                               input=ROLES, text=True, check=True, capture_output=True)
                environment = os.environ | {
                    "BLOC_SETUP_MAJOR": str(major), "BLOC_SETUP_CONTAINER": containers[0],
                    "BLOC_SETUP_PORT": ports[0], "BLOC_SETUP_CA": str(directory / "ca.crt"),
                    "BLOC_SETUP_OTHER_CA": str(directory / "other-ca.crt"),
                    "BLOC_SETUP_WRONG_NAME_PORT": ports[1], "BLOC_SETUP_PLAIN_PORT": ports[2],
                }
                if args.reference_modules:
                    environment["BLOC_REFERENCE_MODULES"] = str(args.reference_modules.resolve())
                for option, variable in ((args.tls_cert, "BLOC_TEST_TLS_CERT"),
                                         (args.tls_key, "BLOC_TEST_TLS_KEY"),
                                         (args.tls_ca, "BLOC_TEST_TLS_CA")):
                    if option:
                        environment[variable] = str(option.resolve())
                if args.proof in INTEROP_BROWSER_TESTS:
                    environment.update(services.enter_context(broker_keycloak.browser_environment(
                        directory, interop=True, cutoff=args.proof == "browser_oidc_provider_cutoff")))
                elif args.proof == "broker_c34" or (args.target in (None, "realm_oidc") and args.browser_python and not args.proof and not args.broker_returns and not args.oidc_issuer):
                    environment.update(services.enter_context(broker_keycloak.browser_environment(directory)))
                if broker_origin:
                    environment["BLOC_BROKER_FIXTURE_ORIGIN"] = broker_origin
                if legacy:
                    environment["BLOC_REALM_LEGACY_BINARY"] = legacy
                if retained_mfa:
                    environment["BLOC_MFA_LEGACY_BINARY"]=retained_mfa
                if args.browser_python:
                    environment |= {"BLOC_BROWSER_PYTHON": args.browser_python, "BLOC_TEST_SPKI": args.tls_spki, "BLOC_DIRECTORY_BROWSER_EVIDENCE":str(args.output / f"browser-{major}")}
                selection = ["--skip", "realm_mfa_browser_reference_code", "--skip", "native_service_capacity", "--skip", "realm_auth_native_capacity", "--skip", "realm_mfa_native_capacity", "--skip", "oidc_c43_worker"]
                for proof in OIDC_EXTERNAL_TESTS:
                    if args.proof != proof and not (args.oidc_issuer and proof in ISSUER_TESTS):
                        selection += ["--skip", proof]
                if not args.browser_python:
                    selection += ["--skip", "browser_", "--skip", "oidc_c35", "--skip", "oidc_c38", "--skip", "directory_screen_"]
                    for proof in REALM_AUTH_BROWSER_TESTS:
                        selection += ["--skip", proof]
                if args.oidc_issuer:
                    selection += ["--exact", *ISSUER_TESTS]
                if args.broker_returns:
                    selection += ["--exact", *BROKER_RETURN_TESTS]
                targets = ["--test", args.target] if args.target else ["--lib", "--test", "setup_storage", "--test", "operator", "--test", "storage_tls", "--test", "administrator_access", "--test", "administrator_operations", "--test", "realm_user_management", "--test", "realm_authentication", "--test", "realm_oidc"]
                print(f"Running PostgreSQL {major} regression tests", flush=True)
                run = run_logged(
                    ["cargo", "test", "--locked", *targets, *(["realm_mfa_"] if args.mfa_operations else [args.proof] if args.proof else []),
                     "--", "--ignored", "--test-threads=1", *(["--exact"] if args.proof or args.mfa_webauthn or args.mfa_account or args.mfa_policy or args.mfa_recovery or args.mfa_security else []), *([f"realm_mfa_c{i:02}" for i in range(28,36)] if args.mfa_webauthn else []), *([f"realm_mfa_c{i:02}" for i in range(49,59)] if args.mfa_account else []), *(list(MFA_POLICY_TESTS) if args.mfa_policy else []), *(list(recovery_tests) if args.mfa_recovery else []), *(list(security_tests) if args.mfa_security else []), *selection],
                    args.output / f"postgres-{major}.txt", cwd=ROOT, env=environment,
                )
                version = fixtures.command("docker", "exec", containers[0], "psql", "-U", "probe",
                                           "-d", "probe", "-Atc", "SHOW server_version")
                results.append({"major": major, "version": version, "image_id": identity["Id"],
                                "repo_digests": identity.get("RepoDigests"), "exit_code": run.returncode})
                (args.output / "results.json").write_text(json.dumps(results, indent=2) + "\n")
                run.check_returncode()
                inventory = ISSUER_TESTS if args.oidc_issuer else BROKER_RETURN_TESTS if args.broker_returns else security_tests if args.mfa_security else recovery_tests if args.mfa_recovery else MFA_POLICY_TESTS if args.mfa_policy else tuple(f"realm_mfa_c{i:02}" for i in range(49,59)) if args.mfa_account else tuple(f"realm_mfa_c{i:02}" for i in range(28,36)) if args.mfa_webauthn else tuple(t for t in REALM_AUTH_TESTS if t.startswith("realm_mfa_")) if args.mfa_operations else (args.proof,) if args.proof else (REALM_AUTH_TESTS if args.target == "realm_authentication" else OIDC_TESTS if args.target == "realm_oidc" else DIRECTORY_TESTS) if args.target else TESTS + ADMIN_TESTS + OPERATIONS_TESTS + WORKER_TESTS + DIRECTORY_TESTS + REALM_AUTH_TESTS + OIDC_TESTS
                browser_inventory = REALM_AUTH_BROWSER_TESTS if args.target == "realm_authentication" else OIDC_BROWSER_TESTS if args.target == "realm_oidc" else DIRECTORY_BROWSER_TESTS if args.target else BROWSER_TESTS + DIRECTORY_BROWSER_TESTS + REALM_AUTH_BROWSER_TESTS + OIDC_BROWSER_TESTS
                for test in inventory + (() if args.oidc_issuer or args.broker_returns or args.proof or args.mfa_operations or args.mfa_webauthn or args.mfa_account or args.mfa_policy or args.mfa_recovery or args.mfa_security else browser_inventory if args.browser_python else ()):
                    if f"test {test} ... ok" not in run.stdout:
                        raise RuntimeError(f"named proof did not run: {test}")
        finally:
            for container in containers:
                subprocess.run(["docker", "rm", "--force", "--volumes", container],
                               check=True, stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
