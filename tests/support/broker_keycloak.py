"""Disposable HTTPS Keycloak provider for the broker interoperability proof."""
import base64
import hashlib
import json
import secrets
import ssl
import subprocess
import tempfile
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen

from .keycloak_proxy import observed_provider
from .postgres import certificate


IMAGE = "quay.io/keycloak/keycloak:26.8.2@sha256:7e66a96e4739239070aeaf72e4c5decf0f7f682cfc725b9f7ea2b336eaba38b3"


def _realm(callback, secret, password):
    def employee(name):
        return {
            "username": name, "email": f"{name}@example.test", "emailVerified": True,
            "firstName": "Synthetic", "lastName": name, "enabled": True,
            "credentials": [{"type": "password", "value": password, "temporary": False}],
        }

    return {
        "realm": "workforce", "enabled": True, "registrationAllowed": False,
        "users": [employee("new-employee"), employee("returning-employee")],
        "clients": [{
            "clientId": "bloc-broker", "secret": secret, "enabled": True,
            "protocol": "openid-connect", "publicClient": False,
            "clientAuthenticatorType": "client-secret", "standardFlowEnabled": True,
            "implicitFlowEnabled": False, "directAccessGrantsEnabled": False,
            "serviceAccountsEnabled": False, "redirectUris": [callback],
            "defaultClientScopes": ["basic", "profile", "email"],
            "attributes": {"pkce.code.challenge.method": "S256", "id.token.signed.response.alg": "RS256"},
        }],
    }


@contextmanager
def provider(callback, *, observe=False):
    """Yield a running instance with a private fixture CA and synthetic login data."""
    with tempfile.TemporaryDirectory(prefix="bloc-broker-keycloak-") as temporary, ExitStack() as stack:
        directory = Path(temporary)
        certificate(directory, "ca")
        certificate(directory, "keycloak", "127.0.0.1", dns="localhost")
        secret = secrets.token_urlsafe(36)
        password = secrets.token_urlsafe(24)
        realm_file = directory / "workforce-realm.json"
        users = _realm(callback, secret, password)
        if observe:
            users["users"][1]["email"] = "alice@example.test"
        realm_file.write_text(json.dumps(users))
        # The container runs as its own UID. The host directory remains owner-only.
        (directory / "keycloak.key").chmod(0o644)
        files = {
            realm_file: "/opt/keycloak/data/import/workforce-realm.json",
            directory / "keycloak.crt": "/tmp/workforce.crt",
            directory / "keycloak.key": "/tmp/workforce.key",
        }
        mounts = [opt for path, target in files.items()
                  for opt in ("--mount", f"type=bind,src={path},dst={target},readonly")]
        container = subprocess.check_output([
            "docker", "run", "--detach", "--rm", "--publish", "127.0.0.1::8443",
            "--memory", "1g", "--cpus", "2", *mounts, IMAGE,
            "start-dev", "--import-realm", "--http-enabled=false",
            "--hostname-strict=false", "--https-certificate-file=/tmp/workforce.crt",
            "--https-certificate-key-file=/tmp/workforce.key",
        ], text=True).strip()
        try:
            port = subprocess.check_output(["docker", "port", container, "8443/tcp"],
                                           text=True).strip().rsplit(":", 1)[1]
            if observe:
                port = stack.enter_context(observed_provider(directory, int(port)))
            issuer = f"https://localhost:{int(port)}/realms/workforce"
            ca = directory / "ca.crt"
            context = ssl.create_default_context(cafile=str(ca))
            end = time.monotonic() + 120
            while time.monotonic() < end:
                try:
                    with urlopen(issuer + "/.well-known/openid-configuration",
                                 context=context, timeout=2) as response:
                        metadata = json.load(response)
                    if metadata["issuer"] != issuer:
                        raise RuntimeError("unexpected Keycloak issuer")
                    break
                except (OSError, URLError):
                    time.sleep(0.5)
            else:
                raise RuntimeError("Keycloak did not publish its HTTPS discovery document")
            yield {"directory": directory, "container": container, "issuer": issuer, "metadata": metadata, "ca_file": ca,
                   "client_id": "bloc-broker", "secret": secret, "password": password,
                   "certificate": directory / "keycloak.crt"}
        finally:
            subprocess.run(["docker", "rm", "--force", container],
                           check=True, stdout=subprocess.DEVNULL)

@contextmanager
def browser_environment(directory, *, interop=False, cutoff=False):
    realm = "11111111-1111-4111-8111-111111111111"
    registration = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    callback = f"https://bloc.example.test:4443/realms/{realm}/broker/{registration}/callback"
    with provider(callback, observe=interop) as kc, ExitStack() as stack:
        origin = kc["issuer"].split("/realms/", 1)[0]
        metadata = kc["metadata"]
        path = directory / "broker-bindings.json"
        binding = {"realm": realm, "provider": registration, "revision": 1,
                   "issuer": kc["issuer"], "client_id": kc["client_id"], "secret": kc["secret"],
                   "ca_pem": kc["ca_file"].read_text(), "addresses": {origin: ["127.0.0.1"]}}
        binding.update({name: metadata[name] for name in ("authorization_endpoint", "token_endpoint", "jwks_uri")})
        bindings = [binding]
        extra = {}
        if interop:
            extra["BLOC_TEST_WORKFORCE_DIR"] = str(kc["directory"])
            extra["BLOC_TEST_WORKFORCE_CONTAINER"] = kc["container"]
        if cutoff:
            alternate = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
            q = stack.enter_context(provider(callback.replace(registration, alternate)))
            origin_q = q["issuer"].split("/realms/", 1)[0]
            bindings.append(binding | {"provider": alternate, "issuer": q["issuer"],
                "secret": q["secret"], "ca_pem": q["ca_file"].read_text(),
                "addresses": {origin_q: ["127.0.0.1"]},
                **{k: q["metadata"][k] for k in ("authorization_endpoint", "token_endpoint", "jwks_uri")}})
            extra["BLOC_TEST_Q_ISSUER"] = q["issuer"]
            extra["BLOC_TEST_Q_PASSWORD"] = q["password"]
            extra["BLOC_TEST_Q_SPKI"] = certificate_pin(q)
        path.write_text(json.dumps({"verifier_key": secrets.token_urlsafe(32), "bindings": bindings}))
        path.chmod(0o600)
        yield extra | {"BLOC_BROKER_BINDINGS_FILE": str(path), "BLOC_TEST_WORKFORCE_ISSUER": kc["issuer"],
                       "BLOC_TEST_WORKFORCE_PASSWORD": kc["password"],
                       "BLOC_TEST_WORKFORCE_SPKI": certificate_pin(kc)}


def certificate_pin(kc):
    public_key = subprocess.check_output(["openssl", "x509", "-in", str(kc["certificate"]), "-pubkey", "-noout"])
    spki = subprocess.check_output(["openssl", "pkey", "-pubin", "-outform", "DER"], input=public_key)
    return base64.b64encode(hashlib.sha256(spki).digest()).decode()
