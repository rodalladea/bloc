"""Exercise the designated RP against bloc with a disposable Keycloak and local MFA."""
import base64
import hashlib
import hmac
import json
import os
import re
import ssl
import struct
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright

REALM = os.environ["BLOC_TEST_REALM"]
ISSUER = f"https://bloc.example.test:4443/realms/{REALM}"
RP = "https://rp.example.test:4444"
CLIENT = os.environ["BLOC_TEST_CLIENT"]
SECRET = os.environ["BLOC_TEST_SECRET"]


class ReferenceApplication:
    def __init__(self, origin=RP, client=CLIENT, secret=SECRET, prompt="consent"):
        self.origin = origin
        self.client = client
        self.states = set()
        self.denied = 0
        self.held = []
        self.hold = False
        self.proofs = []
        self.error = None
        self.node = subprocess.Popen(
            ["node", str(Path(__file__).with_name("oidc_designated_client.mjs"))],
            env=os.environ | {"BLOC_REFERENCE_ISSUER": ISSUER, "BLOC_REFERENCE_CALLBACK": origin + "/callback"}, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
        app = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                path = urlsplit(self.path)
                try:
                    if path.path == "/start":
                        request = app.call({"operation": "start", "client": client, "secret": secret, "prompt": prompt})
                        app.states.add(parse_qs(urlsplit(request["url"]).query)["state"][0])
                        self.send_response(302)
                        self.send_header("Location", request["url"])
                    elif path.path == "/callback":
                        if parse_qs(path.query).get("iss") != [ISSUER]:
                            raise ValueError("issuer")
                        params = parse_qs(path.query)
                        if len(params.get("state", [])) != 1:
                            raise ValueError("state")
                        app.states.remove(params["state"][0])
                        if params.get("error") == ["access_denied"] and "code" not in params:
                            app.denied += 1
                            heading = b"Application access denied"
                        elif app.hold:
                            assert len(params["code"]) == 1
                            app.held.append(origin + self.path)
                            heading = b"Exchange pending"
                        else:
                            app.proofs.append(app.call({"operation": "finish", "url": origin + self.path}))
                            heading = b"Application sign-in complete"
                        self.send_response(200)
                        self.send_header("Content-Type", "text/html")
                    else:
                        self.send_error(404)
                        return
                    self.end_headers()
                    if path.path == "/callback":
                        self.wfile.write(b"<h1>" + heading + b"</h1>")
                except Exception as error:
                    app.error = app.error or type(error).__name__
                    self.send_error(502, "Reference application refused the return")

        self.server = ThreadingHTTPServer(("127.0.0.1", urlsplit(origin).port), Handler)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(os.environ["BLOC_TEST_TLS_CERT"], os.environ["BLOC_TEST_TLS_KEY"])
        self.server.socket = tls.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def call(self, command):
        self.node.stdin.write(json.dumps(command) + "\n")
        self.node.stdin.flush()
        response = json.loads(self.node.stdout.readline())
        if not response.get("ok"):
            code = response.get("error", "reference-client-error")
            detail = response.get("detail") or response.get("message") or ""
            safe_detail = re.sub(r"[^A-Za-z0-9 _-]", "", str(detail))[:64]
            self.error = ": ".join(part for part in (str(code)[:64], safe_detail) if part)
            raise RuntimeError("reference client refused")
        return response["result"]

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.node.stdin.close()
        try:
            self.node.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.node.kill()
            self.node.wait()


last_step = {}


def totp_code(key):
    step = int(time.time()) // 30
    if step <= last_step.get(key, 0) or 30 - time.time() % 30 < 4:
        time.sleep(31 - time.time() % 30)
    step = int(time.time()) // 30
    last_step[key] = step
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    start = digest[-1] & 15
    code = (struct.unpack(">I", digest[start:start + 4])[0] & 0x7fffffff) % 1000000
    return f"{code:06d}"


def totp(page, key, button):
    page.locator('[name="code"]').fill(totp_code(key))
    button.click()


def workforce(page, name):
    page.locator("#username").fill(name)
    page.locator("#password").fill(os.environ["BLOC_TEST_WORKFORCE_PASSWORD"])
    page.locator("#kc-login").click()


def approve(page):
    page.locator('button[name="decision"][value="allow"]').click()
    expect(page.get_by_role("heading", name="Application sign-in complete")).to_be_visible()


def run():
    app = ReferenceApplication()
    phase = "browser startup"
    callback_responses = []
    provider_authorizations = []
    factor_responses = []
    failed_requests = []
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(
                headless=True, executable_path=os.environ.get("BLOC_BROWSER_EXECUTABLE", pw.chromium.executable_path),
                args=["--no-proxy-server", "--host-resolver-rules=MAP bloc.example.test 127.0.0.1, MAP rp.example.test 127.0.0.1",
                      "--ignore-certificate-errors-spki-list=" + os.environ["BLOC_TEST_SPKI"] + "," + os.environ["BLOC_TEST_WORKFORCE_SPKI"]])
            owner = browser.new_page()
            active_page = owner
            def record_callback(response):
                parsed = urlsplit(response.url)
                if parsed.path.endswith("/callback") and "/broker/" in parsed.path:
                    location = response.headers.get("location", "")
                    query = parse_qs(parsed.query)
                    callback_responses.append({
                        "status": response.status,
                        "path": parsed.path,
                        "location": urlsplit(location).path if location else "",
                        "has_code": "code" in query,
                        "has_error": "error" in query,
                        "has_iss": "iss" in query,
                        "iss_matches": query.get("iss") == [os.environ["BLOC_TEST_WORKFORCE_ISSUER"]],
                    })
            owner.on("response", record_callback)
            def record_provider_authorization(request):
                parsed = urlsplit(request.url)
                if parsed.path.endswith("/protocol/openid-connect/auth"):
                    query = parse_qs(parsed.query)
                    provider_authorizations.append({
                        "has_login_prompt": "login" in query.get("prompt", []),
                        "max_age_zero": query.get("max_age") == ["0"],
                    })
            owner.on("request", record_provider_authorization)
            phase = "existing local password and factor"
            owner.goto(RP + "/start")
            owner.locator('[name="email"]').fill("alice@example.test")
            owner.locator('[name="password"]').fill("a synthetic password")
            owner.get_by_role("button", name="Sign in", exact=True).click()
            existing_key = bytes([9] * 20)
            totp(owner, existing_key, owner.get_by_role("button", name="Verify", exact=True))
            approve(owner)

            phase = "open linked accounts"
            owner.goto(ISSUER + "/account/linked-accounts")
            phase = "request identity link"
            owner.get_by_role("button", name="Link account", exact=True).click()
            phase = "submit local password proof"
            owner.locator('[name="current_password"]').fill("a synthetic password")
            owner.get_by_role("button", name="Verify and continue").click()
            phase = "complete local factor for link"
            totp(owner, existing_key, owner.get_by_role("button", name="Verify", exact=True))
            phase = "continue to provider authorization"
            owner.get_by_role("button", name="Continue to provider").click()
            phase = "authenticate at the provider"
            workforce(owner, "returning-employee")
            phase = "confirm provider identity link"
            owner.get_by_role("button", name="Confirm link").click()
            phase = "show completed provider link"
            expect(owner.get_by_role("button", name="Unlink account")).to_be_visible()

            phase = "open existing employee sign-in"
            returning = browser.new_page()
            active_page = returning
            returning.on("response", record_callback)
            returning.goto(RP + "/start")
            phase = "select provider for existing employee"
            returning.get_by_role("button", name="Continue with Workforce").click()
            phase = "authenticate existing employee at provider"
            workforce(returning, "returning-employee")
            phase = "resume existing employee sign-in"
            returning.get_by_role("button", name="Continue", exact=True).click()
            phase = "verify existing employee local factor"
            totp(returning, existing_key, returning.get_by_role("button", name="Verify", exact=True))
            phase = "approve existing employee application sign-in"
            approve(returning)

            phase = "open new employee sign-in"
            employee = browser.new_page()
            active_page = employee
            employee.on("response", record_callback)
            def record_factor_response(response):
                parsed = urlsplit(response.url)
                if parsed.path.endswith("/account/security/totp/confirm"):
                    location = response.headers.get("location", "")
                    factor_responses.append({
                        "status": response.status,
                        "path": parsed.path,
                        "location": urlsplit(location).path if location else "",
                    })
            employee.on("response", record_factor_response)
            def record_failed_request(request):
                parsed = urlsplit(request.url)
                if parsed.hostname in ("bloc.example.test", "rp.example.test"):
                    failed_requests.append({"path": parsed.path, "failure": request.failure})
            employee.on("requestfailed", record_failed_request)
            employee.goto(RP + "/start")
            phase = "select provider for new employee"
            employee.get_by_role("button", name="Continue with Workforce").click()
            phase = "authenticate new employee at provider"
            workforce(employee, "new-employee")
            phase = "resume new employee sign-in"
            employee.get_by_role("button", name="Continue", exact=True).click()
            phase = "open new employee factor enrollment"
            employee.locator('form[action$="/totp/start"] button').click()
            phase = "read new employee authenticator setup"
            raw = employee.locator("#setup-key").inner_text().replace(" ", "").strip()
            key = base64.b32decode(raw + "=" * (-len(raw) % 8))
            phase = "fill new employee authenticator code"
            employee.locator('[name="code"]').fill(totp_code(key))
            phase = "submit new employee authenticator code"
            employee.get_by_role("button", name="Confirm authenticator", exact=True).click()
            phase = "approve new employee application sign-in"
            approve(employee)
            browser.close()
        password, returning, new = app.proofs
        for proof in app.proofs:
            assert proof["signature_verified"] and proof["iss"] == ISSUER
        assert password["sub"] == returning["sub"] and password["sub"] != new["sub"]
        print(json.dumps({"existing_password": {"verified": True}, "existing_provider": {"verified": True},
                          "new_employee": {"verified": True}, "same_existing_identity": True, "different_employee": True, "consents": len(app.proofs)}))
    except Exception as exc:
        context = ""
        if "active_page" in locals():
            location = "<unavailable>"
            title = "<unavailable>"
            body = "<unavailable>"
            try:
                location = urlsplit(active_page.url).path
            except Exception:
                pass
            try:
                title = active_page.title(timeout=1000)
            except Exception as diagnostic_error:
                title = f"<{type(diagnostic_error).__name__}>"
            try:
                body = re.sub(r"\s+", " ", active_page.locator("body").inner_text(timeout=1000))[:400]
            except Exception as diagnostic_error:
                body = f"<{type(diagnostic_error).__name__}>"
            context = f" page={location!r} title={title!r} text={body!r}"
        print(f"Broker browser proof failed during {phase} ({app.error or type(exc).__name__}).{context} callbacks={callback_responses!r} provider_authorizations={provider_authorizations!r} factors={factor_responses!r} failed_requests={failed_requests!r}", file=sys.stderr)
        return 1
    finally:
        app.close()
    return 0


if __name__ == "__main__":
    sys.exit(run())
