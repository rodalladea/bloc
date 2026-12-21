"""Two independent RPs behind a single realm, with disposable PostgreSQL and Keycloak."""
import base64
import json
import os
import subprocess
import sys
import traceback
from contextlib import contextmanager, closing
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from uuid import UUID

from playwright.sync_api import expect, sync_playwright
from broker_reference_browser import ISSUER, REALM, ReferenceApplication, approve, totp, workforce

P = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
Q = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
CONTROL = Path(os.environ["BLOC_TEST_WORKFORCE_DIR"])
KEY = bytes([9] * 20)
PSQL = ["docker", "exec", "-i", os.environ["BLOC_SETUP_CONTAINER"], "psql", "-XqAt",
        "-U", "probe", "-d", os.environ["BLOC_TEST_DATABASE"], "-v", "ON_ERROR_STOP=1"]


def sql(statement):
    return subprocess.run(PSQL, input=statement, capture_output=True, text=True, check=True).stdout.strip()


def codes():
    return int(sql("SELECT count(*) FROM bloc.oidc_authorization_code"))


def exchanges():
    return (CONTROL / "requests").read_text().splitlines().count("token")


@contextmanager
def marker(name):
    path = CONTROL / name
    path.touch(exist_ok=False)
    try:
        yield
    finally:
        path.unlink()


@contextmanager
def replicas():
    proxy = subprocess.Popen([sys.executable, str(Path(__file__).with_name("https_proxy.py")),
        "--backends", "31011,31012", "--cert", os.environ["BLOC_TEST_TLS_CERT"],
        "--key", os.environ["BLOC_TEST_TLS_KEY"], "--state", str(CONTROL / "ports"),
        "--interop-control", str(CONTROL)], stdout=subprocess.PIPE, text=True)
    try:
        port = int(proxy.stdout.readline().split()[-1])
        os.environ["BLOC_REFERENCE_PORT"] = str(port)
        yield port
    finally:
        proxy.terminate()
        proxy.wait(timeout=10)


def button(page, name):
    return page.get_by_role("button", name=name, exact=True)


def signed_in(page):
    expect(page.get_by_role("heading", name="Application sign-in complete")).to_be_visible()


def password_login(page, email="alice@example.test"):
    page.locator('[name=email]').fill(email)
    page.locator('[name=password]').fill("a synthetic password")
    button(page, "Sign in").click()


def enroll(page):
    page.locator('form[action$="/totp/start"] button').click()
    raw = page.locator("#setup-key").inner_text().replace(" ", "").strip()
    key = base64.b32decode(raw + "=" * (-len(raw) % 8))
    totp(page, key, button(page, "Confirm authenticator"))
    return key


def select_provider(page, user, alternate=False):
    button(page, "Continue with Alternate" if alternate else "Continue with Workforce").click()
    if alternate:
        page.locator("#username").fill(user)
        page.locator("#password").fill(os.environ["BLOC_TEST_Q_PASSWORD"])
        page.locator("#kc-login").click()
    elif urlsplit(page.url).hostname == "localhost":
        workforce(page, user)


def held_return(page, app, user="returning-employee"):
    page.goto(app.origin + "/start")
    with marker("hold"):
        select_provider(page, user)
        page.wait_for_url("**/broker/*/callback?**")
        assert "code" in parse_qs(urlsplit(page.url).query)
        return page.url


def restart(page, url, replica="2"):
    response = page.goto(url)
    assert response.headers["x-fixture-replica"] == replica
    assert response.status in (400, 403, 409, 503)
    expect(page.get_by_role("heading", name="Start sign-in again")).to_be_visible()


def negative_returns(browser, a, b):
    before = codes()
    page = browser.new_page()
    callback = held_return(page, b)
    restart(browser.new_page(), callback)
    restart(page, callback.replace(P, Q))
    restart(page, callback.replace(REALM, "33333333-3333-4333-8333-333333333333"))
    sql("UPDATE bloc.oidc_interaction SET created_at=now()-interval '20 minutes',expires_at=now()-interval '10 minutes' WHERE status='pending' AND client_id='" + str(UUID(b.client)) + "'")
    restart(page, callback)
    href = page.locator('a[href^="' + b.origin + '/callback"]').get_attribute("href")
    assert parse_qs(urlsplit(href).query)["error"] == ["login_required"]
    assert page.locator('a[href^="' + a.origin + '"]').count() == 0
    page = browser.new_page()
    callback = held_return(page, a)
    sql("UPDATE bloc.realm_broker_attempt SET expires_at=now()-interval '1 second' WHERE stage='awaiting_provider'")
    restart(page, callback)
    page = browser.new_page()
    callback = held_return(page, a)
    prior = exchanges()
    with marker("offline"):
        restart(page, callback)
    assert exchanges() == prior + 1
    with marker("replay"):
        restart(page, callback, "1")
    assert exchanges() == prior + 1 and codes() == before


def two_clients(browser, a, b):
    initial = codes()
    employee = browser.new_page()
    employee.goto(a.origin + "/start")
    select_provider(employee, "new-employee")
    button(employee, "Continue").click()
    assert codes() == initial
    assert sql("""SELECT count(*),count(e.subject),count(c.user_id) FROM bloc.realm_user u
        LEFT JOIN bloc.realm_external_identity e ON e.user_id=u.id
        LEFT JOIN bloc.realm_user_credential c ON c.user_id=u.id
        WHERE u.email='new-employee@example.test'""") == "1|1|0"
    enroll(employee)
    assert codes() == initial
    approve(employee)
    assert codes() == initial + 1

    owner = browser.new_page()
    owner.goto(a.origin + "/start")
    password_login(owner)
    totp(owner, KEY, button(owner, "Verify"))
    approve(owner)
    baseline = a.proofs[-1]
    assert baseline["sub"] != a.proofs[0]["sub"]

    match = browser.new_page()
    match.goto(ISSUER + "/login")
    select_provider(match, "returning-employee")
    if button(match, "Continue").is_visible():
        button(match, "Continue").click()
    expect(button(match, "Sign in to an existing account")).to_be_visible()
    assert sql("SELECT count(*) FROM bloc.realm_external_identity") == "1"
    assert codes() == initial + 2
    assert not any(c["name"] == "__Host-bloc-realm-" + REALM for c in match.context.cookies())

    owner.goto(ISSUER + "/account/linked-accounts")
    button(owner, "Link account").click()
    owner.locator('[name="current_password"]').fill("a synthetic password")
    button(owner, "Verify and continue").click()
    totp(owner, KEY, button(owner, "Verify"))
    button(owner, "Continue to provider").click()
    workforce(owner, "returning-employee")
    expect(button(owner, "Confirm link")).to_be_visible()
    assert sql("SELECT count(*) FROM bloc.realm_external_identity") == "1"
    button(owner, "Confirm link").click()
    expect(button(owner, "Unlink account")).to_be_visible()

    context = browser.new_context()
    first, second = context.new_page(), context.new_page()
    first.goto(a.origin + "/start")
    second.goto(b.origin + "/start")
    pending = UUID(parse_qs(urlsplit(second.url).query)["interaction"][0])
    select_provider(first, "returning-employee")
    button(first, "Continue").click()
    totp(first, KEY, button(first, "Verify"))
    assert codes() == initial + 2
    approve(first)
    assert a.proofs[-1]["sub"] == baseline["sub"] and a.proofs[-1]["iss"] == baseline["iss"]
    assert not b.proofs and len(b.states) == 1 and not a.states
    assert sql(f"SELECT status FROM bloc.oidc_interaction WHERE id='{pending}'") == "pending"
    assert codes() == initial + 3
    select_provider(second, "returning-employee")
    button(second, "Continue").click()
    totp(second, KEY, button(second, "Verify"))
    signed_in(second)
    assert len(b.proofs) == 1 and not b.states and len(a.proofs) == 3
    assert codes() == initial + 4
    assert b.proofs[0]["sub"] != baseline["sub"]

    first.goto(a.origin + "/start")
    button(first, "Decline").click()
    expect(first.get_by_role("heading", name="Application access denied")).to_be_visible()
    assert a.denied == 1 and codes() == initial + 4
    second.goto(b.origin + "/start")
    signed_in(second)
    assert len(b.proofs) == 2 and b.proofs[-1]["sub"] == b.proofs[0]["sub"]
    assert len(a.proofs) == 3 and codes() == initial + 5
    negative_returns(browser, a, b)
    return {"distinct_sectors": True, "replay_exchanges": 0}


def main():
    with replicas() as port, sync_playwright() as pw:
        pins = [os.environ[key] for key in ("BLOC_TEST_SPKI", "BLOC_TEST_WORKFORCE_SPKI", "BLOC_TEST_Q_SPKI") if key in os.environ]
        browser = pw.chromium.launch(headless=True, executable_path=os.environ.get("BLOC_BROWSER_EXECUTABLE", pw.chromium.executable_path),
            args=["--no-proxy-server", f"--host-resolver-rules=MAP bloc.example.test:4443 127.0.0.1:{port}, MAP a.example.test 127.0.0.1, MAP b.example.test 127.0.0.1",
                  "--ignore-certificate-errors-spki-list=" + ",".join(pins)])
        with closing(ReferenceApplication("https://a.example.test:4454")) as a, closing(
                ReferenceApplication("https://b.example.test:4445", os.environ["BLOC_TEST_CLIENT2"],
                                     os.environ["BLOC_TEST_SECRET2"], None)) as b:
            if os.environ["BLOC_TEST_CUTOFF"] == "1":
                from oidc_cutoff import cutoff
                result = cutoff(browser, a, b)
            else:
                result = two_clients(browser, a, b)
            assert not a.error and not b.error
            print(json.dumps(result))
        browser.close()


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Browser exception messages can contain full return URLs.
        for frame in traceback.extract_tb(error.__traceback__):
            if Path(frame.filename).parent == Path(__file__).parent:
                print(Path(frame.filename).name, frame.name, frame.lineno, file=sys.stderr)
        print(type(error).__name__, file=sys.stderr)
        sys.exit(1)
