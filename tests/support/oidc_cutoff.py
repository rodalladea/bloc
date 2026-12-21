"""Observe both commit orders using disposable replicas and the real exchange functions."""
import os
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

from playwright.sync_api import expect
from oidc_interop_browser import (
    CONTROL, ISSUER, KEY, P, PSQL, REALM, approve, button, codes, enroll, held_return,
    marker, password_login, restart, select_provider, signed_in, sql, totp,
)

SETTINGS = f"https://bloc.example.test:4443/admin/realms/{REALM}/identity-providers/{P}"
PROFILE = ISSUER + "/account/profile"


@contextmanager
def offline():
    container = os.environ["BLOC_TEST_WORKFORCE_CONTAINER"]
    with marker("offline"):
        subprocess.run(["docker", "pause", container], check=True, capture_output=True)
        try:
            yield
        finally:
            subprocess.run(["docker", "unpause", container], check=True, capture_output=True)


def wait_for_commit():
    # Only the isolated test database is instrumented. Gate entry to the real
    # commit, before its second snapshot takes the installation lock.
    sql("""
        ALTER FUNCTION bloc.oidc_exchange_commit RENAME TO original_exchange_commit;
        CREATE FUNCTION bloc.oidc_exchange_commit(uuid,uuid,bytea,bytea,text,text,text,bigint,uuid,bigint,bigint,bytea)
        RETURNS boolean LANGUAGE plpgsql AS $$
        BEGIN
            PERFORM pg_advisory_xact_lock(110045);
            RETURN bloc.original_exchange_commit($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12);
        END $$;
        REVOKE ALL ON FUNCTION bloc.oidc_exchange_commit FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION bloc.oidc_exchange_commit TO bloc_runtime;
    """)


def disable_mid_exchange(admin, app):
    wait_for_commit()
    with ThreadPoolExecutor(max_workers=1) as pool, subprocess.Popen(
            PSQL, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as gate:
        gate.stdin.write("SELECT pg_advisory_lock(110045);\n")
        gate.stdin.flush()
        assert gate.stdout.readline() == "\n"
        try:
            pending = pool.submit(app.call, {"operation": "refused_exchange", "url": app.held.pop()})
            start = time.monotonic()
            while sql("SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND objid=110045 AND NOT granted") != "1":
                assert not pending.done() and time.monotonic() - start < 3
            button(admin, "Disable provider").click()
            assert sql(f"SELECT enabled FROM bloc.realm_identity_provider WHERE id='{P}'") == "f"
            assert time.monotonic() - start < 4 and not pending.done()
        finally:
            gate.stdin.close()
        assert pending.result(timeout=8) == {"status": 400, "error": "invalid_grant"}


def administrator(browser):
    anonymous = browser.new_page()
    anonymous.goto(SETTINGS)
    assert anonymous.url != SETTINGS or not button(anonymous, "Disable provider").count()
    admin = browser.new_page()
    admin.goto("https://bloc.example.test:4443/admin/login")
    password_login(admin, "Owner@example.test")
    admin.wait_for_url("**/admin/realms**")
    response = admin.goto(SETTINGS)
    assert response.headers["x-fixture-replica"] == "1"
    button(admin, "Disable provider").click()
    form = admin.locator('form:has(input[name="confirmed"])')
    fields = form.evaluate("form => Object.fromEntries(new FormData(form))")
    refused = anonymous.evaluate("""async ([url, fields]) => {
        const response = await fetch(url, {method: "POST", redirect: "manual",
            body: new URLSearchParams({...fields, action: "disable"})})
        return response.type === "opaqueredirect" || [401, 403].includes(response.status)
    }""", [SETTINGS, fields])
    assert refused
    assert sql(f"SELECT enabled FROM bloc.realm_identity_provider WHERE id='{P}'") == "t"
    form.locator('[name=version]').evaluate("field => field.value = '9999'")
    button(admin, "Disable provider").click()
    expect(admin.get_by_text("These settings changed.", exact=False)).to_be_visible()
    assert sql(f"SELECT enabled FROM bloc.realm_identity_provider WHERE id='{P}'") == "t"
    admin.goto(SETTINGS)
    button(admin, "Disable provider").click()
    expect(admin.locator('input[name="confirmed"]')).to_have_count(1)
    return admin


def profile(page, allowed):
    response = page.goto(PROFILE)
    assert response.headers["x-fixture-replica"] == "2"
    assert (page.url == PROFILE and response.status == 200) == allowed
    expect(page.locator('[name="display_name"]')).to_have_count(1 if allowed else 0)


def cutoff(browser, a, b):
    admin = administrator(browser)
    password = browser.new_page()
    password.goto(ISSUER + "/login")
    password_login(password)
    totp(password, KEY, button(password, "Verify"))
    password.wait_for_url(PROFILE)
    profile(password, True)
    other = browser.new_page()
    other.goto(ISSUER + "/login")
    select_provider(other, "returning-employee", alternate=True)
    button(other, "Continue").click()
    enroll(other)
    other.wait_for_url(PROFILE)
    profile(other, True)

    primary = browser.new_page()
    primary.goto(a.origin + "/start")
    select_provider(primary, "new-employee")
    button(primary, "Continue").click()
    key = enroll(primary)
    approve(primary)
    profile(primary, True)
    assert sql(f"""SELECT count(*) FROM bloc.realm_external_identity e WHERE provider_id='{P}'
        AND NOT EXISTS(SELECT FROM bloc.realm_user_credential c WHERE c.user_id=e.user_id)""") == "1"

    saved = primary.context.cookies()
    bearer, unredeemed = browser.new_page(), browser.new_page()
    for page in (bearer, unredeemed):
        page.goto(ISSUER + "/login")
        select_provider(page, "new-employee")
        button(page, "Continue").click()
        totp(page, key, button(page, "Verify"))
        page.wait_for_url(PROFILE)
        profile(page, True)

    restricted = browser.new_page()
    restricted.goto(b.origin + "/start")
    select_provider(restricted, "new-employee")
    button(restricted, "Continue").click()
    expect(button(restricted, "Verify")).to_be_visible()
    pending = browser.new_page()
    callback = held_return(pending, b, "new-employee")
    # Keep the disabled-source cases distinct and all deadlines live.
    bearer.goto(b.origin + "/start")
    signed_in(bearer)
    assert b.call({"operation": "old_access_status", "client": b.client})["status"] == 200
    b.hold = True
    for _ in range(2):
        unredeemed.goto(b.origin + "/start")
        expect(unredeemed.get_by_role("heading", name="Exchange pending")).to_be_visible()
    assert len(b.held) == 2
    b.hold = False
    before = codes()
    live = f"""SELECT count(*) FROM bloc.oidc_authorization_code c
        JOIN bloc.oidc_interaction i ON i.id=c.interaction_id
        WHERE i.client_id='{b.client}' AND c.redeemed_at IS NULL AND c.expires_at>clock_timestamp()"""
    assert sql(live) == "2"
    sessions = sql("SELECT count(*) FROM bloc.realm_user_session")
    with offline():
        counter = CONTROL / "requests"
        calls = counter.stat().st_size
        disable_mid_exchange(admin, b)
        assert counter.stat().st_size == calls
        assert sql(live) == "2"
        assert b.call({"operation":"refused_exchange", "url":b.held.pop()}) == {
            "status":400, "error":"invalid_grant"}
        assert b.call({"operation":"old_access_status", "client":b.client}) == {
            "status":401, "error":"invalid_token", "challenge":'Bearer error="invalid_token"'}
        assert b.call({"operation":"verify_previous", "client":b.client})["signature_verified"]
        restart(pending, callback)
        with restricted.expect_response(ISSUER + "/mfa/verify") as denied:
            totp(restricted, key, button(restricted, "Verify"))
        assert denied.value.headers["x-fixture-replica"] == "2"
        assert denied.value.status in (400, 403, 409)
        assert sql("SELECT count(*) FROM bloc.realm_user_session") == sessions
        profile(restricted, False)
        profile(primary, False)
        assert codes() == before
        profile(password, True)
        profile(other, True)
    admin.goto(SETTINGS)
    button(admin, "Enable provider").click()
    expect(button(admin, "Disable provider")).to_be_visible()
    restart(pending, callback)
    primary.context.add_cookies(saved)
    profile(primary, False)
    assert codes() == before and sql(live) == "2"
    fresh = browser.new_page()
    fresh.goto(b.origin + "/start")
    select_provider(fresh, "new-employee")
    button(fresh, "Continue").click()
    totp(fresh, key, button(fresh, "Verify"))
    signed_in(fresh)
    assert len(b.proofs) == 2 and b.proofs[0]["sub"] == b.proofs[1]["sub"]
    assert codes() == before + 1
    return {"order": ["snapshot", "disable", "commit refused"], "independent_sessions": 2}
