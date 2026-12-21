"""Run the local OIDF Basic plan unchanged and retain only safe observations.

Used by oidc_oidf_provider_plan with a disposable dev-mode suite and synthetic
issuer. The suite database is sensitive and must be discarded after the run.
"""
import json
import os
import re
import ssl
import time
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import Request, urlopen

PLAN = "oidcc-basic-certification-test-plan"
VARIANT = {"server_metadata": "discovery", "client_registration": "static_client"}
ISSUER = "https://bloc.example.test:4443/realms/" + os.environ["BLOC_TEST_REALM"]
TLS = ssl.create_default_context(cafile=os.environ["BLOC_TEST_TLS_CA"])
OUTPUT = Path(os.environ["BLOC_OIDF_OBSERVATIONS"])


def api(path, data=None, **params):
    request = Request("https://localhost:18443/api/" + path + "?" + urlencode(params),
                      data=json.dumps(data).encode() if data is not None else (b"" if path == "runner" else None),
                      headers={"Host": "suite.example.test:18443", "Content-Type": "application/json"})
    with urlopen(request, context=TLS, timeout=30) as response:
        return json.load(response)


def configuration():
    env = os.environ
    roles = {
        "client": (env["BLOC_TEST_CLIENT"], env["BLOC_TEST_SECRET"]),
        "client2": (env["BLOC_TEST_CLIENT2"], env["BLOC_TEST_SECRET2"]),
        "client_secret_post": (env["BLOC_TEST_BODY_CLIENT"], env["BLOC_TEST_BODY_SECRET"]),
    }
    assert len({key for key, _ in roles.values()}) == 3
    login = {"task": "Synthetic realm sign-in", "match": ISSUER + "/login*", "optional": True,
             "commands": [["text", "name", "email", "alice@example.test"],
                          ["text", "name", "password", "a synthetic password"],
                          ["click", "xpath", "//form[.//input[@name='password']]//button[@type='submit']"]]}
    callback = {"task": "Wait for the suite browser submission", "optional": True,
                "match": "https://suite.example.test:18443/test/a/bloc/callback*",
                "commands": [["wait", "id", "submission_complete", 10]]}
    return {"alias": "bloc", "description": "bloc evaluation", "server": {
        "discoveryUrl": ISSUER + "/.well-known/openid-configuration"},
        **{role: {"client_id": key, "client_secret": secret} for role, (key, secret) in roles.items()},
        "browser": [{"match": ISSUER + "/oidc/authorize*", "tasks": [login, callback]}]}


def stage(logs):
    # Do not persist raw messages, request URLs, credentials or signed exports.
    for entry in logs:
        source = entry.get("src")
        if entry.get("response_status_code") == 429:
            return "admission"
        if source == "EnsureServerConfigurationSupportsClientSecretPost" and entry.get("result") == "FAILURE":
            return "metadata client_secret_post unsupported"
        if source == "WebRunner" and entry.get("response_status_code") == 400:
            return "browser HTTP 400"
        if entry.get("error") == "invalid_request" or (
                source == "WebRunner" and parse_qs(urlsplit(entry.get("url", "")).query).get("error") == ["invalid_request"]):
            return "authorization invalid_request"
        if entry.get("result") == "FAILURE" and re.search(r"\b(timeout|timed out)\b", entry.get("msg", ""), re.I):
            return "timeout"
    return "unknown"


def observe(module, plan_id):
    name = module["testModule"]
    params = {"plan": plan_id, "test": name}
    if module.get("variant"):
        params["variant"] = json.dumps(module["variant"])
    test = api("runner", **params)
    identifier = test["id"]
    deadline = time.monotonic() + 45
    info = {"status": "UNKNOWN"}
    while time.monotonic() < deadline:
        info = api("info/" + identifier)
        if info["status"] in ("FINISHED", "INTERRUPTED"):
            break
        time.sleep(0.5)
    return observation(name, identifier, info), identifier


def observation(name, identifier, info):
    row = {"module": name, "status": info["status"], "result": info.get("result") or "UNKNOWN"}
    assert all(re.fullmatch("[A-Z_]+", row[k]) for k in ("status", "result"))
    try:
        logs = api("log/" + identifier)
    except Exception:
        row["stage"] = "unknown"
        return row
    row["authorization_methods"] = [
        log["request_method"] for log in logs if log.get("src") == "WebRunner"
        and log.get("request_method") in ("GET", "POST")
        and "/oidc/authorize" in log.get("request_uri", "")]
    row["challenge_observed"] = any(
        "code_challenge" in parse_qs(urlsplit(log.get("request_uri", "")).query, keep_blank_values=True)
        or "code_challenge" in (log.get("parameters") or {})
        for log in logs if log.get("src") == "WebRunner" and "/oidc/authorize" in log.get("request_uri", "")
    )
    row["http_429"] = sum(log.get("response_status_code") == 429 for log in logs)
    if row["result"] not in ("PASSED", "SKIPPED"):
        row["stage"] = stage(logs)
        row["conditions"] = [log["src"] for log in logs if log.get("result") == "FAILURE"
                             and re.fullmatch("[A-Za-z0-9_.$]+", log.get("src", ""))][:4]
    return row


def main():
    if OUTPUT.exists():
        raise FileExistsError("Choose a fresh observation path")
    plan = api("plan", configuration(), planName=PLAN, variant=json.dumps(VARIANT))
    modules = plan["modules"]
    names = [m["testModule"] for m in modules]
    assert all(re.fullmatch("oidcc-[a-z0-9-]+", n) for n in names)
    record = {"plan": PLAN, "variant": VARIANT, "inventory": names, "results": [], "replays": []}
    with OUTPUT.open("x") as output:
        json.dump(record, output)
    pending = []
    patterns = set()
    replays = []
    for category, cases in (("results", modules), ("replays", replays)):
        for module in cases:
            start = time.monotonic()
            try:
                row, identifier = observe(module, plan["id"])
                if row["status"] not in ("FINISHED", "INTERRUPTED"):
                    pending.append((row, identifier))
            except Exception as error:
                row = {"module": module["testModule"], "gap": type(error).__name__}
            record[category].append(row)
            OUTPUT.write_text(json.dumps(record, indent=2))
            if category == "results" and row.get("result") not in ("PASSED", "SKIPPED"):
                key = (row.get("status"), row.get("stage"), tuple(row.get("conditions", [])), row.get("gap"))
                if key not in patterns:
                    patterns.add(key)
                    replays.append(module)
            time.sleep(max(0, 3.3 - (time.monotonic() - start)))
    # Inspect the same instances again after the last replay. An HTTP error
    # page can leave the suite waiting for a callback that will never arrive.
    for row, identifier in pending:
        try:
            row.update(observation(row["module"], identifier, api("info/" + identifier)))
        except Exception as error:
            row["gap"] = type(error).__name__
    OUTPUT.write_text(json.dumps(record, indent=2))
    return 0 if all(r.get("status") == "FINISHED" and r.get("result") == "PASSED"
                    for r in record["results"]) and modules else 1


if __name__ == "__main__":
    raise SystemExit(main())
