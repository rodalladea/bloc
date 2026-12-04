"""Synthetic TLS OIDC provider for deterministic positive and refusal fixtures."""
import base64
import hashlib
import json
import re
import ssl
import subprocess
import threading
from contextlib import contextmanager
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs
from .postgres import certificate


def b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


@contextmanager
def provider(directory):
    certificate(directory, "broker", "127.0.0.1", dns="workforce.test")
    key, cert = directory / "broker.key", directory / "broker.crt"
    cases = directory / "broker-cases"
    cases.mkdir()
    signers = {}
    for kid in ("initial", "successor"):
        signer = directory / f"broker-{kid}.key"
        subprocess.run(["openssl", "genrsa", "-out", str(signer), "2048"], check=True, capture_output=True)
        modulus = subprocess.check_output(["openssl", "rsa", "-noout", "-modulus", "-in", str(signer)], text=True)
        signers[kid] = (signer, b64(bytes.fromhex(modulus.strip().split("=")[1])))

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        @property
        def case(self):
            slot = self.path.split("/", 2)[1]
            if not re.fullmatch(r"[A-Za-z0-9_-]{22}", slot):
                raise ValueError("invalid fixture case")
            return cases / slot

        def settings(self):
            return json.loads((self.case / "control.json").read_text())

        def observe(self, event, **values):
            with (self.case / "observations.jsonl").open("a") as f:
                print(json.dumps(dict(event=event, **values)), file=f, flush=True)

        def reply(self, payload, status=200):
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            try:
                self.wfile.write(data)
            except OSError:
                pass  # The timeout case deliberately closes the TLS connection.

        def refused_transport(self, mode, endpoint):
            if mode == endpoint + "_redirect":
                self.send_response(307)
                self.send_header("Location", origin + "/" + self.case.name + "/forbidden")
                self.end_headers()
                return True
            if mode == endpoint + "_oversize":
                self.reply({"padding": "a" * (140000 if endpoint == "jwks" else 33000)})
                return True
            return False

        def do_GET(self):
            config = self.settings()
            mode = config.get("mode", "")
            if self.path.endswith("/.well-known/openid-configuration"):
                issuer = origin + self.path.split("/.well-known/")[0]
                self.observe("discovery")
                if mode == "redirect":
                    self.send_response(302)
                    self.send_header("Location", origin + "/" + self.case.name + "/forbidden")
                    self.end_headers()
                    return
                if mode == "timeout":
                    time.sleep(6)
                self.reply({
                    "issuer": issuer if mode != "issuer_mismatch" else origin + "/different",
                    "authorization_endpoint": issuer + "/authorize",
                    "token_endpoint": issuer + ("/token" if mode != "untrusted" else "/forbidden"),
                    "jwks_uri": issuer + "/keys",
                    "response_types_supported": ["code"], "code_challenge_methods_supported": ["S256"],
                    "id_token_signing_alg_values_supported": ["RS256" if mode != "unsupported" else "HS256"],
                    "authorization_response_iss_parameter_supported": True,
                    "padding": "a" * (140000 if mode == "oversize" else 0),
                })
            elif self.path.endswith("/keys"):
                observations = (self.case / "observations.jsonl").read_text().splitlines()
                seen = sum(json.loads(row)["event"]=="jwks" for row in observations)
                self.observe("jwks")
                if self.refused_transport(mode, "jwks"):
                    return
                kid = "successor" if mode == "rollover" and seen > 0 else "initial"
                self.reply({"keys":[dict(kty="RSA", alg="RS256",kid=kid, n=signers[kid][1],e="AQAB",use="sig")]})
            else:
                self.observe("forbidden")
                self.reply({},404)

        def do_POST(self):
            if not self.path.endswith("/token"):
                self.observe("forbidden")
                self.reply({},404)
                return
            config = self.settings()
            mode = config.get("mode", "")
            fields = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
            expected = "Basic " + base64.b64encode(("bloc-client:" + config["secret"]).encode()).decode()
            challenge = b64(hashlib.sha256(fields["code_verifier"][0].encode()).digest())
            self.observe("exchange", basic=self.headers.get("Authorization")==expected,
                         pkce=challenge==config["challenge"],callback=fields["redirect_uri"]==[config["callback"]])
            if self.refused_transport(mode, "token"):
                return
            if mode == "ambiguous":
                self.close_connection = True
                return
            if mode == "paused":
                for _ in range(180):
                    if (self.case / "resume").is_file():
                        break
                    time.sleep(0.015)
            now = int(time.time())
            issuer = origin + self.path.removesuffix("/token")
            claims = dict(iss=issuer,sub="EmployeeSubject",aud="bloc-client",iat=now,exp=now+120,auth_time=now,
                          nonce=config["nonce"],email="EMPLOYEE@example.test",email_verified=True)
            bad = {"iss":("iss",issuer+"/other"), "sub":("sub",""),"aud":("aud","other"),
                   "azp":("azp","other"),"nbf":("nbf",now+900), "extra_aud":("aud",["bloc-client","untrusted"]),"exp":("exp",now-1),"iat":("iat",now+900),"nonce":("nonce","other")}
            if mode == "missing_auth_time":
                del claims["auth_time"]
            elif mode == "stale_auth_time":
                claims["auth_time"] -= 600
            elif mode == "future_auth_time":
                claims["iat"] = now + 45
                claims["auth_time"] = now + 90
            if mode in bad:
                k,v=bad[mode]
                claims[k]=v
            kid="successor" if mode in ("rollover","unknown") else "initial"
            h=dict(alg="RS256" if mode!="alg" else "HS256",kid=kid,typ="JWT")
            if mode=="crit":
                h["crit"]=["example-extension"]
                h["example-extension"]=True
            signing=(b64(json.dumps(h).encode())+"."+b64(json.dumps(claims).encode())).encode()
            signature=subprocess.check_output(["openssl","dgst","-sha256","-sign",str(signers[kid][0])],input=signing)
            if mode=="signature":
                signature=bytes([signature[0]^1])+signature[1:]
            self.reply(dict(token_type="Bearer",access_token="discarded-fixture-access-token",
                            id_token=signing.decode()+"."+b64(signature)))

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    origin = f"https://workforce.test:{server.server_port}"
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield origin
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
