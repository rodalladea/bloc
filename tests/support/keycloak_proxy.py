"""Loopback-only Keycloak ingress for the two-replica interoperability tests."""
import http.client
import ssl
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


@contextmanager
def observed_provider(directory, port):
    # Count requests before forwarding, including attempts during an outage.
    context = ssl.create_default_context(cafile=str(directory / "ca.crt"))
    counter = directory / "requests"
    counter.touch()

    class Forward(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            with counter.open("a") as log:
                log.write("token\n" if urlsplit(self.path).path.endswith("/token") else "other\n")
            if (directory / "offline").exists():
                self.send_error(503)
                return
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length else None
            upstream = http.client.HTTPSConnection("localhost", port, context=context, timeout=10)
            try:
                headers = dict(self.headers)
                headers["Connection"] = "close"
                upstream.request(self.command, self.path, body, headers)
                response = upstream.getresponse()
                data = response.read()
                self.send_response(response.status)
                for key, value in response.getheaders():
                    if key.lower() not in ("connection", "transfer-encoding", "content-length"):
                        self.send_header(key, value)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            except (OSError, http.client.HTTPException):
                self.send_error(502)
            finally:
                upstream.close()

        do_POST = do_GET

    server = ThreadingHTTPServer(("127.0.0.1", 0), Forward)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(directory / "keycloak.crt", directory / "keycloak.key")
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
