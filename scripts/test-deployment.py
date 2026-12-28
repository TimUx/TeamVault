"""Acceptance helper tests. Uses an ephemeral loopback TLS listener."""
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import runpy
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

checks = runpy.run_path(str(Path(__file__).with_name("check-deployment.py")))


class Health(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200 if self.path.endswith("/api/health") else 404)
        if self.path.startswith("/vault/"):
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.end_headers()
        self.wfile.write(b'{"ok":true,"initialized":true}')


class Acceptance(unittest.TestCase):
    def test_https(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert, key = Path(tmp, "cert"), Path(tmp, "key")
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                            "-days", "1", "-subj", "/CN=localhost", "-addext",
                            "subjectAltName=DNS:localhost", "-keyout", key, "-out", cert],
                           check=True, stderr=subprocess.DEVNULL)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            with HTTPServer(("127.0.0.1", 0), Health) as srv:
                srv.socket = context.wrap_socket(srv.socket, server_side=True)
                worker = threading.Thread(target=srv.serve_forever)
                worker.start()
                try:
                    url = f"https://localhost:{srv.server_port}/vault"
                    check = checks["https"]
                    check(url, cert)
                    with self.assertRaises(ssl.SSLCertVerificationError):
                        check(url, None)
                    with self.assertRaises(ssl.SSLCertVerificationError):
                        check(url.replace("localhost", "127.0.0.1"), cert)
                    with self.assertRaises(ValueError):
                        check(url.replace("/vault", ""), cert)
                    with self.assertRaises(ValueError):
                        check(url.replace("https:", "http:"), cert)
                finally:
                    srv.shutdown()
                    worker.join()

    def test_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            raw = b""
            for name in (".env.example", "docker-compose.yml"):
                content = os.urandom(64)
                Path(tmp, name).write_bytes(content)
                raw += f"{hashlib.sha256(content).hexdigest()}  {name}\n".encode()
            Path(tmp, "SHA256SUMS.docker").write_bytes(raw)
            digest = hashlib.sha256(raw).hexdigest()
            check = checks["bundle"]
            check(tmp, digest)
            with self.assertRaises(ValueError):
                check(tmp, "0" * 64)
            Path(tmp, ".env.example").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                check(tmp, digest)

    def test_block_devices(self):
        for stack, expected in [("crypt\npart\ndisk", True), ("part\ndisk", False),
                                ("crypt\ndisk\ndisk", False), ("", False)]:
            with patch("subprocess.check_output", side_effect=["8:1", stack]):
                if expected:
                    checks["encrypted"]("/fixture")
                else:
                    with self.assertRaises(ValueError):
                        checks["encrypted"]("/fixture")

    def test_missing_storage(self):
        with patch.dict(os.environ, {"TEAMVAULT_DATA_HOST": ""}):
            with self.assertRaises(ValueError):
                checks["storage"]([])


if __name__ == "__main__":
    unittest.main()
