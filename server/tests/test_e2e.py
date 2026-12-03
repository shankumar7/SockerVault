"""End-to-end tests: start the real server and attack it the way a client could.

Needs only Python's standard library, the built binaries and the openssl command.
Run from server/:  python3 tests/test_e2e.py
"""

import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SERVER = os.path.join(ROOT, "socketvault-server")
CLIENT = os.path.join(ROOT, "socketvault")
TOKEN = "test-token-0123456789"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for(port, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"server did not open port {port}")


class Server:
    def __init__(self, workdir, tls=None, max_mb=None):
        self.storage = os.path.join(workdir, "store")
        self.tcp, self.http = free_port(), free_port()
        args = [SERVER, "-s", self.storage, "-p", str(self.tcp), "-b", "127.0.0.1", "--http-port", str(self.http)]
        if tls:
            args += ["--tls-cert", tls[0], "--tls-key", tls[1]]
        if max_mb:
            args += ["--max-size", str(max_mb)]
        env = dict(os.environ, SOCKETVAULT_TOKEN=TOKEN)
        self.log = open(os.path.join(workdir, f"server-{self.tcp}.log"), "w")
        self.proc = subprocess.Popen(args, env=env, stdout=self.log, stderr=subprocess.STDOUT)
        wait_for(self.tcp)
        wait_for(self.http)

    def stop(self):
        self.proc.terminate()
        self.proc.wait(5)
        self.log.close()

    def stored(self):
        return sorted(n for n in os.listdir(self.storage) if not n.startswith("."))

    def leftovers(self):
        return os.listdir(os.path.join(self.storage, ".tmp"))


def raw_request(port, op, name, token=TOKEN, extra=b"", magic=b"SVT2"):
    """Speak the binary protocol directly. Returns (status, message, sock)."""
    s = socket.create_connection(("127.0.0.1", port), 5)
    t, n = token.encode(), name.encode()
    s.sendall(magic + op + bytes([len(t)]) + t + bytes([len(n)]) + n + extra)
    head = recv_exact(s, 3)
    msg = recv_exact(s, head[1] << 8 | head[2]).decode()
    return head[0], msg, s


def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed early")
        buf += chunk
    return buf


class SocketVaultTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.mkdtemp(prefix="sv-e2e-")
        cls.srv = Server(cls.work)

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()
        shutil.rmtree(cls.work)

    def client(self, *args, token=TOKEN, port=None, extra=()):
        cmd = [CLIENT, "-p", str(port or self.srv.tcp), "-t", token, *extra, *args]
        return subprocess.run(cmd, capture_output=True, text=True, cwd=self.work, timeout=30)

    def file(self, name, data):
        path = os.path.join(self.work, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def http(self, method, path, body=None, headers=None, token=TOKEN):
        h = dict(headers or {})
        if token:
            h["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(f"http://127.0.0.1:{self.srv.http}{path}", data=body, headers=h, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, r.read(), r.headers
        except urllib.error.HTTPError as e:
            return e.code, e.read(), e.headers

    # --- TCP ---------------------------------------------------------------

    def test_upload_download_round_trip(self):
        data = os.urandom(3 * 1024 * 1024 + 17)
        src = self.file("big input.bin", data)
        up = self.client("upload", src, "round trip.bin")
        self.assertEqual(up.returncode, 0, up.stderr)
        self.assertIn(hashlib.sha256(data).hexdigest(), up.stdout)
        down = self.client("download", "round trip.bin", "copy.bin")
        self.assertEqual(down.returncode, 0, down.stderr)
        self.assertIn("verified", down.stdout)
        with open(os.path.join(self.work, "copy.bin"), "rb") as f:
            self.assertEqual(f.read(), data)

    def test_list_and_delete(self):
        self.client("upload", self.file("note.txt", b"hello"))
        listing = self.client("list")
        self.assertIn("note.txt", listing.stdout)
        self.assertIn(hashlib.sha256(b"hello").hexdigest()[:12], listing.stdout)
        self.assertEqual(self.client("delete", "note.txt").returncode, 0)
        self.assertNotIn("note.txt", self.srv.stored())
        self.assertNotEqual(self.client("delete", "note.txt").returncode, 0)

    def test_wrong_token_is_refused(self):
        r = self.client("upload", self.file("secret.txt", b"x"), token="wrong-token-123456")
        self.assertEqual(r.returncode, 4)
        self.assertNotIn("secret.txt", self.srv.stored())
        self.assertEqual(self.client("list", token="wrong-token-123456").returncode, 4)

    def test_path_traversal_is_refused(self):
        for name in ["../escape.txt", "../../etc/passwd", "a/b", ".hidden", ".."]:
            status, msg, s = raw_request(self.srv.tcp, b"U", name, extra=struct.pack(">Q", 1) + b"\0" * 32)
            s.close()
            self.assertEqual(status, 1, name)
            self.assertIn("unsafe", msg)
        self.assertFalse(os.path.exists(os.path.join(self.work, "escape.txt")))

    def test_hash_mismatch_is_not_saved(self):
        data = b"the real content"
        status, msg, s = raw_request(self.srv.tcp, b"U", "tampered.txt",
                                     extra=struct.pack(">Q", len(data)) + hashlib.sha256(b"other").digest())
        self.assertEqual((status, msg), (0, "send"))
        s.sendall(data)
        head = recv_exact(s, 3)
        s.close()
        self.assertEqual(head[0], 5)
        self.assertNotIn("tampered.txt", self.srv.stored())
        self.assertEqual(self.srv.leftovers(), [])

    def test_cut_off_upload_leaves_nothing(self):
        status, _, s = raw_request(self.srv.tcp, b"U", "partial.bin", extra=struct.pack(">Q", 1000) + b"\0" * 32)
        self.assertEqual(status, 0)
        s.sendall(b"only ten b")
        s.close()
        time.sleep(0.3)
        self.assertNotIn("partial.bin", self.srv.stored())
        self.assertEqual(self.srv.leftovers(), [])

    def test_old_protocol_is_refused(self):
        s = socket.create_connection(("127.0.0.1", self.srv.tcp), 5)
        s.sendall(b"U" + b"old.txt".ljust(255, b"\0") + b"data")
        self.assertEqual(recv_exact(s, 1)[0], 1)
        s.close()
        self.assertNotIn("old.txt", self.srv.stored())

    def test_many_clients_at_once(self):
        from concurrent.futures import ThreadPoolExecutor

        blobs = {f"par-{i}.bin": os.urandom(100_000 + i) for i in range(20)}
        for name, data in blobs.items():
            self.file(name, data)
        with ThreadPoolExecutor(20) as pool:
            ups = list(pool.map(lambda n: self.client("upload", n), blobs))
        self.assertTrue(all(r.returncode == 0 for r in ups), [r.stderr for r in ups])
        with ThreadPoolExecutor(20) as pool:
            downs = list(pool.map(lambda n: self.client("download", n, "dl-" + n), blobs))
        self.assertTrue(all(r.returncode == 0 for r in downs), [r.stderr for r in downs])
        for name, data in blobs.items():
            with open(os.path.join(self.work, "dl-" + name), "rb") as f:
                self.assertEqual(f.read(), data)

    def test_missing_file(self):
        r = self.client("download", "nope.txt")
        self.assertEqual(r.returncode, 1)
        self.assertIn("no such file", r.stderr)

    # --- HTTP --------------------------------------------------------------

    def test_http_health_needs_no_token(self):
        status, body, _ = self.http("GET", "/api/health", token=None)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["tls"], False)

    def test_http_needs_the_token(self):
        self.assertEqual(self.http("GET", "/api/files", token=None)[0], 401)
        self.assertEqual(self.http("GET", "/api/files", token="nope-nope-nope")[0], 401)
        self.assertEqual(self.http("PUT", "/api/files/x.txt", b"x", token=None)[0], 401)
        self.assertNotIn("x.txt", self.srv.stored())

    def test_http_upload_list_download_delete(self):
        data = os.urandom(200_000)
        digest = hashlib.sha256(data).hexdigest()
        status, body, _ = self.http("PUT", "/api/files/web%20file.bin", data, {"X-SHA256": digest})
        self.assertEqual(status, 201, body)
        self.assertEqual(json.loads(body)["sha256"], digest)

        status, body, _ = self.http("GET", "/api/files")
        names = {f["name"]: f for f in json.loads(body)}
        self.assertEqual(names["web file.bin"]["size"], len(data))

        status, body, headers = self.http("GET", "/api/files/web%20file.bin")
        self.assertEqual((status, body, headers["X-SHA256"]), (200, data, digest))

        self.assertEqual(self.http("DELETE", "/api/files/web%20file.bin")[0], 204)
        self.assertEqual(self.http("DELETE", "/api/files/web%20file.bin")[0], 404)

    def test_http_hash_mismatch(self):
        status, _, _ = self.http("PUT", "/api/files/bad.txt", b"abc", {"X-SHA256": "0" * 64})
        self.assertEqual(status, 422)
        self.assertNotIn("bad.txt", self.srv.stored())

    def test_http_path_traversal(self):
        for path in ["/api/files/..%2Fescape.txt", "/api/files/%2e%2e", "/api/files/.meta",
                     "/api/files/a%00b", "/api/files/..%5cx"]:
            self.assertEqual(self.http("PUT", path, b"x")[0], 400, path)
            self.assertEqual(self.http("GET", path)[0], 400, path)
        self.assertFalse(os.path.exists(os.path.join(self.work, "escape.txt")))

    def test_http_size_limit(self):
        s = socket.create_connection(("127.0.0.1", self.srv.http), 5)
        s.sendall(b"PUT /api/files/huge.bin HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " + TOKEN.encode() +
                  b"\r\nContent-Length: 99999999999999\r\n\r\n")
        self.assertIn(b"413", s.recv(200))
        s.close()

    def test_http_oversized_headers(self):
        s = socket.create_connection(("127.0.0.1", self.srv.http), 5)
        s.sendall(b"GET /api/files HTTP/1.1\r\nX-Junk: " + b"a" * 20000 + b"\r\n\r\n")
        self.assertIn(b"431", s.recv(200))
        s.close()


class SizeLimitTest(unittest.TestCase):
    def test_tcp_upload_over_the_limit(self):
        work = tempfile.mkdtemp(prefix="sv-limit-")
        srv = Server(work, max_mb=1)
        try:
            path = os.path.join(work, "two-mb.bin")
            with open(path, "wb") as f:
                f.write(os.urandom(2 * 1024 * 1024))
            r = subprocess.run([CLIENT, "-p", str(srv.tcp), "-t", TOKEN, "upload", path],
                               capture_output=True, text=True, timeout=30)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("larger", r.stderr)
            self.assertEqual(srv.stored(), [])
            self.assertEqual(srv.leftovers(), [])
        finally:
            srv.stop()
            shutil.rmtree(work)


class TlsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.mkdtemp(prefix="sv-tls-")
        cls.cert, cls.key = os.path.join(cls.work, "cert.pem"), os.path.join(cls.work, "key.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-keyout", cls.key, "-out", cls.cert, "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost"], check=True, capture_output=True)
        cls.srv = Server(cls.work, tls=(cls.cert, cls.key))

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()
        shutil.rmtree(cls.work)

    def run_client(self, *args):
        cmd = [CLIENT, "-H", "localhost", "-p", str(self.srv.tcp), "-t", TOKEN, *args]
        return subprocess.run(cmd, capture_output=True, text=True, cwd=self.work, timeout=30)

    def test_round_trip_over_tls(self):
        data = os.urandom(500_000)
        with open(os.path.join(self.work, "in.bin"), "wb") as f:
            f.write(data)
        self.assertEqual(self.run_client("--ca", self.cert, "upload", "in.bin").returncode, 0)
        r = self.run_client("--ca", self.cert, "download", "in.bin", "out.bin")
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(self.work, "out.bin"), "rb") as f:
            self.assertEqual(f.read(), data)

    def test_untrusted_certificate_is_refused(self):
        r = self.run_client("--tls", "list")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("TLS handshake failed", r.stderr)

    def test_plain_client_cannot_talk_to_tls_port(self):
        self.assertNotEqual(self.run_client("list").returncode, 0)

    def test_health_reports_tls(self):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.srv.http}/api/health", timeout=5) as r:
            self.assertTrue(json.loads(r.read())["tls"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
