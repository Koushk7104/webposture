import contextlib
import io
import json
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import webposture

GOOD = {
    "strict-transport-security": "max-age=31536000",
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "permissions-policy": "camera=()",
}
TLS = {"version": "TLSv1.3", "days_left": 80}


def problems(https=True, cookies=(), tls=TLS, redirects=True, **changes):
    headers = {**GOOD, **{name.replace("_", "-"): value for name, value in changes.items()}}
    return [item[1] for item in webposture.evaluate(https, {k: v for k, v in headers.items() if v}, list(cookies), tls, redirects)]


class EvaluateTests(unittest.TestCase):
    def test_well_configured_site(self):
        self.assertEqual(problems(), [])
        self.assertEqual(webposture.grade([]), (100, "A"))

    def test_bare_site_fails(self):
        found = webposture.evaluate(False, {}, [])
        self.assertEqual(webposture.grade(found)[1], "F")

    def test_hsts(self):
        self.assertEqual(problems(strict_transport_security="max-age=0"), ["No HSTS header"])
        self.assertEqual(problems(strict_transport_security="max-age=600"), ["HSTS lasts less than 180 days"])

    def test_csp(self):
        weak = ["Content-Security-Policy still allows injected scripts"]
        self.assertEqual(problems(content_security_policy="script-src 'self' 'unsafe-inline'; frame-ancestors 'none'"), weak)
        self.assertEqual(problems(content_security_policy="script-src 'nonce-abc' 'unsafe-inline'; frame-ancestors 'none'"), [])
        self.assertEqual(problems(content_security_policy="img-src 'self'; frame-ancestors 'none'"), weak)

    def test_either_frame_protection_is_enough(self):
        self.assertEqual(problems(content_security_policy="default-src 'self'", x_frame_options="DENY"), [])
        self.assertEqual(problems(content_security_policy="default-src 'self'"), ["Other sites can frame this page"])

    def test_cookies(self):
        self.assertEqual(problems(cookies=["id=1; Secure; HttpOnly; SameSite=Lax"]), [])
        self.assertEqual(problems(cookies=["id=1; Path=/; secure"]), ["Cookie 'id' is missing HttpOnly, SameSite"])

    def test_certificate_and_redirect(self):
        self.assertEqual(problems(tls={"version": "TLSv1.3", "days_left": 3}), ["Certificate expires in 3 days"])
        self.assertEqual(problems(redirects=False), ["HTTP visitors are not sent to HTTPS"])
        self.assertEqual(problems(redirects=None), [])


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(404 if self.path == "/missing" else 200)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Set-Cookie", "a=1")
        self.send_header("Set-Cookie", "b=2; HttpOnly")
        self.end_headers()

    def log_message(self, *args):
        pass


class CommandTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Handler)
        cls.url = f"http://127.0.0.1:{cls.server.server_port}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def run_tool(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = webposture.main(list(args))
        return code, out.getvalue()

    def test_real_request_reads_headers_and_every_cookie(self):
        code, out = self.run_tool(self.url, "--json")
        found = [item["problem"] for item in json.loads(out)["findings"]]
        self.assertEqual(code, 0)
        self.assertNotIn("Browsers may guess file types", found)
        self.assertEqual(sum(text.startswith("Cookie") for text in found), 2)

    def test_error_pages_are_still_graded(self):
        self.assertEqual(self.run_tool(self.url + "/missing")[0], 0)

    def test_fail_under(self):
        self.assertEqual(self.run_tool(self.url, "--fail-under", "B")[0], 1)

    def test_unreachable_and_invalid(self):
        self.assertEqual(self.run_tool("http://127.0.0.1:1", "--timeout", "3")[0], 2)
        self.assertEqual(self.run_tool("file:///etc/passwd")[0], 2)


if __name__ == "__main__":
    unittest.main()
