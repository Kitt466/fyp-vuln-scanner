"""Web checks against two local test websites (no internet needed):

  * a badly configured site modelled on OWASP Juice Shop (open folder listing,
    stack traces, wildcard CORS, exposed /metrics and API docs, version header,
    insecure cookie, no security headers)
  * a well configured site that returns its home page for every unknown path
    ("soft 404", like Juice Shop and many single-page apps), to prove that the
    file checks look at content and do not raise false alarms.
"""
import os
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vulnscan import pipeline  # noqa: E402
from vulnscan.config import load_config  # noqa: E402
from vulnscan.engine.web_checks import CATALOGUE, WebChecker  # noqa: E402
from vulnscan.validation import clean_context  # noqa: E402

HOME = "<!doctype html><html><head><title>Shop</title></head><body>Welcome</body></html>"
LISTING = ("<html><head><title>listing directory /ftp/</title></head><body>"
           "<a href=\"acquisitions.md\">acquisitions.md</a>"
           "<a href=\"coupons_2013.md.bak\">coupons_2013.md.bak</a>"
           "<a href=\"incident-support.kdbx\">incident-support.kdbx</a></body></html>")
STACK = ("<html><head><title>Error: Unexpected path</title></head><body>"
         "<h1>OWASP Juice Shop (Express ^4.22.1)</h1><ul id='stacktrace'>"
         "<li>at /app/build/routes/angular.js:18:18</li></ul></body></html>")


class BadSite(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="text/html", extra=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("X-Powered-By", "Express 4.22.1")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        p = self.path
        if p == "/":
            self.send(200, HOME, extra={"Set-Cookie": "token=abc; Path=/"})
        elif p == "/robots.txt":
            self.send(200, "User-agent: *\nDisallow: /ftp\n", "text/plain")
        elif p == "/ftp/":
            self.send(200, LISTING)
        elif p == "/metrics":
            self.send(200, "# HELP http_requests_total Requests\n", "text/plain")
        elif p == "/api-docs/":
            self.send(200, "<html><title>Swagger UI</title></html>")
        elif p.startswith("/api/"):
            self.send(500, STACK)
        else:
            self.send(200, HOME)                      # soft 404


class GoodSite(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def version_string(self):            # hide "BaseHTTP/0.6 Python/3.x"
        return "nginx"

    def do_GET(self):
        body = HOME.encode()
        if self.path.startswith("/api/"):
            self.send_response(404)
            body = b"<html><title>Not found</title><p>Sorry, not found.</p></html>"
        else:
            self.send_response(200)                    # soft 404 for everything else
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Set-Cookie", "sid=1; HttpOnly; Secure; SameSite=Lax")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/"


def no_wait(_s):
    return None


class WebCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bad_server, cls.bad_url = serve(BadSite)
        cls.good_server, cls.good_url = serve(GoodSite)
        cls.bad = WebChecker({"request_delay_seconds": 0}).check(cls.bad_url, no_wait)
        cls.good = WebChecker({"request_delay_seconds": 0}).check(cls.good_url, no_wait)

    @classmethod
    def tearDownClass(cls):
        cls.bad_server.shutdown()
        cls.good_server.shutdown()

    def ids(self, endpoint):
        return {i["id"] for i in endpoint["issues"]}

    def test_bad_site_findings(self):
        expected = {"WEB-NO-HTTPS", "WEB-NO-CSP", "WEB-CLICKJACKING", "WEB-NO-NOSNIFF",
                    "WEB-CORS-WILDCARD", "WEB-VERSION-LEAK", "WEB-COOKIE-FLAGS",
                    "WEB-DIR-LISTING", "WEB-METRICS-EXPOSED", "WEB-API-DOCS-EXPOSED",
                    "WEB-ERROR-DETAILS"}
        self.assertEqual(self.ids(self.bad), expected)

    def test_evidence_is_specific(self):
        issues = {i["id"]: i for i in self.bad["issues"]}
        listing = issues["WEB-DIR-LISTING"]["evidence"][0]
        self.assertIn("robots.txt", listing)
        self.assertIn("coupons_2013.md.bak", listing)
        self.assertIn("Express ^4.22.1", issues["WEB-ERROR-DETAILS"]["evidence"][0])
        self.assertIn("HttpOnly", issues["WEB-COOKIE-FLAGS"]["evidence"][0])

    def test_soft_404_gives_no_false_alarms(self):
        # Every probe on the good site returns 200 + the home page; nothing may be flagged
        # except the (correct) lack of HTTPS on this plain-http test server.
        self.assertEqual(self.ids(self.good), {"WEB-NO-HTTPS"})

    def test_request_budget_and_read_only(self):
        self.assertLessEqual(self.bad["requests"], 40)
        self.assertTrue(self.bad["assessed"])

    def test_unreachable_site_is_not_assessed(self):
        ep = WebChecker({"timeout_seconds": 1}).check("http://127.0.0.1:9/", no_wait)
        self.assertFalse(ep["assessed"])
        self.assertIn("did not respond", ep["reason"])

    def test_catalogue_is_complete(self):
        for cid, c in CATALOGUE.items():
            for key in ("title", "plain_title", "what_it_means", "business_impact", "summary",
                        "steps", "effort", "who", "top10", "csf", "factors"):
                self.assertIn(key, c, (cid, key))

    def test_website_check_through_pipeline(self):
        cfg = load_config()
        cfg["web"]["request_delay_seconds"] = 0
        cfg["gemini"]["api_key"] = ""            # hermetic even if the developer has a key set
        ctx = clean_context({"exposure": "yes", "customer_facing": "yes",
                             "personal_records": "hundreds", "business_harm": "noticeably"})
        started = time.time()
        result = pipeline.run(cfg, self.bad_url, "web", ctx, emit=lambda *e: None,
                              backend="engine")
        self.assertLess(time.time() - started, 30)
        self.assertEqual(result["target_kind"], "url")
        self.assertEqual(result["summary"]["web_issues"], 11)
        self.assertIn(result["summary"]["grade"]["grade"], ("D", "F"))
        for f in pipeline.flat_findings(result):
            self.assertEqual(f["mitigation"]["source"], "builtin")   # no Gemini key in tests


if __name__ == "__main__":
    unittest.main()
