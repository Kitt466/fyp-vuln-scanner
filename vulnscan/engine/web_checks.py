"""Safe, read-only web checks for website addresses (OWASP Top 10:2025).

Every check uses ordinary GET requests that any browser could make: no login
attempts, no attack payloads, no form submissions. About 20 requests per site.

Each check in CATALOGUE carries (all factor values are option values published in
the OWASP Risk Rating Methodology for that factor; 0 = not affected):
  * plain-language text for the owner (what it means, why it matters, what to do),
  * its OWASP Top 10:2025 category and NIST CSF 2.0 subcategory,
  * preset OWASP Risk Rating factor values (0-9) used by risk.py.
Business impact factors are added from the owner's answers at scoring time.
"""
import re
import socket
import ssl
import time
import uuid
from urllib.parse import urljoin, urlsplit

import requests

USER_AGENT = "VulnScan/0.4 (authorised security check; read-only)"

T10 = {
    "A01": "A01:2025 Broken Access Control",
    "A02": "A02:2025 Security Misconfiguration",
    "A04": "A04:2025 Cryptographic Failures",
    "A07": "A07:2025 Authentication Failures",
    "A10": "A10:2025 Mishandling of Exceptional Conditions",
}

CATALOGUE = {
    "WEB-NO-HTTPS": {
        "title": "Website does not use HTTPS",
        "plain_title": "Your website doesn't use a secure (HTTPS) connection",
        "what_it_means": "Information sent to and from the site, including any passwords "
                         "or form details, travels unprotected. Anyone on the same Wi-Fi or "
                         "network path can read or change it.",
        "business_impact": "Customer details could be stolen in transit, browsers show "
                           "'Not secure' warnings that put visitors off, and it may breach "
                           "the PDPA if personal data is collected.",
        "summary": "Turn on HTTPS for the site and send all visitors to the secure address.",
        "steps": ["Get a free certificate (e.g. Let's Encrypt) or turn on HTTPS in your "
                  "hosting control panel.",
                  "Redirect every http:// address to https://.",
                  "Test the site in a browser and check for the padlock icon."],
        "effort": "hours", "who": "it", "top10": "A04", "csf": "PR.DS-02",
        "factors": {"skill": 5, "exploit": 5, "awareness": 9, "discovery": 9,
                    "confidentiality": 6, "integrity": 3, "availability": 0,
                    "accountability": 0},
    },
    "WEB-HTTP-NO-REDIRECT": {
        "title": "HTTP version of the site does not redirect to HTTPS",
        "plain_title": "Visitors can still open the insecure (http://) version of your site",
        "what_it_means": "The site supports HTTPS, but people who type the address without "
                         "'https' stay on the unprotected version.",
        "business_impact": "Some visitors' details can still be read or changed in transit.",
        "summary": "Make the http:// address automatically forward to https://.",
        "steps": ["Add a permanent (301) redirect from http:// to https:// in your web "
                  "server or hosting settings.",
                  "After that, add the HSTS header so browsers always use HTTPS."],
        "effort": "minutes", "who": "it", "top10": "A04", "csf": "PR.DS-02",
        "factors": {"skill": 5, "exploit": 3, "awareness": 9, "discovery": 9,
                    "confidentiality": 6, "integrity": 3, "availability": 0,
                    "accountability": 0},
    },
    "WEB-TLS-CERT": {
        "title": "HTTPS certificate is not valid",
        "plain_title": "Your website's security certificate is not trusted",
        "what_it_means": "Browsers can't confirm the site is really yours (the certificate is "
                         "expired, self-made, or for a different name). Visitors see a "
                         "frightening warning, and an impostor site would look the same.",
        "business_impact": "Visitors are scared away, and customers are trained to click "
                           "past warnings, which helps scammers.",
        "summary": "Install a valid certificate from a trusted provider for this exact "
                   "web address.",
        "steps": ["Get a certificate for the exact address (e.g. free from Let's Encrypt or "
                  "your host).",
                  "Install it and set up automatic renewal so it never expires.",
                  "Open the site in a browser to confirm the warning is gone."],
        "effort": "hours", "who": "it", "top10": "A04", "csf": "PR.DS-02",
        "factors": {"skill": 6, "exploit": 3, "awareness": 9, "discovery": 9,
                    "confidentiality": 6, "integrity": 3, "availability": 1,
                    "accountability": 0},
    },
    "WEB-TLS-EXPIRING": {
        "title": "HTTPS certificate expires soon",
        "plain_title": "Your website's security certificate is about to expire",
        "what_it_means": "When it expires, visitors will get a security warning and many "
                         "won't be able to use the site.",
        "business_impact": "Lost sales and support calls until it is renewed.",
        "summary": "Renew the certificate now and turn on automatic renewal.",
        "steps": ["Renew the certificate with your provider or hosting panel.",
                  "Turn on automatic renewal and a reminder 30 days before expiry."],
        "effort": "minutes", "who": "it", "top10": "A04", "csf": "PR.DS-02",
        "factors": {"skill": 1, "exploit": 1, "awareness": 6, "discovery": 9,
                    "confidentiality": 0, "integrity": 0, "availability": 5,
                    "accountability": 0},
    },
    "WEB-TLS-OLD": {
        "title": "Server accepts outdated TLS 1.0/1.1",
        "plain_title": "Your website still allows old, weak encryption",
        "what_it_means": "The server accepts TLS 1.0 or 1.1, encryption versions retired "
                         "in 2021 because they have known weaknesses.",
        "business_impact": "Weakens the protection of customer data and can fail payment "
                           "card (PCI DSS) requirements.",
        "summary": "Allow only TLS 1.2 and TLS 1.3.",
        "steps": ["In the web server or hosting settings, disable TLS 1.0 and TLS 1.1.",
                  "Keep TLS 1.2 and 1.3 enabled, then retest."],
        "effort": "minutes", "who": "it", "top10": "A04", "csf": "PR.DS-02",
        "factors": {"skill": 9, "exploit": 1, "awareness": 9, "discovery": 9,
                    "confidentiality": 6, "integrity": 1, "availability": 0,
                    "accountability": 0},
    },
    "WEB-NO-HSTS": {
        "title": "Missing Strict-Transport-Security (HSTS) header",
        "plain_title": "Browsers aren't told to always use the secure version of your site",
        "what_it_means": "Without this setting, an attacker on public Wi-Fi can quietly push "
                         "a visitor onto the insecure version of the site.",
        "business_impact": "Visitors' logins or details could be intercepted on shared "
                           "networks.",
        "summary": "Add the Strict-Transport-Security header to every HTTPS response.",
        "steps": ["Add the header: Strict-Transport-Security: max-age=31536000; "
                  "includeSubDomains",
                  "Make sure every part of the site works over HTTPS first."],
        "effort": "minutes", "who": "it", "top10": "A02", "csf": "PR.DS-02",
        "factors": {"skill": 6, "exploit": 3, "awareness": 9, "discovery": 9,
                    "confidentiality": 2, "integrity": 1, "availability": 0,
                    "accountability": 0},
    },
    "WEB-NO-CSP": {
        "title": "Missing Content-Security-Policy header",
        "plain_title": "Your website has no protection against injected scripts",
        "what_it_means": "A Content Security Policy tells browsers which scripts are allowed "
                         "to run. Without it, if an attacker manages to inject code into a "
                         "page, visitors' browsers will run it.",
        "business_impact": "Injected code can steal customer logins or card details typed "
                           "into your site.",
        "summary": "Add a Content-Security-Policy header that only allows your own scripts.",
        "steps": ["Start with a report-only policy to see what the site loads: "
                  "Content-Security-Policy-Report-Only: default-src 'self'",
                  "Fix anything it would block, then switch to the enforcing "
                  "Content-Security-Policy header.",
                  "Ask your web developer to include this in the site's settings."],
        "effort": "days", "who": "vendor", "top10": "A02", "csf": "PR.PS-01",
        "factors": {"skill": 6, "exploit": 3, "awareness": 9, "discovery": 9,
                    "confidentiality": 2, "integrity": 3, "availability": 0,
                    "accountability": 0},
    },
    "WEB-CLICKJACKING": {
        "title": "Page can be framed by other sites (clickjacking)",
        "plain_title": "Other websites can secretly show your site inside theirs",
        "what_it_means": "A fake site could load your pages invisibly and trick visitors into "
                         "clicking buttons they didn't mean to (called clickjacking).",
        "business_impact": "Customers could be tricked into changing settings or making "
                           "actions on their account.",
        "summary": "Tell browsers not to let other sites frame your pages.",
        "steps": ["Add the header X-Frame-Options: SAMEORIGIN, or in the Content Security "
                  "Policy add frame-ancestors 'self'."],
        "effort": "minutes", "who": "it", "top10": "A02", "csf": "PR.PS-01",
        "factors": {"skill": 5, "exploit": 3, "awareness": 9, "discovery": 9,
                    "confidentiality": 0, "integrity": 3, "availability": 0,
                    "accountability": 0},
    },
    "WEB-NO-NOSNIFF": {
        "title": "Missing X-Content-Type-Options header",
        "plain_title": "A small browser safety setting is missing",
        "what_it_means": "Browsers may guess file types, which in rare cases lets an uploaded "
                         "file run as code.",
        "business_impact": "Minor on its own; part of basic good practice.",
        "summary": "Add X-Content-Type-Options: nosniff to all responses.",
        "steps": ["Add the header X-Content-Type-Options: nosniff in the web server or "
                  "hosting settings."],
        "effort": "minutes", "who": "it", "top10": "A02", "csf": "PR.PS-01",
        "factors": {"skill": 6, "exploit": 1, "awareness": 6, "discovery": 9,
                    "confidentiality": 0, "integrity": 1, "availability": 0,
                    "accountability": 0},
    },
    "WEB-CORS-WILDCARD": {
        "title": "CORS allows any website (Access-Control-Allow-Origin: *)",
        "plain_title": "Any other website is allowed to read data from your site",
        "what_it_means": "The site tells browsers that pages from any other website may read "
                         "its responses. If any of those responses contain private data, "
                         "another site could collect it.",
        "business_impact": "Could expose customer or business data to malicious websites.",
        "summary": "Only allow the specific websites that genuinely need access.",
        "steps": ["Replace Access-Control-Allow-Origin: * with a list of your own trusted "
                  "domains.",
                  "Ask your developer to check which pages or APIs really need to be shared."],
        "effort": "hours", "who": "vendor", "top10": "A01", "csf": "PR.AA-05",
        "factors": {"skill": 6, "exploit": 3, "awareness": 6, "discovery": 9,
                    "confidentiality": 2, "integrity": 0, "availability": 0,
                    "accountability": 0},
    },
    "WEB-VERSION-LEAK": {
        "title": "Server software version disclosed",
        "plain_title": "Your website tells visitors exactly which software it runs",
        "what_it_means": "The site announces its software name and version. Attackers use "
                         "this to look up known weaknesses for that exact version.",
        "business_impact": "Makes it quicker and cheaper for attackers to target you.",
        "summary": "Hide software names and version numbers from public responses.",
        "steps": ["Turn off version details in the web server (e.g. 'server_tokens off' in "
                  "nginx, 'ServerTokens Prod' in Apache).",
                  "Remove the X-Powered-By header (e.g. app.disable('x-powered-by') in "
                  "Express)."],
        "effort": "minutes", "who": "it", "top10": "A02", "csf": "PR.PS-01",
        "factors": {"skill": 5, "exploit": 1, "awareness": 6, "discovery": 9,
                    "confidentiality": 2, "integrity": 0, "availability": 0,
                    "accountability": 0},
    },
    "WEB-COOKIE-FLAGS": {
        "title": "Cookies set without Secure / HttpOnly / SameSite",
        "plain_title": "Your website's login cookies are missing safety settings",
        "what_it_means": "Cookies often keep visitors logged in. Without the safety settings, "
                         "they can be read by injected scripts or sent over insecure "
                         "connections.",
        "business_impact": "An attacker could take over a customer's or staff member's "
                           "logged-in session.",
        "summary": "Mark cookies as Secure, HttpOnly and SameSite.",
        "steps": ["Ask your developer to set the Secure, HttpOnly and SameSite=Lax options "
                  "on all cookies, especially login/session cookies."],
        "effort": "hours", "who": "vendor", "top10": "A07", "csf": "PR.AA-05",
        "factors": {"skill": 6, "exploit": 3, "awareness": 9, "discovery": 9,
                    "confidentiality": 2, "integrity": 1, "availability": 0,
                    "accountability": 0},
    },
    "WEB-DIR-LISTING": {
        "title": "Directory listing enabled",
        "plain_title": "A folder on your website shows all its files to anyone",
        "what_it_means": "Anyone can open this folder in a browser and see, then download, "
                         "every file in it. These often include backups and internal "
                         "documents that were never meant to be public.",
        "business_impact": "Confidential documents, backups or customer data could be "
                           "downloaded by anyone, which may breach the PDPA.",
        "summary": "Turn off folder listings and remove files that shouldn't be public.",
        "steps": ["Move private files (backups, documents, old versions) out of the website.",
                  "Turn off directory listing in the web server (e.g. 'Options -Indexes' in "
                  "Apache, remove serve-index in Express).",
                  "Check whether any of the listed files were already accessed (web server "
                  "logs)."],
        "effort": "hours", "who": "it", "top10": "A01", "csf": "PR.AA-05",
        "factors": {"skill": 1, "exploit": 9, "awareness": 6, "discovery": 7,
                    "confidentiality": 6, "integrity": 0, "availability": 0,
                    "accountability": 7},
    },
    "WEB-EXPOSED-FILE": {
        "title": "Sensitive file publicly accessible",
        "plain_title": "A private configuration or source-code file can be downloaded",
        "what_it_means": "A file that should never be public, such as passwords and settings "
                         "(.env) or the website's source code history (.git), can be "
                         "downloaded by anyone.",
        "business_impact": "Attackers could get passwords, database access or your source "
                           "code, leading to a full breach.",
        "summary": "Remove the file from the website immediately and change any passwords "
                   "it contained.",
        "steps": ["Delete or block the file from the public website.",
                  "Change every password, API key or secret that was in it.",
                  "Ask your developer to make sure deployment never copies these files."],
        "effort": "hours", "who": "it", "top10": "A01", "csf": "PR.AA-05",
        "factors": {"skill": 1, "exploit": 9, "awareness": 9, "discovery": 9,
                    "confidentiality": 9, "integrity": 5, "availability": 0,
                    "accountability": 7},
    },
    "WEB-METRICS-EXPOSED": {
        "title": "Monitoring/metrics endpoint publicly accessible",
        "plain_title": "Your website's internal monitoring page is open to the public",
        "what_it_means": "A page meant for your technical team shows internal details about "
                         "the system and how it is being used.",
        "business_impact": "Gives attackers a map of your system and can reveal business "
                           "activity.",
        "summary": "Restrict the monitoring page to your own network or require a login.",
        "steps": ["Block public access to the monitoring address (e.g. /metrics) at the web "
                  "server or firewall.",
                  "Only allow your monitoring server's address to reach it."],
        "effort": "hours", "who": "it", "top10": "A02", "csf": "PR.AA-05",
        "factors": {"skill": 3, "exploit": 5, "awareness": 6, "discovery": 7,
                    "confidentiality": 2, "integrity": 0, "availability": 0,
                    "accountability": 0},
    },
    "WEB-API-DOCS-EXPOSED": {
        "title": "API documentation publicly accessible",
        "plain_title": "Technical instructions for your website's back end are public",
        "what_it_means": "Documentation describing how your site's API works is published. "
                         "It's fine for public APIs, but otherwise it helps attackers.",
        "business_impact": "Makes it easier for attackers to find weak spots in your system.",
        "summary": "If the API isn't meant for the public, hide its documentation.",
        "steps": ["Decide whether this documentation should be public.",
                  "If not, remove it from the live site or require a login."],
        "effort": "minutes", "who": "vendor", "top10": "A02", "csf": "PR.PS-01",
        "factors": {"skill": 5, "exploit": 1, "awareness": 6, "discovery": 7,
                    "confidentiality": 2, "integrity": 0, "availability": 0,
                    "accountability": 0},
    },
    "WEB-ERROR-DETAILS": {
        "title": "Detailed error messages / stack traces shown",
        "plain_title": "Your website shows internal error details to visitors",
        "what_it_means": "When something goes wrong, the site shows technical details such as "
                         "file locations and software versions, which help attackers plan an "
                         "attack.",
        "business_impact": "Gives attackers inside information about how your system is "
                           "built.",
        "summary": "Show a simple, friendly error page and keep details in private logs.",
        "steps": ["Switch the application to production mode so stack traces are hidden.",
                  "Ask your developer to log error details privately instead of showing them."],
        "effort": "hours", "who": "vendor", "top10": "A10", "csf": "PR.PS-01",
        "factors": {"skill": 5, "exploit": 3, "awareness": 6, "discovery": 7,
                    "confidentiality": 2, "integrity": 0, "availability": 0,
                    "accountability": 0},
    },
}

LISTING_RE = re.compile(r"<title>\s*(index of|listing directory|directory listing for)",
                        re.I)
STACK_RE = re.compile(r"(\bat [\w./\\<>$@:-]+\.(js|ts|py|java|php|cs|rb):\d+|Traceback \(most "
                      r"recent call last\)|Exception in thread|stack trace|SQLSTATE\[|"
                      r"on line <b>\d+</b>|System\.\w+Exception)", re.I)
VERSION_RE = re.compile(r"\d+\.\d+")
FRAMEWORK_RE = re.compile(r"\b(Express|Apache|nginx|PHP|ASP\.NET|Django|Werkzeug|"
                          r"Tomcat|IIS)[ /^~v]*\d+(\.\d+)+", re.I)
INTERESTING = (".bak", ".old", ".sql", ".zip", ".tar", ".gz", ".kdbx", ".env", ".pyc",
               ".md", ".config", ".csv", ".xlsx", ".pdf", ".log")

FILE_PROBES = [  # path, signature check, label
    ("/.git/HEAD", lambda b, ct: b.lstrip().startswith("ref: refs/"), "Git repository (.git)"),
    ("/.env", lambda b, ct: "html" not in ct and bool(re.search(r"(?m)^[A-Z][A-Z0-9_]{2,}=", b)),
     "Environment settings file (.env)"),
    ("/phpinfo.php", lambda b, ct: "phpinfo()" in b and "PHP Version" in b, "phpinfo page"),
    ("/server-status", lambda b, ct: "Apache Server Status" in b, "Apache server-status page"),
    ("/.DS_Store", lambda b, ct: b.startswith("\x00\x00\x00\x01Bud1"), ".DS_Store file"),
]
DIR_PROBES = ["/ftp/", "/files/", "/uploads/", "/backup/", "/backups/", "/public/"]


class WebChecker:
    def __init__(self, cfg=None, session=None):
        cfg = cfg or {}
        self.timeout = float(cfg.get("timeout_seconds", 10))
        self.delay = float(cfg.get("request_delay_seconds", 0.2))
        self.max_requests = int(cfg.get("max_requests", 40))
        self.session = session or requests.Session()
        self.session.headers.update({"User-Agent": USER_AGENT})
        self.requests_made = 0

    def _get(self, url, wait, allow_redirects=True, verify=True):
        if self.requests_made >= self.max_requests:
            return None
        if self.requests_made:
            wait(self.delay)
        self.requests_made += 1
        try:
            return self.session.get(url, timeout=self.timeout, allow_redirects=allow_redirects,
                                    verify=verify, stream=False)
        except requests.RequestException:
            return None

    # ------------------------------------------------------------------ main
    def check(self, url, wait, log=lambda msg: None):
        """Run all checks for one web address. Returns an endpoint record:
        {url, status, title, server, reachable, assessed, reason, issues: [...]}."""
        parts = urlsplit(url)
        base = f"{parts.scheme}://{parts.netloc}"
        endpoint = {"url": url, "port": parts.port or (443 if parts.scheme == "https" else 80),
                    "status": None, "title": "", "server": "", "reachable": False,
                    "assessed": False, "reason": "", "issues": [], "checks_run": []}
        found = {}

        def add(check_id, evidence):
            if check_id in found:
                found[check_id]["evidence"].append(evidence)
                return
            found[check_id] = make_finding(check_id, url, [evidence])

        verify = True
        resp = self._get(url, wait)
        if resp is None and parts.scheme == "https":
            cert = self._get(url, wait, verify=False)
            if cert is not None:
                add("WEB-TLS-CERT", "Certificate could not be verified by a trusted "
                                    "authority (expired, self-signed or wrong name).")
                resp, verify = cert, False
        if resp is None:
            endpoint["reason"] = "Website did not respond"
            return endpoint

        endpoint.update(reachable=True, assessed=True, status=resp.status_code,
                        server=resp.headers.get("Server", ""),
                        title=_title(resp.text)[:120])
        log(f"Web: {url} answered HTTP {resp.status_code}")
        final = resp.url
        final_scheme = urlsplit(final).scheme
        h = {k.lower(): v for k, v in resp.headers.items()}

        # ---- HTTPS / transport -------------------------------------------
        if final_scheme == "http":
            https_url = "https://" + parts.hostname + (
                "" if not parts.port or parts.port == 80 else f":{parts.port}") + parts.path
            https_ok = parts.port in (None, 80) and self._get(https_url, wait,
                                                             verify=False) is not None
            if https_ok:
                add("WEB-HTTP-NO-REDIRECT", f"{url} stays on http:// (no redirect to HTTPS).")
            else:
                add("WEB-NO-HTTPS", f"{url} is only available over unencrypted http://.")
        else:
            host = urlsplit(final).hostname
            port = urlsplit(final).port or 443
            if verify:
                days = _cert_days_left(host, port, self.timeout)
                if days is not None and days < 30:
                    add("WEB-TLS-EXPIRING", f"Certificate expires in {days} day(s).")
            old = _old_tls_accepted(host, port, self.timeout)
            if old:
                add("WEB-TLS-OLD", f"Server accepted a {old} connection.")
            if "strict-transport-security" not in h:
                add("WEB-NO-HSTS", "No Strict-Transport-Security header on the home page.")
        endpoint["checks_run"].append("transport")

        # ---- security headers -------------------------------------------
        csp = h.get("content-security-policy", "")
        if not csp:
            add("WEB-NO-CSP", "No Content-Security-Policy header on the home page.")
        if "x-frame-options" not in h and "frame-ancestors" not in csp:
            add("WEB-CLICKJACKING", "No X-Frame-Options header or CSP frame-ancestors rule.")
        if h.get("x-content-type-options", "").lower() != "nosniff":
            add("WEB-NO-NOSNIFF", "X-Content-Type-Options: nosniff is missing.")
        acao = h.get("access-control-allow-origin", "")
        if acao.strip() == "*":
            add("WEB-CORS-WILDCARD", "Home page sends Access-Control-Allow-Origin: *")
        server = h.get("server", "")
        if server and VERSION_RE.search(server):
            add("WEB-VERSION-LEAK", f"Server header: {server}")
        if h.get("x-powered-by"):
            add("WEB-VERSION-LEAK", f"X-Powered-By header: {h['x-powered-by']}")
        endpoint["checks_run"].append("headers")

        # ---- cookies -----------------------------------------------------
        for cookie in _set_cookies(resp):
            low = cookie.lower()
            missing = [flag for flag, present in (
                ("HttpOnly", "httponly" in low),
                ("Secure", "secure" in low or final_scheme == "http"),
                ("SameSite", "samesite" in low)) if not present]
            if missing:
                name = cookie.split("=", 1)[0].strip()
                add("WEB-COOKIE-FLAGS", f"Cookie '{name}' is missing: {', '.join(missing)}")
        endpoint["checks_run"].append("cookies")

        # ---- robots.txt hints, folders and files -------------------------
        robots_paths = []
        r = self._get(urljoin(base, "/robots.txt"), wait, verify=verify)
        if r is not None and r.status_code == 200 and "html" not in r.headers.get(
                "Content-Type", ""):
            for line in r.text.splitlines():
                m = re.match(r"(?i)\s*disallow:\s*(/\S*)", line)
                if m and m.group(1) not in ("/",) and "*" not in m.group(1):
                    robots_paths.append(m.group(1))
        dirs = []
        for p in DIR_PROBES + [p.rstrip("/") + "/" for p in robots_paths[:5]]:
            if p not in dirs:
                dirs.append(p)
        for path in dirs:
            r = self._get(urljoin(base, path), wait, verify=verify)
            if r is not None and r.status_code == 200 and LISTING_RE.search(r.text[:4000]):
                names = [n for n in re.findall(r'href="([^"?#/][^"?#]*)"', r.text)
                         if not n.startswith(("http", "."))][:40]
                risky = [n for n in names if n.lower().endswith(INTERESTING)][:6]
                note = f"{base}{path} lists {len(names)} item(s)"
                if path.rstrip("/") in robots_paths:
                    note += " (and robots.txt points to it)"
                if risky:
                    note += ". Examples: " + ", ".join(risky)
                add("WEB-DIR-LISTING", note)
        for path, sig, label in FILE_PROBES:
            r = self._get(urljoin(base, path), wait, verify=verify)
            if r is not None and r.status_code == 200 and sig(
                    r.text[:5000], r.headers.get("Content-Type", "").lower()):
                add("WEB-EXPOSED-FILE", f"{label} at {base}{path}")
        endpoint["checks_run"].append("files")

        # ---- monitoring / API docs ---------------------------------------
        r = self._get(urljoin(base, "/metrics"), wait, verify=verify)
        if r is not None and r.status_code == 200 and "# HELP" in r.text[:2000]:
            add("WEB-METRICS-EXPOSED", f"{base}/metrics returns monitoring data")
        for path in ("/api-docs/", "/swagger-ui/", "/swagger.json"):
            r = self._get(urljoin(base, path), wait, verify=verify)
            if r is not None and r.status_code == 200 and (
                    "Swagger UI" in r.text[:3000] or '"swagger"' in r.text[:300]
                    or '"openapi"' in r.text[:300]):
                add("WEB-API-DOCS-EXPOSED", f"API documentation at {base}{path}")
                break
        endpoint["checks_run"].append("exposure")

        # ---- error handling -----------------------------------------------
        probe = uuid.uuid4().hex[:8]
        for path in (f"/vulnscan-{probe}", f"/api/vulnscan-{probe}"):
            r = self._get(urljoin(base, path), wait, verify=verify)
            if r is None:
                continue
            text = re.sub(r"<[^>]+>|&nbsp;", " ", r.text[:20000])
            m = STACK_RE.search(text)
            if m and r.status_code >= 400:
                fw = FRAMEWORK_RE.search(text)
                note = f"{base}{path} (HTTP {r.status_code}) shows a stack trace"
                if fw:
                    note += f" and reveals '{fw.group(0)}'"
                add("WEB-ERROR-DETAILS", note)
                break
        endpoint["checks_run"].append("errors")

        endpoint["issues"] = list(found.values())
        endpoint["requests"] = self.requests_made
        return endpoint


def make_finding(check_id, url, evidence):
    c = CATALOGUE[check_id]
    parts = urlsplit(url)
    return {
        "kind": "web", "id": check_id, "title": c["title"],
        "description": c["what_it_means"], "url": url,
        "port": parts.port or (443 if parts.scheme == "https" else 80),
        "protocol": "tcp", "service": parts.scheme, "product": "", "version": "",
        "evidence": list(evidence), "owasp_top10": T10[c["top10"]], "csf": c["csf"],
        "preset": dict(c["factors"]), "effort": c["effort"], "who": c["who"],
        "confidence": "High", "match_method": "web",
        "mitigation": builtin_advice(check_id),
    }


def builtin_advice(check_id):
    c = CATALOGUE[check_id]
    return {"plain_title": c["plain_title"], "what_it_means": c["what_it_means"],
            "business_impact": c["business_impact"], "summary": c["summary"],
            "steps": list(c["steps"]), "effort": c["effort"], "who": c["who"],
            "references": [f"https://owasp.org/Top10/2025/"], "source": "builtin"}


def _set_cookies(resp):
    raw = getattr(getattr(resp, "raw", None), "headers", None)
    if raw is not None and hasattr(raw, "getlist"):
        return raw.getlist("Set-Cookie")
    value = resp.headers.get("Set-Cookie", "")
    return [value] if value else []


def _title(text):
    m = re.search(r"<title[^>]*>(.*?)</title>", text or "", re.I | re.S)
    return re.sub(r"\s+", " ", m.group(1)).strip() if m else ""


def _cert_days_left(host, port, timeout):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
        expires = ssl.cert_time_to_seconds(cert["notAfter"])
        return int((expires - time.time()) // 86400)
    except (OSError, ValueError, KeyError, ssl.SSLError):
        return None


def _old_tls_accepted(host, port, timeout):
    """Return 'TLS 1.0'/'TLS 1.1' if the server completes such a handshake.
    Returns None if it refuses, or if this computer's SSL library can't test it."""
    for name, version in (("TLS 1.0", ssl.TLSVersion.TLSv1),
                          ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = version
            ctx.maximum_version = version
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host):
                    return name
        except (OSError, ValueError, ssl.SSLError):
            continue
    return None
