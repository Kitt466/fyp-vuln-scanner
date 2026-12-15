"""Sample scans at three risk levels (demo data, no network traffic).

Used for the viva demo, UI testing and the report/AI evaluation chapter:
  high   - an outdated office server reachable from the internet
  medium - an online shop with HTTPS but Juice-Shop-style configuration issues
  low    - a well-maintained server with only minor issues
CVE details (IDs, CVSS vectors, CISA KEV status, FIRST EPSS scores) are real
public data.
"""
import copy

from .engine.web_checks import make_finding

SCENARIOS = {
    "high": {
        "label": "High-risk sample: outdated office server",
        "context": {"asset_name": "Office file & web server",
                    "business_function": "Company website, shared files and customer "
                                         "database",
                    "business_size": "small",
                    "exposure": "yes", "customer_facing": "yes",
                    "personal_records": "thousands", "business_harm": "seriously",
                    "monitoring": "none"},
        "ip": "192.168.56.101",
    },
    "medium": {
        "label": "Medium-risk sample: small online shop",
        "context": {"asset_name": "Online shop",
                    "business_function": "Sells products online, stores customer accounts",
                    "business_size": "micro",
                    "exposure": "yes", "customer_facing": "yes",
                    "personal_records": "hundreds", "business_harm": "noticeably",
                    "monitoring": "unreviewed"},
        "ip": "192.168.56.102",
    },
    "low": {
        "label": "Low-risk sample: well-maintained internal server",
        "context": {"asset_name": "Accounts server",
                    "business_function": "Internal accounting files for staff",
                    "business_size": "small",
                    "exposure": "no", "customer_facing": "no",
                    "personal_records": "few", "business_harm": "noticeably",
                    "monitoring": "reviewed"},
        "ip": "192.168.56.103",
    },
}


# FIRST EPSS scores retrieved from api.first.org (score date 2026-12-01).
EPSS = {"CVE-2023-38408": 0.797, "CVE-2021-42013": 0.99964, "CVE-2021-41773": 0.99992,
        "CVE-2020-14812": 0.02725, "CVE-2018-15473": 0.98675, "CVE-2011-2523": 0.97675}


def _cve(cve_id, cvss, vector, desc, kev=False, version="3.1"):
    return {"kind": "cve", "id": cve_id, "cvss": cvss, "cvss_version": version,
            "cvss_vector": vector, "description": desc, "kev": kev, "scored": True,
            "match_method": "cpe", "epss": EPSS.get(cve_id), "epss_date": "2026-12-01",
            "nvd_references": [f"https://nvd.nist.gov/vuln/detail/{cve_id}"]}


def _ports(name):
    if name == "high":
        return [
            {"port": 21, "protocol": "tcp", "service": "ftp", "product": "vsftpd",
             "version": "2.3.4", "cves": [_cve(
                 "CVE-2011-2523", 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                 "vsftpd 2.3.4 downloaded between 20110630 and 20110703 contains a backdoor "
                 "which opens a shell on port 6200/tcp.")]},
            {"port": 22, "protocol": "tcp", "service": "ssh", "product": "OpenSSH",
             "version": "7.4", "cves": [
                 _cve("CVE-2023-38408", 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                      "The PKCS#11 feature in ssh-agent in OpenSSH before 9.3p2 has an "
                      "insufficiently trustworthy search path, leading to remote code "
                      "execution if an agent is forwarded to an attacker-controlled system."),
                 _cve("CVE-2018-15473", 5.3, "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                      "OpenSSH through 7.7 is prone to a user enumeration vulnerability due "
                      "to not delaying bailout for an invalid authenticating user.",
                      version="3.0")]},
            {"port": 80, "protocol": "tcp", "service": "http", "product": "Apache httpd",
             "version": "2.4.49", "cves": [
                 _cve("CVE-2021-42013", 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                      "It was found that the fix for CVE-2021-41773 in Apache HTTP Server "
                      "2.4.50 was insufficient. An attacker could use a path traversal attack "
                      "to map URLs to files outside the directories configured by Alias-like "
                      "directives. If CGI scripts are also enabled, this could allow remote "
                      "code execution. This issue only affects Apache 2.4.49 and 2.4.50.",
                      kev=True),
                 _cve("CVE-2021-41773", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                      "A flaw was found in a change made to path normalization in Apache "
                      "HTTP Server 2.4.49. An attacker could use a path traversal attack to "
                      "map URLs to files outside the directories configured by Alias-like "
                      "directives.", kev=True)]},
            {"port": 3306, "protocol": "tcp", "service": "mysql", "product": "MySQL",
             "version": "5.7.30", "cves": [_cve(
                 "CVE-2020-14812", 4.9, "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:H",
                 "Vulnerability in the MySQL Server product of Oracle MySQL (component: "
                 "Server: Locking). Supported versions that are affected are 5.7.31 and "
                 "prior. Easily exploitable vulnerability allows high privileged attacker "
                 "with network access to cause a hang or frequently repeatable crash.")]},
            {"port": 8080, "protocol": "tcp", "service": "http-proxy", "product": "",
             "version": "", "cves": []},
        ]
    if name == "medium":
        return [
            {"port": 22, "protocol": "tcp", "service": "ssh", "product": "OpenSSH",
             "version": "9.6p1", "cves": []},
            {"port": 443, "protocol": "tcp", "service": "https", "product": "nginx",
             "version": "1.26.2", "cves": []},
        ]
    return [
        {"port": 22, "protocol": "tcp", "service": "ssh", "product": "OpenSSH",
         "version": "9.9p1", "cves": []},
        {"port": 443, "protocol": "tcp", "service": "https", "product": "nginx",
         "version": "1.26.2", "cves": []},
    ]


def _web(name, ip):
    if name == "high":
        url = f"http://{ip}/"
        items = [("WEB-NO-HTTPS", f"{url} is only available over unencrypted http://."),
                 ("WEB-VERSION-LEAK", "Server header: Apache/2.4.49 (Unix)"),
                 ("WEB-EXPOSED-FILE", f"Git repository (.git) at http://{ip}/.git/HEAD"),
                 ("WEB-NO-CSP", "No Content-Security-Policy header on the home page."),
                 ("WEB-CLICKJACKING", "No X-Frame-Options header or CSP frame-ancestors "
                                      "rule.")]
        port = 80
    elif name == "medium":
        url = f"https://{ip}/"
        items = [("WEB-CORS-WILDCARD", "Home page sends Access-Control-Allow-Origin: *"),
                 ("WEB-ERROR-DETAILS", f"https://{ip}/api/vulnscan-1a2b3c4d (HTTP 500) "
                                       "shows a stack trace and reveals 'Express ^4.22.1'"),
                 ("WEB-NO-HSTS", "No Strict-Transport-Security header on the home page."),
                 ("WEB-NO-CSP", "No Content-Security-Policy header on the home page."),
                 ("WEB-COOKIE-FLAGS", "Cookie 'token' is missing: HttpOnly, SameSite"),
                 ("WEB-METRICS-EXPOSED", f"https://{ip}/metrics returns monitoring data"),
                 ("WEB-API-DOCS-EXPOSED", f"API documentation at https://{ip}/api-docs/")]
        port = 443
    else:
        url = f"https://{ip}/"
        items = [("WEB-VERSION-LEAK", "Server header: nginx/1.26.2"),
                 ("WEB-NO-CSP", "No Content-Security-Policy header on the home page.")]
        port = 443
    issues = [make_finding(cid, url, [ev]) for cid, ev in items]
    return [{"url": url, "port": port, "status": 200, "title": "", "server": "",
             "reachable": True, "assessed": True, "reason": "", "issues": issues,
             "checks_run": ["transport", "headers", "cookies", "files", "exposure",
                            "errors"]}]


def demo_hosts(name, target):
    if name not in SCENARIOS:
        name = "high"
    sc = SCENARIOS[name]
    ip = sc["ip"]
    return [{"ip": ip, "hostname": "" if target[:1].isdigit() else target, "state": "up",
             "os": "", "ports": copy.deepcopy(_ports(name)), "web": _web(name, ip)}]


def demo_advice():
    """Pre-written plain-language advice for sample CVEs, standing in for AI output."""
    return copy.deepcopy(_ADVICE)


_ADVICE = {
    "CVE-2011-2523": {
        "plain_title": "Your file-transfer (FTP) program has a hidden back door",
        "what_it_means": "This copy of the vsftpd file-transfer program was secretly altered "
                         "by criminals. Anyone who knows the trick can take full control of "
                         "the server.",
        "business_impact": "An attacker could steal or delete your files and customer data, "
                           "or use the server to attack the rest of your network.",
        "summary": "Remove this FTP program now and replace it with a clean, current "
                   "version, or switch it off if you don't need it.",
        "steps": ["Block the FTP service (port 21) and port 6200 at the firewall straight "
                  "away.",
                  "Uninstall this vsftpd version and install the current package from your "
                  "operating system's official updates.",
                  "If you don't need file transfer from outside, keep it turned off; use a "
                  "secure option (SFTP) instead.",
                  "Ask your IT person to check the server for signs of a break-in."],
        "effort": "hours", "who": "it"},
    "CVE-2023-38408": {
        "plain_title": "Your remote login software (OpenSSH) needs an urgent update",
        "what_it_means": "A flaw in OpenSSH before version 9.3p2 can let an attacker run their "
                         "own commands if an admin connects to an untrusted server with "
                         "'agent forwarding' turned on.",
        "business_impact": "Could give an attacker control of the server and access to the "
                           "data on it.",
        "summary": "Update OpenSSH to version 9.3p2 or later.",
        "steps": ["Install your operating system's latest security updates (they include a "
                  "fixed OpenSSH).",
                  "Turn off 'agent forwarding' unless you really need it.",
                  "Restart the SSH service and check the new version."],
        "effort": "hours", "who": "it"},
    "CVE-2018-15473": {
        "plain_title": "Attackers can find out which user names exist on your server",
        "what_it_means": "OpenSSH 7.7 and older answers differently for real and fake user "
                         "names, so attackers can build a list of valid accounts to guess "
                         "passwords for.",
        "business_impact": "Makes password-guessing attacks on staff accounts much easier.",
        "summary": "Update OpenSSH and stop allowing password logins.",
        "steps": ["Install the latest OpenSSH from your system's updates.",
                  "Use key-based logins instead of passwords.",
                  "Limit how many failed logins are allowed (e.g. fail2ban)."],
        "effort": "hours", "who": "it"},
    "CVE-2021-42013": {
        "plain_title": "Your web server has a flaw criminals use to take over sites",
        "what_it_means": "Apache web server 2.4.49 and 2.4.50 let attackers read files outside "
                         "the website and, in some setups, run their own programs. This flaw "
                         "is on the US government's list of actively exploited weaknesses.",
        "business_impact": "Attackers could steal customer data, deface your website or plant "
                           "malware that infects your customers.",
        "summary": "Update Apache to the latest version immediately.",
        "steps": ["Install the latest Apache web server update today.",
                  "Until it is updated, turn off CGI scripts if you don't use them.",
                  "Ask your IT person to check the web server for unknown files."],
        "effort": "hours", "who": "it"},
    "CVE-2021-41773": {
        "plain_title": "Your web server lets attackers read files it shouldn't",
        "what_it_means": "A flaw in Apache 2.4.49 lets attackers download files from outside "
                         "the website folder, such as settings and passwords.",
        "business_impact": "Could expose passwords and private business files.",
        "summary": "Update Apache to the latest version.",
        "steps": ["Install the latest Apache web server update.",
                  "Make sure folders outside the website are set to 'Require all denied'."],
        "effort": "hours", "who": "it"},
    "CVE-2020-14812": {
        "plain_title": "Your database can be crashed by someone with admin access",
        "what_it_means": "A flaw in MySQL 5.7.31 and older lets a user with high database "
                         "privileges make the database freeze or crash.",
        "business_impact": "Your applications could stop working until the database is "
                           "restarted.",
        "summary": "Apply the latest MySQL update and hide the database from the network.",
        "steps": ["Install the latest MySQL 5.7 patch or upgrade to a supported version.",
                  "Make the database only reachable from the server itself (not the "
                  "internet).",
                  "Check who has admin access to the database."],
        "effort": "hours", "who": "it"},
}
