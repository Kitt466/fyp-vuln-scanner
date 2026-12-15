"""Scan pipeline: runs a backend and normalises its output for the GUI and reports.

Normalised result (the GUI and reports depend only on this shape):

    {
      "target": "...", "target_kind": "ip|cidr|host|url", "profile": "...",
      "backend": "engine|demo-high|demo-medium|demo-low", "context": {...answers...},
      "hosts": [{
        "ip", "hostname", "state", "os",
        "ports": [{"port", "protocol", "service", "product", "version",
                   "assessed", "not_assessed_reason", "confidence",
                   "cves": [finding, ...]}],
        "web": [{"url", "port", "status", "assessed", "reason",
                 "issues": [finding, ...]}],
      }],
      "summary": {..., "grade": {...}},
      "business": {...ROSI and time saved...},
    }

A finding (CVE or web issue) carries: kind, id, title, description, owasp (full
OWASP Risk Rating breakdown), rating, priority, urgency, risk_score, csf,
owasp_top10, confidence, effort, who, fixed, and "mitigation": the
plain-language advice {plain_title, what_it_means, business_impact, summary,
steps, effort, who, references, source}.
"""
import time

from . import explain, risk
from .engine.web_checks import CATALOGUE
from .validation import clean_context, parse_target

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"]
PRIORITY_ORDER = risk.PRIORITY_ORDER
RATINGS = risk.RATINGS
CONFIDENCE_ORDER = ["High", "Medium", "Low"]
CVE_TOP10 = "A03:2025 Software Supply Chain Failures"
DEMO_BACKENDS = ("demo-high", "demo-medium", "demo-low")

FALLBACK_MITIGATION = (
    "No validated AI recommendation is available for this finding, so general guidance "
    "is shown. Review the linked NVD record for the vendor's fix."
)


class ScanCancelled(Exception):
    """Raised inside a backend when the user cancels the scan."""


# --------------------------------------------------------------------------
# Helpers kept from the original scoring (FR-07, FR-14)
# --------------------------------------------------------------------------
def severity_from_cvss(score, version="3.1") -> str:
    """FR-07: version-appropriate qualitative bands."""
    score = float(score or 0)
    if str(version).startswith("2"):
        if score >= 7.0:
            return "HIGH"
        if score >= 4.0:
            return "MEDIUM"
        return "LOW"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "NONE"


def detection_confidence(product: str, version: str) -> str:
    if product and version:
        return "High"
    if product:
        return "Medium"
    return "Low"


def lower_confidence(level: str) -> str:
    idx = CONFIDENCE_ORDER.index(level) if level in CONFIDENCE_ORDER else 2
    return CONFIDENCE_ORDER[min(idx + 1, 2)]


_finding_key = risk.finding_key


# --------------------------------------------------------------------------
# Plain-language advice
# --------------------------------------------------------------------------
_ADVICE_FIELDS = ("plain_title", "what_it_means", "business_impact", "summary")


def normalise_advice(value, finding: dict, context: dict) -> dict:
    """Return complete advice. Missing pieces are filled from the built-in text
    (web checks) or the plain-language CVE templates (explain.py)."""
    value = value if isinstance(value, dict) else (
        {"summary": value, "source": "engine"} if isinstance(value, str) and value.strip()
        else {})
    if finding.get("kind") == "web" and finding["id"] in CATALOGUE:
        from .engine.web_checks import builtin_advice
        base = builtin_advice(finding["id"])
    else:
        base = {"plain_title": explain.cve_plain_title(finding),
                "what_it_means": explain.cve_plain_explanation(finding, context),
                "business_impact": explain.cve_business_impact(finding, context),
                "summary": f"Update {explain._clean_product(finding.get('product'), finding.get('service'))} "
                           f"to a version that fixes {finding['id']}.",
                "steps": explain.cve_fallback_steps(finding),
                "effort": "hours", "who": "it", "source": "fallback"}
    out = {}
    for key in _ADVICE_FIELDS:
        text = str(value.get(key) or "").strip()
        out[key] = text or base[key]
    steps = [str(s).strip() for s in value.get("steps", []) if str(s).strip()]
    out["steps"] = steps or list(base["steps"])
    out["effort"] = value.get("effort") if value.get("effort") in explain.EFFORT_TEXT \
        else base["effort"]
    out["who"] = value.get("who") if value.get("who") in explain.WHO_TEXT else base["who"]
    has_own = bool(str(value.get("summary") or "").strip())
    out["source"] = value.get("source") if has_own else base["source"]
    refs = [r for r in value.get("references", []) if r]
    if finding.get("kind") != "web":
        refs = refs or [f"https://nvd.nist.gov/vuln/detail/{finding['id']}"] + list(
            finding.get("nvd_references", []))[:3]
    out["references"] = refs or base.get("references", [])
    for extra in ("note", "model", "rejected_reason"):
        if value.get(extra):
            out[extra] = str(value[extra])
    return out


# --------------------------------------------------------------------------
# Normalisation, scoring and summary
# --------------------------------------------------------------------------
def finalise(target, profile, hosts, context, backend="engine", business_cfg=None,
             scan_minutes=0.0) -> dict:
    """Fill derived fields, score every finding with the OWASP Risk Rating
    Methodology, order by priority and build the summary and business case."""
    context = clean_context(context or {}, business_cfg)
    open_ports = assessed = 0
    web_total = web_assessed = 0

    for host in hosts:
        host.setdefault("hostname", "")
        host.setdefault("state", "up")
        host.setdefault("os", "")
        host.setdefault("web", [])
        for port in host.setdefault("ports", []):
            open_ports += 1
            port.setdefault("product", "")
            port.setdefault("version", "")
            port.setdefault("cves", [])
            port["confidence"] = port.get("confidence") or detection_confidence(
                port["product"], port["version"])
            if "assessed" not in port:            # FR-10
                port["assessed"] = bool(port["version"])
                if not port["assessed"]:
                    port["not_assessed_reason"] = "No version string detected"
            port.setdefault("not_assessed_reason", "")
            if port["assessed"]:
                assessed += 1
            for cve in port["cves"]:
                cve["kind"] = "cve"
                cve.setdefault("cvss_version", "3.1")
                cve.setdefault("description", "")
                cve.setdefault("match_method", "cpe")
                cve.setdefault("cvss_vector", "")
                cve["title"] = cve.get("title") or f"{cve['id']} in {port['product'] or port['service']}"
                cve["severity"] = str(cve.get("severity") or severity_from_cvss(
                    cve.get("cvss"), cve["cvss_version"])).upper()
                if "confidence" not in cve:
                    cve["confidence"] = (lower_confidence(port["confidence"])
                                         if cve["match_method"] == "keyword"
                                         else port["confidence"])
                cve["csf"] = "PR.PS-02"
                cve["owasp_top10"] = CVE_TOP10
                full = {**cve, "service": port["service"], "product": port["product"],
                        "version": port["version"], "port": port["port"]}
                risk.score_finding(cve, context)
                full["owasp"] = cve["owasp"]
                cve["mitigation"] = normalise_advice(cve.get("mitigation"), full, context)
                cve["effort"] = cve["mitigation"]["effort"]
                cve["who"] = cve["mitigation"]["who"]
                cve.setdefault("fixed", False)
            port["cves"].sort(key=risk.finding_key)
            port["max_risk"] = max((c["risk_score"] for c in port["cves"]), default=0)
        host["ports"].sort(key=lambda p: -p["max_risk"])

        for ep in host["web"]:
            web_total += 1
            ep.setdefault("issues", [])
            ep.setdefault("assessed", bool(ep.get("reachable", True)))
            ep.setdefault("reason", "")
            if ep["assessed"]:
                web_assessed += 1
            for issue in ep["issues"]:
                issue["kind"] = "web"
                risk.score_finding(issue, context, CATALOGUE.get(issue["id"]))
                issue["mitigation"] = normalise_advice(issue.get("mitigation"), issue, context)
                issue["effort"] = issue["mitigation"]["effort"]
                issue["who"] = issue["mitigation"]["who"]
                issue.setdefault("fixed", False)
            ep["issues"].sort(key=risk.finding_key)

    result = {"target": target, "profile": profile, "context": context, "hosts": hosts,
              "backend": backend}
    try:
        result["target_kind"] = parse_target(target)["kind"]
    except ValueError:
        result["target_kind"] = "host"
    findings = flat_findings(result)
    not_assessed = (open_ports - assessed) + (web_total - web_assessed)
    by_rating = {r: sum(1 for f in findings if f["rating"] == r) for r in RATINGS}
    by_sev = {s: sum(1 for f in findings if f.get("severity") == s) for s in SEVERITY_ORDER}
    complete = not_assessed == 0
    result["summary"] = {
        "hosts_up": sum(1 for h in hosts if h["state"] == "up"),
        "open_ports": open_ports, "assessed": assessed,
        "web_endpoints": web_total, "web_assessed": web_assessed,
        "not_assessed": not_assessed, "complete": complete,           # NFR-06
        "findings": len(findings),
        "open_findings": sum(1 for f in findings if not f.get("fixed")),
        "cves": sum(1 for f in findings if f["kind"] == "cve"),
        "web_issues": sum(1 for f in findings if f["kind"] == "web"),
        "by_rating": by_rating, "by_severity": by_sev,
        "by_priority": {p: sum(1 for f in findings if f["priority"] == p)
                        for p in PRIORITY_ORDER},
        "top_finding": findings[0] if findings else None,
        "grade": risk.overall_grade(findings, complete, assessed + web_assessed,
                                    open_ports + web_total),
    }
    result["scan_minutes"] = round(scan_minutes, 2)
    result["business"] = risk.business_case(
        findings, context, business_cfg, scan_minutes=scan_minutes,
        hosts=max(1, len(hosts)), services=open_ports + web_total)
    return result


def refresh(result: dict, business_cfg=None) -> dict:
    """Re-score a stored result (e.g. older scans, or after answers change)."""
    return finalise(result["target"], result.get("profile", ""), result.get("hosts", []),
                    result.get("context", {}), result.get("backend", "engine"),
                    business_cfg, result.get("scan_minutes", 0.0))


def flat_findings(result: dict) -> list:
    """Every finding (CVE and web) in priority order, with location fields."""
    rows = []
    for host in result.get("hosts", []):
        for port in host.get("ports", []):
            for cve in port.get("cves", []):
                rows.append({**cve, "host": host["ip"], "hostname": host.get("hostname", ""),
                             "port": port["port"], "protocol": port.get("protocol", "tcp"),
                             "service": port.get("service", ""),
                             "product": port.get("product", ""),
                             "version": port.get("version", ""),
                             "location": f"{host['ip']}:{port['port']}/"
                                         f"{port.get('protocol', 'tcp')}",
                             "uid": f"{host['ip']}|{port['port']}|{cve['id']}"})
        for ep in host.get("web", []):
            for issue in ep.get("issues", []):
                rows.append({**issue, "host": host["ip"], "hostname": host.get("hostname", ""),
                             "location": ep["url"],
                             "uid": f"{host['ip']}|{ep['url']}|{issue['id']}"})
    rows.sort(key=risk.finding_key)
    return rows


def set_fixed(result: dict, uid: str, fixed: bool) -> bool:
    """Mark a finding as fixed/unfixed in place. Returns True if found."""
    for host in result.get("hosts", []):
        for port in host.get("ports", []):
            for cve in port.get("cves", []):
                if f"{host['ip']}|{port['port']}|{cve['id']}" == uid:
                    cve["fixed"] = bool(fixed)
                    return True
        for ep in host.get("web", []):
            for issue in ep.get("issues", []):
                if f"{host['ip']}|{ep['url']}|{issue['id']}" == uid:
                    issue["fixed"] = bool(fixed)
                    return True
    return False


def coverage_rows(result: dict) -> list:
    """FR-20: every open port and website with its assessment status."""
    rows = []
    for host in result.get("hosts", []):
        for port in host.get("ports", []):
            rows.append({
                "kind": "service", "host": host["ip"], "port": port["port"],
                "protocol": port.get("protocol", "tcp"),
                "service": port.get("service", ""),
                "product": port.get("product", ""), "version": port.get("version", ""),
                "assessed": port.get("assessed", False),
                "reason": port.get("not_assessed_reason", ""),
                "cves": len(port.get("cves", [])),
            })
        for ep in host.get("web", []):
            rows.append({
                "kind": "web", "host": host["ip"], "port": ep.get("port", ""),
                "protocol": "tcp", "service": "website", "product": ep["url"], "version": "",
                "assessed": ep.get("assessed", False), "reason": ep.get("reason", ""),
                "cves": len(ep.get("issues", [])),
            })
    return rows


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------
def run(cfg, target, profile, context, emit, cancel_event=None, backend=None) -> dict:
    """Run a scan. `emit(stage, percent, message)` reports progress.
    `backend` is "engine" or a sample ("demo-high", "demo-medium", "demo-low").
    Raises ScanCancelled if `cancel_event` is set during the scan."""

    def report(stage, pct, msg):
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelled()
        emit(stage, int(pct), msg)

    def wait(seconds):
        if cancel_event is not None and cancel_event.wait(seconds):
            raise ScanCancelled()

    backend = backend or cfg.get("backend", "engine")
    if backend == "demo":
        backend = "demo-high"
    started = time.monotonic()
    context = clean_context(context or {}, cfg.get("business"))
    if backend in DEMO_BACKENDS:
        hosts = _demo_scan(backend.split("-", 1)[1], target, report, wait)
    elif backend == "engine":
        from .engine.runner import run_engine
        hosts = run_engine(cfg, target, profile, context, report, wait)
    else:
        raise ValueError(f"Unknown data source '{backend}'")

    report("risk", 96, "Preparing your report card and business case")
    result = finalise(target, profile, hosts, context, backend, cfg.get("business"),
                      (time.monotonic() - started) / 60.0)
    s = result["summary"]
    report("done", 100, f"Finished: grade {s['grade']['grade']}, {s['findings']} finding(s), "
                        f"{s['assessed'] + s['web_assessed']}/"
                        f"{s['open_ports'] + s['web_endpoints']} checked")
    return result


def _demo_scan(level, target, report, wait):
    from .samples import demo_advice, demo_hosts
    hosts = demo_hosts(level, target)
    advice = demo_advice()
    report("scan", 3, f"[sample data] {level}-risk scenario for {target}")
    ports = hosts[0]["ports"]
    for i, p in enumerate(ports):
        wait(0.35)
        label = f"{p['product']} {p['version']}".strip() or "version unknown"
        report("scan", 5 + 35 * (i + 1) // len(ports),
               f"Found open port {p['port']}/{p['protocol']}  {p['service']}  {label}")
    report("cve", 50, "Looking up known flaws for each program version")
    wait(0.5)
    for p in ports:
        for cve in p["cves"]:
            if cve["id"] in advice:
                cve["mitigation"] = {**advice[cve["id"]], "source": "demo"}
    for ep in hosts[0]["web"]:
        report("web", 70, f"Checking website {ep['url']}: {len(ep['issues'])} issue(s)")
        wait(0.5)
    report("mitigation", 90, "Writing plain-language advice")
    wait(0.4)
    return hosts
