"""Orchestrates the real pipeline:
Nmap -> parse -> NVD -> web checks -> OWASP risk rating -> plain-language advice.

A failure affecting one service or website never stops the assessment (NFR-02):
it is marked as not assessed with the reason, and the scan continues.
"""
import socket

import requests
import urllib3

from .. import risk
from ..config import find_nmap
from ..validation import parse_target
from . import mitigation as mit
from .nmap_scanner import DISCOVERED_RE, PROGRESS_RE, detects_versions, run_scan
from .epss_client import fetch_epss
from .nvd_client import NVDClient
from .web_checks import CATALOGUE, USER_AGENT, WebChecker

NVD_LINK = "https://nvd.nist.gov/vuln/detail/{}"
WEB_SERVICES = {"http", "https", "http-proxy", "http-alt", "https-alt", "ssl/http",
                "ssl/https", "http-mgmt"}


def run_engine(cfg, target, profile, context, report, wait):
    t = parse_target(target, cfg["limits"]["max_addresses"])
    prof = cfg["profiles"][profile]
    web_only = bool(prof.get("web_only"))
    if web_only and t["kind"] != "url":
        t = parse_target(f"https://{t['host']}/") if t["kind"] == "host" else t
        if t["kind"] != "url":
            raise RuntimeError("The website check needs a web address, e.g. "
                               "https://example.com")

    if web_only:
        hosts = [_host_for(t)]
        report("scan", 30, f"Website check only: {t['url']} (no port scan)")
    else:
        hosts = _nmap_phase(cfg, prof["args"], t["host"], report)
        _cve_phase(cfg, prof["args"], hosts, report, wait)
        _epss_phase(cfg, hosts, report)

    _web_phase(cfg, t, hosts, report, wait)

    # Rate findings now so AI advice goes to the most urgent ones first.
    report("risk", 80, "Rating each finding with the OWASP Risk Rating Methodology")
    findings = []
    for host in hosts:
        for port in host["ports"]:
            for cve in port.get("cves", []):
                cve["kind"] = "cve"
                risk.score_finding(cve, context)
                findings.append((cve, host, port))
        for ep in host.get("web", []):
            for issue in ep["issues"]:
                risk.score_finding(issue, context, CATALOGUE.get(issue["id"]))
                findings.append((issue, host, ep))
    findings.sort(key=lambda f: risk.finding_key(f[0]))
    apply_mitigation(cfg, findings, context, report, wait)
    return hosts


def _host_for(t):
    ip = t["host"]
    try:
        ip = socket.gethostbyname(t["host"])
    except OSError:
        pass
    return {"ip": ip, "hostname": "" if ip == t["host"] else t["host"], "state": "up",
            "os": "", "ports": [], "web": []}


def _nmap_phase(cfg, nmap_args, host, report):
    nmap_path = find_nmap(cfg)
    if not nmap_path:
        raise RuntimeError("Nmap was not found. Install it from https://nmap.org/download.html "
                           "or set nmap.path in config.yaml. (The 'Website check' option "
                           "works without Nmap.)")
    report("scan", 2, f"nmap {nmap_args} {host}")
    state = {"pct": 3}

    def on_line(line):
        m = PROGRESS_RE.match(line)
        if m:
            pct = 5 + int(float(m.group("pct")) * 0.3)
            state["pct"] = max(state["pct"], min(pct, 35))
            report("scan", state["pct"], f"{m.group('phase')}: {float(m.group('pct')):.0f}% done")
            return
        m = DISCOVERED_RE.match(line)
        if m:
            report("scan", state["pct"],
                   f"Found open port {m.group('port')}/{m.group('proto')} on {m.group('host')}")
            return
        if line.startswith(("WARNING", "Warning", "NOTE", "Note:")):
            report("scan", state["pct"], line)
        else:
            report("scan", state["pct"], "")   # lets cancellation take effect promptly

    hosts = run_scan(nmap_path, nmap_args, host, on_line)
    for h in hosts:
        h.setdefault("web", [])
    open_ports = sum(len(h["ports"]) for h in hosts)
    report("parse", 38, f"{len(hosts)} host(s) up, {open_ports} open port(s)")
    for h in hosts:
        if h.get("os"):
            report("parse", 39, f"Operating system guess for {h['ip']}: {h['os']}")
    if not hosts:
        report("parse", 40, "No hosts responded. Check the address is right and the "
                            "computer is switched on.")
    return hosts


def _cve_phase(cfg, nmap_args, hosts, report, wait):
    versions = detects_versions(nmap_args)
    nvd = NVDClient(cfg["nvd"])
    ports = [(h, p) for h in hosts for p in h["ports"]]
    for i, (host, port) in enumerate(ports, 1):
        pct = 40 + int(25 * i / max(len(ports), 1))
        label = f"{port['port']}/{port['protocol']} {port['product']} {port['version']}".strip()
        if port.get("method") == "table":
            port["confidence"] = "Low"   # service guessed from the port number only
        if not versions:
            port["assessed"] = False
            port["not_assessed_reason"] = ("This check type does not detect program "
                                           "versions; choose Standard or Thorough")
            report("cve", pct, f"Skipped {label}: no version detection")
            continue
        if not port["version"]:
            port["assessed"] = False
            port["not_assessed_reason"] = "No version string detected"   # FR-10
            report("cve", pct, f"Skipped {label}: no version detected")
            continue
        result = nvd.lookup(port["product"] or port["service"], port["version"],
                            port.get("cpe"), wait)
        if not result.ok:                                                # FR-11
            port["assessed"] = False
            port["not_assessed_reason"] = f"NVD request failed ({result.error})"
            report("cve", pct, f"NVD lookup failed for {label}: {result.error}")
            continue
        port["assessed"] = True
        port["cves"] = result.cves
        kev = sum(1 for c in result.cves if c.get("kev"))
        extra = (f", showing the {len(result.cves)} highest-scored of {result.found}"
                 if result.found > len(result.cves) else "")
        extra += f", {kev} known to be exploited" if kev else ""
        report("cve", pct, f"NVD ({result.method}): {label} -> {len(result.cves)} CVE(s){extra}")


def _epss_phase(cfg, hosts, report):
    """Add FIRST EPSS exploitation probabilities to every CVE found."""
    cves = [c for h in hosts for p in h["ports"] for c in p.get("cves", [])]
    if not cves:
        return
    report("cve", 66, f"Looking up exploitation probability (FIRST EPSS) for {len(cves)} CVE(s)")
    data, error = fetch_epss([c["id"] for c in cves],
                             timeout=float(cfg.get("nvd", {}).get("timeout_seconds", 15)))
    for c in cves:
        if c["id"] in data:
            c["epss"] = data[c["id"]]["epss"]
            c["epss_percentile"] = data[c["id"]]["percentile"]
            c["epss_date"] = data[c["id"]]["date"]
    if error:
        report("cve", 66, f"EPSS lookup incomplete ({error}); OWASP likelihood used instead")
    else:
        report("cve", 66, f"EPSS scores found for {len(data)} of {len(cves)} CVE(s)")


def _unidentified(port):
    """A port Nmap could not fingerprint: its name was only guessed from the port
    table (shown as e.g. "ppp?") and no product was recognised."""
    svc = (port.get("service") or "").lower()
    if svc in WEB_SERVICES or svc.startswith("http"):
        return False
    return port.get("method") != "probed" and not port.get("product")


def _speaks_http(session, name, port, timeout):
    """One read-only GET / to see whether an unidentified port is a web server.
    Returns "http", "https" or None. The body is not downloaded."""
    for scheme in ("http", "https"):
        try:
            resp = session.get(f"{scheme}://{name}:{port}/", timeout=timeout,
                               allow_redirects=False, verify=False, stream=True,
                               headers={"User-Agent": USER_AGENT})
            resp.close()
            return scheme
        except requests.exceptions.Timeout:
            return None          # silent service: don't wait again for HTTPS
        except requests.RequestException:
            continue
    return None


def _probe_unidentified(cfg, t, hosts, report):
    """FR-12: Nmap may not recognise a web server on an unusual port (e.g. a Node.js
    app on 3000 is reported as "ppp?"). Ask each such port once whether it speaks
    HTTP, so it still gets the website checks."""
    wcfg = cfg.get("web", {})
    limit = int(wcfg.get("max_probes", 8))
    timeout = float(wcfg.get("probe_timeout_seconds", 3))
    if limit <= 0:
        return
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    probed = 0
    session = requests.Session()
    for host in hosts:
        name = t["host"] if t["kind"] in ("url", "host") else host["ip"]
        if ":" in name:
            name = f"[{name}]"
        for port in host["ports"]:
            if probed >= limit or not _unidentified(port):
                continue
            probed += 1
            scheme = _speaks_http(session, name, port["port"], timeout)
            if scheme:
                port["web_probe"] = scheme
                report("web", 64, f"{port['port']}/{port.get('protocol', 'tcp')} was not identified "
                                  f"by Nmap but answers {scheme.upper()}: checking it as a website")


def _web_targets(t, hosts, limit):
    urls = []
    if t["kind"] == "url":
        urls.append((t["url"], None))
    for host in hosts:
        # Use the name the user typed (needed for virtual hosts); otherwise the IP,
        # because reverse-DNS names often don't resolve on small networks.
        name = t["host"] if t["kind"] in ("url", "host") else host["ip"]
        if ":" in name:
            name = f"[{name}]"
        for port in host["ports"]:
            svc = (port.get("service") or "").lower()
            probe = port.get("web_probe")
            if svc not in WEB_SERVICES and not svc.startswith("http") and not probe:
                continue
            tls = (port.get("tunnel") == "ssl" or "https" in svc or port["port"] in (443, 8443)
                   or probe == "https")
            scheme = "https" if tls else "http"
            default = 443 if tls else 80
            url = f"{scheme}://{name}{'' if port['port'] == default else ':' + str(port['port'])}/"
            if t["kind"] == "url" and port["port"] == t.get("port"):
                continue                     # same site as the address entered
            urls.append((url, host))
    seen, out = set(), []
    for url, host in urls:
        if url not in seen:
            seen.add(url)
            out.append((url, host))
    return out[:limit]


def _web_phase(cfg, t, hosts, report, wait):
    wcfg = cfg.get("web", {})
    _probe_unidentified(cfg, t, hosts, report)
    targets = _web_targets(t, hosts, int(wcfg.get("max_endpoints", 8)))
    if not targets:
        return
    if not hosts:
        hosts.append(_host_for(t))
    for i, (url, host) in enumerate(targets, 1):
        host = host or hosts[0]
        pct = 65 + int(13 * i / len(targets))
        report("web", pct, f"Checking website {url} (read-only checks)")
        ep = WebChecker(wcfg).check(url, wait, lambda msg: report("web", pct, msg))
        host.setdefault("web", []).append(ep)
        if ep["assessed"]:
            report("web", pct, f"Website {url}: {len(ep['issues'])} issue(s) found")
        else:
            report("web", pct, f"Website {url} could not be checked: {ep['reason']}")


def _refs(f):
    if f.get("kind") == "web":
        return ["https://owasp.org/Top10/2025/"]
    return [NVD_LINK.format(f["id"])] + f.get("nvd_references", [])[:3]


def apply_mitigation(cfg, findings, context, report, wait, stage="mitigation",
                     start_pct=84, end_pct=95):
    """Generate AI advice for (finding, host, port/endpoint) triples in priority order.
    Returns the number of findings that received AI advice. Failures leave
    {"source": "fallback"} so the pipeline fills in built-in text."""
    gen = mit.MitigationGenerator(cfg["gemini"])
    if findings and not gen.enabled:
        report(stage, start_pct + 1, "No GEMINI_API_KEY set: using built-in advice")
    total = min(len(findings), gen.max_findings) or 1
    done = 0
    for i, (f, host, where) in enumerate(findings):
        builtin = f.get("mitigation") if f.get("kind") == "web" else None
        if not gen.enabled or i >= gen.max_findings:
            note = mit.DISABLED_TEXT if not gen.enabled else mit.LIMIT_TEXT
            f["mitigation"] = {**(builtin or {}), "source": (builtin or {}).get(
                "source", "fallback"), "note": note}
            continue
        pct = start_pct + int((end_pct - start_pct) * (i + 1) / total)
        report(stage, pct, f"Writing plain-language advice {i + 1}/{total}: {f['id']}")
        full = {**f, "host": host["ip"]}
        if f.get("kind") != "web":
            full.update(service=where["service"], product=where["product"],
                        version=where["version"], port=where["port"],
                        protocol=where["protocol"])
        already_stopped = bool(gen.stopped)
        advice = gen.generate(full, context, wait)
        if advice:
            done += 1
            f["mitigation"] = {**advice, "references": _refs(f), "source": "ai",
                               "model": gen.used_model}
        else:
            if not already_stopped:
                report(stage, pct, f"AI advice for {f['id']} unavailable ({gen.last_error}); "
                                   f"using built-in advice")
            f["mitigation"] = {**(builtin or {}), "source": (builtin or {}).get(
                "source", "fallback"), "note": f"AI unavailable: {gen.last_error}"}
            if gen.rejected:
                f["mitigation"]["rejected_reason"] = gen.rejected
    return done


def retry_targets(result):
    """Findings without AI advice, in priority order."""
    out = []
    for host in result.get("hosts", []):
        for port in host.get("ports", []):
            for cve in port.get("cves", []):
                if cve.get("mitigation", {}).get("source") != "ai":
                    out.append((cve, host, port))
        for ep in host.get("web", []):
            for issue in ep.get("issues", []):
                if issue.get("mitigation", {}).get("source") != "ai":
                    out.append((issue, host, ep))
    out.sort(key=lambda f: risk.finding_key(f[0]))
    return out


def retry_mitigation(cfg, result, report, wait):
    """Re-request AI advice for an existing result (no re-scan). Updates it in place."""
    from .. import pipeline
    targets = retry_targets(result)
    if not targets:
        report("mitigation", 100, "Every finding already has AI advice")
        return 0
    report("mitigation", 2, f"Asking AI again for {len(targets)} finding(s)")
    for f, _h, _w in targets:
        if f.get("kind") == "web":
            from .web_checks import builtin_advice
            f["mitigation"] = builtin_advice(f["id"])
    done = apply_mitigation(cfg, targets, result.get("context", {}), report, wait,
                            start_pct=5, end_pct=95)
    refreshed = pipeline.refresh(result, cfg.get("business"))
    result.clear()
    result.update(refreshed)
    report("done", 100, f"AI advice added for {done} of {len(targets)} finding(s)")
    return done
