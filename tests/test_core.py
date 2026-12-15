"""Offline tests: input handling, OWASP risk rating, business case, pipeline,
samples and reports (NFR-12).  Run:  python -m unittest discover -s tests -v"""
import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vulnscan import pipeline, reports, risk  # noqa: E402
from vulnscan.config import load_config  # noqa: E402
from vulnscan.samples import SCENARIOS  # noqa: E402
from vulnscan.validation import clean_context, parse_target, to_bool, validate_target  # noqa: E402

HIGH_CTX = clean_context({"asset_name": "Web <b>srv</b>", "exposure": "yes",
                          "customer_facing": "yes", "personal_records": "thousands",
                          "business_harm": "seriously", "monitoring": "none"})
LOW_CTX = clean_context({"exposure": "no", "customer_facing": "no", "personal_records": "none",
                         "business_harm": "barely", "monitoring": "reviewed"})
RCE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def cfg():
    c = load_config()
    c["backend"] = "demo-high"
    return c


class TargetTests(unittest.TestCase):
    def test_ip_cidr_host(self):
        self.assertEqual(validate_target(" 192.168.56.101 "), "192.168.56.101")
        self.assertEqual(parse_target("10.0.0.0/28")["kind"], "cidr")
        self.assertEqual(parse_target("Host.Local")["target"], "host.local")

    def test_web_addresses(self):
        t = parse_target("HTTPS://Shop.Example.com/login")
        self.assertEqual((t["kind"], t["host"], t["url"]),
                         ("url", "shop.example.com", "https://shop.example.com/login"))
        t = parse_target("localhost:3000")
        self.assertEqual((t["kind"], t["url"], t["port"]),
                         ("url", "http://localhost:3000/", 3000))
        self.assertEqual(parse_target("http://10.0.0.5:8080")["host"], "10.0.0.5")

    def test_rejects_injection_and_bad_input(self):
        for bad in ["", "-oN out.txt", "1.2.3.4; rm -rf /", "a b", "10.0.0.0/16", "$(id)",
                    "ftp://example.com", "https://user:pass@example.com", "http://exa_mple/"]:
            with self.assertRaises(ValueError, msg=bad):
                parse_target(bad)

    def test_bool_normalisation(self):
        self.assertTrue(to_bool("on") and to_bool("True") and to_bool(True))
        self.assertFalse(to_bool("false") or to_bool(None) or to_bool(""))


class ContextTests(unittest.TestCase):
    def test_unsure_exposure_is_treated_as_internet(self):
        self.assertTrue(clean_context({"exposure": "unsure"})["internet_facing"])
        self.assertFalse(clean_context({"exposure": "no"})["internet_facing"])

    def test_old_scans_are_mapped(self):
        ctx = clean_context({"criticality": "high", "internet_facing": True,
                             "sensitive_data": True})
        self.assertEqual((ctx["exposure"], ctx["business_harm"], ctx["personal_records"]),
                         ("yes", "seriously", "hundreds"))

    def test_money_defaults_and_bad_values(self):
        ctx = clean_context({"incident_cost": "-5", "hourly_rate": "abc"},
                            {"incident_cost": 1000, "hourly_rate": 50})
        self.assertEqual((ctx["incident_cost"], ctx["hourly_rate"]), (1000, 50))


class OwaspRatingTests(unittest.TestCase):
    def test_levels_and_matrix(self):                     # OWASP RRM thresholds
        self.assertEqual([risk.level(x) for x in (0, 2.9, 3, 5.9, 6, 9)],
                         ["LOW", "LOW", "MEDIUM", "MEDIUM", "HIGH", "HIGH"])
        self.assertEqual(risk.MATRIX[("HIGH", "HIGH")], "Critical")
        self.assertEqual(risk.MATRIX[("LOW", "LOW")], "Note")
        self.assertEqual(risk.MATRIX[("LOW", "HIGH")], "Medium")

    def test_cvss_vector_parsing(self):
        self.assertEqual(risk.cvss_parts(RCE)["PR"], "N")
        v2 = risk.cvss_parts("AV:N/AC:M/Au:S/C:P/I:N/A:C")
        self.assertEqual((v2["AC"], v2["PR"], v2["C"], v2["A"]), ("M", "L", "L", "H"))

    def test_same_cve_rated_by_business_context(self):    # context-aware (IR 2.3.4)
        hi = {"id": "CVE-X", "cvss_vector": RCE, "kind": "cve"}
        lo = dict(hi)
        risk.score_finding(hi, HIGH_CTX)
        risk.score_finding(lo, LOW_CTX)
        self.assertEqual(hi["rating"], "Critical")
        self.assertIn(lo["rating"], ("Medium", "Low"))
        self.assertGreater(hi["risk_score"], lo["risk_score"])

    def test_kev_raises_ease_of_exploit(self):
        a = {"id": "A", "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N"}
        b = dict(a, kev=True)
        risk.score_finding(a, HIGH_CTX)
        risk.score_finding(b, HIGH_CTX)
        self.assertEqual(b["owasp"]["likelihood_factors"]["exploit"], 9)
        self.assertGreater(b["owasp"]["likelihood"], a["owasp"]["likelihood"])

    def test_monitoring_lowers_likelihood(self):
        watched = clean_context({**HIGH_CTX, "monitoring": "reviewed"})
        a, b = {"id": "A", "cvss_vector": RCE}, {"id": "B", "cvss_vector": RCE}
        risk.score_finding(a, HIGH_CTX)
        risk.score_finding(b, watched)
        self.assertLess(b["owasp"]["likelihood"], a["owasp"]["likelihood"])

    def test_business_factors_follow_answers(self):
        biz = risk.business_factors(HIGH_CTX)
        self.assertEqual(biz, {"financial": 7, "reputation": 9, "compliance": 5, "privacy": 7})
        self.assertEqual(risk.business_factors(LOW_CTX)["privacy"], 0)

    def test_unscored_cve_still_rated(self):
        f = {"id": "CVE-NEW", "cvss_vector": ""}
        risk.score_finding(f, HIGH_CTX)
        self.assertIn(f["rating"], risk.RATINGS)

    def test_grade(self):
        g = risk.overall_grade([{"rating": "High"}, {"rating": "Low"}], True)
        self.assertEqual((g["grade"], g["note"]), ("D", ""))
        self.assertEqual(risk.overall_grade([], False)["grade"], "A")
        self.assertTrue(risk.overall_grade([], False)["note"])
        nothing = risk.overall_grade([], False, checked=0, answered=0)
        self.assertEqual(nothing["headline"], "We could not check this system")
        unknown = risk.overall_grade([], False, checked=0, answered=1)  # a port answered
        self.assertEqual(unknown["grade"], "?")
        self.assertEqual(unknown["headline"], "We could not assess this system")
        self.assertNotIn("Nothing answered", unknown["note"])


# Option values printed in the OWASP Risk Rating Methodology for each factor (0 = not affected).
OWASP_OPTIONS = {
    "skill": {1, 3, 5, 6, 9}, "motive": {1, 4, 9}, "opportunity": {0, 4, 7, 9},
    "size": {2, 4, 5, 6, 9}, "discovery": {1, 3, 7, 9}, "exploit": {1, 3, 5, 9},
    "awareness": {1, 4, 6, 9}, "detection": {1, 3, 8, 9},
    "confidentiality": {2, 6, 7, 9}, "integrity": {1, 3, 5, 7, 9},
    "availability": {1, 5, 7, 9}, "accountability": {1, 7, 9},
    "financial": {1, 3, 7, 9}, "reputation": {1, 4, 5, 9}, "compliance": {2, 5, 7},
    "privacy": {3, 5, 7, 9},
}
LEARN_CTX = clean_context({"purpose": "learning", "exposure": "yes",
                           "personal_records": "thousands", "business_harm": "seriously"})


class BusinessCaseTests(unittest.TestCase):
    def scored(self, ctx, n=1, **extra):
        fs = []
        for i in range(n):
            f = {"id": f"A{i}", "cvss_vector": RCE, "effort": "hours", **extra}
            risk.score_finding(f, ctx)
            fs.append(f)
        return fs

    def test_percentage_formula(self):
        f = self.scored(HIGH_CTX, epss=0.5)[0]
        b = risk.business_case([f], HIGH_CTX)
        row = b["rows"][0]
        base = risk.BUSINESS_DEFAULTS["base_rate"][HIGH_CTX["business_size"]]   # CSBS
        exploit = 1 - (1 - 0.5) ** 12                                          # EPSS yearly
        self.assertAlmostEqual(row["chance"], base * exploit, places=3)
        self.assertAlmostEqual(row["risk"], base * exploit * f["owasp"]["impact"] / 9, places=3)
        self.assertEqual(row["fix_hours"], 9)                                  # working day
        self.assertAlmostEqual(row["per_hour"], row["risk"] / 9, places=4)
        self.assertIsNone(b["money"])            # no private figures -> no ringgit

    def test_combined_risk_never_exceeds_100_percent(self):
        b = risk.business_case(self.scored(HIGH_CTX, 40, kev=True), HIGH_CTX)
        self.assertLessEqual(b["risk_before"], 1.0)
        self.assertLessEqual(b["chance_any"],
                             risk.BUSINESS_DEFAULTS["base_rate"][HIGH_CTX["business_size"]])

    def test_ticking_done_lowers_remaining_risk(self):
        fs = self.scored(HIGH_CTX, 3, epss=0.2)
        fs[0]["fixed"] = True
        b = risk.business_case(fs, HIGH_CTX)
        self.assertLess(b["risk_now"], b["risk_before"])

    def test_optional_ringgit_rosi(self):
        ctx = dict(HIGH_CTX, incident_cost=100000, hourly_rate=20)
        b = risk.business_case(self.scored(ctx, epss=0.5), ctx)
        m = b["money"]
        self.assertAlmostEqual(m["loss_before"], 100000 * b["risk_before"], delta=10)
        self.assertEqual(m["fix_cost"], 9 * 20)
        self.assertAlmostEqual(m["rosi"], (m["loss_before"] - 180) / 180, places=1)  # ENISA

    def test_learning_mode_is_technical_only(self):
        f = self.scored(LEARN_CTX)[0]
        self.assertIsNone(f["owasp"]["business_impact"])
        self.assertEqual(f["owasp"]["impact"], f["owasp"]["technical_impact"])
        self.assertEqual(LEARN_CTX["personal_records"], "none")   # business answers ignored
        b = risk.business_case([f], dict(LEARN_CTX, incident_cost=50000))
        self.assertEqual((b["mode"], b["base_rate"], b["money"]), ("learning", 1.0, None))
        self.assertIn("Not used", risk.business_text(f["owasp"]))

    def test_factor_values_are_owasp_options(self):
        from vulnscan.engine import web_checks
        found = []
        for ctx in (HIGH_CTX, LOW_CTX, LEARN_CTX):
            found += self.scored(ctx) + self.scored(ctx, kev=True)
            found += [dict(web_checks.make_finding(k, "http://x/", [])) for k in
                      list(web_checks.CATALOGUE)[:5]]
            for f in found[-5:]:
                risk.score_finding(f, ctx)
        for f in found:
            o = f["owasp"]
            for group in ("likelihood_factors", "technical_factors", "business_factors"):
                for k, v in (o.get(group) or {}).items():
                    self.assertIn(v, OWASP_OPTIONS[k] | {0}, f"{f['id']} {k}={v}")

    def test_time_without_baseline(self):
        b = risk.business_case([], LOW_CTX, scan_minutes=6, hosts=1, services=4)
        self.assertFalse(b["time"]["measured"])
        self.assertEqual(b["time"]["tool_minutes"], 6)
        self.assertIsNone(b["per_hour"])


class SamplesAndPipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = {}
        for level in ("high", "medium", "low"):
            events = []
            cls.results[level] = (pipeline.run(cfg(), "192.168.56.10", "service",
                                               SCENARIOS[level]["context"],
                                               emit=lambda *e: events.append(e),
                                               backend=f"demo-{level}"), events)

    def test_three_levels_differ(self):                  # supervisor: high / medium / low
        grades = {k: r["summary"]["grade"]["grade"] for k, (r, _) in self.results.items()}
        self.assertEqual(grades, {"high": "F", "medium": "C", "low": "B"})
        risks = [self.results[k][0]["business"]["risk_before"] for k in ("high", "medium", "low")]
        self.assertEqual(risks, sorted(risks, reverse=True))

    def test_progress_reaches_done(self):
        events = self.results["high"][1]
        self.assertEqual(events[-1][:2], ("done", 100))

    def test_findings_in_priority_order(self):           # NFR-04
        keys = [risk.finding_key(f) for f in pipeline.flat_findings(self.results["high"][0])]
        self.assertEqual(keys, sorted(keys))

    def test_every_finding_has_plain_advice_and_framework_tags(self):
        for result, _ in self.results.values():
            for f in pipeline.flat_findings(result):
                m = f["mitigation"]
                for key in ("plain_title", "what_it_means", "business_impact", "summary"):
                    self.assertTrue(m[key], (f["id"], key))
                self.assertTrue(m["steps"])
                self.assertIn(f["csf"], risk.CSF)
                self.assertRegex(f["owasp_top10"], r"^A\d\d:2025 ")

    def test_coverage_reports_unassessed(self):          # FR-10 / FR-20 / NFR-06
        r = self.results["high"][0]
        self.assertFalse(r["summary"]["complete"])
        reasons = {c["port"]: c["reason"] for c in pipeline.coverage_rows(r) if not c["assessed"]}
        self.assertIn("No version", reasons[8080])

    def test_set_fixed_and_refresh(self):
        r = pipeline.run(cfg(), "192.168.56.10", "service", SCENARIOS["low"]["context"],
                         emit=lambda *e: None, backend="demo-low")
        uid = pipeline.flat_findings(r)[0]["uid"]
        self.assertTrue(pipeline.set_fixed(r, uid, True))
        r = pipeline.refresh(r)
        self.assertEqual(r["summary"]["open_findings"], r["summary"]["findings"] - 1)
        self.assertFalse(pipeline.set_fixed(r, "nope", True))

    def test_cve_fallback_advice_is_plain(self):
        hosts = [{"ip": "10.0.0.5", "ports": [{"port": 22, "protocol": "tcp",
                  "service": "ssh", "product": "OpenSSH", "version": "7.4",
                  "cves": [{"id": "CVE-2000-0001", "cvss": 5.0, "cvss_vector": RCE}]}]}]
        r = pipeline.finalise("10.0.0.5", "service", hosts, HIGH_CTX)
        m = pipeline.flat_findings(r)[0]["mitigation"]
        self.assertEqual(m["source"], "fallback")
        self.assertIn("OpenSSH", m["plain_title"])
        self.assertIn("nvd.nist.gov", m["references"][0])

    def test_cancel(self):
        ev = threading.Event()
        ev.set()
        with self.assertRaises(pipeline.ScanCancelled):
            pipeline.run(cfg(), "10.0.0.1", "quick", HIGH_CTX, emit=lambda *e: None,
                         cancel_event=ev, backend="demo-low")


class ReportTests(unittest.TestCase):
    def setUp(self):
        c = cfg()
        self.profile = c["profiles"]["service"]
        result = pipeline.run(c, "192.168.56.101", "service", HIGH_CTX, emit=lambda *e: None,
                              backend="demo-high")
        self.scan = {"id": "abc123", "target": "192.168.56.101", "profile": "service",
                     "context": result["context"], "created_at": "2026-12-02T14:00:00",
                     "finished_at": "2026-12-02T14:01:00", "result": result}

    def test_html_layman_sections_and_escaping(self):
        out = reports.build_html(self.scan, self.profile)
        self.assertNotIn("<b>srv</b>", out)
        self.assertIn("Web &lt;b&gt;srv&lt;/b&gt;", out)
        for text in ("Security Report Card", "Your action plan", "What this means for your "
                     "business", "Each issue explained", "For your IT person", "What we "
                     "checked", "How we rated the risks", "SAMPLE DATA", "CONFIDENTIAL",
                     "OWASP Risk Rating", "ENISA", "Glossary"):
            self.assertIn(text, out)

    def test_plain_summary_uses_percentages_not_money(self):
        text = reports.plain_summary(self.scan)
        self.assertIn("%", text)
        self.assertNotIn("RM", text)
        self.assertIn("things to fix", text)

    def test_learning_mode_report(self):
        c = cfg()
        result = pipeline.run(c, "192.168.56.101", "service", LEARN_CTX, emit=lambda *e: None,
                              backend="demo-high")
        scan = dict(self.scan, context=result["context"], result=result)
        out = reports.build_html(scan, self.profile)
        self.assertIn("learning mode", out)
        self.assertNotIn("What this means for your business", out)

    def test_pdf_written(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "r.pdf")
            reports.write_pdf(self.scan, self.profile, path)
            with open(path, "rb") as fh:
                self.assertEqual(fh.read(4), b"%PDF")


if __name__ == "__main__":
    unittest.main()
