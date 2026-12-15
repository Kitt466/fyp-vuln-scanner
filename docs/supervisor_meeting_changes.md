# Final-semester Meeting 1: how each note was addressed

| Supervisor note | What changed in VulnScan v0.4 | Where |
|---|---|---|
| Use a standardised framework (follow exactly or adapt) | Risk is now rated with the **OWASP Risk Rating Methodology** (likelihood x impact, 0-9 factors, LOW/MEDIUM/HIGH thresholds, severity matrix). Documented adaptations: factors derived from CVSS vectors, CISA KEV and the owner's answers; impact = geometric mean of technical and business impact (all factor values are OWASP's published option values; learning mode uses technical impact only). Actions are tagged with **NIST CSF 2.0** subcategories; web findings with **OWASP Top 10:2025**. The ROSI follows **ENISA (2012)**. | `vulnscan/risk.py`, report section 7 |
| More sample data (high / medium / low) | Three built-in scenarios: outdated office server (grade F), online shop with configuration issues (C), well-maintained internal server (B). `tools/make_samples.py` writes all three reports. | `vulnscan/samples.py`, `tools/make_samples.py` |
| Focus on the report and its accuracy; show how effective the AI is | Report rebuilt for owners: report card, business case, action plan, plain explanations, then a technical appendix. AI now writes plain-language fields, is checked for invented version numbers (grounding check) and falls back to built-in text. `tools/evaluate_ai.py` compares AI vs built-in advice: readability (Flesch), length, jargon, steps, business tailoring, grounding. | `vulnscan/reports.py`, `vulnscan/engine/mitigation.py`, `tools/evaluate_ai.py` |
| Test against OWASP Juice Shop | Verified against a local Juice Shop (v20.5): 7 findings, grade D, no false positives from its "soft 404" pages. The suggested IP 172.67.166.16 is a Cloudflare address, so the guide explains testing a local copy instead. | `docs/juice_shop_testing.md`, `tests/test_web.py` |
| Scan using web addresses | Accepts `https://...`, `host:port` and plain hostnames. New **Website check** (no port scan) with safe, read-only checks: HTTPS/TLS, security headers, cookies, CORS, open folders, exposed files, monitoring pages, API docs, error stack traces. Web ports found by Nmap are checked automatically. | `vulnscan/validation.py`, `vulnscan/engine/web_checks.py` |
| Simplify, layman's terms, interactive, intuitive | Light theme; 4-step guided setup with plain questions; results open on an A-F grade and an action plan with "Done" tick boxes saved to history; "What do these words mean" glossary; urgency labels ("Fix now", "Fix this week") instead of P1-P4. | `vulnscan/gui/` |
| Test with non-tech-literate people | Usability test kit: tasks, report comprehension questions, SUS questionnaire, scoring and results table. | `docs/usability_test_kit.md` |
| Business POV: ROSI, ROI, return on time | Business case in percentages, so no private or financial details are needed: yearly risk before/after fixing (ENISA ALE as a share of one serious incident), hours to fix, **risk removed per hour of work** (return on time), best-value fixes, and time saved versus a measured manual baseline. Optional ringgit/ROSI if the owner enters an incident cost. **Learning mode** for students skips all business questions. Every input is cited (UK CSBS 2025/26, FIRST EPSS, OWASP, DOSM, ENISA). | `risk.business_case`, report section 2, `docs/business_case_sources.md` |

## Points to discuss in the final report

- **Why OWASP Risk Rating over CVSS alone:** CVSS rates technical severity only. OWASP's
  model adds business impact, which is the gap identified in Chapter 2.
- **Adaptations and calibration:** OWASP explicitly asks users to tailor the model
  ("customize your risk rating model"). Two web presets (missing HSTS, cookie flags) were
  lowered after comparison with common industry ratings. State this as calibration.
- **Business case sources:** every number is published data, the owner's answer, or a
  definition (`docs/business_case_sources.md`). Limitations: the attack rates are from a UK
  survey (no Malaysian equivalent by business size); EPSS is exploitation anywhere, not on
  this system; ease of exploit / 9 is a mapping used only where EPSS is missing. Present
  the figures as decision aids, not predictions, as the report itself does.
- **Why percentages:** owners don't have to reveal financial data, and the same report
  works for students (Learning mode), who have no business to describe.
- **Scope boundary:** read-only checks cannot find SQL injection or XSS in Juice Shop. This
  is the honest line between an automated check and a penetration test.
- **Change from IR:** python-nmap was replaced with direct Nmap + XML parsing (for live
  progress and cancel); Gemini 2.5 Flash was replaced with newer models (2.5 is restricted
  to existing users).
