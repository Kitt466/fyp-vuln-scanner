# VulnScan

**Automated Vulnerability Scanner for Service Detection and CVE Analysis with Suggested
Mitigation.** A security check-up for small businesses: point it at a website or a device,
answer a few plain-language questions about your business, and get an A-F report card, a
tick-box action plan, and the business case for fixing each problem. No private or
financial details are needed; students can use Learning mode, which skips business questions.

PySide6 desktop app for Windows and Linux, packaged as a single executable with PyInstaller.

## What it does
1. **Finds what's exposed:** Nmap service/version detection on devices; read-only web
   checks on websites (HTTPS/TLS, security headers, cookies, CORS, open folders, exposed
   files, monitoring pages, API docs, error stack traces).
2. **Looks up known flaws:** NVD CVE database (CPE match first, keyword fallback), with
   CISA *Known Exploited Vulnerabilities* status.
3. **Rates each risk for this business:** **OWASP Risk Rating Methodology** (likelihood x
   impact), using the CVSS vector, exploit status and the owner's answers (internet
   exposure, customers, personal data/PDPA, business harm, monitoring).
4. **Explains it in plain English:** Gemini writes a plain title, what it means, why it
   matters, steps, effort and who should do it. Answers are validated (including a check
   for invented version numbers) and fall back to built-in guidance.
5. **Makes the business case in percentages:** yearly risk before/after fixing, hours to
   fix, risk removed per hour of work, and time saved versus a manual assessment. Ringgit
   and **ROSI** (ENISA method) only if the owner enters a rough incident cost. Learning
   mode (students, labs) shows technical risk only.
6. **Organises the fix:** action plan by urgency, tagged with **NIST CSF 2.0** and **OWASP
   Top 10:2025**, with "Done" tick boxes saved in the history.

## Project layout
```
run_vulnscan.py            entry point
vulnscan.spec              PyInstaller build spec
vulnscan/
  config.yaml              check types, NVD/Gemini/web settings, business assumptions (NFR-11)
  validation.py            web address / IP parsing, plain-language questions (FR-01, FR-13)
  risk.py                  OWASP Risk Rating, NIST CSF mapping, A-F grade, business case
  explain.py               glossary, plain-language fallback text, readability measures
  pipeline.py              runs a check, normalises and scores results (FR-07..FR-20)
  samples.py               high / medium / low sample scenarios
  reports.py               owner-friendly PDF (ReportLab) and HTML report, JSON (FR-19)
  storage.py               local SQLite history
  engine/
    nmap_scanner.py        Nmap with live progress + cancel, XML parsing (FR-01..04)
    nvd_client.py          CPE-first NVD lookups, KEV flag, pacing, retries, cache (FR-05..12)
    web_checks.py          safe read-only website checks (OWASP Top 10:2025)
    mitigation.py          Gemini plain-language advice, validation and grounding check (FR-17)
    runner.py              orchestrates scan -> NVD -> web -> rating -> advice
  gui/                     guided check wizard, results (report card, action plan,
                           business case, technical details), past checks
tools/
  make_samples.py          writes the three sample reports
  evaluate_ai.py           compares AI advice with built-in advice (evaluation chapter)
docs/
  supervisor_meeting_changes.md   how each meeting note was addressed
  juice_shop_testing.md           testing against OWASP Juice Shop
  usability_test_kit.md           tasks, comprehension questions and SUS questionnaire
tests/                     75 offline tests (NFR-12)
```

## Run from source

**Windows (PowerShell)**
```powershell
py -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe run_vulnscan.py
```

**Linux**
```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python run_vulnscan.py
```
On a minimal Linux install Qt may also need `sudo apt install libxcb-cursor0`.

Try it first with **Practice with sample data** on the first page: no network traffic,
clearly labelled SAMPLE DATA everywhere.

## Real checks
- **Website check:** needs no extra software. Enter `https://yoursite.com` (or
  `localhost:3000` for a local test site). About 20 ordinary GET requests, no attacks.
- **Device checks (Quick / Standard / Thorough):** need Nmap from
  https://nmap.org/download.html (on Windows tick "Add Nmap to PATH" and install Npcap).
  Web ports found by Nmap get the website checks automatically.
- **Only check systems you own or have written permission to test.**
- To test against OWASP Juice Shop, see `docs/juice_shop_testing.md`.

## API keys (NFR-09)
Keys are read from environment variables only, never from code or `config.yaml`:
```powershell
setx GEMINI_API_KEY "..."    # AI plain-language advice (https://aistudio.google.com/apikey)
setx NVD_API_KEY "..."       # optional, faster CVE lookups
```
Open a new terminal afterwards. Without a Gemini key, built-in advice is used.

## Sample reports and AI evaluation
```bash
python tools/make_samples.py sample_reports          # high / medium / low reports
python tools/evaluate_ai.py --live-samples           # ask Gemini, compare with built-in
python tools/evaluate_ai.py exported-scan.json       # or use your own exported scans
```

## Build the executable
PyInstaller can't cross-compile: build on Windows for the `.exe`, on Linux for the binary.
```bash
pip install pyinstaller
pyinstaller vulnscan.spec
```
Output: `dist/VulnScan.exe` or `dist/VulnScan`. Put an edited `config.yaml` next to the
executable to override settings. Nmap is not bundled.

## Tests
```bash
python -m unittest discover -s tests -v
```
70 offline tests: input parsing, OWASP rating, ROSI maths, samples, reports, Nmap
handling (fake `nmap`), NVD and Gemini (recorded responses), and web checks against two
local test websites (a Juice-Shop-like bad site and a well-configured "soft 404" site, to
prove there are no false alarms). Fake-Nmap tests are skipped on Windows.

## How risk is rated (summary)
- **Likelihood** (average of 8 OWASP factors): skill needed, attacker motive, access needed,
  who could attack, ease of discovery, ease of exploit, awareness, chance of being noticed.
- **Impact**: technical (confidentiality, integrity, availability, accountability) and
  business (financial, reputation, compliance/PDPA, privacy), combined by geometric mean.
- **Severity**: OWASP matrix -> Critical / High / Medium / Low / Note -> urgency
  (Fix now / this week / this month / plan / good to know) -> A-F grade.
- **Business case** (ENISA ALE as a share of one serious incident): risk = chance of an
  attack (UK Cyber Security Breaches Survey 2025/26, by business size) x chance the weakness
  is used (FIRST EPSS, or OWASP ease of exploit / 9) x impact share (OWASP impact / 9).
  Optional ringgit view: ROSI = (ALE - fix cost) / fix cost. Every source is listed in
  `docs/business_case_sources.md` and printed in every report.
- **Learning mode**: impact = technical impact only (as OWASP advises when business
  information is unknown); no business questions or money figures.

## Security notes
- Targets are validated; Nmap arguments only come from config, so input can't inject flags.
- Web checks are read-only GET requests with a request budget and polite delay.
- A permission tick is required before every check.
- Scan output is HTML-escaped wherever displayed; AI output is schema-validated.
- History stays in a local SQLite file in the user's app-data folder.
