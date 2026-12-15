# Where every number in the business case comes from

The business case is shown **in percentages by default**, so VulnScan never needs private
or financial details. Ringgit figures and ROSI appear only if the owner chooses to enter a
rough incident cost. Students and lab users pick **Learning or practice**, which skips all
business questions.

Each input is one of three things: **published data** (cited below), **the owner's own
answer**, or **a definition**. Nothing is a free-standing guess.

## The method: ENISA (2012), expressed as a share

ENISA, *Introduction to Return on Security Investment*, December 2012, defines
ALE = SLE x ARO and ROSI = (ALE x mitigation ratio - cost of solution) / cost of solution.

VulnScan divides ALE by the cost of one serious incident, so the result is a percentage that
needs no money figure:

| Step | Formula | Meaning |
|---|---|---|
| Chance each weakness is used | u = EPSS yearly, or OWASP ease of exploit / 9 | see inputs |
| Share of the damage at stake | s = OWASP impact / 9 | SLE / incident cost |
| Risk of one weakness | r = base x u x s | ALE / incident cost |
| Overall yearly risk | base x (1 - (1 - u1 s1)(1 - u2 s2)...) | combined ALE / incident cost |
| Chance at least one is used | base x (1 - (1 - u1)(1 - u2)...) | |
| Return on time | r / hours to fix | percentage points of risk removed per hour |

*base* is the yearly chance a business of that size is attacked at all. It is one shared
event, so it is applied once; given an attack, weaknesses are treated as independent, so
nothing is counted twice and the total can never exceed *base*.

Mitigation ratio = **1.0**: fixing a specific weakness (patching, adding the header, closing
the folder) removes it entirely. ENISA's 80% example is for an anti-virus product, which only
blocks some attacks.

### Optional: ringgit and ROSI

Only if the owner ticks "Also show the figures in RM" and enters the cost of one serious
incident:

- loss per year = incident cost x overall risk (ENISA ALE)
- cost to fix = hours x hourly rate
- ROSI = (loss per year - cost to fix) / cost to fix

### Learning mode

For students and practice labs. No business size, customers, personal data, harm or
monitoring questions are asked, and no money figures are shown.

- Impact = technical impact only. OWASP: "If no business information is available, then
  technical impact is the best information available."
- base = 1 (the attack rate for businesses does not apply), so figures read as "if someone
  targets this system", and are labelled that way.

## Inputs

| Input | Value | Source |
|---|---|---|
| **Yearly chance of an attack** (business mode), by size | Micro (1-9 staff) 42%, Small (10-49) 46%, Medium (50-249) 65%, Large (250+) 69% | UK Department for Science, Innovation and Technology, *Cyber Security Breaches Survey 2025/26*, published 30 April 2026: share of businesses that identified a breach or attack in the last 12 months. |
| **Chance a CVE is used** | Per CVE, e.g. CVE-2021-41773 99.99%, CVE-2020-14812 2.7% (30 days) | FIRST, *Exploit Prediction Scoring System (EPSS)*, looked up live from https://api.first.org/data/v1/epss. Yearly = 1 - (1 - EPSS)^12 (twelve 30-day periods). |
| **Chance for weaknesses without EPSS** (website settings, unscored CVEs) | OWASP ease of exploit / 9 | OWASP Risk Rating Methodology factor *Ease of exploit*: theoretical (1), difficult (3), easy (5), automated tools available (9). A CVE on the CISA KEV list gets 9 (confirmed exploited). |
| **Impact share** | OWASP impact / 9 | OWASP Risk Rating Methodology, impact on its own 0-9 scale. |
| **Fix effort** | Under 1 hour = 1 h; up to a working day = 9 h; 1-3 working days = 27 h | Definition. Categories use their upper limit (a working day = 45 h / 5 days = 9 h, Employment Act 1955 as amended 2022), so effort is never understated. |
| **Incident cost** (optional) | Owner's own estimate; blank by default | Reference only: Hiscox *Cyber Readiness Report 2026*, firms under 250 staff report about USD 52,000 of cyber incident costs a year. |
| **Hourly cost of IT work** (optional, ringgit view only) | RM 19.75 | Department of Statistics Malaysia, *Salaries & Wages Survey Report 2025*: median monthly salary of *Technicians and associate professionals* RM 3,852, divided by 195 hours a month (45 x 52 / 12). The owner can change it. |
| **Manual assessment time** (return on time) | Not set until measured | Primary data you measure yourself: see `docs/manual_baseline.md`. VulnScan's own time is measured automatically. |

## The OWASP factor values

Every factor value VulnScan uses is one of the option values printed in the OWASP Risk
Rating Methodology for that factor (0 = not affected). For example, *Loss of
confidentiality*: minimal non-sensitive data 2, minimal critical data 6, extensive critical
data 7, all data 9. `tests/test_core.py` (`test_factor_values_are_owasp_options`) checks this
for CVE findings, KEV findings and web findings in business and learning mode.

The one adaptation is how technical and business impact are combined in business mode
(geometric mean, so both must be high for a HIGH impact). OWASP invites this ("customize
your risk rating model"); it is stated in every report.

## Limitations to state in the report

- The breach rates are from a UK government survey; no equivalent Malaysian rate per
  business size is published. It is the closest large, official, recent source.
- EPSS says how likely a CVE is to be exploited *somewhere*, not on this system. That is
  why it is multiplied by the chance the business is attacked at all.
- Using OWASP ease of exploit / 9 as a probability is a mapping, not a measurement. It is
  only used where no EPSS score exists, and the report shows which basis each row used.
- Figures are decision aids for "what to fix first", not predictions.

## References

- Department for Science, Innovation and Technology (2026). *Cyber Security Breaches
  Survey 2025/26*. GOV.UK.
- Department of Statistics Malaysia (2026). *Salaries & Wages Survey Report 2025*.
- ENISA (2012). *Introduction to Return on Security Investment*.
- FIRST. *Exploit Prediction Scoring System (EPSS)*. https://www.first.org/epss
- Hiscox (2026). *Hiscox Cyber Readiness Report 2026*.
- OWASP Foundation. *OWASP Risk Rating Methodology*.
- Employment Act 1955 (Act 265), as amended by the Employment (Amendment) Act 2022.
