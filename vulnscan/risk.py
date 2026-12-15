"""Risk scoring with the OWASP Risk Rating Methodology, NIST CSF 2.0 mapping,
an overall A-F grade, and the business case (risk in percentages, risk removed
per hour of work, time saved, and optional ringgit ROSI).

OWASP Risk Rating Methodology (owasp.org/www-community/OWASP_Risk_Rating_Methodology):
  * Likelihood = average of 8 factors (4 threat agent + 4 vulnerability), each 0-9.
  * Impact     = technical impact (4 factors) and business impact (4 factors).
  * Each side is LOW (<3), MEDIUM (3 to <6) or HIGH (6-9).
  * Overall severity comes from the likelihood x impact matrix.

The methodology asks to be tailored ("customize your risk rating model"). The
adaptations used here are documented in METHOD_NOTES and shown in every report:
  1. Factor values are derived automatically: from the CVE's CVSS vector, from
     CISA Known Exploited Vulnerabilities status, from the web check, and from the
     owner's plain-language answers about the system.
  2. Impact combines technical and business impact with a geometric mean, so a
     finding needs both a serious technical effect AND a business consequence to
     be rated HIGH impact.
  Every factor value used is one of the option values OWASP publishes for that
  factor (0 = not affected).

The business case follows ENISA (2012) "Introduction to Return on Security
Investment", expressed as a share of one serious incident so no financial details
are needed:  risk = impact share x chance per year (ALE / incident cost).
Only if the owner enters an incident cost is it turned into ringgit and ROSI:
  ROSI = (ALE x mitigation ratio - cost of solution) / cost of solution.
In learning mode (students, practice labs) business factors are not used.
Inputs come from published data (SOURCES) or the owner's own answers.
"""
import math

# --------------------------------------------------------------------------
# OWASP Risk Rating constants
# --------------------------------------------------------------------------
LIKELIHOOD_FACTORS = [
    ("skill", "Skill level needed", "threat"),
    ("motive", "Attacker motive", "threat"),
    ("opportunity", "Access needed", "threat"),
    ("size", "Who could attack", "threat"),
    ("discovery", "Ease of discovery", "vulnerability"),
    ("exploit", "Ease of exploit", "vulnerability"),
    ("awareness", "Public awareness", "vulnerability"),
    ("detection", "Chance of being noticed", "vulnerability"),
]
TECH_FACTORS = [("confidentiality", "Loss of confidentiality"),
                ("integrity", "Loss of integrity"),
                ("availability", "Loss of availability"),
                ("accountability", "Loss of accountability")]
BUSINESS_FACTORS = [("financial", "Financial damage"), ("reputation", "Reputation damage"),
                    ("compliance", "Non-compliance (e.g. PDPA)"),
                    ("privacy", "Privacy violation")]

RATINGS = ["Critical", "High", "Medium", "Low", "Note"]
MATRIX = {  # (impact level, likelihood level) -> overall severity
    ("HIGH", "LOW"): "Medium", ("HIGH", "MEDIUM"): "High", ("HIGH", "HIGH"): "Critical",
    ("MEDIUM", "LOW"): "Low", ("MEDIUM", "MEDIUM"): "Medium", ("MEDIUM", "HIGH"): "High",
    ("LOW", "LOW"): "Note", ("LOW", "MEDIUM"): "Low", ("LOW", "HIGH"): "Medium",
}
PRIORITY_OF = {"Critical": "P1", "High": "P2", "Medium": "P3", "Low": "P4", "Note": "P5"}
PRIORITY_ORDER = ["P1", "P2", "P3", "P4", "P5"]
URGENCY = {
    "P1": ("Fix now", "Within 1-2 days. Attackers could do serious damage."),
    "P2": ("Fix this week", "Serious, but less likely to be attacked right away."),
    "P3": ("Fix this month", "Worth fixing in your next round of maintenance."),
    "P4": ("Plan to fix", "Low risk. Fix when convenient."),
    "P5": ("Good to know", "Very low risk. Optional improvement."),
}
GRADES = {  # worst rating -> grade, colour, headline
    "Critical": ("F", "#b42318", "Urgent action needed"),
    "High": ("D", "#d9480f", "Serious weaknesses found"),
    "Medium": ("C", "#b7791f", "Some weaknesses need attention"),
    "Low": ("B", "#2f6fb3", "Mostly good, a few small issues"),
    "Note": ("A", "#1f8a5b", "Good, only minor suggestions"),
    None: ("A", "#1f8a5b", "No weaknesses found in what we could check"),
}

# NIST Cybersecurity Framework 2.0 subcategories used by the action plan.
CSF = {
    "PR.PS-02": ("Protect", "Software is maintained, replaced and removed commensurate "
                            "with risk"),
    "PR.PS-01": ("Protect", "Configuration management practices are established and "
                            "applied"),
    "PR.DS-02": ("Protect", "The confidentiality, integrity and availability of "
                            "data-in-transit are protected"),
    "PR.AA-05": ("Protect", "Access permissions, entitlements and authorizations are "
                            "managed and enforced"),
    "PR.IR-01": ("Protect", "Networks and environments are protected from unauthorized "
                            "logical access and usage"),
    "DE.CM-01": ("Detect", "Networks and network services are monitored to find "
                           "potentially adverse events"),
}
CSF_FUNCTION_ORDER = ["Govern", "Identify", "Protect", "Detect", "Respond", "Recover"]

METHOD_NOTES = [
    "Severity follows the OWASP Risk Rating Methodology: likelihood (8 factors) x impact "
    "(technical and business factors), each rated 0-9 and read from the OWASP severity "
    "matrix.",
    "Likelihood factors come from the vulnerability's CVSS vector (attack vector, "
    "complexity, privileges needed), whether it is on the CISA Known Exploited "
    "Vulnerabilities list, and your answers about exposure and monitoring.",
    "Business impact factors come from your answers: how badly an incident would hurt the "
    "business (financial), whether customers use the system (reputation), and how much "
    "personal data it holds (privacy and PDPA compliance).",
    "Impact combines technical and business impact (geometric mean), our documented "
    "adaptation of the OWASP model. Every factor value is one of OWASP's published option "
    "values for that factor.",
    "Actions are grouped using NIST Cybersecurity Framework (CSF) 2.0 subcategories.",
]


def level(score: float) -> str:
    if score < 3:
        return "LOW"
    if score < 6:
        return "MEDIUM"
    return "HIGH"


# --------------------------------------------------------------------------
# CVSS vector parsing
# --------------------------------------------------------------------------
_V2_MAP = {"AV": {"N": "N", "A": "A", "L": "L"},
           "AC": {"L": "L", "M": "M", "H": "H"},
           "Au": {"N": "N", "S": "L", "M": "H"},
           "C": {"N": "N", "P": "L", "C": "H"},
           "I": {"N": "N", "P": "L", "C": "H"},
           "A": {"N": "N", "P": "L", "C": "H"}}


def cvss_parts(vector: str) -> dict:
    """Return {AV, AC, PR, UI, C, I, A} using v3 letters. v2 vectors are translated
    (Au -> PR, Partial -> L, Complete -> H). Unknown parts are omitted."""
    parts = {}
    for item in (vector or "").split("/"):
        if ":" not in item:
            continue
        key, val = item.split(":", 1)
        parts[key] = val
    if "Au" in parts:  # CVSS v2
        out = {}
        for key, mapping in _V2_MAP.items():
            if key in parts and parts[key] in mapping:
                out["PR" if key == "Au" else key] = mapping[parts[key]]
        return out
    return {k: parts[k] for k in ("AV", "AC", "PR", "UI", "C", "I", "A") if k in parts}


# --------------------------------------------------------------------------
# Factor derivation
# --------------------------------------------------------------------------
_RECORDS_PRIVACY = {"none": 0, "few": 3, "hundreds": 5, "thousands": 7, "millions": 9}
_RECORDS_COMPLIANCE = {"none": 0, "few": 2, "hundreds": 5, "thousands": 5, "millions": 7}
_HARM_FINANCIAL = {"barely": 1, "noticeably": 3, "seriously": 7, "critical": 9}
_MONITORING = {"reviewed": 3, "unreviewed": 8, "none": 9}


def threat_factors(context: dict, network_vector: str = "N") -> dict:
    """Threat agent factors that depend on the asset (shared by all findings)."""
    records = context.get("personal_records", "none")
    harm = context.get("business_harm", "noticeably")
    if records in ("thousands", "millions") or harm == "critical":
        motive = 9                                     # high reward
    elif records == "none" and harm == "barely":
        motive = 1                                     # low or no reward
    else:
        motive = 4                                     # possible reward
    if network_vector == "N":
        size = 9 if context.get("internet_facing") else 4   # anonymous internet / intranet
    elif network_vector == "A":
        size = 4
    else:
        size = 2                                       # local access: staff only
    return {"motive": motive, "size": size}


def business_text(owasp: dict) -> str:
    """Business impact factors as text, or why they were not used."""
    bf = owasp.get("business_factors") or {}
    if not bf:
        return "Not used (learning mode: technical impact only)"
    return ", ".join(f"{lab} {bf[k]}" for k, lab in BUSINESS_FACTORS)


def business_factors(context: dict) -> dict:
    records = context.get("personal_records", "none")
    customer = context.get("customer_facing") == "yes"
    if customer and records in ("thousands", "millions"):
        reputation = 9                                 # brand damage
    elif customer:
        reputation = 5                                 # loss of goodwill
    else:
        reputation = 1                                 # minimal damage
    return {
        "financial": _HARM_FINANCIAL.get(context.get("business_harm"), 3),
        "reputation": reputation,
        "compliance": _RECORDS_COMPLIANCE.get(records, 0),
        "privacy": _RECORDS_PRIVACY.get(records, 0),
    }


def cve_factors(finding: dict, context: dict) -> tuple:
    """(likelihood factors, technical impact factors) for a CVE finding."""
    p = cvss_parts(finding.get("cvss_vector", ""))
    sensitive = context.get("personal_records", "none") != "none"
    kev = bool(finding.get("kev"))
    ac = p.get("AC")
    lik = {
        "skill": {"L": 5, "M": 6, "H": 9}.get(ac, 5),
        "opportunity": {"N": 9, "L": 7, "H": 4}.get(p.get("PR"), 7),
        "discovery": 9,                      # found by an automated scanner
        "exploit": 9 if kev else ({"L": 5, "M": 3, "H": 3}.get(ac, 5)),
        "awareness": 9,                      # published CVE = public knowledge
        "detection": _MONITORING.get(context.get("monitoring"), 9),
        **threat_factors(context, p.get("AV", "N")),
    }
    if p.get("C") or p.get("I") or p.get("A"):
        tech = {
            "confidentiality": {"H": 9 if sensitive else 7, "L": 6 if sensitive else 2}
            .get(p.get("C"), 0),
            "integrity": {"H": 7, "L": 3}.get(p.get("I"), 0),
            "availability": {"H": 7, "L": 5}.get(p.get("A"), 0),
        }
    else:
        # Not yet scored by NVD: assume a moderate effect on each.
        tech = {"confidentiality": 6, "integrity": 5, "availability": 5}
    tech["accountability"] = 9 if context.get("internet_facing") else 7
    return lik, tech


def web_factors(check: dict, context: dict) -> tuple:
    """(likelihood factors, technical impact factors) for a web finding, from the
    preset values in the web check catalogue."""
    preset = check["factors"]
    lik = {
        "skill": preset.get("skill", 5),
        "opportunity": 9,                    # no account needed: it's a public page
        "discovery": preset.get("discovery", 9),
        "exploit": preset.get("exploit", 5),
        "awareness": preset.get("awareness", 9),
        "detection": _MONITORING.get(context.get("monitoring"), 9),
        **threat_factors(context, "N"),
    }
    tech = {k: preset.get(k, 0) for k, _ in TECH_FACTORS}
    if "accountability" not in preset:
        tech["accountability"] = 0
    return lik, tech


def rate(lik: dict, tech: dict, biz: dict = None) -> dict:
    """Apply the OWASP model to factor values. Returns the full breakdown.
    Without business information (learning mode) impact = technical impact, as the
    OWASP methodology says to do when business impact is unknown."""
    likelihood = sum(lik.values()) / len(lik)
    technical = sum(tech.values()) / len(tech)
    if biz:
        business = sum(biz.values()) / len(biz)
        impact = math.sqrt(technical * business)
    else:
        business = None
        impact = technical
    l_level, i_level = level(likelihood), level(impact)
    rating = MATRIX[(i_level, l_level)]
    return {
        "likelihood": round(likelihood, 1), "likelihood_level": l_level,
        "technical_impact": round(technical, 1),
        "business_impact": round(business, 1) if business is not None else None,
        "impact": round(impact, 1), "impact_level": i_level,
        "rating": rating,
        "likelihood_factors": lik, "technical_factors": tech, "business_factors": biz or {},
    }


def score_finding(finding: dict, context: dict, check: dict = None) -> None:
    """Fill OWASP rating, priority, urgency and numeric risk score in place."""
    if finding.get("kind") == "web":
        lik, tech = web_factors(check or {"factors": finding.get("preset", {})}, context)
    else:
        lik, tech = cve_factors(finding, context)
    biz = None if context.get("purpose") == "learning" else business_factors(context)
    owasp = rate(lik, tech, biz)
    finding["owasp"] = owasp
    finding["rating"] = owasp["rating"]
    finding["priority"] = PRIORITY_OF[owasp["rating"]]
    finding["urgency"] = URGENCY[finding["priority"]][0]
    # 0-10 number used only to order findings with the same rating.
    finding["risk_score"] = round(owasp["likelihood"] * owasp["impact"] / 8.1, 1)


def finding_key(f: dict):
    prio = f.get("priority", "P5")
    rank = PRIORITY_ORDER.index(prio) if prio in PRIORITY_ORDER else 9
    return (rank, -float(f.get("risk_score") or 0))


def overall_grade(findings: list, complete: bool, checked: int = 1, answered: int = 0) -> dict:
    counts = {r: sum(1 for f in findings if f.get("rating") == r) for r in RATINGS}
    if checked == 0 and not findings and answered:
        return {"grade": "?", "colour": "#6b7280", "headline": "We could not assess this system",
                "worst": None, "counts": counts,
                "note": f"{answered} service(s) answered, but we could not identify the software "
                        "on them, so no grade can be given. See What we checked for the list."}
    if checked == 0 and not findings:
        return {"grade": "?", "colour": "#6b7280", "headline": "We could not check this system",
                "worst": None, "counts": counts,
                "note": "Nothing answered, so no grade can be given. Check the address is "
                        "right and the system is switched on, then try again."}
    worst = None
    for name in RATINGS:
        if counts[name]:
            worst = name
            break
    grade, colour, headline = GRADES[worst]
    note = ""
    if not complete:
        note = ("Some parts of the system could not be checked, so this grade only covers "
                "what we could see.")
    return {"grade": grade, "colour": colour, "headline": headline, "worst": worst,
            "note": note, "counts": counts}


# --------------------------------------------------------------------------
# Business case: ROSI (ENISA) and return on time
# --------------------------------------------------------------------------
# Every number below is either published data (with its source), the owner's own
# answer, or a definition. See docs/business_case_sources.md.
SOURCES = {
    "csbs": "UK Department for Science, Innovation and Technology, Cyber Security Breaches "
            "Survey 2025/26 (published 30 April 2026): share of businesses that identified "
            "a breach or attack in the last 12 months",
    "epss": "FIRST Exploit Prediction Scoring System (EPSS): probability that a CVE is "
            "exploited in the wild in the next 30 days (api.first.org)",
    "kev": "CISA Known Exploited Vulnerabilities catalog (via NVD)",
    "dosm": "Department of Statistics Malaysia, Salaries & Wages Survey Report 2025: median "
            "monthly salary of Technicians and associate professionals, RM 3,852",
    "hours": "Employment Act 1955 (as amended 2022): 45-hour working week = 195 hours a "
             "month (45 x 52 / 12)",
    "hiscox": "Hiscox Cyber Readiness Report 2026: firms under 250 staff report average cyber "
              "incident costs of USD 52,000 a year",
    "enisa": "ENISA (2012), Introduction to Return on Security Investment",
    "owasp": "OWASP Risk Rating Methodology (0-9 impact scale)",
}

BUSINESS_DEFAULTS = {
    "currency": "RM",
    # Optional: an owner may enter the cost of one serious incident to see ringgit and
    # ROSI. 0 = not given (default): everything is shown as percentages.
    "incident_cost": 0,
    # Yearly chance a business identifies a breach or attack, by size (CSBS 2025/26).
    "base_rate": {"micro": 0.42, "small": 0.46, "medium": 0.65, "large": 0.69},
    # RM 3,852 a month (DOSM 2025) / 195 hours a month (45-hour week) = RM 19.75.
    "hourly_rate": 19.75,
    # Fix effort categories are defined by their upper limit (conservative):
    # under 1 hour; up to one 9-hour working day (45 h / 5 days); up to 3 working days.
    "effort_hours": {"minutes": 1, "hours": 9, "days": 27},
    # Time a person takes to do the same check by hand. Not invented: measure it
    # (docs/manual_baseline.md) and enter it here. None = not measured yet.
    "manual_baseline": {"minutes_per_host": None, "minutes_per_service": None,
                        "minutes_per_finding": None, "report_minutes": None,
                        "measured_by": ""},
}

SIZE_LABEL = {"micro": "1-9 staff", "small": "10-49 staff", "medium": "50-249 staff",
              "large": "250+ staff"}


def exploit_probability(f: dict) -> tuple:
    """Chance (0-1) that attackers can and do use this weakness, and where it came from.

    CVE with EPSS: EPSS is a 30-day probability of exploitation in the wild; a year is
    12 such periods, so the yearly chance is 1 - (1 - EPSS)^12.
    Otherwise there is no published exploitation probability, so the OWASP factor that
    measures the same thing is used: "ease of exploit" on OWASP's 0-9 scale, divided by 9
    (theoretical 1, difficult 3, easy 5, automated tools available 9). A CVE on the CISA
    KEV list is rated 9 (known to be exploited), giving 1.0."""
    if f.get("epss") is not None:
        p30 = min(max(float(f["epss"]), 0.0), 1.0)
        return 1 - (1 - p30) ** 12, f"EPSS {p30:.1%} per 30 days"
    o = f.get("owasp") or {}
    ease = float((o.get("likelihood_factors") or {}).get("exploit", 0))
    basis = "CISA KEV: known to be exploited" if f.get("kev") else \
        f"OWASP ease of exploit {ease:g}/9 (no EPSS data)"
    return ease / 9.0, basis


def pct(x) -> str:
    """0.317 -> '31.7%'; small values keep one decimal, tiny ones show '<0.1%'."""
    v = float(x) * 100
    if 0 < v < 0.1:
        return "<0.1%"
    if 99.5 <= v < 100 or v >= 100:
        return ">99%"     # a probability is never a certainty
    return f"{v:.1f}%" if v < 10 else f"{v:.0f}%"


def business_case(findings: list, context: dict, cfg: dict = None, scan_minutes: float = 0,
                  hosts: int = 1, services: int = 0) -> dict:
    """Risk in percentages (no private figures needed), value per hour of work, and an
    optional ringgit/ROSI view when the owner chooses to enter an incident cost.

    For each weakness:
      chance  = yearly chance of an attack for this business size (CSBS) x chance this
                weakness is used (EPSS, or OWASP ease of exploit / 9)
      share   = OWASP impact score / 9 (part of a serious incident's damage at stake)
      risk    = chance x share  = expected yearly loss as a % of a serious incident (ALE/SLE)
      per hour = risk removed per hour of fixing (return on time invested)
    Overall: the business is attacked or not (one shared event, chance = base), and if it
    is, each weakness is used independently:
      overall risk = base x (1 - prod(1 - exploit_i x share_i))
    so the attack rate is applied once and nothing is counted twice.
    Learning mode: no business size is known, so the attack base rate is not applied and
    the result is labelled as technical only."""
    b = _merge_defaults(cfg)
    learning = context.get("purpose") == "learning"
    size = context.get("business_size", "small")
    base = 1.0 if learning else float(b["base_rate"].get(size, b["base_rate"]["small"]))
    rows, keep_all, keep_open, any_all = [], 1.0, 1.0, 1.0

    for f in findings:
        o = f.get("owasp")
        if not o or f.get("rating") == "Note":
            continue
        share = float(o["impact"]) / 9.0
        exploit, basis = exploit_probability(f)
        chance = base * exploit
        risk = chance * share
        hours = float(b["effort_hours"].get(f.get("effort", "hours"), 9))
        title = (f.get("mitigation") or {}).get("plain_title") or f.get("title") or f["id"]
        rows.append({"id": f["id"], "title": title, "rating": f["rating"],
                     "impact_share": round(share, 4), "exploit": round(exploit, 4),
                     "basis": basis, "chance": round(chance, 4), "risk": round(risk, 4),
                     "fix_hours": hours, "per_hour": round(risk / hours, 5) if hours else None,
                     "fixed": bool(f.get("fixed"))})
        keep_all *= 1 - exploit * share
        any_all *= 1 - exploit
        if not f.get("fixed"):
            keep_open *= 1 - exploit * share
    rows.sort(key=lambda r: -(r["per_hour"] or 0))

    risk_before = base * (1 - keep_all)
    risk_now = base * (1 - keep_open)
    fix_hours = sum(r["fix_hours"] for r in rows)
    out = {
        "mode": "learning" if learning else "business",
        "business_size": size, "base_rate": base, "rows": rows,
        "risk_before": round(risk_before, 4), "risk_now": round(risk_now, 4),
        "chance_any": round(base * (1 - any_all), 4),
        "fix_hours": round(fix_hours, 1),
        "per_hour": round(risk_before / fix_hours, 5) if fix_hours else None,
        "time": _time_comparison(b, scan_minutes, hosts, services, len(findings)),
        "money": None,
    }

    # Optional ringgit view (ENISA ROSI) only if the owner chose to give a cost.
    cost = float(context.get("incident_cost") or 0)
    if cost > 0 and not learning:
        cur = context.get("currency") or b["currency"]
        rate_h = float(context.get("hourly_rate") or b["hourly_rate"])
        fix_cost = fix_hours * rate_h
        loss = cost * risk_before
        out["money"] = {
            "currency": cur, "incident_cost": cost, "hourly_rate": rate_h,
            "loss_before": round(loss), "loss_now": round(cost * risk_now),
            "fix_cost": round(fix_cost),
            "rosi": round((loss - fix_cost) / fix_cost, 2) if fix_cost else None,
        }

    out["method"] = method_lines(out, b)
    return out


def method_lines(bc: dict, b: dict) -> list:
    lines = []
    if bc["mode"] == "business":
        lines.append(f"Yearly chance a business with {SIZE_LABEL.get(bc['business_size'])} "
                     f"is attacked: {pct(bc['base_rate'])} ({SOURCES['csbs']}).")
    else:
        lines.append("Learning mode: no business details, so the attack rate for businesses "
                     "is not applied and impact is technical only (OWASP: use technical "
                     "impact when business impact is unknown).")
    lines += [
        f"Chance each weakness is used: {SOURCES['epss']}, as a yearly chance 1 - (1 - "
        f"EPSS)^12. Where no EPSS exists (e.g. website settings), the OWASP 'ease of "
        f"exploit' rating / 9.",
        "Share of a serious incident's damage at stake: the OWASP impact score / 9.",
        "Risk of each weakness = chance x share, i.e. the expected yearly loss as a "
        "percentage of one serious incident (ENISA's ALE expressed as a share of SLE). "
        "Overall risk = chance of being attacked x (1 - (1 - u1 x s1) x (1 - u2 x s2) x ...), "
        "where u = chance each weakness is used and s = its share. The attack rate is "
        "applied once and nothing is counted twice.",
        "Fixing a weakness removes that weakness's risk. Work time is counted at the upper "
        "limit of each effort level: under 1 hour = 1 h, up to a working day = 9 h, "
        "1-3 working days = 27 h.",
    ]
    if bc.get("money"):
        m = bc["money"]
        lines.append(f"Ringgit view (optional): your incident cost {m['currency']} "
                     f"{m['incident_cost']:,.0f} x overall risk; fix cost = hours x "
                     f"{m['currency']} {m['hourly_rate']:,.2f} ({SOURCES['dosm']}; "
                     f"195-hour month); ROSI = (loss avoided - fix cost) / fix cost "
                     f"({SOURCES['enisa']}).")
    return lines


def _time_comparison(b, scan_minutes, hosts, services, n_findings):
    m = b["manual_baseline"]
    measured = all(m.get(k) is not None for k in ("minutes_per_host", "minutes_per_service",
                                                  "minutes_per_finding", "report_minutes"))
    time = {"tool_minutes": round(scan_minutes, 1), "measured": measured,
            "measured_by": m.get("measured_by", "")}
    if measured:
        manual = (m["minutes_per_host"] * max(hosts, 1) + m["minutes_per_service"] * services
                  + m["minutes_per_finding"] * n_findings + m["report_minutes"])
        time.update(manual_minutes=round(manual),
                    saved_minutes=round(max(0.0, manual - scan_minutes)),
                    ratio=round(manual / scan_minutes, 1) if scan_minutes else None)
    return time


def _merge_defaults(cfg):
    b = {**BUSINESS_DEFAULTS, **(cfg or {})}
    for key in ("base_rate", "effort_hours", "manual_baseline"):
        b[key] = {**BUSINESS_DEFAULTS[key], **((cfg or {}).get(key) or {})}
    return b
