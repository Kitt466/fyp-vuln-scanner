"""Plain-language text for non-technical readers: glossary, fallback
explanations for CVE findings, and short descriptions of ratings."""
import re

GLOSSARY = {
    "CVE": "Common Vulnerabilities and Exposures: a public ID (like CVE-2021-41773) given "
           "to a known security flaw in a piece of software.",
    "CVSS": "Common Vulnerability Scoring System: a 0-10 score for how technically "
            "severe a flaw is. It does not know anything about your business.",
    "OWASP Risk Rating": "A published method from the OWASP Foundation that rates risk as "
                         "likelihood (how likely an attack is) x impact (how bad it would "
                         "be for your business).",
    "Likelihood": "How likely it is that someone finds and uses this weakness.",
    "Impact": "How much damage it would do to your data, your systems and your business.",
    "Port": "A numbered 'door' on a computer that a network service listens on, e.g. "
            "port 443 for secure websites.",
    "Service": "A program that accepts connections from the network, like a web server "
               "or file server.",
    "Patch / update": "A new version of software from the vendor that fixes known flaws.",
    "HTTPS": "The secure version of a web address. It encrypts what visitors send, such "
             "as passwords and card details.",
    "Security header": "An instruction a website sends to browsers telling them how to "
                       "protect visitors, e.g. 'only load this site over HTTPS'.",
    "NIST CSF": "The NIST Cybersecurity Framework 2.0, a widely used checklist of good "
                "security practice grouped into Govern, Identify, Protect, Detect, "
                "Respond and Recover.",
    "OWASP Top 10": "The OWASP Foundation's list of the ten most important types of web "
                    "application security risk (2025 edition).",
    "ROSI": "Return on Security Investment: how much expected loss a fix prevents compared "
            "with what the fix costs.",
    "ALE": "Annual Loss Expectancy: the money you can expect to lose to a risk in an "
           "average year (single loss x how often it happens).",
    "EPSS": "Exploit Prediction Scoring System from FIRST: the published chance that a CVE "
            "will be used by attackers in the next 30 days.",
    "PDPA": "Malaysia's Personal Data Protection Act 2010, which requires businesses to "
            "protect personal data they hold.",
    "Known exploited (CISA KEV)": "The US agency CISA's list of flaws that criminals are "
                                  "already using in real attacks.",
}

RATING_TEXT = {
    "Critical": "Very likely to be attacked and could do serious damage to the business.",
    "High": "Likely to be attacked, or could do serious damage. Fix soon.",
    "Medium": "A real weakness, but less likely or less damaging.",
    "Low": "Small risk on its own.",
    "Note": "Very small risk. Good practice to fix.",
}

WHO_TEXT = {"you": "You can do this yourself",
            "it": "Your IT person or provider",
            "vendor": "The software vendor or your web developer"}
EFFORT_TEXT = {"minutes": "Under 1 hour", "hours": "Up to 1 working day",
               "days": "1-3 working days"}


def _clean_product(product: str, service: str) -> str:
    name = (product or "").strip() or (service or "").strip() or "a program"
    return re.sub(r"\s+httpd$", " web server", name, flags=re.I)


def cve_plain_title(f: dict) -> str:
    name = _clean_product(f.get("product"), f.get("service"))
    if f.get("kev"):
        return f"{name} has a flaw that criminals are actively using"
    sev = (f.get("severity") or "").upper()
    if sev in ("CRITICAL", "HIGH"):
        return f"{name} is out of date and has a serious security flaw"
    return f"{name} is out of date and has a known security flaw"


def cve_plain_explanation(f: dict, context: dict) -> str:
    name = _clean_product(f.get("product"), f.get("service"))
    parts = [f"The version of {name} running on port {f.get('port')} has a publicly known "
             f"weakness ({f['id']})."]
    p = f.get("owasp", {}).get("technical_factors", {})
    effects = []
    if p.get("confidentiality", 0) >= 6:
        effects.append("read private data")
    if p.get("integrity", 0) >= 6:
        effects.append("change or delete data")
    if p.get("availability", 0) >= 6:
        effects.append("stop the system from working")
    if effects:
        parts.append("An attacker could " + ", ".join(effects[:-1])
                     + (" or " if len(effects) > 1 else "") + effects[-1] + ".")
    if f.get("kev"):
        parts.append("Criminals are already using this flaw in real attacks.")
    if context.get("internet_facing"):
        parts.append("Because the system can be reached from the internet, anyone could try.")
    return " ".join(parts)


def cve_business_impact(f: dict, context: dict) -> str:
    bits = []
    records = context.get("personal_records", "none")
    if records != "none":
        bits.append("a leak of customers' personal data, which could breach the PDPA")
    if context.get("customer_facing") == "yes":
        bits.append("customers losing trust in your business")
    if context.get("business_harm") in ("seriously", "critical"):
        bits.append("downtime and recovery costs that hit this year's profit")
    if not bits:
        bits.append("time and money spent cleaning up, and a foothold for attacking other "
                    "computers on your network")
    return "This could lead to " + "; ".join(bits) + "."


def cve_fallback_steps(f: dict) -> list:
    name = _clean_product(f.get("product"), f.get("service"))
    steps = [f"Update {name} to the latest version from the official vendor or your "
             f"operating system's updates.",
             f"Check the vendor advisory linked from the NVD record for {f['id']} to confirm "
             f"which version fixes it."]
    if f.get("kev"):
        steps.insert(0, "Treat this as urgent: restrict access to this service (firewall) "
                        "until it is updated.")
    else:
        steps.append("If you don't need this service, turn it off or block it at the "
                     "firewall.")
    return steps


def readability(text: str) -> float:
    """Flesch Reading Ease (higher = easier; 60-70 is plain English)."""
    sentences = max(1, len(re.findall(r"[.!?]+", text)) or 1)
    words = re.findall(r"[A-Za-z][A-Za-z'-]*", text)
    if not words:
        return 0.0
    syllables = sum(_syllables(w) for w in words)
    return round(206.835 - 1.015 * (len(words) / sentences)
                 - 84.6 * (syllables / len(words)), 1)


def _syllables(word: str) -> int:
    w = word.lower().strip("'")
    if len(w) <= 3:
        return 1
    w = re.sub(r"(?:[^laeiouy]es|ed|[^laeiouy]e)$", "", w)
    w = re.sub(r"^y", "", w)
    return max(1, len(re.findall(r"[aeiouy]{1,2}", w)))


JARGON = ["cve", "cvss", "rce", "remote code execution", "buffer overflow", "pkcs",
          "deserialization", "xss", "csrf", "injection", "privilege escalation", "daemon",
          "payload", "exploit", "vector", "nvd", "cpe", "tls", "header", "cors", "nse"]


def jargon_count(text: str) -> int:
    low = text.lower()
    return sum(low.count(term) for term in JARGON)
