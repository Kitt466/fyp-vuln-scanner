"""Input validation and the plain-language asset questions.

Nothing the user types is passed to Nmap unchecked: targets are validated here
and Nmap arguments come only from config profiles."""
import ipaddress
import re
from urllib.parse import urlsplit

CRITICALITY = ("low", "medium", "high")

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)
_HOST_PORT_RE = re.compile(r"^(?P<host>[A-Za-z0-9.-]+):(?P<port>\d{1,5})(?P<rest>/.*)?$")


# --------------------------------------------------------------------------
# Plain-language questions (answer key -> label). The answers feed the OWASP
# Risk Rating business-impact and threat-agent factors (see risk.py).
# --------------------------------------------------------------------------
QUESTIONS = {
    "business_size": {
        "question": "How many people work in your business?",
        "help": "Used to look up how often businesses of your size are attacked "
                "(UK Cyber Security Breaches Survey 2025/26).",
        "options": {"micro": "1-9", "small": "10-49", "medium": "50-249", "large": "250 or more"},
        "default": "small",
    },
    "exposure": {
        "question": "Can people outside your business reach this system over the internet?",
        "help": "For example a website, online shop, or a server you can log in to from home.",
        "options": {"yes": "Yes", "no": "No, only inside our office/home network",
                    "unsure": "Not sure"},
        "default": "unsure",
    },
    "customer_facing": {
        "question": "Do your customers use or see this system?",
        "help": "If customers see it, problems with it affect your reputation directly.",
        "options": {"yes": "Yes", "no": "No, only our staff"},
        "default": "no",
    },
    "personal_records": {
        "question": "How many people's personal details does it store?",
        "help": "Names, phone numbers, IC numbers, addresses, payment details and similar. "
                "In Malaysia this is protected by the PDPA.",
        "options": {"none": "None", "few": "A few (under 100)", "hundreds": "Hundreds",
                    "thousands": "Thousands", "millions": "Millions"},
        "default": "none",
    },
    "business_harm": {
        "question": "If this system was hacked or stopped working, how badly would it hurt "
                    "the business?",
        "help": "Think about lost sales, staff who can't work, and cost to recover.",
        "options": {"barely": "Barely, we could carry on as normal",
                    "noticeably": "Noticeably, some lost time or sales",
                    "seriously": "Seriously, a big hit to this year's profit",
                    "critical": "It could close the business"},
        "default": "noticeably",
    },
    "monitoring": {
        "question": "Does anyone watch this system's security alerts or logs?",
        "help": "Monitoring helps you spot an attack early.",
        "options": {"reviewed": "Yes, someone checks them regularly",
                    "unreviewed": "Logs are kept, but nobody really checks",
                    "none": "No, or not sure"},
        "default": "none",
    },
}

_HARM_TO_CRITICALITY = {"barely": "low", "noticeably": "medium",
                        "seriously": "high", "critical": "high"}
_CRITICALITY_TO_HARM = {"low": "barely", "medium": "noticeably", "high": "seriously"}


def validate_target(raw: str, max_addresses: int = 256) -> str:
    """Return a normalised target string or raise ValueError with a user-facing
    message. Accepts an IP, CIDR range, hostname or web address (URL)."""
    return parse_target(raw, max_addresses)["target"]


def parse_target(raw: str, max_addresses: int = 256) -> dict:
    """Classify and normalise a target.

    Returns {"kind": "ip"|"cidr"|"host"|"url", "target": normalised string,
             "host": host for Nmap, "url": base URL for web checks or None}."""
    target = (raw or "").strip()
    if not target:
        raise ValueError("Enter a website address (like https://example.com) or an IP "
                         "address (like 192.168.1.10).")
    if target.startswith("-"):
        raise ValueError("The address cannot start with '-'.")
    if any(c.isspace() for c in target):
        raise ValueError("The address cannot contain spaces.")

    # IP address or CIDR range
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        net = None
    if net is not None:
        if net.num_addresses > max_addresses:
            raise ValueError(f"That range has {net.num_addresses} addresses. The maximum is "
                             f"{max_addresses}.")
        if "/" in target and net.num_addresses > 1:
            return {"kind": "cidr", "target": str(net), "host": str(net), "url": None}
        ip = str(net.network_address)
        return {"kind": "ip", "target": ip, "host": ip, "url": None}

    # host:port (e.g. localhost:3000) is treated as a web address
    m = _HOST_PORT_RE.match(target)
    if "://" not in target and m:
        target = f"http://{target}"

    if "://" in target:
        return _parse_url(target)

    if _HOSTNAME_RE.match(target):
        host = target.lower()
        return {"kind": "host", "target": host, "host": host, "url": None}

    raise ValueError("That doesn't look like a valid website address, IP address or "
                     "hostname.")


def _parse_url(text: str) -> dict:
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        raise ValueError("That web address is not valid.") from None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("Only http:// and https:// web addresses can be checked.")
    if parts.username or parts.password:
        raise ValueError("Remove the username/password from the web address.")
    host = (parts.hostname or "").lower()
    if not host:
        raise ValueError("The web address has no host name.")
    try:
        ipaddress.ip_address(host)
        host_ok = True
    except ValueError:
        host_ok = bool(_HOSTNAME_RE.match(host))
    if not host_ok:
        raise ValueError("The web address has an invalid host name.")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("The port in the web address must be between 1 and 65535.")

    netloc = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    if port and port != default_port:
        netloc += f":{port}"
    path = parts.path or "/"
    url = f"{scheme}://{netloc}{path}"
    return {"kind": "url", "target": url, "host": host, "url": url,
            "port": port or default_port, "scheme": scheme}


def to_bool(value) -> bool:
    """Normalise "on"/"true"/"1"/True to a real bool (fixes the bool/str mix-up)."""
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in {"1", "true", "yes", "on", "y"}


def _choice(raw, key):
    value = str(raw.get(key) or "").strip().lower()
    return value if value in QUESTIONS[key]["options"] else None


def _money(value, default):
    try:
        number = float(str(value).replace(",", "").strip())
    except (TypeError, ValueError):
        return float(default)
    return float(default) if number < 0 else min(number, 1e12)


PURPOSES = {"business": "My business or organisation",
            "learning": "Learning or practice (e.g. a student lab)"}
BUSINESS_ONLY = ("business_size", "customer_facing", "personal_records", "business_harm",
                 "monitoring")


def clean_context(raw: dict, business_defaults: dict = None) -> dict:
    """Normalise the asset answers (FR-13). Older scans that only stored
    criticality / internet_facing / sensitive_data are mapped onto the questions."""
    b = business_defaults or {}
    exposure = _choice(raw, "exposure")
    if exposure is None:
        exposure = "yes" if to_bool(raw.get("internet_facing")) else (
            "no" if "internet_facing" in raw else QUESTIONS["exposure"]["default"])

    records = _choice(raw, "personal_records")
    if records is None:
        records = "hundreds" if to_bool(raw.get("sensitive_data")) else "none"

    harm = _choice(raw, "business_harm")
    if harm is None:
        crit = str(raw.get("criticality") or "medium").lower()
        harm = _CRITICALITY_TO_HARM.get(crit, "noticeably")

    customer = _choice(raw, "customer_facing") or QUESTIONS["customer_facing"]["default"]
    size = _choice(raw, "business_size") or QUESTIONS["business_size"]["default"]
    monitoring = _choice(raw, "monitoring") or QUESTIONS["monitoring"]["default"]

    purpose = str(raw.get("purpose") or "business").lower()
    purpose = purpose if purpose in PURPOSES else "business"
    if purpose == "learning":
        # No business questions are asked; use neutral defaults so nothing personal
        # or business-specific affects the rating.
        size, customer, records, harm, monitoring = "small", "no", "none", "noticeably", "none"
    return {
        "purpose": purpose,
        "asset_name": str(raw.get("asset_name") or "").strip()[:80],
        "business_function": str(raw.get("business_function") or "").strip()[:120],
        "business_size": size,
        "exposure": exposure,
        "customer_facing": customer,
        "personal_records": records,
        "business_harm": harm,
        "monitoring": monitoring,
        # "Not sure" is treated as internet-facing: the cautious assumption.
        "internet_facing": exposure in ("yes", "unsure"),
        "sensitive_data": records != "none",
        "criticality": _HARM_TO_CRITICALITY[harm],
        "currency": str(raw.get("currency") or b.get("currency") or "RM").strip()[:8],
        # Optional: 0 means the owner chose not to give money figures.
        "incident_cost": _money(raw.get("incident_cost"), b.get("incident_cost", 0)),
        "hourly_rate": _money(raw.get("hourly_rate"), b.get("hourly_rate", 19.75)),
    }


def answer_label(context: dict, key: str) -> str:
    return QUESTIONS[key]["options"].get(context.get(key), "-")
