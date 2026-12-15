"""FIRST EPSS lookups (Exploit Prediction Scoring System).

EPSS gives, for each CVE, the probability that it will be exploited in the wild in
the next 30 days, from FIRST's model trained on real exploitation data. It is free
and public: https://api.first.org/data/v1/epss?cve=CVE-...,CVE-...
Used by risk.business_case as published data for how likely each CVE is to be used.
A failed lookup leaves the CVE without EPSS (the OWASP likelihood is used instead).
"""
import requests

API_URL = "https://api.first.org/data/v1/epss"
BATCH = 50


def fetch_epss(cve_ids, timeout=15, session=None):
    """Return ({cve_id: {"epss": float, "percentile": float, "date": str}}, error)."""
    ids = sorted({c for c in cve_ids if c and c.startswith("CVE-")})
    session = session or requests.Session()
    out, error = {}, ""
    for i in range(0, len(ids), BATCH):
        chunk = ids[i:i + BATCH]
        try:
            resp = session.get(API_URL, params={"cve": ",".join(chunk)}, timeout=timeout)
            if resp.status_code != 200:
                error = f"HTTP {resp.status_code}"
                continue
            for row in resp.json().get("data", []):
                out[row["cve"]] = {"epss": float(row["epss"]),
                                   "percentile": float(row.get("percentile", 0)),
                                   "date": row.get("date", "")}
        except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
            error = f"{type(exc).__name__}"
    return out, error
