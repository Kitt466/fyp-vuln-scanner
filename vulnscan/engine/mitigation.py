"""AI-written, plain-language advice with Gemini (FR-17, IR section 2.3.5).

Safeguards:
- The model only receives a structured record (finding, CVSS or web evidence,
  OWASP rating, asset answers) and is told to use nothing else.
- It must return JSON matching RESPONSE_SCHEMA (plain title, what it means,
  business impact, summary, steps, effort, who).
- validate() rejects output that is not valid JSON, has empty or over-long fields,
  uses values outside the allowed lists, or mentions a version number that does
  not appear in the record (a hallucination check). Rejected or failed output
  falls back to built-in plain-language text, so the report is never empty.
- References are taken from NVD/OWASP, never from the model.
"""
import json
import re
import time

import requests

API_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"

RESPONSE_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "plain_title": {"type": "STRING"},
        "what_it_means": {"type": "STRING"},
        "business_impact": {"type": "STRING"},
        "summary": {"type": "STRING"},
        "steps": {"type": "ARRAY", "items": {"type": "STRING"}},
        "effort": {"type": "STRING", "enum": ["minutes", "hours", "days"]},
        "who": {"type": "STRING", "enum": ["you", "it", "vendor"]},
    },
    "required": ["plain_title", "what_it_means", "business_impact", "summary", "steps",
                 "effort", "who"],
}

INSTRUCTIONS = """You are writing for a small-business owner with no technical background.
Explain ONE security finding and what to do about it, using the record below.

Rules:
- Use ONLY facts in the record. Do not invent affected versions, fixed versions,
  exploits or statistics. If the record does not say which version fixes the issue,
  tell the reader to install the latest update from the vendor.
- Plain English at about a 12-year-old reading level. Short sentences. Avoid jargon;
  if a technical word is unavoidable, explain it in a few words.
- Never include attack instructions or exploit code. Only defensive advice.
- Use the asset context: mention customer data, PDPA (Malaysia's Personal Data
  Protection Act) or reputation only when the answers make them relevant.
- Match the urgency to the OWASP rating in the record.

Return JSON with:
  plain_title: under 12 words, says what is wrong in everyday language
  what_it_means: 1-3 sentences on what the problem is
  business_impact: 1-2 sentences on what could happen to THIS business
  summary: one sentence with the main action
  steps: 2-5 short, concrete steps, most urgent first
  effort: "minutes" (under 1 hour), "hours" (up to one working day) or
          "days" (1-3 working days)
  who: "you" (owner can do it), "it" (IT person/provider) or "vendor" (developer/vendor)"""

LIMITS = {"plain_title": 120, "what_it_means": 700, "business_impact": 450,
          "summary": 400}
DISABLED_TEXT = ("AI advice is turned off because no GEMINI_API_KEY is set, so built-in "
                 "guidance is shown.")
LIMIT_TEXT = ("AI advice was not requested for this lower-priority finding (per-scan "
              "limit), so built-in guidance is shown.")
_VERSION_RE = re.compile(r"\b\d+\.\d+(?:\.\d+)*(?:p\d+)?\b")


def build_record(finding, context) -> dict:
    owasp = finding.get("owasp", {})
    record = {
        "finding_id": finding["id"],
        "kind": finding.get("kind", "cve"),
        "owasp_rating": finding.get("rating", ""),
        "likelihood": owasp.get("likelihood_level", ""),
        "impact": owasp.get("impact_level", ""),
        "description": finding.get("description", ""),
        "asset_context": {
            "asset_name": context.get("asset_name", ""),
            "business_function": context.get("business_function", ""),
            "reachable_from_internet": bool(context.get("internet_facing")),
            "customers_use_it": context.get("customer_facing") == "yes",
            "personal_records_stored": context.get("personal_records", "none"),
            "harm_if_down_or_hacked": context.get("business_harm", ""),
        },
    }
    if finding.get("kind") == "web":
        record.update({"check": finding.get("title", ""), "url": finding.get("url", ""),
                       "evidence": finding.get("evidence", [])[:5],
                       "owasp_top10": finding.get("owasp_top10", "")})
    else:
        record.update({
            "cvss_score": finding.get("cvss"), "cvss_version": finding.get("cvss_version"),
            "cvss_vector": finding.get("cvss_vector", ""),
            "known_exploited_in_the_wild": bool(finding.get("kev")),
            "service": finding.get("service", ""), "product": finding.get("product", ""),
            "installed_version": finding.get("version", ""),
            "port": f"{finding.get('port')}/{finding.get('protocol', 'tcp')}",
        })
    return record


def validate(text, record=None):
    """Return (advice, None) or (None, reason). See module docstring."""
    try:
        data = json.loads(text)
    except (TypeError, ValueError):
        return None, "not valid JSON"
    if not isinstance(data, dict):
        return None, "not a JSON object"
    out = {}
    for key, limit in LIMITS.items():
        value = data.get(key)
        if not isinstance(value, str) or not value.strip():
            return None, f"missing {key}"
        if len(value) > limit:
            return None, f"{key} too long"
        out[key] = value.strip()
    steps = data.get("steps")
    if not isinstance(steps, list):
        return None, "steps is not a list"
    steps = [s.strip() for s in steps if isinstance(s, str) and s.strip()]
    if not steps:
        return None, "no steps"
    out["steps"] = [s[:300] for s in steps[:6]]
    if data.get("effort") not in ("minutes", "hours", "days"):
        return None, "invalid effort"
    if data.get("who") not in ("you", "it", "vendor"):
        return None, "invalid who"
    out["effort"], out["who"] = data["effort"], data["who"]
    if record is not None:
        allowed = json.dumps(record)
        written = " ".join([out[k] for k in LIMITS] + out["steps"])
        for version in set(_VERSION_RE.findall(written)):
            if version not in allowed:
                return None, f"mentions version {version}, which is not in the record"
    return out, None


class MitigationGenerator:
    """Calls Gemini, trying each configured model in order. A model that the API
    reports as unavailable (HTTP 404) is skipped for the rest of the scan; errors
    that will affect every request (bad key, no access) stop further AI calls so
    the scan doesn't wait on requests that cannot succeed."""

    FATAL_STATUS = {400, 401, 403}
    TRANSIENT_STATUS = {429, 500, 502, 503, 504}
    BUSY_LIMIT = 2     # give up for this scan after N findings where every model was busy

    def __init__(self, cfg, session=None, clock=time.monotonic):
        self.api_key = cfg.get("api_key", "")
        models = cfg.get("models") or [cfg.get("model") or "gemini-3.8-flash"]
        self.models = [m for m in models if m]
        self.timeout = float(cfg.get("timeout_seconds", 30))
        self.delay = float(cfg.get("delay_seconds", 6.5))
        self.max_findings = int(cfg.get("max_findings", 15))
        self.session = session or requests.Session()
        self.clock = clock
        self._last = None
        self.last_error = ""
        self.stopped = ""          # set when no further AI calls should be made
        self.used_model = ""
        self.backoff = [float(x) for x in cfg.get("retry_backoff_seconds", [8, 20])]
        self._busy_streak = 0

    @property
    def enabled(self):
        return bool(self.api_key)

    @staticmethod
    def _api_message(resp):
        try:
            return str(resp.json()["error"]["message"])[:160]
        except (ValueError, KeyError, TypeError):
            return (getattr(resp, "text", "") or "")[:160]

    def _post(self, model, body, wait):
        if self._last is not None:
            remaining = self.delay - (self.clock() - self._last)
            if remaining > 0:
                wait(remaining)
        self._last = self.clock()
        return self.session.post(
            API_URL.format(model=model), json=body, timeout=self.timeout,
            headers={"x-goog-api-key": self.api_key, "Content-Type": "application/json"})

    def generate(self, finding, context, wait):
        """Return validated advice or None (caller uses the built-in fallback)."""
        self.last_error = ""
        if not self.enabled:
            return None
        if self.stopped:
            self.last_error = self.stopped
            return None
        record = build_record(finding, context)
        body = {
            "contents": [{"role": "user", "parts": [{"text": INSTRUCTIONS + "\n\nRecord:\n"
                          + json.dumps(record, indent=2)}]}],
            "generationConfig": {
                "temperature": 0.2,
                "responseMimeType": "application/json",
                "responseSchema": RESPONSE_SCHEMA,
            },
        }
        busy_error = ""
        self.rejected = ""
        for model in list(self.models):
            resp, err = None, ""
            for attempt in range(len(self.backoff) + 1):
                try:
                    resp = self._post(model, body, wait)
                    err = ""
                except requests.RequestException as exc:
                    resp, err = None, f"request failed: {type(exc).__name__}"
                if resp is not None and resp.status_code not in self.TRANSIENT_STATUS:
                    break
                if attempt < len(self.backoff):
                    wait(self.backoff[attempt])        # temporary problem: back off, retry

            if resp is None or resp.status_code in self.TRANSIENT_STATUS:
                busy_error = err or f"HTTP {resp.status_code}: {self._api_message(resp)}"
                continue                               # overloaded: try the next model
            if resp.status_code == 404:
                # Model retired or not available to this key: drop it for this scan.
                self.last_error = f"model {model} unavailable ({self._api_message(resp)})"
                self.models.remove(model)
                continue
            if resp.status_code in self.FATAL_STATUS:
                self.stopped = f"HTTP {resp.status_code}: {self._api_message(resp)}"
                self.last_error = self.stopped
                return None
            if resp.status_code != 200:
                self.last_error = f"HTTP {resp.status_code}: {self._api_message(resp)}"
                return None

            self._busy_streak = 0
            try:
                payload = resp.json()
                parts = payload["candidates"][0]["content"]["parts"]
                text = "".join(p.get("text", "") for p in parts if not p.get("thought"))
            except (ValueError, KeyError, IndexError, TypeError):
                reason = ""
                try:
                    reason = payload["candidates"][0].get("finishReason", "")
                except Exception:
                    pass
                self.last_error = "unexpected response format" + (f" ({reason})" if reason else "")
                return None
            self.used_model = model
            result, reason = validate(text, record)
            if result is None:
                self.last_error = f"response rejected: {reason}"
                self.rejected = reason
            return result

        if not self.models:
            self.stopped = ("no configured Gemini model is available to this API key"
                            + (f"; last error: {self.last_error}" if self.last_error else ""))
            self.last_error = self.stopped
            return None
        # Every model was busy or unreachable for this finding.
        self._busy_streak += 1
        self.last_error = f"Gemini busy ({busy_error}). Use 'Ask AI again' later"
        if self._busy_streak >= self.BUSY_LIMIT:
            self.stopped = self.last_error
        return None
