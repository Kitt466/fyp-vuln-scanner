"""Compare AI-written advice with VulnScan's built-in advice (for the evaluation chapter).

Usage:
  python tools/evaluate_ai.py scan1.json [scan2.json ...] [--out folder]
      Uses reports exported with "Export JSON" from real scans that had AI advice.
  python tools/evaluate_ai.py --live-samples [--out folder]
      Asks Gemini (GEMINI_API_KEY must be set) for advice on the three sample
      scenarios, then compares it with the built-in advice.

For each finding, both versions of the advice are measured:
  * Flesch Reading Ease (higher = easier; 60+ is plain English)
  * words (length the reader must get through)
  * jargon terms (CVE, CVSS, RCE, TLS, header...)
  * steps (number of concrete actions)
  * business tailoring (mentions the business, customers, PDPA or money)
  * grounding (every version number appears in the vulnerability record)
Outputs ai_evaluation.csv and ai_evaluation.html.
"""
import argparse
import csv
import html
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vulnscan import explain, pipeline  # noqa: E402
from vulnscan.config import load_config  # noqa: E402
from vulnscan.engine import mitigation as mit  # noqa: E402

BUSINESS_WORDS = re.compile(r"\b(business|customer|customers|PDPA|profit|sales|reputation|"
                            r"trust|fine|money|staff)\b", re.I)


def metrics(advice: dict, record: dict) -> dict:
    text = " ".join([advice["what_it_means"], advice["business_impact"], advice["summary"]]
                    + advice["steps"])
    _, reason = mit.validate(json.dumps({**advice, "steps": advice["steps"]}), record)
    grounded = reason is None or not reason.startswith("mentions version")
    return {"flesch": explain.readability(text),
            "words": len(re.findall(r"\w+", text)),
            "jargon": explain.jargon_count(text),
            "steps": len(advice["steps"]),
            "business": 1 if BUSINESS_WORDS.search(advice["business_impact"]) else 0,
            "grounded": 1 if grounded else 0}


def baseline_for(finding, context):
    """What VulnScan shows without AI: built-in text for web checks, templates for CVEs."""
    return pipeline.normalise_advice({}, finding, context)


def evaluate(results):
    rows = []
    for label, result in results:
        context = result["context"]
        for f in pipeline.flat_findings(result):
            m = f["mitigation"]
            if m.get("source") != "ai":
                continue
            record = mit.build_record(f, context)
            base = baseline_for(f, context)
            row = {"scan": label, "finding": f["id"], "kind": f["kind"], "rating": f["rating"],
                   "model": m.get("model", "")}
            for prefix, advice in (("ai", m), ("builtin", base)):
                for k, v in metrics(advice, record).items():
                    row[f"{prefix}_{k}"] = v
            row["ai_title"] = m["plain_title"]
            row["builtin_title"] = base["plain_title"]
            rows.append(row)
    return rows


def rejections(results):
    out = []
    for label, result in results:
        for f in pipeline.flat_findings(result):
            reason = f["mitigation"].get("rejected_reason")
            if reason:
                out.append((label, f["id"], reason))
    return out


def live_samples(cfg):
    from vulnscan.engine.runner import apply_mitigation
    from vulnscan.samples import SCENARIOS
    if not cfg["gemini"].get("api_key"):
        sys.exit("Set GEMINI_API_KEY first (setx GEMINI_API_KEY \"...\" on Windows).")
    out = []
    for level in ("high", "medium", "low"):
        print(f"Asking Gemini about the {level}-risk sample...")
        result = pipeline.run(cfg, SCENARIOS[level]["ip"], "service",
                              SCENARIOS[level]["context"], emit=lambda *a: None,
                              backend=f"demo-{level}")
        triples = []
        for host in result["hosts"]:
            for port in host["ports"]:
                for cve in port["cves"]:
                    cve["mitigation"] = {}
                    triples.append((cve, host, port))
            for ep in host["web"]:
                for issue in ep["issues"]:
                    triples.append((issue, host, ep))
        apply_mitigation(cfg, triples, result["context"],
                         lambda s, p, m: m and print("  ", m), lambda s: __import__("time").sleep(s))
        out.append((f"sample-{level}", pipeline.refresh(result, cfg.get("business"))))
    return out


def write_outputs(rows, rejected, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    csv_path = os.path.join(out_dir, "ai_evaluation.csv")
    if rows:
        with open(csv_path, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)

    def avg(key):
        vals = [r[key] for r in rows]
        return sum(vals) / len(vals) if vals else 0

    metrics_rows = [("Readability (Flesch, higher is easier)", "flesch", "{:.1f}"),
                    ("Length (words)", "words", "{:.0f}"),
                    ("Jargon terms", "jargon", "{:.1f}"),
                    ("Steps", "steps", "{:.1f}"),
                    ("Mentions business impact", "business", "{:.0%}"),
                    ("Grounded (no invented versions)", "grounded", "{:.0%}")]
    e = html.escape
    parts = ["<!doctype html><meta charset='utf-8'><title>AI advice evaluation</title>",
             "<style>body{font:14px/1.5 Segoe UI,Arial,sans-serif;max-width:1000px;margin:24px "
             "auto;padding:0 16px}table{border-collapse:collapse;width:100%;margin:12px 0}"
             "th,td{border:1px solid #d9dee4;padding:6px 8px;text-align:left}"
             "th{background:#f3f5f7}</style>",
             "<h1>AI advice vs built-in advice</h1>",
             f"<p>{len(rows)} finding(s) with AI advice compared.</p>",
             "<table><tr><th>Measure</th><th>AI (Gemini)</th><th>Built-in</th></tr>"]
    for label, key, fmt in metrics_rows:
        parts.append(f"<tr><td>{e(label)}</td><td>{fmt.format(avg('ai_' + key))}</td>"
                     f"<td>{fmt.format(avg('builtin_' + key))}</td></tr>")
    parts.append("</table><h2>Per finding</h2><table><tr><th>Scan</th><th>Finding</th>"
                 "<th>Rating</th><th>AI title</th><th>Built-in title</th><th>Flesch AI / "
                 "built-in</th></tr>")
    for r in rows:
        parts.append(f"<tr><td>{e(r['scan'])}</td><td>{e(r['finding'])}</td>"
                     f"<td>{e(r['rating'])}</td><td>{e(r['ai_title'])}</td>"
                     f"<td>{e(r['builtin_title'])}</td><td>{r['ai_flesch']} / "
                     f"{r['builtin_flesch']}</td></tr>")
    parts.append("</table><h2>AI answers rejected by the safety checks</h2>")
    if rejected:
        parts.append("<table><tr><th>Scan</th><th>Finding</th><th>Reason</th></tr>"
                     + "".join(f"<tr><td>{e(a)}</td><td>{e(b)}</td><td>{e(c)}</td></tr>"
                               for a, b, c in rejected) + "</table>")
    else:
        parts.append("<p>None.</p>")
    html_path = os.path.join(out_dir, "ai_evaluation.html")
    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write("".join(parts))
    return csv_path, html_path, {k: (avg("ai_" + k), avg("builtin_" + k))
                                 for _, k, _ in metrics_rows}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("reports", nargs="*", help="JSON files from 'Export JSON'")
    ap.add_argument("--live-samples", action="store_true")
    ap.add_argument("--out", default="ai_evaluation")
    args = ap.parse_args()
    cfg = load_config()
    results = []
    if args.live_samples:
        results += live_samples(cfg)
    for path in args.reports:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        results.append((os.path.basename(path),
                        pipeline.refresh(data["result"], cfg.get("business"))))
    if not results:
        ap.error("give exported JSON reports or --live-samples")
    rows = evaluate(results)
    csv_path, html_path, summary = write_outputs(rows, rejections(results), args.out)
    print(f"Compared {len(rows)} finding(s).")
    for key, (ai, base) in summary.items():
        print(f"  {key:9} AI {ai:7.2f}   built-in {base:7.2f}")
    print(f"Wrote {html_path}" + (f" and {csv_path}" if rows else ""))


if __name__ == "__main__":
    main()
