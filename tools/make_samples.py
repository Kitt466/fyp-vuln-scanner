"""Generate the high / medium / low sample reports (PDF, HTML, JSON).

    python tools/make_samples.py [output_folder]

Each scenario uses its own built-in answers about the business, so the three
reports show how the grade, action plan and business case change with risk.
"""
import datetime
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vulnscan import pipeline, reports  # noqa: E402
from vulnscan.config import load_config  # noqa: E402
from vulnscan.samples import SCENARIOS  # noqa: E402


def make(level, cfg, out_dir, target=None):
    sc = SCENARIOS[level]
    target = target or sc["ip"]
    started = datetime.datetime.now().isoformat(timespec="seconds")
    result = pipeline.run(cfg, target, "service", sc["context"], emit=lambda *a: None,
                          backend=f"demo-{level}")
    scan = {"id": f"sample-{level}", "target": target, "profile": "service",
            "context": result["context"], "created_at": started,
            "finished_at": datetime.datetime.now().isoformat(timespec="seconds"),
            "result": result}
    profile = cfg["profiles"]["service"]
    base = os.path.join(out_dir, f"sample-{level}-risk")
    reports.write_pdf(scan, profile, base + ".pdf")
    reports.write_html(scan, profile, base + ".html")
    reports.write_json(scan, base + ".json")
    return scan


def main():
    out_dir = sys.argv[1] if len(sys.argv) > 1 else "sample_reports"
    os.makedirs(out_dir, exist_ok=True)
    cfg = load_config()
    print(f"{'Scenario':8} {'Grade':5} {'Findings':8} {'Risk':>7} {'Any used':>9} "
          f"{'Fix hours':>9} {'Pts/hour':>9}")
    for level in ("high", "medium", "low"):
        scan = make(level, cfg, out_dir)
        r = scan["result"]
        s, b = r["summary"], r["business"]
        print(f"{level:8} {s['grade']['grade']:5} {s['findings']:<8} "
              f"{b['risk_before']:>7.1%} {b['chance_any']:>9.1%} {b['fix_hours']:>9g} "
              f"{(b['per_hour'] or 0) * 100:>9.2f}")
    print(f"Reports written to {os.path.abspath(out_dir)}")


if __name__ == "__main__":
    main()
