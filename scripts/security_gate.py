"""Summarize container scans; fail on any fixable HIGH/CRITICAL finding.

Unfixed findings remain in the report and block production acceptance unless
independently assessed. They are not silently filtered out of the artifact.
"""
import argparse
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", nargs="+", type=Path)
    paths = parser.parse_args().reports
    items = []
    for path in paths:
        report = json.loads(path.read_text())
        if not isinstance(report, dict) or not isinstance(report.get("Results"), list):
            raise SystemExit(f"Malformed or empty scanner report: {path.name}")
        for result in report["Results"]:
            for item in result.get("Vulnerabilities") or []:
                if item.get("Severity") in {"HIGH", "CRITICAL"}:
                    items.append({"image": path.stem, "target": result.get("Target"),
                                  "id": item.get("VulnerabilityID"), "package": item.get("PkgName"),
                                  "severity": item["Severity"], "fixed_version": item.get("FixedVersion") or ""})
    fixable = [item for item in items if item["fixed_version"]]
    print(json.dumps({"high_critical_total": len(items), "fixable": len(fixable),
                      "unfixed": len(items) - len(fixable), "findings": items}, indent=2))
    if fixable:
        raise SystemExit("Fixable high/critical vulnerabilities block release")


if __name__ == "__main__":
    main()
