"""Profile the in-memory broad rule candidate search without database writes."""
import argparse
import cProfile
import json
import pstats
import time
from datetime import date, timedelta
from pathlib import Path
from types import SimpleNamespace

from app.service import _build_rule_indexes, _rule_candidates
from scripts.benchmark import host_details, memory_mib


def profile_case(rows, rule, scenario, queries):
    started = time.perf_counter()
    indexes = _build_rule_indexes(rows, [rule])
    build_ms = (time.perf_counter() - started) * 1000
    forbidden = set()
    profiler = cProfile.Profile()
    started = time.perf_counter()
    profiler.enable()
    for i in range(queries):
        target = rows[-1]
        if scenario == "equal_amount_forbidden":
            # Every query must skip previously consumed candidates. The set
            # grows monotonically, as it does during one worker job.
            forbidden.add(rows[i].id)
            expected = rows[i+1:i+12]
        else:
            expected = [target]
        actual = _rule_candidates(indexes, target, rule, forbidden)
        assert actual == expected
    profiler.disable()
    query_ms = (time.perf_counter() - started) * 1000
    stats = pstats.Stats(profiler)
    top = sorted(stats.stats.items(), key=lambda item: item[1][3], reverse=True)[:10]
    return {
        "scenario": scenario, "rows": len(rows), "queries": queries,
        "build_ms": round(build_ms, 3), "query_ms": round(query_ms, 3),
        "profile_total_calls": stats.total_calls,
        "profile_top": [{"file": Path(k[0]).name, "line": k[1], "function": k[2],
                         "calls": v[1], "cumulative_s": round(v[3], 6)} for k, v in top],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rows", type=int, default=20000)
    parser.add_argument("--queries", type=int, default=2000)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    if not 1 <= args.queries <= args.rows - 12 or args.rows > 250000:
        parser.error("queries must be positive and at most rows - 12; rows <= 250000")
    base = date(2000, 1, 1)
    def create(i, booked_date):
        return SimpleNamespace(id=i, account="A", currency="RUB", reference="same",
                               amount_minor=100, booked_date=booked_date)
    rows = [create(i, base + timedelta(days=i)) for i in range(args.rows)]
    date_rule = {"require_reference": False, "tolerance": 1, "window": 0}
    cases = [profile_case(rows, date_rule, "narrow_date_large_equal_sum", args.queries)]
    rows = [create(i, base) for i in range(args.rows)]
    exact_rule = {"require_reference": False, "tolerance": 0, "window": 0}
    cases.append(profile_case(rows, exact_rule, "equal_amount_forbidden", args.queries))
    result = {"host": host_details(), "synthetic": True, "cases": cases,
              "peak_mib": memory_mib(), "profiling": "cProfile (timings include instrumentation)"}
    Path(args.output).write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
