"""Full v0.10 synthetic acceptance; use a dedicated *_test PostgreSQL DB.

Runs HTTP preview, commit, repeat, worker, export, keyset, closure, six formats
and overlapping requests. Full reports contain measured values, not SLO claims.
"""
import argparse
import calendar
import hashlib
import json
import os
import shutil
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path
from threading import Barrier

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.api import app
from app.db import SessionLocal
from app.models import ImportBatch, ImportProfile, MatchRule, Period, Record, ReconcileJob, ReconcileIssue, Source, SourceGrant, User
from app.money import parse_minor
from app.security import token_for
from app.worker import run_once
from scripts.benchmark import host_details, percentile, memory_mib
from scripts.e2e_benchmark import checked, make_file, run_benchmark
from scripts.generate_demo import FORMATS, create_csv, create_xlsx, rows_for


def elapsed(start):
    return round((time.perf_counter() - start) * 1000, 3)


def six_formats(rows, preview_rows, runs):
    suffix = uuid.uuid4().hex[:10]
    start = time.perf_counter()
    with SessionLocal.begin() as db:
        user = db.scalar(select(User).where(User.username == "operator"))
        second = User(username="perf-operator-" + suffix, password_hash=user.password_hash,
                      role="operator")
        db.add(second)
        db.flush()
        token = token_for(user, db)
        second_token = token_for(second, db)
        sources, periods, profiles = {}, {}, []
        for spec in FORMATS:
            key, month = spec["source"], spec["month"]
            if key not in sources:
                source = Source(name=f"{key}-{suffix}", account=f"{key}-{suffix}", currency=spec["currency"])
                db.add(source)
                db.flush()
                db.add_all([SourceGrant(source_id=source.id, user_id=actor.id) for actor in (user, second)])
                db.add(MatchRule(source_id=source.id, rule_key="perf6", version=1, priority=100,
                                 day_window=2, tolerance_minor=0, require_reference=True))
                sources[key] = source.id
            if month not in periods:
                period = Period(name=f"perf6-{month}-{suffix}", start_date=date(2026, month, 1),
                                end_date=date(2026, month, calendar.monthrange(2026, month)[1]))
                db.add(period)
                db.flush()
                periods[month] = period.id
            profile = ImportProfile(source_id=sources[key], name=spec["file"], version=1,
                                    encoding=spec["encoding"], delimiter=spec["delimiter"] or ",",
                                    date_format=spec["date_format"], decimal_separator=spec["decimal_separator"],
                                    mapping=spec["mapping"])
            db.add(profile)
            db.flush()
            profiles.append(profile.id)
    counts = [rows // 6 + (i < rows % 6) for i in range(6)]
    headers = {"Authorization": "Bearer " + token}
    data_files = []
    with tempfile.TemporaryDirectory(prefix="reconcilex-perf6-") as tmp:
        for i, (spec, count) in enumerate(zip(FORMATS, counts)):
            path = Path(tmp) / spec["file"]
            (create_xlsx if path.suffix == ".xlsx" else create_csv)(path, spec, count)
            expected = sum(parse_minor(row[2], spec["currency"], spec["decimal_separator"])
                           for row in rows_for(spec, count))
            params = {"source_id": str(sources[spec["source"]]), "profile_id": str(profiles[i]),
                      "period_id": str(periods[spec["month"]]), "kind": spec["kind"]}
            data_files.append((params, path.name, path.read_bytes(), count, expected))

    def post(item, endpoint, client, auth=headers):
        params, filename, content, _, _ = item
        return checked(client.post("/api/v1/imports/" + endpoint, headers=auth, data=params,
                                   files={"file": (filename, content)}), 200)

    def load(item, barrier=None, actor_token=token):
        with TestClient(app) as client:
            auth = {"Authorization": "Bearer " + actor_token}
            if barrier:
                barrier.wait(timeout=60)
            t0 = time.perf_counter()
            pr = post(item, "preview", client, auth)
            preview_ms = elapsed(t0)
            assert pr["can_commit"] and (pr["valid_rows"], pr["total_minor"]) == item[3:]
            t0 = time.perf_counter()
            result = post(item, "commit", client, auth)
            commit_ms = elapsed(t0)
            assert not result["duplicate"] and (result["row_count"], result["total_minor"]) == item[3:]
            t0 = time.perf_counter()
            repeat = post(item, "commit", client, auth)
            assert repeat["duplicate"] and repeat["id"] == result["id"]
            return {"file": item[1], "rows": item[3], "total_minor": item[4],
                    "bytes": len(item[2]), "sha256": hashlib.sha256(item[2]).hexdigest(),
                    "preview_ms": preview_ms, "commit_ms": commit_ms, "repeat_ms": elapsed(t0)}

    # Prepare a real queued worker job, then overlap it with two imports
    # into the independent September period. October imports run concurrently too.
    result = [load(data_files[0]), load(data_files[1])]
    with TestClient(app) as client:
        submitted = checked(client.post("/api/v1/reconciliation/run",
            params={"period_id": str(periods[8])},
            headers={**headers, "Idempotency-Key": "perf6-" + suffix}), 202)
    barrier = Barrier(3)
    def worker():
        barrier.wait(timeout=60)
        t0 = time.perf_counter()
        assert run_once()
        return elapsed(t0)

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=3) as pool:
        jobs = [pool.submit(load, item, barrier, second_token) for item in data_files[2:4]]
        recon = pool.submit(worker)
        result.extend(job.result() for job in jobs)
        worker_ms = recon.result()
    concurrent_ms = elapsed(t0)
    with ThreadPoolExecutor(max_workers=2) as pool:
        result.extend(pool.map(load, data_files[4:]))
    with TestClient(app) as client:
        t0 = time.perf_counter()
        issues = checked(client.get("/api/v1/issues", params={
            "source_id": str(sources["demo-rouble"]), "period_id": str(periods[8]),
        }, headers=headers), 200)
        issue_queue_ms = elapsed(t0)
        expected_issues = min(counts[0], 2)
        assert len(issues) == expected_issues and all(issue["state"] == "open" for issue in issues)
    with SessionLocal() as db:
        job = db.get(ReconcileJob, uuid.UUID(submitted["id"]))
        assert job.state == "done", job.error
        assert db.scalar(select(func.count(ReconcileIssue.id)).where(
            ReconcileIssue.source_id == sources["demo-rouble"],
            ReconcileIssue.period_id == periods[8], ReconcileIssue.state == "open")) == expected_issues
        for params, _, _, count, expected in data_files:
            conditions = (Record.source_id == uuid.UUID(params["source_id"]),
                          Record.period_id == uuid.UUID(params["period_id"]), Record.kind == params["kind"])
            assert db.execute(select(func.count(Record.id), func.sum(Record.amount_minor))
                              .where(*conditions)).one() == (count, expected)
        assert db.scalar(select(func.count(ImportBatch.id)).where(
            ImportBatch.source_id.in_(sources.values()), ImportBatch.period_id.in_(periods.values()))) == 6

    # Exactly sized HTTP preview: use the August CSV profile with dates adapted
    # to its period, without writing any financial records.
    params, _, _, _, _ = data_files[0]
    preview_data = make_file("external", preview_rows, 0, 0).replace(b"2099-01-", b"2026-08-")
    item = (params, "preview.csv", preview_data, preview_rows, preview_rows * 1000)
    preview_times = []
    with TestClient(app) as client:
        for _ in range(runs):
            t0 = time.perf_counter()
            preview = post(item, "preview", client)
            preview_times.append(elapsed(t0))
            assert preview["can_commit"] and preview["valid_rows"] == preview_rows
            assert preview["total_minor"] == preview_rows * 1000 and len(preview["preview"]) == 10
    assert percentile(preview_times, 95) <= 120000
    return {"files": result, "rows": sum(counts), "concurrent_import_worker_ms": concurrent_ms,
            "concurrent_worker_ms": worker_ms, "worker_state": "done",
            "concurrent_distinct_operators": 2, "issue_queue_ms": issue_queue_ms,
            "verified_open_issues": expected_issues,
            "preview_rows": preview_rows, "preview_ms": preview_times,
            "preview_p50_ms": percentile(preview_times, 50), "preview_p95_ms": percentile(preview_times, 95),
            "wall_ms": elapsed(start)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pairs", type=int, default=80000)
    parser.add_argument("--internal-extra", type=int, default=20000)
    parser.add_argument("--rows", type=int, default=150000)
    parser.add_argument("--preview-rows", type=int, default=20000)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--formats-only", action="store_true", help="Run only the six-format and concurrency phase")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    if not (1 <= args.runs <= 10 and 6 <= args.rows <= 1500000 and
            10 <= args.preview_rows <= 250000 and args.pairs >= 1):
        parser.error("Invalid scenario size")
    name = os.environ.get("DATABASE_URL", "").rsplit("/", 1)[-1].split("?", 1)[0]
    if not name.endswith("_test") and os.getenv("ALLOW_BENCHMARK_WRITES") != "1":
        raise RuntimeError("Refusing non-test database; set ALLOW_BENCHMARK_WRITES=1 explicitly")
    runs = []
    result = {"scenario": "v0.10.0-performance-acceptance", "synthetic": True,
              "host": host_details(), "runs": runs, "complete": False}
    result["host"]["cpu_model"] = next((line.split(":", 1)[1].strip()
        for line in Path("/proc/cpuinfo").read_text().splitlines() if line.startswith("model name")), "unknown")
    for name in ("cpu.max", "memory.max"):
        path = Path("/sys/fs/cgroup") / name
        if path.exists():
            result["host"][name] = path.read_text().strip()
    result["host"]["temporary_disk_free_bytes"] = shutil.disk_usage(tempfile.gettempdir()).free
    def save():
        Path(args.output).write_text(json.dumps(result, indent=2) + "\n")
    for i in range(0 if args.formats_only else args.runs):
        runs.append(run_benchmark(args.pairs, args.internal_extra, exercise_reads=True))
        print(f"E2E run {i+1}: {runs[-1]['results']['wall_ms']} ms", flush=True)
        save()
    stages = ("reconcile_ms", "close_ms", "wall_ms", "export_ms", "pagination_ms")
    values = {stage: [run["results"][stage] for run in runs] for stage in stages}
    for phase in ("preview", "import"):
        for kind in ("external", "internal"):
            values[f"{phase}_{kind}_ms"] = [run["results"][phase][kind]["duration_ms"] for run in runs]
    result["latency_ms"] = {key: {"p50": percentile(v, 50), "p95": percentile(v, 95)}
                            for key, v in values.items() if v}
    result["six_formats"] = six_formats(args.rows, args.preview_rows, args.runs)
    result["process_peak_mib"] = memory_mib()
    result["complete"] = True
    save()
    print(json.dumps({"complete": True, "latency_ms": result["latency_ms"],
                      "six_formats": result["six_formats"], "peak_mib": result["process_peak_mib"]}))


if __name__ == "__main__":
    main()
