"""Real PostgreSQL failure injection, worker fencing and safe maintenance."""
import hashlib
import os
import subprocess
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import OperationalError

from app.db import SessionLocal
from app.models import AuditEvent, JobLease, MatchGroup, MatchMember, ReconcileJob, Record, utcnow
from app.storage import OriginalStore, lock_original_writes, put_original
from app import worker
from ops.originals import scan
from test_acceptance import client, fixture_lines, headers, import_rows, setup  # noqa: F401
from test_security_v090 import isolated_role_database  # noqa: F401


POLICY = worker.RetryPolicy(lease_seconds=3, heartbeat_seconds=1, max_attempts=3,
                            base_delay=1, max_delay=2)


def queued_pair(setup):
    ids, tokens = setup
    assert import_rows(ids, tokens, "external", fixture_lines(("DR", "2026-09-20", "9.00"))).status_code == 200
    assert import_rows(ids, tokens, "internal", fixture_lines(("DR", "2026-09-21", "9.00"))).status_code == 200
    response = client.post("/api/v1/reconciliation/run", params={"period_id": str(ids["period"])},
                           headers=headers(tokens, key="reliability-" + uuid.uuid4().hex))
    assert response.status_code == 202, response.text
    return ids, tokens, uuid.UUID(response.json()["id"])


def assert_matched_once(ids, job_id, attempts):
    with SessionLocal() as db:
        job = db.get(ReconcileJob, job_id)
        assert job.state == "done" and job.attempts == attempts
        assert db.get(JobLease, job_id) is None
        assert db.scalar(select(func.count(MatchGroup.id)).where(MatchGroup.period_id == ids["period"])) == 1
        assert db.scalar(select(func.count(MatchMember.id)).join(MatchGroup).where(
            MatchGroup.period_id == ids["period"], MatchMember.active.is_(True))) == 2
        assert db.scalar(select(func.count(AuditEvent.id)).where(
            AuditEvent.entity_id == str(job_id), AuditEvent.action == "job.completed")) == 1


def expire_lease(job_id):
    with SessionLocal.begin() as db:
        db.execute(update(JobLease).where(JobLease.job_id == job_id)
                   .values(expires_at=utcnow() - timedelta(seconds=5)))


def make_due(job_id):
    with SessionLocal.begin() as db:
        db.execute(update(ReconcileJob).where(ReconcileJob.id == job_id)
                   .values(available_at=utcnow() - timedelta(seconds=5)))


def test_heartbeat_progresses_while_job_transaction_is_locked(setup, monkeypatch):
    ids, tokens, job_id = queued_pair(setup)
    ready, release = threading.Event(), threading.Event()
    original = worker.reconcile
    def blocked(db, job):
        result = original(db, job)
        db.flush()
        ready.set()
        assert release.wait(10)
        return result
    monkeypatch.setattr(worker, "reconcile", blocked)
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(worker.run_once, POLICY)
        try:
            assert ready.wait(10)
            with SessionLocal() as db:
                first = db.get(JobLease, job_id).heartbeat_at
            deadline = time.monotonic() + 5
            advanced = False
            while time.monotonic() < deadline:
                with SessionLocal() as db:
                    if db.get(JobLease, job_id).heartbeat_at > first:
                        advanced = True
                        break
                time.sleep(.1)
            assert advanced, "heartbeat blocked by financial transaction"
            assert worker.claim(POLICY) is None
            response = client.get(f"/api/v1/reconciliation/jobs/{job_id}", headers=headers(tokens))
            assert response.status_code == 200 and response.json()["heartbeat_at"]
        finally:
            release.set()
        assert future.result(timeout=10)
    assert_matched_once(ids, job_id, 1)


def test_stale_worker_token_cannot_modify_new_claim(setup):
    ids, _, job_id = queued_pair(setup)
    claimed, token = worker.claim(POLICY)
    assert claimed == job_id
    expire_lease(job_id)
    claimed2, token2 = worker.claim(POLICY)
    assert claimed2 == job_id and token2 != token
    assert not worker.heartbeat(job_id, token, POLICY)
    worker.mark_failure(job_id, token, POLICY, RuntimeError("stale"))
    with SessionLocal() as db:
        assert db.get(JobLease, job_id).token == token2
        assert db.get(ReconcileJob, job_id).state == "running"
    expire_lease(job_id)
    assert worker.run_once(POLICY)
    assert_matched_once(ids, job_id, 3)


def test_process_exit_after_flush_recovers_without_duplicate_commit(setup):
    ids, _, job_id = queued_pair(setup)
    script = """
import os
from app import worker
original = worker.reconcile
def crash(db, job):
    original(db, job)
    db.flush()
    os._exit(91)
worker.reconcile = crash
worker.run_once(worker.RetryPolicy(lease_seconds=3, heartbeat_seconds=1,
                                   max_attempts=3, base_delay=1, max_delay=2))
"""
    result = subprocess.run([sys.executable, "-c", script], timeout=30)
    assert result.returncode == 91
    with SessionLocal() as db:
        assert db.get(ReconcileJob, job_id).state == "running"
        assert db.scalar(select(func.count(MatchGroup.id)).where(MatchGroup.period_id == ids["period"])) == 0
    # Wait for real lease expiry, not a mocked timeout.
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline and not worker.run_once(POLICY):
        time.sleep(.15)
    assert_matched_once(ids, job_id, 2)


def test_real_postgres_backend_termination_rolls_back_and_retries(setup, monkeypatch):
    ids, _, job_id = queued_pair(setup)
    original = worker.reconcile
    def lose_connection(db, job):
        original(db, job)
        db.flush()
        pid = db.scalar(text("SELECT pg_backend_pid()"))
        with SessionLocal.begin() as killer:
            assert killer.scalar(text("SELECT pg_terminate_backend(:pid)"), {"pid": pid})
        db.execute(text("SELECT 1"))
    monkeypatch.setattr(worker, "reconcile", lose_connection)
    assert worker.run_once(POLICY)
    with SessionLocal() as db:
        job = db.get(ReconcileJob, job_id)
        assert job.state == "queued" and job.available_at is not None
        assert db.scalar(select(func.count(MatchGroup.id)).where(MatchGroup.period_id == ids["period"])) == 0
    assert worker.run_once(POLICY) is False
    make_due(job_id)
    monkeypatch.setattr(worker, "reconcile", original)
    assert worker.run_once(POLICY)
    assert_matched_once(ids, job_id, 2)


def test_retry_budget_dead_letter_and_manual_retry(setup, monkeypatch):
    ids, tokens, job_id = queued_pair(setup)
    original = worker.reconcile
    policy = worker.RetryPolicy(3, 1, 2, 1, 2)
    def transient(db, job):
        original(db, job)
        db.flush()
        raise OperationalError("test statement", {}, OSError("lost connection"))
    monkeypatch.setattr(worker, "reconcile", transient)
    assert worker.run_once(policy)
    make_due(job_id)
    assert worker.run_once(policy)
    with SessionLocal() as db:
        job = db.get(ReconcileJob, job_id)
        assert job.state == "dead_letter" and job.retry_count == 2
        assert db.get(JobLease, job_id) is None
        assert db.scalar(select(func.count(MatchGroup.id)).where(MatchGroup.period_id == ids["period"])) == 0
    assert worker.run_once(policy) is False
    reply = client.post(f"/api/v1/reconciliation/jobs/{job_id}/retry", headers=headers(tokens))
    assert reply.status_code == 200, reply.text
    monkeypatch.setattr(worker, "reconcile", original)
    assert worker.run_once(policy)
    assert_matched_once(ids, job_id, 3)


def test_orphan_cleanup_requires_lock_age_confirmation_and_integrity(isolated_role_database, tmp_path, monkeypatch):
    monkeypatch.setenv("STORAGE_MODE", "local")
    monkeypatch.setenv("LOCAL_STORAGE_DIR", str(tmp_path))
    old = b"abandoned synthetic original"
    digest = hashlib.sha256(old).hexdigest()
    key = f"originals/{uuid.uuid4()}/{digest}"
    put_original(key, old)
    old_time = time.time() - 72 * 3600
    os.utime(tmp_path / key, (old_time, old_time))
    recent = b"recent synthetic upload"
    fresh = f"rejected/{uuid.uuid4()}/{hashlib.sha256(recent).hexdigest()}"
    put_original(fresh, recent)
    with SessionLocal.begin() as db:
        lock_original_writes(db)
        with pytest.raises(RuntimeError, match="import in progress"):
            scan()
    report = scan()
    assert report["integrity_ok"] and report["orphans_verified"] == 1 and report["orphans_recent"] == 1
    assert (tmp_path / key).exists()
    with pytest.raises(ValueError, match="confirm-storage"):
        scan(apply=True)
    (tmp_path / "foreign.txt").write_text("unexpected")
    with pytest.raises(RuntimeError, match="no objects deleted"):
        scan(apply=True, confirm_storage=OriginalStore().identity)
    assert (tmp_path / key).exists()
    (tmp_path / "foreign.txt").unlink()
    report = scan(apply=True, confirm_storage=OriginalStore().identity)
    assert report["deleted"] == 1
    assert not (tmp_path / key).exists() and (tmp_path / fresh).exists()


def test_integrity_audit_never_deletes_referenced_originals(isolated_role_database, tmp_path, monkeypatch):
    from app.seed import main as seed
    from app.demo_import import load_one
    from app.models import ImportBatch, User
    from scripts.generate_demo import FORMATS
    monkeypatch.setenv("STORAGE_MODE", "local")
    monkeypatch.setenv("LOCAL_STORAGE_DIR", str(tmp_path))
    seed()
    with SessionLocal() as db:
        actor = db.scalar(select(User).where(User.username == "operator"))
    load_one(FORMATS[0], 10, actor)
    with SessionLocal() as db:
        batch = db.scalar(select(ImportBatch))
        key, batch_id = batch.object_key, batch.id
    path = tmp_path / key
    raw = path.read_bytes()
    old_time = time.time() - 72 * 3600
    os.utime(path, (old_time, old_time))
    report = scan(apply=True, confirm_storage=OriginalStore().identity)
    assert report["integrity_ok"] and report["references"] == 1 and report["deleted"] == 0
    assert path.exists()
    path.write_bytes(b"corrupt")
    report = scan()
    assert not report["integrity_ok"] and report["corrupt"] == 1
    with pytest.raises(RuntimeError, match="no objects deleted"):
        scan(apply=True, confirm_storage=OriginalStore().identity)
    path.write_bytes(raw)
    with SessionLocal.begin() as db:
        previous = db.get(ImportBatch, batch_id)
        bad = b"synthetic inconsistent batch"
        digest = hashlib.sha256(bad).hexdigest()
        bad_key = f"originals/{previous.source_id}/{digest}"
        lock_original_writes(db)
        put_original(bad_key, bad)
        db.add(ImportBatch(source_id=previous.source_id, period_id=previous.period_id,
                           profile_id=previous.profile_id, file_sha256=digest, object_key=bad_key,
                           filename="inconsistent.csv", kind=previous.kind, row_count=1, total_minor=1,
                           created_by=previous.created_by))
    report = scan()
    assert report["financial"]["batch_totals"] == 1 and not report["integrity_ok"]
