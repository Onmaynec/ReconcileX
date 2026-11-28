"""Fenced, durable reconciliation with independent heartbeats and bounded retries."""
import logging
import os
import threading
import time
from dataclasses import dataclass
from datetime import timedelta, timezone
from uuid import UUID, uuid4

from sqlalchemy import func, or_, select, update
from sqlalchemy.exc import DBAPIError, OperationalError

from app.db import SessionLocal
from app.models import JobLease, ReconcileJob, SourceGrant, User
from app.service import audit, reconcile

log = logging.getLogger("reconcilex.worker")


@dataclass(frozen=True)
class RetryPolicy:
    lease_seconds: int = 90
    heartbeat_seconds: int = 15
    max_attempts: int = 5
    base_delay: int = 5
    max_delay: int = 300

    def __post_init__(self):
        if not (1 <= self.heartbeat_seconds < self.lease_seconds <= 3600
                and 1 <= self.max_attempts <= 30
                and 1 <= self.base_delay <= self.max_delay <= 3600):
            raise ValueError("Invalid worker lease/retry configuration")

    @classmethod
    def from_env(cls):
        return cls(*(int(os.getenv(key, default)) for key, default in (
            ("WORKER_LEASE_SECONDS", "90"), ("WORKER_HEARTBEAT_SECONDS", "15"),
            ("WORKER_MAX_ATTEMPTS", "5"), ("WORKER_RETRY_BASE_SECONDS", "5"),
            ("WORKER_RETRY_MAX_SECONDS", "300"))))

    def delay(self, attempt):
        return min(self.max_delay, self.base_delay * (2 ** max(0, attempt - 1)))


def now(db):
    value = db.scalar(select(func.now()))
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def aware(value):
    return value if value is None or value.tzinfo else value.replace(tzinfo=timezone.utc)


def retryable(exc):
    if not isinstance(exc, DBAPIError):
        return False
    code = getattr(exc.orig, "sqlstate", None) or getattr(exc.orig, "pgcode", None)
    return bool(exc.connection_invalidated or
                (code and (code.startswith("08") or code in {"40001", "40P01", "55P03", "57P01", "57P02", "57P03"})) or
                (not code and isinstance(exc, OperationalError)))


def claim(policy):
    """Return a fenced claim, or a processed terminal item, without holding it open."""
    with SessionLocal.begin() as db:
        instant = now(db)
        job = db.scalar(select(ReconcileJob).outerjoin(JobLease, JobLease.job_id == ReconcileJob.id)
            .where(or_(
                (ReconcileJob.state == "queued") & or_(ReconcileJob.available_at.is_(None),
                                                       ReconcileJob.available_at <= instant),
                (ReconcileJob.state == "running") &
                (func.coalesce(JobLease.expires_at, ReconcileJob.lease_until,
                               ReconcileJob.created_at) <= instant),
            )).order_by(ReconcileJob.created_at, ReconcileJob.id)
            .with_for_update(of=ReconcileJob, skip_locked=True).limit(1))
        if job is None:
            return None
        lease = db.get(JobLease, job.id, with_for_update=True)
        if job.state == "running":
            expires = lease.expires_at if lease else (job.lease_until or job.created_at)
            # A heartbeat might have renewed since the candidate query.
            if aware(expires) > instant:
                return None
            audit(db, None, "job.lease_expired", "ReconcileJob", job.id,
                  {"attempts": job.attempts})
        if job.retry_count >= policy.max_attempts:
            job.state, job.error = "dead_letter", "retry_budget_exhausted"
            job.available_at = job.lease_until = None
            if lease:
                db.delete(lease)
            audit(db, None, "job.dead_letter", "ReconcileJob", job.id,
                  {"attempts": job.attempts, "reason": job.error})
            return (job.id, None)
        token = uuid4()
        expires = instant + timedelta(seconds=policy.lease_seconds)
        if lease is None:
            lease = JobLease(job_id=job.id, token=token, heartbeat_at=instant, expires_at=expires)
            db.add(lease)
        else:
            lease.token, lease.heartbeat_at, lease.expires_at = token, instant, expires
        job.state = "running"
        job.attempts += 1
        job.retry_count += 1
        job.lease_until, job.available_at = expires, None
        job.error = None
        return job.id, token


def heartbeat(job_id, token, policy):
    """Renew only the current claim; stale workers cannot extend a new lease."""
    with SessionLocal.begin() as db:
        instant = now(db)
        result = db.execute(update(JobLease).where(
            JobLease.job_id == job_id, JobLease.token == token
        ).values(heartbeat_at=instant, expires_at=instant + timedelta(seconds=policy.lease_seconds)))
        return result.rowcount == 1


def pulse(stop, job_id, token, policy):
    while not stop.wait(policy.heartbeat_seconds):
        try:
            if not heartbeat(job_id, token, policy):
                return
        except DBAPIError:
            # The financial transaction owns the job row. Losing a heartbeat
            # cannot permit another commit while that row remains locked.
            log.warning("job heartbeat unavailable: %s", job_id)


def mark_failure(job_id, token, policy, exc):
    with SessionLocal.begin() as db:
        job = db.get(ReconcileJob, job_id, with_for_update=True)
        lease = db.get(JobLease, job_id, with_for_update=True)
        if not job or job.state != "running" or not lease or lease.token != token:
            # Commit might have succeeded despite lost acknowledgement, or a
            # newer claimant already owns this job. Never undo its result.
            return
        temporary = retryable(exc)
        if temporary and job.retry_count < policy.max_attempts:
            job.state = "queued"
            job.available_at = now(db) + timedelta(seconds=policy.delay(job.retry_count))
            job.error = "database_temporarily_unavailable"
            event = "job.retry_scheduled"
        elif temporary:
            job.state, job.error = "dead_letter", "retry_budget_exhausted"
            event = "job.dead_letter"
        else:
            job.state = "failed"
            job.error = "authorization_revoked" if isinstance(exc, PermissionError) else "job_execution_failed"
            event = "job.failed"
        job.lease_until = None
        db.delete(lease)
        audit(db, None, event, "ReconcileJob", job.id,
              {"attempts": job.attempts, "reason": job.error})


def run_once(policy=None):
    policy = policy or RetryPolicy.from_env()
    claimed = claim(policy)
    if claimed is None:
        return False
    job_id, token = claimed
    if token is None:
        return True
    stop = threading.Event()
    thread = threading.Thread(target=pulse, args=(stop, job_id, token, policy),
                              daemon=True, name="reconcilex-heartbeat")
    thread.start()
    try:
        with SessionLocal.begin() as db:
            job = db.get(ReconcileJob, job_id, with_for_update=True)
            lease = db.get(JobLease, job_id)
            if not job or job.state != "running" or not lease or lease.token != token:
                return True
            # Lock submitter and grants through commit (same RBAC guarantee as v0.10).
            owner = db.get(User, job.created_by, with_for_update=True)
            if not owner or not owner.enabled or owner.role not in {"operator", "controller"}:
                raise PermissionError("Submitting account disabled or no longer authorized")
            for source_id in sorted({UUID(rule["source_id"]) for rule in job.rules_snapshot}):
                grant = db.scalar(select(SourceGrant).where(
                    SourceGrant.user_id == job.created_by,
                    SourceGrant.source_id == source_id).with_for_update())
                if not grant:
                    raise PermissionError("Source access revoked")
            result = reconcile(db, job)
            # Financial writes, terminal state and lease removal share a commit.
            job.state, job.error = "done", None
            job.lease_until = job.available_at = None
            db.delete(lease)
        log.info("reconciliation complete %s: %s", job_id, result)
    except Exception as exc:
        log.warning("job execution failed: %s (%s)", job_id, type(exc).__name__)
        try:
            mark_failure(job_id, token, policy, exc)
        except DBAPIError:
            # If DB is down, preserve the durable claim; recovery waits for expiry.
            log.warning("job failure state unavailable; lease will expire: %s", job_id)
    finally:
        stop.set()
        thread.join(timeout=0.1)
    return True


def main():
    logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
    pause = float(os.getenv("WORKER_POLL_SECONDS", "2"))
    if not 0 < pause <= 60:
        raise ValueError("Invalid worker polling interval")
    policy = RetryPolicy.from_env()
    while True:
        try:
            if not run_once(policy):
                time.sleep(pause)
        except DBAPIError:
            log.warning("Database unavailable; worker will retry")
            time.sleep(pause)


if __name__ == "__main__":
    main()
