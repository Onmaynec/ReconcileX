"""Create a reconciled, closed synthetic period in a disposable DR lab."""
from sqlalchemy import func, select

from app.db import SessionLocal
from app.models import MatchGroup, Period, ReconcileJob, User
from app.service import close_period, submit_job
from app.worker import run_once


def main():
    with SessionLocal.begin() as db:
        period = db.scalar(select(Period).where(Period.name == "2026-08"))
        actor = db.scalar(select(User).where(User.username == "operator"))
        job, created = submit_job(db, period.id, "disposable-dr-lab-job", actor)
        job_id, period_id = job.id, period.id
        assert created
    assert run_once()
    with SessionLocal.begin() as db:
        assert db.get(ReconcileJob, job_id).state == "done"
        assert db.scalar(select(func.count(MatchGroup.id)).where(
            MatchGroup.period_id == period_id, MatchGroup.state == "approved")) > 0
        actor = db.scalar(select(User).where(User.username == "controller"))
        close_period(db, period_id, actor)


if __name__ == "__main__":
    main()
