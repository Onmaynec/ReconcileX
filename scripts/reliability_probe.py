"""Synthetic S3 outage probe for the disposable Compose lab only."""
import argparse
import hashlib
import json
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.api import app
from app.db import SessionLocal
from app.models import ImportBatch, ImportProfile, Period, Record, Source, User
from app.security import token_for

DATA = b"reference,date,amount\nDR-LAB-NETWORK-FAILURE,2026-08-18,12.40\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["fail", "recover"])
    args = parser.parse_args()
    with SessionLocal.begin() as db:
        source = db.scalar(select(Source).where(Source.name == "demo-rouble"))
        profile = db.scalar(select(ImportProfile).where(ImportProfile.source_id == source.id,
                                                       ImportProfile.name == "demo-csv"))
        period = db.scalar(select(Period).where(Period.name == "2026-08"))
        actor = db.scalar(select(User).where(User.username == "operator"))
        data = {"source_id": str(source.id), "profile_id": str(profile.id),
                "period_id": str(period.id), "kind": "external"}
        auth = {"Authorization": "Bearer " + token_for(actor, db)}
    def request():
        with TestClient(app, raise_server_exceptions=False) as client:
            return client.post("/api/v1/imports/commit", data=data, headers=auth,
                               files={"file": ("dr-lab.csv", DATA, "text/csv")})
    reply = request()
    if args.mode == "fail":
        assert reply.status_code == 500, reply.status_code
    else:
        assert reply.status_code == 200 and not reply.json()["duplicate"], reply.text
        duplicate = request()
        assert duplicate.status_code == 200 and duplicate.json()["duplicate"]
        assert duplicate.json()["id"] == reply.json()["id"]
    with SessionLocal() as db:
        batches = db.scalars(select(ImportBatch).where(
            ImportBatch.file_sha256 == hashlib.sha256(DATA).hexdigest())).all()
        expected = 0 if args.mode == "fail" else 1
        assert len(batches) == expected
        if batches:
            count, amount = db.execute(select(func.count(), func.sum(Record.amount_minor))
                                     .where(Record.batch_id == batches[0].id)).one()
            assert (count, amount) == (1, 1240)
    print(json.dumps({"event": "s3_outage_probe", "mode": args.mode, "batches": expected}))


if __name__ == "__main__":
    main()
