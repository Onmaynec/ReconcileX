"""Audit originals / dry-run orphan cleanup. Deletion is explicit and fail-closed."""
import argparse
import json
from datetime import datetime, timedelta, timezone

from sqlalchemy import text

from app.db import SessionLocal
from app.storage import OBJECT_KEY, OriginalStore, lock_original_maintenance
from ops.integrity import financial_checks, references


def scan(*, apply=False, confirm_storage=None, min_age_hours=48, store=None):
    if not 24 <= min_age_hours <= 8760:
        raise ValueError("Minimum orphan age must be 24..8760 hours")
    storage = store or OriginalStore()
    if apply and confirm_storage != storage.identity:
        raise ValueError("Explicit --confirm-storage must match the configured store")
    with SessionLocal.begin() as db:
        lock_original_maintenance(db)

        def query(sql):
            return "\n".join(str(value) for value in db.execute(text(sql)).scalars())

        expected = references(query)
        financial = financial_checks(query)
        present = dict(storage.inventory())
        missing = sorted(set(expected) - set(present))
        invalid = [key for key in expected if not OBJECT_KEY.fullmatch(key)]
        corrupt = [key for key in expected.keys() & present.keys()
                   if OBJECT_KEY.fullmatch(key) and storage.digest(key) != expected[key]]
        unknown = sorted(key for key in present if not OBJECT_KEY.fullmatch(key))
        cutoff = datetime.now(timezone.utc) - timedelta(hours=min_age_hours)
        orphans = sorted(key for key, modified in present.items()
                         if key not in expected and OBJECT_KEY.fullmatch(key) and modified <= cutoff)
        # Do not delete even an unreferenced object if its content is unexpected.
        verified_orphans = [key for key in orphans if storage.digest(key) == key.rsplit("/", 1)[-1]]
        eligible = not (missing or invalid or corrupt or unknown or any(financial.values())
                        or len(verified_orphans) != len(orphans))
        if apply and not eligible:
            raise RuntimeError("Integrity scan detected anomalies; no objects deleted")
        deleted = 0
        if apply:
            for key in verified_orphans:
                storage.delete(key)
                deleted += 1
        return {"mode": "apply" if apply else "dry-run", "storage": storage.identity,
                "references": len(expected), "missing": len(missing), "invalid": len(invalid),
                "corrupt": len(corrupt), "unknown": len(unknown), "financial": financial,
                "orphans_old": len(orphans), "orphans_verified": len(verified_orphans),
                "orphans_recent": sum(key not in expected and OBJECT_KEY.fullmatch(key) is not None
                                      and modified > cutoff for key, modified in present.items()),
                "deleted": deleted, "integrity_ok": eligible}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--confirm-storage")
    parser.add_argument("--min-age-hours", type=int, default=48)
    args = parser.parse_args()
    report = scan(apply=args.apply, confirm_storage=args.confirm_storage,
                  min_age_hours=args.min_age_hours)
    print(json.dumps(report), flush=True)
    if not report["integrity_ok"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
