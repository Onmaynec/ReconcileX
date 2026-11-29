"""ReconcileX: consistent PostgreSQL, originals and optional off-site replication.

The source originals are content-addressed and never deleted by ReconcileX:
copying objects *after* pg_dump ensures that records present in the dump have
their referenced originals in the same backup (barring external deletion).
Run only with the dedicated backup container and a protected backup volume.
"""
import argparse
import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

import boto3
from botocore.config import Config

from ops import offsite, recovery
from reconcilex_config import secret_value

KEY_PATTERN = re.compile(
    r"^(?:originals|rejected)/[0-9a-f-]{36}/[0-9a-f]{64}$")
DIR_PATTERN = re.compile(r"^\d{8}T\d{6}Z-[0-9a-f]{8}$")
BACKUP_ROOT = Path(os.getenv("BACKUP_ROOT", "/var/backups/reconcilex")).resolve()


def utcnow():
    return datetime.now(timezone.utc)


def run(args, database=None):
    env = dict(os.environ)
    env["PGCONNECT_TIMEOUT"] = "15"
    password = secret_value("DB_PASSWORD")
    if password:
        if env.get("PGPASSWORD") and env["PGPASSWORD"] != password:
            raise RuntimeError("PGPASSWORD conflicts with configured DB_PASSWORD")
        env["PGPASSWORD"] = password
    if database:
        env["PGDATABASE"] = database
    process = subprocess.run(args, env=env, capture_output=True, text=True,
                             timeout=int(os.getenv("PG_COMMAND_TIMEOUT", "3600")))
    if process.returncode:
        # Never include credentials or connection-string arguments in messages.
        raise RuntimeError(f"{args[0]} failed ({process.returncode}): "
                           + process.stderr[-1500:])
    return process.stdout


def s3():
    return boto3.client(
        "s3", endpoint_url=os.environ["S3_ENDPOINT"],
        aws_access_key_id=secret_value("S3_ACCESS_KEY", required=True),
        aws_secret_access_key=secret_value("S3_SECRET_KEY", required=True),
        region_name="us-east-1",
        config=Config(signature_version="s3v4", retries={"max_attempts": 5}),
    )


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def manifest_path(snapshot):
    if snapshot.is_symlink() or not snapshot.is_dir():
        raise RuntimeError("Not a backup directory")
    if snapshot.parent.resolve() != BACKUP_ROOT or not DIR_PATTERN.fullmatch(snapshot.name):
        raise RuntimeError("Backup must be an immediate dated folder in BACKUP_ROOT")
    return snapshot / "manifest.json"


def snapshots():
    if not BACKUP_ROOT.exists():
        return []
    return sorted(
        (path for path in BACKUP_ROOT.iterdir()
         if path.is_dir() and not path.is_symlink() and
         DIR_PATTERN.fullmatch(path.name) and (path / "manifest.json").is_file()),
        key=lambda path: path.name,
    )


def write_json(path, value):
    with path.open("w", encoding="utf-8") as stream:
        json.dump(value, stream, sort_keys=True, indent=2, ensure_ascii=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def mkdir_private(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=False)


def backup_once(keep):
    started = time.perf_counter()
    started_utc = utcnow()
    if keep < 1 or keep > 365:
        raise RuntimeError("BACKUP_KEEP must be between 1 and 365")
    BACKUP_ROOT.mkdir(parents=True, exist_ok=True)
    lock = BACKUP_ROOT / ".backup.lock"
    with lock.open("a+b") as guard:
        fcntl.flock(guard.fileno(), fcntl.LOCK_EX)
        name = utcnow().strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
        staging = BACKUP_ROOT / (".pending-" + name)
        final = BACKUP_ROOT / name
        mkdir_private(staging)
        try:
            dump = staging / "database.dump"
            run(["pg_dump", "--format=custom", "--no-owner", "--no-acl",
                 "--file", str(dump)])
            if not dump.is_file() or dump.stat().st_size == 0:
                raise RuntimeError("pg_dump returned an empty archive")
            client = s3()
            bucket = os.environ["S3_BUCKET"]
            entries = []
            for page in client.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                for obj in page.get("Contents", []):
                    key = obj["Key"]
                    if not KEY_PATTERN.fullmatch(key):
                        raise RuntimeError("Unexpected object key in source bucket")
                    path = staging / "objects" / key
                    path.parent.mkdir(parents=True, exist_ok=True)
                    with path.open("wb") as stream:
                        response = client.get_object(Bucket=bucket, Key=key)
                        body = response["Body"]
                        try:
                            for chunk in body.iter_chunks(chunk_size=1024 * 1024):
                                if chunk:
                                    stream.write(chunk)
                        finally:
                            body.close()
                        stream.flush()
                        os.fsync(stream.fileno())
                    actual = sha256_file(path)
                    if actual != key.rsplit("/", 1)[-1]:
                        raise RuntimeError("Original object checksum differs from its content address")
                    entries.append({"key": key, "sha256": actual,
                                    "bytes": path.stat().st_size})
            manifest = {
                "schema": 1,
                "created_utc": utcnow().isoformat(),
                "started_utc": started_utc.isoformat(),
                "database": {"file": "database.dump", "sha256": sha256_file(dump),
                             "bytes": dump.stat().st_size},
                "bucket": bucket,
                "objects": sorted(entries, key=lambda entry: entry["key"]),
            }
            write_json(staging / "manifest.json", manifest)
            # Restore and independently validate the staging dump before marking
            # this snapshot complete or rotating the previous good backup.
            restore_check(staging, require_final=False)
            staging.rename(final)
            # Upload and read back every completed copy before local rotation.
            # If replication fails, this final local snapshot and all older
            # snapshots are retained. Re-run "offsite-sync" after fixing access.
            if offsite.configured():
                replicate_all()
            # Retention is applied ONLY after complete, verified publication.
            previous = snapshots()
            for outdated in previous[:-keep]:
                shutil.rmtree(outdated)
            print(json.dumps({"event": "backup_ok", "path": str(final),
                              "object_count": len(entries),
                              "dump_sha256": manifest["database"]["sha256"],
                              "duration_seconds": round(time.perf_counter()-started, 3)}), flush=True)
            return final
        except Exception:
            shutil.rmtree(staging, ignore_errors=True)
            raise


def validate_snapshot(path, require_final=True):
    if require_final:
        manifest_path(path)
    elif path.parent.resolve() != BACKUP_ROOT or not path.name.startswith(".pending-"):
        raise RuntimeError("Invalid backup staging directory")
    with (path / "manifest.json").open("r", encoding="utf-8") as stream:
        manifest = json.load(stream)
    offsite.validate_manifest(manifest)
    dump = path / "database.dump"
    if not dump.is_file() or dump.stat().st_size != manifest["database"]["bytes"]:
        raise RuntimeError("Database dump size mismatch")
    if sha256_file(dump) != manifest["database"]["sha256"]:
        raise RuntimeError("Database dump checksum mismatch")
    keys = set()
    for obj in manifest["objects"]:
        key = obj["key"]
        if not KEY_PATTERN.fullmatch(key) or key in keys:
            raise RuntimeError("Invalid or duplicated key in backup manifest")
        keys.add(key)
        target = (path / "objects" / key).resolve()
        if not target.is_relative_to((path / "objects").resolve()):
            raise RuntimeError("Backup contains unsafe object path")
        if not target.is_file() or target.stat().st_size != obj["bytes"]:
            raise RuntimeError(f"Missing or truncated backup object: {key}")
        digest = sha256_file(target)
        if digest != obj["sha256"] or digest != key.rsplit("/", 1)[-1]:
            raise RuntimeError(f"Checksum mismatch for backup object: {key}")
    print(json.dumps({"event": "backup_verified", "path": str(path),
                      "object_count": len(keys)}), flush=True)
    return manifest


def query(sql, dbname):
    return run(["psql", "--no-psqlrc", "--set", "ON_ERROR_STOP=1",
                "--tuples-only", "--no-align", "--command", sql], database=dbname)


def restore_check(path, require_final=True):
    """Restore into a randomly named temporary DB, NEVER overwrite the live DB."""
    started = time.perf_counter()
    manifest = validate_snapshot(path, require_final=require_final)
    temporary = "reconcilex_verify_" + uuid.uuid4().hex[:12]
    created = False
    try:
        run(["createdb", "--template=template0", temporary])
        created = True
        run(["pg_restore", "--exit-on-error", "--no-owner", "--no-acl",
             "--dbname", temporary, str(path / "database.dump")])
        count, checks, counts = recovery.verify_database(lambda sql: query(sql, temporary), manifest)
        print(json.dumps({"event": "restore_verified", "path": str(path),
                          "financial_batches": count, "integrity_checks": checks, "counts": counts,
                          "duration_seconds": round(time.perf_counter()-started, 3)}), flush=True)
    finally:
        if created:
            run(["dropdb", "--if-exists", "--force", temporary])


def replicate_all():
    """Publish every completed snapshot; supports retry after network outages."""
    config = offsite.settings()
    client = offsite.client_for(config)
    names = []
    for snapshot in snapshots():
        manifest = validate_snapshot(snapshot)
        offsite.upload_snapshot(snapshot, manifest, client=client, config=config)
        names.append(snapshot.name)
    return names


def sync_offsite():
    BACKUP_ROOT.mkdir(parents=True, exist_ok=True)
    with (BACKUP_ROOT / ".backup.lock").open("a+b") as guard:
        fcntl.flock(guard.fileno(), fcntl.LOCK_EX)
        names = replicate_all()
    print(json.dumps({"event": "offsite_synced", "snapshots": len(names)}), flush=True)


def verify_offsite(name=None):
    config = offsite.settings()
    client = offsite.client_for(config)
    target_name = name or offsite.latest_snapshot_name(client=client, config=config)
    manifest = offsite.verify_snapshot(
        target_name, client=client, config=config, full=True,
    )
    print(json.dumps({"event": "offsite_verified", "snapshot": target_name,
                      "object_count": len(manifest["objects"])}), flush=True)


def drill_offsite(name=None):
    """Read remote archive into a new private folder, restore to TEMP DB, remove."""
    config = offsite.settings()
    client = offsite.client_for(config)
    target_name = name or offsite.latest_snapshot_name(client=client, config=config)
    BACKUP_ROOT.mkdir(parents=True, exist_ok=True)
    temporary_name = utcnow().strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    temporary = BACKUP_ROOT / (".pending-drill-" + temporary_name)
    # The path must not already exist: off-site restore never overwrites data.
    downloaded = False
    try:
        offsite.download_snapshot(
            target_name, temporary, client=client, config=config,
        )
        downloaded = True
        restore_check(temporary, require_final=False)
    finally:
        # Do not remove another directory in the (extremely unlikely)
        # event that the randomly generated destination already exists.
        if downloaded and temporary.exists():
            shutil.rmtree(temporary)
    print(json.dumps({"event": "offsite_drill_verified",
                      "snapshot": target_name}), flush=True)


def recover_into_new_target(path=None, remote_name=None, use_offsite=False):
    started = time.monotonic()
    wall_started = utcnow()
    destination = recovery.settings()  # validate before external access
    if use_offsite:
        config = offsite.settings()
        client = offsite.client_for(config)
        name = remote_name or offsite.latest_snapshot_name(client=client, config=config)
        BACKUP_ROOT.mkdir(parents=True, exist_ok=True)
        local_name = utcnow().strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
        path = BACKUP_ROOT / (".pending-recovery-" + local_name)
        downloaded = False
        try:
            offsite.download_snapshot(name, path, client=client, config=config)
            downloaded = True
            manifest = validate_snapshot(path, require_final=False)
            result = recovery.recover(path, manifest, destination=destination,
                                      started=started, wall_started=wall_started)
        finally:
            if downloaded:
                shutil.rmtree(path)
    else:
        if path is None:
            candidates = snapshots()
            if not candidates:
                raise RuntimeError("No completed backups found")
            path = candidates[-1]
        manifest = validate_snapshot(path)
        result = recovery.recover(path, manifest, destination=destination,
                                  started=started, wall_started=wall_started)
    print(json.dumps(result), flush=True)
    return result


def status(max_age_hours):
    """Lightweight service health: a recent completed backup must exist."""
    if max_age_hours <= 0:
        raise RuntimeError("Maximum backup age must be positive")
    found = snapshots()
    if not found:
        raise RuntimeError("No completed backup snapshot available")
    latest = found[-1]
    manifest_path(latest)
    metadata = json.loads((latest / "manifest.json").read_text(encoding="utf-8"))
    created = datetime.fromisoformat(metadata.get("started_utc", metadata["created_utc"]))
    age_hours = (utcnow() - created).total_seconds() / 3600
    if not 0 <= age_hours <= max_age_hours:
        raise RuntimeError(f"Last successful backup is stale ({age_hours:.2f}h)")
    result = {"event": "backup_healthy",
              "age_hours": round(age_hours, 3),
              "last_snapshot": latest.name}
    if offsite.configured():
        result["offsite"] = offsite.check_recent(
            latest, float(os.getenv("OFFSITE_MAX_AGE_HOURS", str(max_age_hours))))
    print(json.dumps(result), flush=True)


class NoAlertRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # never send even metadata to an unconfigured origin


def urlopen(request, timeout):
    # HTTPS URL validated by send_alert; redirects are disabled.
    return build_opener(NoAlertRedirect()).open(request, timeout=timeout)


def send_alert(event):
    """Optional HTTPS webhook with event-only metadata, no financial content."""
    if not offsite.configured():
        return
    endpoint = os.getenv("OFFSITE_ALERT_WEBHOOK_URL", "")
    if not endpoint:
        return
    parts = urlparse(endpoint)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        print(json.dumps({"event": "alert_delivery_failed",
                          "reason": "invalid_https_endpoint"}), file=sys.stderr, flush=True)
        return
    payload = json.dumps({
        "service": "reconcilex", "event": event,
        "timestamp": utcnow().isoformat(),
    }).encode("utf-8")
    try:
        request = Request(
            endpoint, data=payload, method="POST",
            headers={"Content-Type": "application/json"},
        )
        with urlopen(request, timeout=8) as response:
            if not 200 <= response.status < 300:
                raise RuntimeError("Non-success alert response")
    except Exception:
        # Do not print endpoint, error body, secrets or customer data.
        print(json.dumps({"event": "alert_delivery_failed",
                          "reason": "transport_error"}), file=sys.stderr, flush=True)


def schedule():
    keep = int(os.getenv("BACKUP_KEEP", "7"))
    hour = int(os.getenv("BACKUP_HOUR_UTC", "3"))
    if hour < 0 or hour > 23:
        raise RuntimeError("BACKUP_HOUR_UTC must be 0..23")
    delay = int(os.getenv("BACKUP_RETRY_MINUTES", "5"))
    if not 1 <= delay <= 60:
        raise RuntimeError("BACKUP_RETRY_MINUTES must be 1..60")
    failures = 0
    while True:
        try:
            backup_once(keep)
            failures = 0
        except Exception as exc:
            print(json.dumps({"event": "backup_failed", "message": str(exc)}),
                  file=sys.stderr, flush=True)
            send_alert("backup_failed")
            # Retry failed backup/replication promptly (bounded), not tomorrow.
            failures += 1
            time.sleep(min(60, delay * (2 ** min(failures - 1, 6))) * 60)
            continue
        now = utcnow()
        next_run = now.replace(hour=hour, minute=0, second=0, microsecond=0)
        if next_run <= now:
            next_run += timedelta(days=1)
        time.sleep(max(1.0, (next_run - now).total_seconds()))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=(
        "once", "verify", "restore-check", "status", "schedule",
        "offsite-sync", "offsite-verify", "offsite-drill", "recover", "offsite-recover"))
    parser.add_argument("--snapshot", type=Path)
    parser.add_argument("--remote-snapshot", type=str)
    parser.add_argument("--keep", type=int, default=int(os.getenv("BACKUP_KEEP", "7")))
    parser.add_argument("--max-age-hours", type=float, default=36)
    args = parser.parse_args()
    try:
        if args.command == "once":
            backup_once(args.keep)
        elif args.command == "schedule":
            schedule()
        elif args.command == "status":
            status(args.max_age_hours)
        elif args.command == "offsite-sync":
            sync_offsite()
        elif args.command == "offsite-verify":
            verify_offsite(args.remote_snapshot)
        elif args.command == "offsite-drill":
            drill_offsite(args.remote_snapshot)
        elif args.command == "recover":
            recover_into_new_target(path=args.snapshot.resolve() if args.snapshot else None)
        elif args.command == "offsite-recover":
            recover_into_new_target(remote_name=args.remote_snapshot, use_offsite=True)
        else:
            target = args.snapshot.resolve() if args.snapshot else (snapshots()[-1] if snapshots() else None)
            if target is None:
                raise RuntimeError("No completed backups found")
            if args.command == "verify":
                validate_snapshot(target)
            else:
                restore_check(target)
    except Exception as exc:
        print(json.dumps({"event": "backup_error", "message": str(exc)}),
              file=sys.stderr, flush=True)
        if args.command == "status":
            send_alert("backup_stale")
        sys.exit(1)


if __name__ == "__main__":
    main()
