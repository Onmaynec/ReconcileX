"""Restore a verified archive into a fresh database and fresh object bucket.

The destination must be explicitly configured and distinct from source hosts.
No activation, deletion, or overwrite of any existing database/bucket.
"""
import hashlib
import json
import os
import re
import subprocess
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlparse

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from reconcilex_config import secret_value
from ops.integrity import financial_checks, references


@dataclass(frozen=True)
class Destination:
    pg_host: str
    pg_port: int
    pg_user: str
    pg_password: str
    pg_sslmode: str
    s3_endpoint: str
    s3_access: str
    s3_secret: str
    s3_region: str
    bucket_prefix: str
    lab: bool
    pg_ca: str | None = None
    s3_ca: str | None = None
    s3_encryption: str | None = None
    s3_kms_key: str | None = None


def settings():
    required = ("DR_PGHOST", "DR_PGUSER", "DR_S3_ENDPOINT", "DR_S3_BUCKET_PREFIX")
    if any(not os.getenv(key) for key in required):
        raise RuntimeError("Explicit DR PostgreSQL and object destination settings required")
    host = os.environ["DR_PGHOST"].strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", host) or host in {"localhost", "127.0.0.1"}:
        raise RuntimeError("DR_PGHOST must identify the separate destination server")
    if host == os.getenv("PGHOST", "").lower() or host == os.getenv("DB_HOST", "").lower():
        raise RuntimeError("DR PostgreSQL must not use the source host")
    endpoint = os.environ["DR_S3_ENDPOINT"].rstrip("/")
    parsed = urlparse(endpoint)
    lab = os.getenv("DR_ALLOW_INSECURE_LAB", "0")
    if lab not in {"0", "1"}:
        raise RuntimeError("DR_ALLOW_INSECURE_LAB must be 0 or 1")
    if (parsed.scheme not in ({"https", "http"} if lab == "1" else {"https"})
            or not parsed.hostname or parsed.username or parsed.password
            or parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
        raise RuntimeError("DR object endpoint must be a bare HTTPS origin")
    if parsed.hostname in {urlparse(os.getenv(key, "")).hostname for key in
                           ("S3_ENDPOINT", "OFFSITE_S3_ENDPOINT")}:
        raise RuntimeError("DR object storage must not use source or archive host")
    prefix = os.environ["DR_S3_BUCKET_PREFIX"]
    if not re.fullmatch(r"reconcilex-dr-[a-z0-9-]{1,26}", prefix) or prefix.endswith("-"):
        raise RuntimeError("DR bucket prefix must be reconcilex-dr-<name>")
    password = secret_value("DR_PGPASSWORD", required=True)
    access = secret_value("DR_S3_ACCESS_KEY", required=True)
    secret = secret_value("DR_S3_SECRET_KEY", required=True)
    if password in {secret_value("DB_PASSWORD"), os.getenv("PGPASSWORD")}:
        raise RuntimeError("DR database must use separate credentials")
    if access in {secret_value("S3_ACCESS_KEY"), secret_value("OFFSITE_S3_ACCESS_KEY")} or secret in {
        secret_value("S3_SECRET_KEY"), secret_value("OFFSITE_S3_SECRET_KEY")
    }:
        raise RuntimeError("DR object storage must use separate credentials")
    sslmode = os.getenv("DR_PGSSLMODE", "verify-full")
    if sslmode != "verify-full" and not (lab == "1" and sslmode == "disable"):
        raise RuntimeError("DR PostgreSQL requires TLS verify-full outside the disposable lab")
    port = int(os.getenv("DR_PGPORT", "5432"))
    if not 1 <= port <= 65535:
        raise ValueError("Invalid DR PostgreSQL port")
    encryption = os.getenv("DR_S3_ENCRYPTION", "" if lab == "1" else "AES256")
    if encryption not in {"AES256", "aws:kms"} and not (lab == "1" and not encryption):
        raise RuntimeError("DR storage encryption is mandatory outside the disposable lab")
    kms = os.getenv("DR_S3_KMS_KEY_ID") or None
    if encryption == "aws:kms" and not kms:
        raise RuntimeError("DR KMS key must be configured")
    return Destination(host, port, os.environ["DR_PGUSER"], password, sslmode,
                       endpoint, access, secret, os.getenv("DR_S3_REGION", "us-east-1"),
                       prefix, lab == "1", os.getenv("DR_PGSSLROOTCERT"),
                       os.getenv("DR_S3_CA_BUNDLE"), encryption or None, kms)


def target_run(destination, args, database="postgres"):
    # Do not inherit PGHOSTADDR, PGSERVICE, PGPASSFILE or other routing options.
    env = {key: value for key, value in os.environ.items() if not key.startswith("PG")}
    env.update(PGHOST=destination.pg_host, PGPORT=str(destination.pg_port),
               PGUSER=destination.pg_user, PGPASSWORD=destination.pg_password,
               PGDATABASE=database, PGSSLMODE=destination.pg_sslmode, PGCONNECT_TIMEOUT="15")
    if destination.pg_ca:
        env["PGSSLROOTCERT"] = destination.pg_ca
    result = subprocess.run(args, env=env, text=True, capture_output=True,
                            timeout=int(os.getenv("PG_COMMAND_TIMEOUT", "3600")))
    if result.returncode:
        raise RuntimeError(f"DR command {args[0]} failed ({result.returncode})")
    return result.stdout


def target_client(destination):
    return boto3.client("s3", endpoint_url=destination.s3_endpoint, region_name=destination.s3_region,
                        aws_access_key_id=destination.s3_access, aws_secret_access_key=destination.s3_secret,
                        verify=destination.s3_ca or True,
                        config=Config(signature_version="s3v4", connect_timeout=5,
                                      read_timeout=60, retries={"total_max_attempts": 3}))


def verify_database(query, manifest):
    expected = references(query)
    objects = {item["key"]: item["sha256"] for item in manifest["objects"]}
    if any(objects.get(key) != digest for key, digest in expected.items()):
        raise RuntimeError("Restored database references missing or invalid archive objects")
    checks = financial_checks(query)
    if any(checks.values()):
        raise RuntimeError("Restored financial integrity checks failed: " +
                           ", ".join(name for name, count in checks.items() if count))
    counts = json.loads(query("""SELECT json_build_object(
        'records',(SELECT count(*) FROM records),
        'batches',(SELECT count(*) FROM import_batches),
        'groups',(SELECT count(*) FROM match_groups),
        'snapshots',(SELECT count(*) FROM period_snapshots))::text""").strip())
    return len(expected), checks, counts


def recover(snapshot, manifest, *, destination=None, client=None, run=None, started=None, wall_started=None):
    """Caller verifies manifest/dump and all object hashes before calling."""
    dest = destination or settings()
    client = client or target_client(dest)
    run = run or (lambda cmd, database="postgres": target_run(dest, cmd, database))
    started = time.monotonic() if started is None else started
    wall_started = wall_started or datetime.now(timezone.utc)
    snapshot_time = datetime.fromisoformat(manifest.get("started_utc", manifest["created_utc"]))
    if snapshot_time.tzinfo is None or snapshot_time > wall_started:
        raise RuntimeError("Invalid recovery point timestamp")
    suffix = uuid.uuid4().hex[:16]
    database = "reconcilex_dr_" + suffix
    bucket = dest.bucket_prefix + "-" + suffix
    # Both identifiers are generated; no existing target may be reused.
    created_db = created_bucket = False
    try:
        try:
            client.head_bucket(Bucket=bucket)
        except ClientError as exc:
            if str(exc.response.get("Error", {}).get("Code")) not in {"404", "NoSuchBucket", "NotFound"}:
                raise
        else:
            raise RuntimeError("Generated destination bucket already exists")
        run(["createdb", "--template=template0", database])
        created_db = True
        run(["pg_restore", "--exit-on-error", "--no-owner", "--no-acl", "--single-transaction",
             "--dbname", database, str(snapshot / "database.dump")], database)
        def query(sql):
            return run(["psql", "--no-psqlrc", "--set", "ON_ERROR_STOP=1",
                        "--tuples-only", "--no-align", "--command", sql], database)
        count, checks, counts = verify_database(query, manifest)
        # A backup predates some revocations. Invalidate all restored bearer
        # credentials and pending OIDC exchanges BEFORE a target can be activated.
        security_reset = query("SELECT to_regclass('login_sessions') IS NOT NULL").strip() == "t"
        if security_reset:
            query("BEGIN; UPDATE users SET token_epoch = token_epoch + 1; DELETE FROM oidc_flows; COMMIT;")
        # Jobs running at the recovery point have no live owners on a new server.
        # The dedicated target remains stopped; restart resolves expired leases.
        create = {"Bucket": bucket}
        if dest.s3_region != "us-east-1":
            create["CreateBucketConfiguration"] = {"LocationConstraint": dest.s3_region}
        client.create_bucket(**create)
        created_bucket = True
        if client.list_objects_v2(Bucket=bucket, MaxKeys=1).get("Contents"):
            raise RuntimeError("Destination bucket is not empty")
        encryption = {"ServerSideEncryption": dest.s3_encryption} if dest.s3_encryption else {}
        if dest.s3_encryption == "aws:kms":
            encryption["SSEKMSKeyId"] = dest.s3_kms_key
        for obj in manifest["objects"]:
            with (snapshot / "objects" / obj["key"]).open("rb") as stream:
                client.put_object(Bucket=bucket, Key=obj["key"], Body=stream, **encryption)
            if dest.s3_encryption:
                head = client.head_object(Bucket=bucket, Key=obj["key"])
                if head.get("ServerSideEncryption") != dest.s3_encryption or (
                    dest.s3_encryption == "aws:kms" and head.get("SSEKMSKeyId") != dest.s3_kms_key
                ):
                    raise RuntimeError("Destination object encryption not confirmed")
            response = client.get_object(Bucket=bucket, Key=obj["key"])
            hashed, size = hashlib.sha256(), 0
            body = response["Body"]
            try:
                for part in body.iter_chunks(chunk_size=1024 * 1024):
                    size += len(part)
                    hashed.update(part)
            finally:
                body.close()
            if size != obj["bytes"] or hashed.hexdigest() != obj["sha256"]:
                raise RuntimeError("Destination object checksum or length mismatch")
        actual = {item["Key"] for page in client.get_paginator("list_objects_v2").paginate(Bucket=bucket)
                  for item in page.get("Contents", [])}
        if actual != {item["key"] for item in manifest["objects"]}:
            raise RuntimeError("Destination inventory differs from manifest")
        return {"event": "recovery_verified", "database": database, "bucket": bucket,
                "objects": len(actual), "references": count, "checks": checks, "counts": counts,
                "rpo_snapshot_age_seconds": round(max(0, (wall_started - snapshot_time).total_seconds()), 3),
                "rpo_basis": "backup_start" if "started_utc" in manifest else "legacy_backup_completion",
                "rto_restore_seconds": round(time.monotonic() - started, 3), "lab": dest.lab,
                "activated": False, "restored_credentials_revoked": security_reset}
    except Exception:
        # Deliberately leave only newly created isolated resources for diagnosis;
        # never delete an existing service or automatically activate partial data.
        print(json.dumps({"event": "recovery_failed", "database": database if created_db else None,
                          "bucket": bucket if created_bucket else None, "activated": False}), flush=True)
        raise
