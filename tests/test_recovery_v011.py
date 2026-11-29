"""Independent recovery target guards and failure behavior."""
import hashlib
import io
import json
from datetime import datetime, timezone

import pytest
from botocore.exceptions import ClientError

from ops import integrity, recovery


class Body(io.BytesIO):
    def iter_chunks(self, chunk_size):
        while chunk := self.read(chunk_size):
            yield chunk


class Target:
    def __init__(self):
        self.buckets = {}
        self.fail_upload = False

    def head_bucket(self, Bucket):
        if Bucket not in self.buckets:
            raise ClientError({"Error": {"Code": "404"}}, "HeadBucket")

    def create_bucket(self, Bucket):
        assert Bucket not in self.buckets
        self.buckets[Bucket] = {}

    def list_objects_v2(self, Bucket, **kwargs):
        return {"Contents": [{"Key": k} for k in self.buckets[Bucket]]}

    def put_object(self, Bucket, Key, Body, **kwargs):
        self.buckets[Bucket][Key] = b"bad" if self.fail_upload else Body.read()

    def head_object(self, Bucket, Key):
        return {"ServerSideEncryption": "AES256"}

    def get_object(self, Bucket, Key):
        return {"Body": Body(self.buckets[Bucket][Key])}

    def get_paginator(self, operation):
        assert operation == "list_objects_v2"
        target = self
        class Pager:
            def paginate(self, Bucket):
                yield target.list_objects_v2(Bucket)
        return Pager()


@pytest.fixture
def destination(monkeypatch):
    for key, value in {
        "PGHOST": "source-pg", "DB_PASSWORD": "source-database-password",
        "S3_ENDPOINT": "http://source-s3:9000",
        "S3_ACCESS_KEY": "source-object-user", "S3_SECRET_KEY": "source-object-password",
        "DR_PGHOST": "target-pg", "DR_PGUSER": "restore-user",
        "DR_PGPASSWORD": "target-database-password",
        "DR_S3_ENDPOINT": "https://target-s3:9000", "DR_S3_ACCESS_KEY": "target-object-user",
        "DR_S3_SECRET_KEY": "target-object-password", "DR_S3_BUCKET_PREFIX": "reconcilex-dr-test",
        "DR_ALLOW_INSECURE_LAB": "0", "DR_PGSSLMODE": "verify-full",
    }.items():
        monkeypatch.setenv(key, value)
    return recovery.settings()


def test_target_configuration_refuses_source_and_insecure_tls(destination, monkeypatch):
    monkeypatch.setenv("DR_PGHOST", "source-pg")
    with pytest.raises(RuntimeError, match="source host"):
        recovery.settings()
    monkeypatch.setenv("DR_PGHOST", "target-pg")
    monkeypatch.setenv("DR_S3_ENDPOINT", "https://source-s3:9000")
    with pytest.raises(RuntimeError, match="source or archive"):
        recovery.settings()
    monkeypatch.setenv("DR_S3_ENDPOINT", "http://target-s3:9000")
    with pytest.raises(RuntimeError, match="HTTPS"):
        recovery.settings()
    monkeypatch.setenv("DR_ALLOW_INSECURE_LAB", "1")
    monkeypatch.setenv("DR_PGSSLMODE", "disable")
    assert recovery.settings().lab


def archive(tmp_path):
    raw = b"synthetic original"
    digest = hashlib.sha256(raw).hexdigest()
    key = "originals/00000000-0000-0000-0000-000000000000/" + digest
    path = tmp_path / "objects" / key
    path.parent.mkdir(parents=True)
    path.write_bytes(raw)
    return {"created_utc": datetime.now(timezone.utc).isoformat(),
            "objects": [{"key": key, "sha256": digest, "bytes": len(raw)}]}


def test_recovery_checks_new_bucket_and_database(destination, tmp_path):
    manifest = archive(tmp_path)
    commands = []
    target = Target()
    def run(args, database="postgres"):
        commands.append((args[0], database))
        if args[0] == "psql":
            sql = args[-1]
            if sql == integrity.REFERENCES_SQL:
                return json.dumps(manifest["objects"][0])
            if "to_regclass" in sql:
                return "t"
            if sql == integrity.SNAPSHOTS_SQL:
                return ""
            if "json_build_object(" in sql:
                return json.dumps({"records": 1, "batches": 1, "groups": 0, "snapshots": 0})
            return "0"
        return ""
    result = recovery.recover(tmp_path, manifest, destination=destination, client=target, run=run)
    assert result["event"] == "recovery_verified" and result["activated"] is False
    assert result["restored_credentials_revoked"] is True
    assert result["objects"] == result["references"] == 1
    assert result["database"].startswith("reconcilex_dr_") and result["bucket"].startswith("reconcilex-dr-test-")
    assert commands[0] == ("createdb", "postgres")
    assert all(database == result["database"] for _, database in commands[1:])
    assert not [cmd for cmd, _ in commands if cmd == "dropdb"]


def test_partial_recovery_never_activates_or_deletes(destination, tmp_path, capsys):
    manifest = archive(tmp_path)
    target = Target()
    target.fail_upload = True
    def run(args, database="postgres"):
        assert args[0] != "dropdb"
        if args[0] == "psql":
            if args[-1] in {integrity.SNAPSHOTS_SQL, integrity.REFERENCES_SQL}:
                return ""
            if "json_build_object(" in args[-1]:
                return json.dumps({"records": 0, "batches": 0, "groups": 0, "snapshots": 0})
            return "0"
        return ""
    with pytest.raises(RuntimeError, match="checksum"):
        recovery.recover(tmp_path, manifest, destination=destination, client=target, run=run)
    report = json.loads(capsys.readouterr().out)
    assert report["event"] == "recovery_failed" and report["activated"] is False
    assert report["bucket"] in target.buckets
