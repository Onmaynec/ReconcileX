"""Content-addressed originals; writers cooperate with exclusive maintenance."""
import hashlib
import os
import re
import tempfile
from pathlib import Path
from urllib.parse import urlsplit
from datetime import datetime, timezone

import boto3
from botocore.client import Config
from sqlalchemy import text
from reconcilex_config import secret_value

OBJECT_KEY = re.compile(r"^(originals|rejected)/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/[0-9a-f]{64}$")
# Global PostgreSQL advisory lock. Shared writers hold it until their DB
# transaction commits. Exclusive maintenance refuses to start during writes.
ORIGINALS_LOCK = 78130411586011921


def lock_original_writes(db):
    if db.bind.dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock_shared(:key)"), {"key": ORIGINALS_LOCK})


def lock_original_maintenance(db):
    if db.bind.dialect.name != "postgresql":
        raise RuntimeError("Original maintenance requires PostgreSQL advisory locks")
    if not db.scalar(text("SELECT pg_try_advisory_xact_lock(:key)"), {"key": ORIGINALS_LOCK}):
        raise RuntimeError("Original import in progress; retry maintenance later")


def _client():
    return boto3.client(
        "s3", endpoint_url=os.environ["S3_ENDPOINT"],
        aws_access_key_id=secret_value("S3_ACCESS_KEY", required=True),
        aws_secret_access_key=secret_value("S3_SECRET_KEY", required=True),
        region_name="us-east-1", config=Config(signature_version="s3v4",
                                               connect_timeout=3, read_timeout=15,
                                               retries={"total_max_attempts": 3}),
    )


def _root():
    return Path(os.getenv("LOCAL_STORAGE_DIR", "./demo-output/originals")).resolve()


def _path(key):
    root = _root()
    path = (root / key).resolve()
    if not path.is_relative_to(root):
        raise ValueError("Invalid object key")
    return path


def put_original(key, data):
    if not OBJECT_KEY.fullmatch(key) or hashlib.sha256(data).hexdigest() != key.rsplit("/", 1)[-1]:
        raise ValueError("Original key does not match content")
    if os.getenv("STORAGE_MODE") == "local":
        path = _path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".pending-", delete=False) as stream:
                temporary = Path(stream.name)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
            # Persist the rename before the financial transaction commits.
            if os.name == "posix":
                fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
        return
    client = _client()
    extra = {"ServerSideEncryption": "AES256"} if os.getenv("S3_SSE") == "AES256" else {}
    client.put_object(Bucket=os.environ["S3_BUCKET"], Key=key, Body=data, **extra)


def get_original(key):
    if os.getenv("STORAGE_MODE") == "local":
        return _path(key).read_bytes()
    body = _client().get_object(Bucket=os.environ["S3_BUCKET"], Key=key)["Body"]
    try:
        return body.read()
    finally:
        body.close()


class OriginalStore:
    """Maintenance uses one client and streams hashes; no financial payload in reports."""
    def __init__(self):
        self.local = os.getenv("STORAGE_MODE") == "local"
        self.root = _root() if self.local else None
        self.client = None if self.local else _client()
        self.bucket = None if self.local else os.environ["S3_BUCKET"]

    @property
    def identity(self):
        if self.local:
            return "local:" + str(self.root)
        endpoint = urlsplit(os.environ["S3_ENDPOINT"])
        if not endpoint.hostname or endpoint.username or endpoint.password or endpoint.query or endpoint.fragment:
            raise RuntimeError("Unsafe S3 endpoint")
        return f"s3:{endpoint.scheme}://{endpoint.netloc}/{self.bucket}"

    def inventory(self):
        if self.local:
            if not self.root.is_dir():
                raise RuntimeError("Original directory is unavailable")
            for path in self.root.rglob("*"):
                if path.is_symlink():
                    raise RuntimeError("Unexpected symlink in original storage")
                if path.is_file():
                    yield path.relative_to(self.root).as_posix(), datetime.fromtimestamp(
                        path.stat().st_mtime, timezone.utc)
        else:
            for page in self.client.get_paginator("list_objects_v2").paginate(Bucket=self.bucket):
                for item in page.get("Contents", []):
                    yield item["Key"], item["LastModified"]

    def digest(self, key):
        digest = hashlib.sha256()
        if self.local:
            with _path(key).open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
        else:
            body = self.client.get_object(Bucket=self.bucket, Key=key)["Body"]
            try:
                for chunk in body.iter_chunks(chunk_size=1024 * 1024):
                    digest.update(chunk)
            finally:
                body.close()
        return digest.hexdigest()

    def delete(self, key):
        if not OBJECT_KEY.fullmatch(key):
            raise ValueError("Refusing to remove non-original object")
        if self.local:
            _path(key).unlink()
        else:
            self.client.delete_object(Bucket=self.bucket, Key=key)
