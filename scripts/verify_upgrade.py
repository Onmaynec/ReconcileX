"""Test an actual previous release against an isolated, disposable PostgreSQL DB."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url


ROOT = Path(__file__).resolve().parents[1]


def run_python(folder, env, *args):
    subprocess.run([sys.executable, *args], cwd=folder, env=env, check=True)


def fingerprint(engine, originals):
    tables = {}
    with engine.connect() as connection:
        for table in sorted(inspect(connection).get_table_names()):
            if table == "alembic_version":
                continue  # schema revision changes; application data must not
            name = connection.dialect.identifier_preparer.quote(table)
            rows = connection.execute(text(
                f"SELECT to_jsonb(t)::text FROM {name} AS t ORDER BY to_jsonb(t)::text"
            )).scalars().all()
            tables[table] = {
                "rows": len(rows),
                "sha256": hashlib.sha256("\n".join(rows).encode()).hexdigest(),
            }
        assert tables["records"]["rows"] == 120
        assert tables["period_snapshots"]["rows"] >= 1
        assert tables["audit_events"]["rows"] >= 1
        batches = connection.execute(text(
            "SELECT object_key, file_sha256 FROM import_batches"
        )).all()
    files = {}
    for key, expected in batches:
        digest = hashlib.sha256((originals / key).read_bytes()).hexdigest()
        assert digest == expected, "Original file checksum differs"
        files[key] = digest
    assert len(files) == 6
    return {"tables": tables, "originals": files}


def verify(from_tag):
    admin_url = make_url(os.environ["DATABASE_URL"])
    if admin_url.get_backend_name() != "postgresql":
        raise RuntimeError("Upgrade verification requires a dedicated test PostgreSQL")
    dbname = "reconcilex_upgrade_" + uuid.uuid4().hex
    admin_engine = create_engine(admin_url, isolation_level="AUTOCOMMIT")
    url = admin_url.set(database=dbname)
    engine = None
    created = False
    try:
        with admin_engine.connect() as connection:
            connection.execute(text(f"CREATE DATABASE {dbname}"))
        created = True
        engine = create_engine(url)
        with tempfile.TemporaryDirectory(prefix="reconcilex-upgrade-") as folder:
            temp = Path(folder)
            old = temp / "old"
            old.mkdir()
            # Only repository-controlled tagged files, not a working tree.
            archive = subprocess.Popen(["git", "archive", from_tag], cwd=ROOT, stdout=subprocess.PIPE)
            try:
                subprocess.run(["tar", "-xf", "-", "-C", str(old)], stdin=archive.stdout, check=True)
            finally:
                archive.stdout.close()
            if archive.wait() != 0:
                raise RuntimeError(f"Cannot extract {from_tag}")
            assert (old / "VERSION").read_text().strip() == from_tag.removeprefix("v")
            originals = temp / "originals"
            database_uri = url.render_as_string(hide_password=False)
            env = os.environ.copy()
            for name in ("DATABASE_URL_FILE", "DB_PASSWORD", "DB_PASSWORD_FILE"):
                env.pop(name, None)
            env.update(DATABASE_URL=database_uri, STORAGE_MODE="local",
                       LOCAL_STORAGE_DIR=str(originals))
            run_python(old, env, "-m", "alembic", "upgrade", "head")
            run_python(old, env, "-m", "app.seed")
            run_python(old, env, "-m", "app.demo_import", "--rows", "120")
            run_python(old, env, "-c", """
from sqlalchemy import select
from app.db import SessionLocal
from app.models import Period, User
from app.service import close_period
with SessionLocal.begin() as db:
    period = db.scalar(select(Period).where(Period.name == "2026-08"))
    controller = db.scalar(select(User).where(User.username == "controller"))
    close_period(db, period.id, controller)
""")
            before = fingerprint(engine, originals)
            secret = temp / "database-url"
            secret.write_text(database_uri, encoding="utf-8")
            secret.chmod(0o600)
            env.pop("DATABASE_URL")
            env["DATABASE_URL_FILE"] = str(secret)
            run_python(ROOT, env, "-m", "alembic", "upgrade", "head")
            run_python(ROOT, env, "-c", """
from sqlalchemy import text
from app.api import app
from app.db import engine
from pathlib import Path
from alembic.config import Config
from alembic.script import ScriptDirectory
assert app.version == Path("VERSION").read_text().strip()
with engine.connect() as connection:
    assert connection.execute(text("SELECT count(*) FROM records")).scalar_one() == 120
    assert connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == ScriptDirectory.from_config(Config("alembic.ini")).get_current_head()
""")
            assert fingerprint(engine, originals) == before, "Upgrade changed existing records or originals"
            print(json.dumps({"event": "upgrade_verified", "from": from_tag,
                              "to": (ROOT / "VERSION").read_text().strip(),
                              "records": before["tables"]["records"]["rows"],
                              "originals": len(before["originals"]),
                              "unchanged_tables": len(before["tables"])}))
    finally:
        if engine is not None:
            engine.dispose()
        if created:
            with admin_engine.connect() as connection:
                connection.execute(text(f"DROP DATABASE {dbname} WITH (FORCE)"))
        admin_engine.dispose()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--from-tag", default="v0.9.0")
    verify(parser.parse_args().from_tag)
