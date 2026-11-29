"""Enterprise authentication and source isolation on PostgreSQL."""
import json
import hashlib
import time
import uuid
from datetime import date, datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select, text
from alembic import command
from alembic.config import Config

from app import mfa, oidc
from app.access_policy import POLICY, PUBLIC, SERVICE_SCOPES
from app.api import app
from app.db import SessionLocal, engine
from app.keyring import decrypt_mfa
from app.models import (AuditEvent, ImportBatch, ImportProfile, LoginSession, MatchGroup, MfaCredential, OidcFlow,
                        Period, Record, ServiceToken, Source, SourceGrant, User)
from app.security import hash_password, token_for
from ops.security_admin import reencrypt

client = TestClient(app)
PASSWORD = "synthetic-enterprise-password-123"


def auth(token):
    return {"Authorization": "Bearer " + token}


def login(username, otp=None, password=PASSWORD):
    return client.post("/api/v1/auth/token", json={"username": username, "password": password, "otp": otp})


def user(role, suffix):
    return User(username=f"ent-{role}-{suffix}", role=role, password_hash=hash_password(PASSWORD))


@pytest.fixture
def isolated_enterprise_database():
    schema = "ent_" + uuid.uuid4().hex
    with engine.begin() as connection:
        connection.execute(text(f"CREATE SCHEMA {schema}"))
    isolated = create_engine(engine.url, connect_args={"options": f"-csearch_path={schema}"})
    previous = SessionLocal.kw["bind"]
    try:
        with isolated.connect() as connection:
            config = Config("alembic.ini")
            config.attributes["connection"] = connection
            command.upgrade(config, "head")
        SessionLocal.configure(bind=isolated)
        yield
    finally:
        SessionLocal.configure(bind=previous)
        isolated.dispose()
        with engine.begin() as connection:
            connection.execute(text(f"DROP SCHEMA {schema} CASCADE"))


@pytest.fixture
def accounts(monkeypatch, isolated_enterprise_database):
    monkeypatch.delenv("MFA_REQUIRED_ROLES", raising=False)
    suffix = uuid.uuid4().hex[:12]
    monkeypatch.setenv("MFA_KEYRING", json.dumps({"active": "k1", "keys": {"k1": Fernet.generate_key().decode()}}))
    with SessionLocal.begin() as db:
        people = {r: user(r, suffix) for r in ("operator", "controller", "analyst", "admin", "auditor", "security_admin")}
        sources = [Source(name=f"ent-{name}-{suffix}", account=f"ENT-{name}-{suffix}", currency="RUB")
                   for name in ("a", "b")]
        period = Period(name="enterprise-test", start_date=date(2094, 1, 1), end_date=date(2094, 1, 31))
        db.add_all([*people.values(), *sources, period])
        db.flush()
        for i, source in enumerate(sources):
            profile = ImportProfile(source_id=source.id, name="enterprise", mapping={
                "reference": "reference", "amount": "amount", "date": "date"})
            db.add(profile)
            db.flush()
            payload = f"private-source-{i}"
            sha = hashlib.sha256(payload.encode()).hexdigest()
            batch = ImportBatch(source_id=source.id, period_id=period.id, profile_id=profile.id,
                                file_sha256=sha, object_key=f"originals/{source.id}/{sha}",
                                filename="fixture.csv", kind="external", row_count=1, total_minor=100,
                                created_by=people["operator"].id)
            db.add(batch)
            db.flush()
            db.add(Record(source_id=source.id, period_id=period.id, batch_id=batch.id,
                          kind="external", natural_key=sha, reference=payload, account=source.account,
                          currency="RUB", amount_minor=100, booked_date=date(2094, 1, 2),
                          row_number=2, raw_text=payload, normalized={"reference": payload}))
        for person in people.values():
            if person.role not in {"security_admin", "admin"}:
                db.add(SourceGrant(user_id=person.id, source_id=sources[0].id))
        # Security roles cannot access financial API; synthetic authenticated
        # security session stands in for enrolled MFA in policy-only tests.
        tokens = {role: token_for(person, db, "totp" if role == "security_admin" else "password")
                  for role, person in people.items()}
        result = {"tokens": tokens, "users": {role: p.id for role, p in people.items()},
                  "names": {role: p.username for role, p in people.items()},
                  "sources": [s.id for s in sources], "suffix": suffix}
    return result


def test_every_api_operation_has_explicit_policy_and_public_routes_are_exact():
    found = {(method.upper(), path.removeprefix("/api/v1"))
             for path, methods in app.openapi()["paths"].items() if path.startswith("/api/v1/")
             for method in methods}
    assert found == set(POLICY) | PUBLIC
    assert not set(POLICY) & PUBLIC
    assert all(scope is None or (method == "GET" and "auditor" in roles)
               for (method, path), (roles, scope) in POLICY.items())
    assert len(SERVICE_SCOPES) == 6


def test_full_negative_role_matrix_and_no_financial_mutation(accounts):
    # Exercise every route forbidden to each human role, not just policy data.
    # Syntactically valid path / query IDs and empty body; authorization precedes handler.
    invalid = uuid.uuid4()
    with SessionLocal() as db:
        before = tuple(db.scalar(select(func.count(m.id))) for m in (Record, ImportBatch, MatchGroup))
    count = 0
    for (method, path), (roles, _) in POLICY.items():
        actual = path
        for part in actual.split("/"):
            if part.startswith("{"):
                actual = actual.replace(part, str(invalid))
        for role, token in accounts["tokens"].items():
            if role in roles:
                continue
            result = client.request(method, "/api/v1" + actual, headers=auth(token),
                                    params={"source_id": str(invalid), "period_id": str(invalid),
                                            "user_id": str(invalid)}, json={} if method == "POST" else None)
            assert result.status_code == 403, (role, method, actual, result.status_code, result.text)
            count += 1
    assert count >= 100
    with SessionLocal() as db:
        assert before == tuple(db.scalar(select(func.count(m.id))) for m in (Record, ImportBatch, MatchGroup))


def test_individual_sessions_revocation_and_legacy_rejected(accounts):
    name = accounts["names"]["operator"]
    one, two = [login(name).json()["access_token"] for _ in range(2)]
    session_one = jwt.decode(one, options={"verify_signature": False})["sid"]
    listed = client.get("/api/v1/auth/sessions", headers=auth(one)).json()
    assert len(listed) >= 3 and [s["id"] for s in listed if s["current"]] == [session_one]
    assert client.post(f"/api/v1/auth/sessions/{session_one}/revoke", headers=auth(two)).status_code == 200
    assert client.get("/api/v1/sources", headers=auth(one)).status_code == 401
    assert client.get("/api/v1/sources", headers=auth(two)).status_code == 200
    assert client.post("/api/v1/auth/logout-all", headers=auth(two)).status_code == 200
    assert client.get("/api/v1/sources", headers=auth(two)).status_code == 401
    from app.security import jwt_secret
    legacy = jwt.encode({"sub": str(accounts["users"]["operator"]), "ver": 1,
                         "exp": datetime.now(timezone.utc) + timedelta(hours=1)}, jwt_secret(), algorithm="HS256")
    assert client.get("/api/v1/sources", headers=auth(legacy)).status_code == 401


def test_mfa_enrollment_replay_and_account_limit(accounts, monkeypatch):
    monkeypatch.setenv("MFA_REQUIRED_ROLES", "operator")
    name = accounts["names"]["operator"]
    initial = login(name).json()
    assert initial["mfa_enrollment_required"] is True
    headers = auth(initial["access_token"])
    assert client.get("/api/v1/sources", headers=headers).status_code == 403
    start = client.post("/api/v1/auth/mfa/setup", headers=headers, json={"password": PASSWORD})
    assert start.status_code == 200, start.text
    secret = start.json()["secret"]
    with SessionLocal() as db:
        row = db.get(MfaCredential, accounts["users"]["operator"])
        assert secret not in row.encrypted_secret and decrypt_mfa(row.encrypted_secret) == secret
    base = int(time.time()) // 30 * 30
    monkeypatch.setattr(mfa.time, "time", lambda: base)
    code = mfa.totp(secret, base // 30)
    result = client.post("/api/v1/auth/mfa/confirm", headers=headers, json={"password": PASSWORD, "otp": code})
    assert result.status_code == 200, result.text
    assert client.get("/api/v1/sources", headers=headers).status_code == 401
    assert login(name, code).status_code == 401  # consumed by confirmation
    assert login(name).status_code == 401
    monkeypatch.setattr(mfa.time, "time", lambda: base + 30)
    code = mfa.totp(secret, base // 30 + 1)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: login(name, code), range(2)))
    assert sorted(r.status_code for r in results) == [200, 401]
    successful = next(r for r in results if r.status_code == 200)
    token = successful.json()["access_token"]
    assert client.get("/api/v1/sources", headers=auth(token)).status_code == 200
    assert client.post("/api/v1/auth/mfa/disable", headers=auth(token),
                       json={"password": PASSWORD, "otp": code}).status_code == 403
    # Every attempted login consumes the shared per-account budget even if peer changes.
    for _ in range(4):
        assert login(name, code).status_code == 401
    assert login(name, code).status_code == 429


def test_service_account_separation_scope_ttl_and_revocation(accounts):
    tokens = accounts["tokens"]
    admin, sec, controller = [auth(tokens[r]) for r in ("admin", "security_admin", "controller")]
    create = client.post("/api/v1/security/accounts", headers=sec,
                         json={"username": "svc-" + accounts["suffix"]})
    assert create.status_code == 201, create.text
    uid = create.json()["id"]
    a, b = map(str, accounts["sources"])
    assert login("svc-" + accounts["suffix"]).status_code == 401
    for source in (a, b):
        assert client.post("/api/v1/admin/grants", headers=admin,
                           json={"user_id": uid, "source_id": source}).status_code == 201
    body = {"name": "read integration", "scopes": ["sources:read", "records:read", "reports:read"],
            "source_ids": [a], "ttl_hours": 1}
    path = f"/api/v1/service-accounts/{uid}/tokens"
    assert client.post(path, headers=sec, json=body).status_code == 403
    assert client.post(path, headers=admin, json=body).status_code == 403
    assert client.post(path, headers=controller, json={**body, "source_ids": [b]}).status_code == 403
    issued = client.post(path, headers=controller, json=body)
    assert issued.status_code == 201, issued.text
    raw, tid = issued.json()["access_token"], issued.json()["id"]
    with SessionLocal() as db:
        stored = db.get(ServiceToken, uuid.UUID(tid))
        assert raw not in stored.token_sha256 and len(stored.token_sha256) == 64
        period = db.scalar(select(Period).limit(1)).id
    assert {s["id"] for s in client.get("/api/v1/sources", headers=auth(raw)).json()} == {a}
    assert client.get("/api/v1/records", headers=auth(raw),
                      params={"source_id": a, "period_id": str(period)}).status_code == 200
    assert client.get("/api/v1/records", headers=auth(raw),
                      params={"source_id": b, "period_id": str(period)}).status_code == 403
    report = client.get(f"/api/v1/reports/period/{period}", headers=auth(raw))
    assert report.status_code == 200 and {row["source_id"] for row in report.json()["by_source"]} == {a}
    assert "private-source-1" not in report.text
    for path in ("/api/v1/auth/sessions", "/api/v1/periods", "/api/v1/admin/users", "/api/v1/audit",
                 f"/api/v1/imports/{uuid.uuid4()}/file", "/api/v1/exports/records.csv"):
        assert client.get(path, headers=auth(raw), params={"source_id": a, "period_id": str(period)}).status_code == 403
    assert client.post("/api/v1/imports/commit", headers=auth(raw)).status_code == 403
    assert client.post("/api/v1/admin/grants/revoke", headers=admin,
                       json={"user_id": uid, "source_id": a}).status_code == 200
    assert client.get("/api/v1/sources", headers=auth(raw)).json() == []
    assert client.get("/api/v1/records", headers=auth(raw),
                      params={"source_id": a, "period_id": str(period)}).status_code == 403
    assert client.post(f"/api/v1/security/tokens/{tid}/revoke", headers=sec).status_code == 200
    assert client.get("/api/v1/sources", headers=auth(raw)).status_code == 401
    assert raw not in str(client.get(f"/api/v1/security/accounts/{uid}/tokens", headers=sec).json())
    assert client.post(f"/api/v1/admin/users/{accounts['users']['security_admin']}/reset-password",
                       headers=admin, json={"new_password": "test-long-reset-password"}).status_code == 403


def test_service_token_expiry_disable_and_reenable(accounts):
    tokens = accounts["tokens"]
    admin, sec, controller = [auth(tokens[r]) for r in ("admin", "security_admin", "controller")]
    uid = client.post("/api/v1/security/accounts", headers=sec,
                      json={"username": "svc-expiry-" + accounts["suffix"]}).json()["id"]
    source = str(accounts["sources"][0])
    assert client.post("/api/v1/admin/grants", headers=admin,
                       json={"user_id": uid, "source_id": source}).status_code == 201
    path = f"/api/v1/service-accounts/{uid}/tokens"
    body = {"name": "integration", "scopes": ["sources:read"], "source_ids": [source], "ttl_hours": 1}
    assert client.post(path, headers=controller, json={**body, "ttl_hours": 721}).status_code == 422
    first = client.post(path, headers=controller, json=body).json()
    second = client.post(path, headers=controller, json=body).json()
    with SessionLocal.begin() as db:
        db.get(ServiceToken, uuid.UUID(first["id"])).expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    assert client.get("/api/v1/sources", headers=auth(first["access_token"])).status_code == 401
    assert client.get("/api/v1/sources", headers=auth(second["access_token"])).status_code == 200
    assert client.post(f"/api/v1/security/accounts/{uid}/disable", headers=sec).status_code == 200
    assert client.post(f"/api/v1/security/accounts/{uid}/enable", headers=sec).status_code == 200
    assert client.get("/api/v1/sources", headers=auth(second["access_token"])).status_code == 401


def test_signing_key_rotation_and_expiry(accounts, monkeypatch, tmp_path):
    file = tmp_path / "ring"
    old, new = "old-" + "a" * 40, "new-" + "b" * 40
    monkeypatch.delenv("JWT_SECRET", raising=False)
    monkeypatch.setenv("JWT_KEYRING_FILE", str(file))
    def ring(active, keys):
        file.write_text(json.dumps({"active": active, "keys": keys}))
    ring("old", {"old": old})
    token = login(accounts["names"]["operator"]).json()["access_token"]
    assert jwt.get_unverified_header(token)["kid"] == "old"
    ring("new", {"old": old, "new": new})
    assert client.get("/api/v1/sources", headers=auth(token)).status_code == 200
    fresh = login(accounts["names"]["operator"]).json()["access_token"]
    assert jwt.get_unverified_header(fresh)["kid"] == "new"
    ring("new", {"new": new})
    assert client.get("/api/v1/sources", headers=auth(token)).status_code == 401
    assert client.get("/api/v1/sources", headers=auth(fresh)).status_code == 200
    sid = uuid.UUID(jwt.decode(fresh, options={"verify_signature": False})["sid"])
    with SessionLocal.begin() as db:
        db.get(LoginSession, sid).expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    assert client.get("/api/v1/sources", headers=auth(fresh)).status_code == 401


def test_mfa_encryption_key_rotation(accounts, monkeypatch):
    token = accounts["tokens"]["operator"]
    setup = client.post("/api/v1/auth/mfa/setup", headers=auth(token), json={"password": PASSWORD})
    assert setup.status_code == 200
    old_ring = json.loads(__import__("os").environ["MFA_KEYRING"])
    keys = {**old_ring["keys"], "k2": Fernet.generate_key().decode()}
    monkeypatch.setenv("MFA_KEYRING", json.dumps({"active": "k2", "keys": keys}))
    reencrypt()
    monkeypatch.setenv("MFA_KEYRING", json.dumps({"active": "k2", "keys": {"k2": keys["k2"]}}))
    with SessionLocal() as db:
        item = db.get(MfaCredential, accounts["users"]["operator"])
        assert item.encrypted_secret.startswith("k2.")
        assert decrypt_mfa(item.encrypted_secret) == setup.json()["secret"]


@pytest.fixture
def oidc_config(monkeypatch):
    values = {"OIDC_ENABLED": "1", "OIDC_ISSUER": "https://idp.example.invalid",
              "OIDC_CLIENT_ID": "reconcilex", "OIDC_CLIENT_SECRET": "synthetic-oidc-secret",
              "OIDC_AUTHORIZATION_ENDPOINT": "https://idp.example.invalid/authorize",
              "OIDC_TOKEN_ENDPOINT": "https://idp.example.invalid/token",
              "OIDC_JWKS_URI": "https://idp.example.invalid/jwks",
              "OIDC_REDIRECT_URI": "https://client.example.invalid/callback",
              "OIDC_REQUIRED_ACR": "urn:example:mfa"}
    for key, val in values.items():
        monkeypatch.setenv(key, val)
    return oidc.settings()


def test_oidc_requires_two_part_link_and_one_time_state(accounts, oidc_config, monkeypatch):
    sec = auth(accounts["tokens"]["security_admin"])
    uid = accounts["users"]["operator"]
    operator = auth(accounts["tokens"]["operator"])
    body = {"subject": "immutable-idp-subject", "local_login_disabled": True}
    assert client.post(f"/api/v1/security/accounts/{uid}/oidc", headers=sec, json=body).status_code == 200
    def flow():
        response = client.post("/api/v1/auth/oidc/start")
        assert response.status_code == 200, response.text
        data = response.json()
        query = parse_qs(urlsplit(data["authorization_url"]).query)
        assert query["code_challenge_method"] == ["S256"] and query["acr_values"] == ["urn:example:mfa"]
        return {"state": data["state"], "browser_secret": data["browser_secret"], "code": "authorization-code"}
    monkeypatch.setattr(oidc, "exchange", lambda *args: body["subject"])
    assert client.post("/api/v1/auth/oidc/complete", json=flow()).status_code == 401
    approve = client.post("/api/v1/auth/oidc/approve", headers=operator,
                          json={**body, "issuer": oidc_config.issuer, "password": PASSWORD})
    assert approve.status_code == 200, approve.text
    assert login(accounts["names"]["operator"]).status_code == 401
    good = flow()
    assert client.post("/api/v1/auth/oidc/complete", json={**good, "browser_secret": "x"*43}).status_code == 401
    success = client.post("/api/v1/auth/oidc/complete", json=good)
    assert success.status_code == 200, success.text
    assert client.get("/api/v1/sources", headers=auth(success.json()["access_token"])).status_code == 200
    assert client.post("/api/v1/auth/oidc/complete", json=good).status_code == 401
    assert client.post(f"/api/v1/security/accounts/{uid}/oidc", headers=sec, json=body).status_code == 409


@pytest.mark.parametrize("alter", [None, "bad_nonce", "bad_aud", "bad_iss", "bad_acr", "expired", "missing_azp", "unknown_key"])
def test_oidc_rsa_claims_are_checked(oidc_config, monkeypatch, alter):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    jwk.update(kid="issuer-1", alg="RS256", use="sig")
    now = int(time.time())
    claims = {"iss": oidc_config.issuer, "aud": oidc_config.client_id, "sub": "opaque-123",
              "iat": now, "exp": now + 120, "nonce": "nonce-123", "acr": oidc_config.required_acr}
    changes = {"bad_nonce": {"nonce": "other"}, "bad_aud": {"aud": "other"},
               "bad_iss": {"iss": "https://untrusted.invalid"}, "bad_acr": {"acr": "password"},
               "expired": {"exp": now - 60}, "missing_azp": {"aud": [oidc_config.client_id, "another"]}}
    claims.update(changes.get(alter, {}))
    raw = jwt.encode(claims, key, algorithm="RS256", headers={"kid": "unknown" if alter == "unknown_key" else "issuer-1"})
    def response(_client, method, url, **kwargs):
        if method == "POST":
            assert kwargs["data"]["code_verifier"] == "pkce-verifier"
            assert url == oidc_config.token_endpoint
            return {"id_token": raw}
        assert url == oidc_config.jwks_uri
        return {"keys": [jwk]}
    monkeypatch.setattr(oidc, "json_response", response)
    if alter is None:
        assert oidc.exchange(oidc_config, "code", "pkce-verifier", "nonce-123") == "opaque-123"
    else:
        with pytest.raises(jwt.PyJWTError):
            oidc.exchange(oidc_config, "code", "pkce-verifier", "nonce-123")


def test_oidc_exchange_over_verified_https(oidc_config, monkeypatch, tmp_path):
    import ssl
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import parse_qs
    from base64 import b64encode
    import ipaddress
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    tls_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    utc = datetime.now(timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                   .public_key(tls_key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(utc - timedelta(minutes=1)).not_valid_after(utc + timedelta(hours=1))
                   .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                                                               x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
                   .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                   .sign(tls_key, hashes.SHA256()))
    cert, keyfile = tmp_path / "tls.pem", tmp_path / "tls-key.pem"
    cert.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    keyfile.write_bytes(tls_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
    signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(signer.public_key()))
    jwk.update(kid="local", alg="RS256", use="sig")
    calls = []
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def reply(self, status, obj):
            data = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        def do_POST(self):
            content = self.rfile.read(int(self.headers["Content-Length"])).decode()
            if (self.path != "/token" or parse_qs(content).get("code_verifier") != ["local-pkce"]
                    or self.headers.get("Authorization") != "Basic " + b64encode(
                        b"reconcilex:synthetic-oidc-secret").decode()):
                self.reply(400, {})
                return
            calls.append("token")
            claims = {"iss": base, "aud": "reconcilex", "sub": "local-identity", "iat": int(time.time()),
                      "exp": int(time.time()) + 120, "nonce": "local-nonce", "acr": "urn:example:mfa"}
            self.reply(200, {"id_token": jwt.encode(claims, signer, algorithm="RS256", headers={"kid": "local"})})
        def do_GET(self):
            if self.path != "/jwks":
                self.reply(404, {})
                return
            calls.append("jwks")
            self.reply(200, {"keys": [jwk]})
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    base = f"https://127.0.0.1:{server.server_port}"
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, keyfile)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    from dataclasses import replace
    conf = replace(oidc_config, issuer=base, token_endpoint=base + "/token", jwks_uri=base + "/jwks")
    try:
        monkeypatch.delenv("OIDC_CA_BUNDLE", raising=False)
        import httpx
        with pytest.raises(httpx.ConnectError):
            oidc.exchange(conf, "local-code", "local-pkce", "local-nonce")
        monkeypatch.setenv("OIDC_CA_BUNDLE", str(cert))
        assert oidc.exchange(conf, "local-code", "local-pkce", "local-nonce") == "local-identity"
        assert calls == ["token", "jwks"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
