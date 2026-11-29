import hashlib
import ipaddress
import secrets
from uuid import UUID
import os
from datetime import datetime, timedelta, timezone
import jwt
from reconcilex_config import secret_value
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy import select, text

from app.db import SessionLocal, get_db
from app.models import AuthAttempt, ImportBatch, ImportRejection, LoginSession, ServiceToken, SourceGrant, User
from app.access_policy import POLICY, ENROLLMENT_ROUTES
from app.keyring import signing_keys
from app.mfa import mandatory_roles

hasher = PasswordHasher()
# Equalize verification work for unknown, service and disabled accounts.
DUMMY_PASSWORD_HASH = hasher.hash(secrets.token_urlsafe(32))
bearer = HTTPBearer(auto_error=False)
ROLES = {"operator", "controller", "analyst", "admin", "auditor"}


def hash_password(value):
    return hasher.hash(value)


def verify_password(value, hashed):
    try:
        return hasher.verify(hashed, value)
    except (VerifyMismatchError, VerificationError):
        return False


SESSION_ISSUER = "reconcilex"
SESSION_AUDIENCE = "reconcilex-api"


def jwt_secret():
    active, keys = signing_keys()
    return keys[active]


def token_for(user, db, method="password"):
    """Issue a persisted session in the caller's transaction, never a stateless JWT."""
    if user.is_service or not user.enabled or method not in {"password", "totp", "oidc"}:
        raise RuntimeError("Cannot issue a human session")
    now = datetime.now(timezone.utc)
    session = LoginSession(user_id=user.id, epoch=user.token_epoch, method=method,
                           created_at=now, expires_at=now + timedelta(hours=8))
    db.add(session)
    db.flush()
    kid, keys = signing_keys()
    payload = {
        "sub": str(user.id), "sid": str(session.id), "ver": user.token_epoch,
        "iat": now, "exp": session.expires_at, "iss": SESSION_ISSUER,
        "aud": SESSION_AUDIENCE, "typ": "session",
    }
    return jwt.encode(payload, keys[kid], algorithm="HS256", headers={"kid": kid})


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def random_token():
    return secrets.token_urlsafe(32)


def auth_attempts(db, keys, *, limit=5):
    """Lock all counter buckets in a stable order; limits hold across API processes."""
    now = datetime.now(timezone.utc)
    rows = []
    for key in sorted(set(keys)):
        if db.bind.dialect.name == "postgresql":
            lock = int.from_bytes(bytes.fromhex(key)[:8], "big", signed=True)
            db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": lock})
        row = db.scalar(select(AuthAttempt).where(AuthAttempt.key == key).with_for_update())
        if row and (now - row.window_start).total_seconds() < 60 and row.attempts >= limit:
            raise HTTPException(429, "Too many authentication attempts. Retry after 60 seconds",
                                headers={"Retry-After": "60"})
        if row is None:
            row = AuthAttempt(key=key, attempts=0, window_start=now)
            db.add(row)
        elif (now - row.window_start).total_seconds() >= 60:
            row.attempts, row.window_start = 0, now
        rows.append(row)
    return rows


def auth_failed(db, rows):
    for row in rows:
        row.attempts += 1
    db.commit()


def auth_succeeded(db, rows):
    for row in rows:
        # A newly inserted counter might still be pending.
        row.attempts = 0


def trusted_client_ip(request, trusted_proxy_cidrs=None):
    """Return the peer IP unless the peer is an explicitly trusted proxy.

    X-Real-IP is accepted only from the static reverse-proxy address configured
    by the deployment. Direct clients cannot override their rate-limit identity
    by supplying a forwarded header.
    """
    peer = request.client.host if request.client else "unknown"
    raw = (os.getenv("TRUSTED_PROXY_CIDRS", "")
           if trusted_proxy_cidrs is None else trusted_proxy_cidrs)
    if not raw.strip():
        return peer

    try:
        networks = [
            ipaddress.ip_network(item.strip(), strict=False)
            for item in raw.split(",") if item.strip()
        ]
    except ValueError as exc:
        raise RuntimeError("TRUSTED_PROXY_CIDRS contains an invalid network") from exc
    if not networks:
        return peer

    try:
        peer_address = ipaddress.ip_address(peer)
    except ValueError:
        return peer
    if not any(peer_address in network for network in networks):
        return peer

    forwarded = request.headers.get("X-Real-IP", "").strip()
    if not forwarded:
        return peer
    try:
        return str(ipaddress.ip_address(forwarded))
    except ValueError:
        return peer


def decode_session(value):
    header = jwt.get_unverified_header(value)
    kid = header.get("kid")
    _, keys = signing_keys()
    if not isinstance(kid, str) or kid not in keys or header.get("alg") != "HS256":
        raise jwt.InvalidTokenError("Unknown signing key")
    claims = jwt.decode(value, keys[kid], algorithms=["HS256"], issuer=SESSION_ISSUER,
                        audience=SESSION_AUDIENCE,
                        options={"require": ["sub", "sid", "ver", "iat", "exp", "iss", "aud", "typ"]})
    if claims["typ"] != "session" or type(claims["ver"]) is not int:
        raise jwt.InvalidTokenError("Invalid session claim")
    return claims


def policy_denial(db, user, request, reason):
    # Persist denials independently; never store credentials, headers or request body.
    from app.service import audit
    path = request.scope["route"].path
    action, entity, identifier, source_id = "security.access_denied", "Route", path, None
    for parameter, model in (("batch_id", ImportBatch), ("rejection_id", ImportRejection)):
        if path.endswith("/file") and parameter in request.path_params:
            try:
                item = db.get(model, UUID(request.path_params[parameter]))
            except ValueError:
                item = None
            if item is not None:
                action, entity, identifier, source_id = (
                    "security.file_denied", model.__name__, item.id, item.source_id)
    with SessionLocal.begin() as log_db:
        audit(log_db, user, action, entity, identifier, {"reason": reason}, source_id)
    raise HTTPException(403, "Operation forbidden by access policy")


def current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db=Depends(get_db),
):
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(401, "Authentication required")
    value = credentials.credentials
    if len(value) > 8192:
        raise HTTPException(401, "Invalid or expired token")
    now = datetime.now(timezone.utc)
    service = None
    session = None
    if value.startswith("rxs_"):
        if len(value) != 47:
            raise HTTPException(401, "Invalid or expired token")
        service = db.scalar(select(ServiceToken).where(ServiceToken.token_sha256 == digest(value)))
        if not service or service.revoked_at or service.expires_at <= now:
            raise HTTPException(401, "Invalid or expired token")
        user = db.get(User, service.user_id)
        if not user or not user.enabled or not user.is_service or service.epoch != user.token_epoch:
            raise HTTPException(401, "Account disabled or token revoked")
        request.state.service_token_id = service.id
        user._token_source_ids = frozenset(UUID(item) for item in service.source_ids)
    else:
        try:
            claims = decode_session(value)
            user = db.get(User, UUID(claims["sub"]))
            session = db.get(LoginSession, UUID(claims["sid"]))
        except (jwt.PyJWTError, KeyError, ValueError, TypeError):
            raise HTTPException(401, "Invalid or expired token") from None
        if (not user or not user.enabled or user.is_service or not session
                or session.user_id != user.id or session.revoked_at or session.expires_at <= now
                or claims["ver"] != user.token_epoch or session.epoch != user.token_epoch):
            raise HTTPException(401, "Session revoked")
        request.state.auth_session_id = session.id
    path = request.scope["route"].path.removeprefix("/api/v1")
    key = (request.method, path)
    rule = POLICY.get(key)
    if not rule or user.role not in rule[0]:
        policy_denial(db, user, request, "role_or_route")
    if service is not None:
        if not rule[1] or rule[1] not in service.scopes:
            policy_denial(db, user, request, "token_scope")
    elif session.method == "password" and user.role in mandatory_roles() and key not in ENROLLMENT_ROUTES:
        raise HTTPException(403, "MFA enrollment required")
    return user


def require_role(user, *roles):
    if user.role not in roles:
        raise HTTPException(403, "Operation forbidden for this role")


def ensure_source(db, user, source_id):
    if user.is_service and source_id not in getattr(user, "_token_source_ids", frozenset()):
        raise HTTPException(403, "Source outside token scope")
    if user.role == "admin":
        return
    grant = db.scalar(select(SourceGrant.id).where(
        SourceGrant.user_id == user.id, SourceGrant.source_id == source_id
    ))
    if not grant:
        raise HTTPException(403, "No access to this data source")
