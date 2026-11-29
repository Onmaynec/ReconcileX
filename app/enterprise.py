"""Session lifecycle, MFA, segregated service principals and OIDC."""
from datetime import datetime, timedelta, timezone
import hmac
from uuid import UUID

import httpx
import jwt
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import delete, select

from app import mfa, oidc
from app.access_policy import SERVICE_SCOPES
from app.db import get_db
from app.keyring import encrypt_mfa
from app.models import AuditEvent, LoginSession, MfaCredential, OidcFlow, OidcIdentity, ServiceToken, SourceGrant, User
from app.security import (auth_attempts, auth_failed, auth_succeeded, current_user, digest,
                          ensure_source, hash_password, random_token, token_for,
                          trusted_client_ip, verify_password)
from app.service import audit

router = APIRouter()


def now():
    return datetime.now(timezone.utc)


def lock_user(db, uid):
    account = db.scalar(select(User).where(User.id == uid).with_for_update()
                        .execution_options(populate_existing=True))
    if not account:
        raise HTTPException(404, "User not found")
    return account


def own_account(db, user):
    epoch = user.token_epoch
    account = lock_user(db, user.id)
    if not account.enabled or account.is_service or account.token_epoch != epoch:
        raise HTTPException(401, "Account disabled or session revoked")
    return account


def counters(db, user, request):
    return auth_attempts(db, [digest("stepup:account:" + str(user.id)),
                              digest("stepup:ip:" + trusted_client_ip(request) + ":" + str(user.id))])


def reject_stepup(db, rows):
    auth_failed(db, rows)
    raise HTTPException(403, "Password or second factor is incorrect")


def password_ok(account, password):
    return verify_password(password, account.password_hash)


class PasswordProof(BaseModel):
    password: str = Field(min_length=1, max_length=200)


class CodeProof(PasswordProof):
    otp: str = Field(pattern=r"^[0-9]{6}$")


@router.get("/auth/sessions")
def list_sessions(request: Request, user=Depends(current_user), db=Depends(get_db)):
    sessions = db.scalars(select(LoginSession).where(
        LoginSession.user_id == user.id, LoginSession.epoch == user.token_epoch,
        LoginSession.revoked_at.is_(None), LoginSession.expires_at > now()
    ).order_by(LoginSession.created_at.desc()).limit(100)).all()
    return [{"id": str(s.id), "method": s.method, "created_at": s.created_at,
             "expires_at": s.expires_at, "current": s.id == request.state.auth_session_id}
            for s in sessions]


@router.post("/auth/sessions/{session_id}/revoke")
def revoke_session(session_id: UUID, user=Depends(current_user), db=Depends(get_db)):
    account = own_account(db, user)
    session = db.scalar(select(LoginSession).where(LoginSession.id == session_id,
                        LoginSession.user_id == account.id).with_for_update())
    if not session:
        raise HTTPException(404, "Session not found")
    if not session.revoked_at:
        session.revoked_at = now()
        audit(db, account, "security.session_revoked", "LoginSession", session.id)
    db.commit()
    return {"revoked": True}


@router.get("/auth/mfa")
def mfa_status(user=Depends(current_user), db=Depends(get_db)):
    credential = db.get(MfaCredential, user.id)
    return {"enabled": bool(credential and credential.enabled),
            "required": user.role in mfa.mandatory_roles(),
            "pending": bool(credential and not credential.enabled and credential.pending_until and credential.pending_until > now())}


@router.post("/auth/mfa/setup")
def mfa_setup(body: PasswordProof, request: Request, user=Depends(current_user), db=Depends(get_db)):
    rows = counters(db, user, request)
    account = own_account(db, user)
    if not password_ok(account, body.password):
        reject_stepup(db, rows)
    credential = db.get(MfaCredential, account.id)
    if credential and credential.enabled:
        raise HTTPException(409, "MFA already enabled")
    secret = mfa.new_secret()
    try:
        encrypted = encrypt_mfa(secret)
    except RuntimeError:
        raise HTTPException(503, "MFA encryption is not configured") from None
    if not credential:
        credential = MfaCredential(user_id=account.id, encrypted_secret=encrypted)
        db.add(credential)
    credential.encrypted_secret = encrypted
    credential.pending_until = now() + timedelta(minutes=10)
    credential.last_step = None
    auth_succeeded(db, rows)
    audit(db, account, "security.mfa_setup", "User", account.id)
    db.commit()
    return {"secret": secret, "otpauth_uri": mfa.uri(account.username, secret), "expires_in": 600}


@router.post("/auth/mfa/confirm")
def mfa_confirm(body: CodeProof, request: Request, user=Depends(current_user), db=Depends(get_db)):
    rows = counters(db, user, request)
    account = own_account(db, user)
    credential = db.get(MfaCredential, account.id)
    if not credential or credential.enabled or not credential.pending_until or credential.pending_until <= now():
        raise HTTPException(409, "No pending MFA enrollment")
    if not password_ok(account, body.password) or not mfa.consume_code(credential, body.otp):
        reject_stepup(db, rows)
    credential.enabled = True
    credential.pending_until = None
    account.token_epoch += 1
    auth_succeeded(db, rows)
    audit(db, account, "security.mfa_enabled", "User", account.id)
    db.commit()
    return {"enabled": True, "sessions_revoked": True}


@router.post("/auth/mfa/disable")
def mfa_disable(body: CodeProof, request: Request, user=Depends(current_user), db=Depends(get_db)):
    rows = counters(db, user, request)
    account = own_account(db, user)
    if account.role in mfa.mandatory_roles():
        raise HTTPException(403, "MFA is mandatory for this role")
    credential = db.get(MfaCredential, account.id)
    if not credential or not credential.enabled:
        raise HTTPException(409, "MFA is not enabled")
    if not password_ok(account, body.password) or not mfa.consume_code(credential, body.otp):
        reject_stepup(db, rows)
    db.delete(credential)
    account.token_epoch += 1
    auth_succeeded(db, rows)
    audit(db, account, "security.mfa_disabled", "User", account.id)
    db.commit()
    return {"enabled": False, "sessions_revoked": True}


class ServiceBody(BaseModel):
    username: str = Field(min_length=3, max_length=100, pattern=r"^[A-Za-z0-9_.-]+$")


@router.get("/security/accounts")
def security_accounts(user=Depends(current_user), db=Depends(get_db)):
    return [{"id": str(u.id), "username": u.username, "role": u.role,
             "enabled": u.enabled, "is_service": u.is_service} for u in
            db.scalars(select(User).order_by(User.username).limit(200))]


@router.post("/security/accounts", status_code=201)
def create_service(body: ServiceBody, user=Depends(current_user), db=Depends(get_db)):
    account = User(username=body.username, role="auditor", is_service=True,
                   password_hash=hash_password(random_token()))
    db.add(account)
    db.flush()
    audit(db, user, "security.service_created", "User", account.id)
    db.commit()
    return {"id": str(account.id), "is_service": True}


def service_account(db, uid):
    account = lock_user(db, uid)
    if not account.is_service:
        raise HTTPException(403, "Only a service principal can be managed here")
    return account


@router.post("/security/accounts/{user_id}/disable")
def disable_service(user_id: UUID, user=Depends(current_user), db=Depends(get_db)):
    account = service_account(db, user_id)
    if account.enabled:
        account.enabled = False
        account.token_epoch += 1
        audit(db, user, "security.service_disabled", "User", account.id)
    db.commit()
    return {"enabled": False}


@router.post("/security/accounts/{user_id}/enable")
def enable_service(user_id: UUID, user=Depends(current_user), db=Depends(get_db)):
    account = service_account(db, user_id)
    if not account.enabled:
        account.enabled = True
        audit(db, user, "security.service_enabled", "User", account.id)
    db.commit()
    return {"enabled": True}


class TokenBody(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    scopes: list[str] = Field(min_length=1, max_length=12)
    source_ids: list[UUID] = Field(min_length=1, max_length=100)
    ttl_hours: int = Field(ge=1, le=720)


@router.post("/service-accounts/{user_id}/tokens", status_code=201)
def issue_token(user_id: UUID, body: TokenBody, user=Depends(current_user), db=Depends(get_db)):
    # Controller can issue read-only machine credentials for the exact sources
    # that both the controller and separately provisioned service principal hold.
    if set(body.scopes) - SERVICE_SCOPES or len(set(body.scopes)) != len(body.scopes):
        raise HTTPException(400, "Unknown or duplicate scope")
    account = service_account(db, user_id)
    if not account.enabled:
        raise HTTPException(409, "Service principal is disabled")
    source_ids = sorted(set(body.source_ids), key=str)
    grants = set(db.scalars(select(SourceGrant.source_id).where(SourceGrant.user_id == account.id)))
    for source in source_ids:
        ensure_source(db, user, source)
        if source not in grants:
            raise HTTPException(403, "Service principal has no source grant")
    raw = "rxs_" + random_token()
    token = ServiceToken(user_id=account.id, name=body.name, scopes=sorted(body.scopes),
                         source_ids=[str(s) for s in source_ids], issued_by=user.id, epoch=account.token_epoch,
                         token_sha256=digest(raw), expires_at=now() + timedelta(hours=body.ttl_hours))
    db.add(token)
    db.flush()
    audit(db, user, "security.service_token_issued", "ServiceToken", token.id)
    db.commit()
    return {"id": str(token.id), "access_token": raw, "token_type": "bearer",
            "expires_at": token.expires_at}


@router.get("/security/accounts/{user_id}/tokens")
def list_tokens(user_id: UUID, user=Depends(current_user), db=Depends(get_db)):
    # Infrastructure role can inspect lifecycle metadata, not financial source IDs.
    account = db.get(User, user_id)
    if not account or not account.is_service:
        raise HTTPException(404, "Service principal not found")
    return [{"id": str(t.id), "name": t.name, "scopes": t.scopes,
             "created_at": t.created_at, "expires_at": t.expires_at,
             "active": not t.revoked_at and t.expires_at > now() and t.epoch == account.token_epoch and account.enabled}
            for t in db.scalars(select(ServiceToken).where(ServiceToken.user_id == user_id)
                                .order_by(ServiceToken.created_at.desc()).limit(200))]


@router.post("/security/tokens/{token_id}/revoke")
def revoke_token(token_id: UUID, user=Depends(current_user), db=Depends(get_db)):
    token = db.scalar(select(ServiceToken).where(ServiceToken.id == token_id).with_for_update())
    if not token:
        raise HTTPException(404, "Token not found")
    if not token.revoked_at:
        token.revoked_at = now()
        audit(db, user, "security.service_token_revoked", "ServiceToken", token.id)
    db.commit()
    return {"revoked": True}


@router.get("/security/events")
def security_events(limit: int = 100, user=Depends(current_user), db=Depends(get_db)):
    if not 1 <= limit <= 200:
        raise HTTPException(400, "Invalid limit")
    return [{"id": str(e.id), "actor_id": str(e.actor_id) if e.actor_id else None,
             "action": e.action, "at": e.created_at}
            for e in db.scalars(select(AuditEvent).where(AuditEvent.action.like("security.%"),
                    AuditEvent.source_id.is_(None)).order_by(AuditEvent.created_at.desc()).limit(limit))]


class LinkBody(BaseModel):
    subject: str = Field(min_length=1, max_length=255)
    local_login_disabled: bool = False


def oidc_conf():
    conf = oidc.settings()
    if conf is None:
        raise HTTPException(404, "OIDC is not configured")
    return conf


@router.post("/security/accounts/{user_id}/oidc")
def propose_oidc_link(user_id: UUID, body: LinkBody, user=Depends(current_user), db=Depends(get_db)):
    conf = oidc_conf()
    account = lock_user(db, user_id)
    if account.is_service or not account.enabled:
        raise HTTPException(403, "Only enabled human accounts may link OIDC")
    identity = db.get(OidcIdentity, user_id)
    if identity and identity.confirmed:
        raise HTTPException(409, "Confirmed OIDC identity cannot be replaced here")
    if not identity:
        identity = OidcIdentity(user_id=user_id, issuer=conf.issuer, subject=body.subject)
        db.add(identity)
    identity.issuer, identity.subject = conf.issuer, body.subject
    identity.local_login_disabled, identity.confirmed = body.local_login_disabled, False
    audit(db, user, "security.oidc_link_proposed", "User", account.id)
    db.commit()
    return {"pending": True}


class LinkApproval(PasswordProof):
    issuer: str = Field(max_length=500)
    subject: str = Field(min_length=1, max_length=255)
    local_login_disabled: bool = False
    otp: str | None = Field(default=None, pattern=r"^[0-9]{6}$")


@router.post("/auth/oidc/approve")
def approve_oidc_link(body: LinkApproval, request: Request, user=Depends(current_user), db=Depends(get_db)):
    conf = oidc_conf()
    rows = counters(db, user, request)
    account = own_account(db, user)
    identity = db.get(OidcIdentity, account.id)
    if not identity or identity.confirmed or (identity.issuer, identity.subject, identity.local_login_disabled) != (
            body.issuer, body.subject, body.local_login_disabled) or identity.issuer != conf.issuer:
        raise HTTPException(409, "No matching pending OIDC linkage")
    credential = db.get(MfaCredential, account.id)
    if not password_ok(account, body.password) or (
            credential and credential.enabled and not mfa.consume_code(credential, body.otp)):
        reject_stepup(db, rows)
    identity.confirmed = True
    account.token_epoch += 1
    auth_succeeded(db, rows)
    audit(db, account, "security.oidc_link_confirmed", "User", account.id)
    db.commit()
    return {"confirmed": True, "sessions_revoked": True}


@router.post("/auth/oidc/start")
def oidc_start(request: Request, db=Depends(get_db)):
    conf = oidc_conf()
    rows = auth_attempts(db, [digest("oidc:start:" + trusted_client_ip(request))], limit=20)
    db.execute(delete(OidcFlow).where(OidcFlow.expires_at <= now()))
    state, browser_secret, verifier, nonce = (random_token() for _ in range(4))
    db.add(OidcFlow(state_sha256=digest(state), browser_secret_sha256=digest(browser_secret),
                    verifier=verifier, nonce=nonce, config_sha256=conf.fingerprint(),
                    expires_at=now() + timedelta(minutes=5)))
    auth_failed(db, rows)  # each start consumes the burst budget
    return {"authorization_url": oidc.authorization_url(conf, state, nonce, verifier),
            "state": state, "browser_secret": browser_secret, "expires_in": 300}


class OidcCompletion(BaseModel):
    state: str = Field(min_length=43, max_length=43)
    browser_secret: str = Field(min_length=43, max_length=43)
    code: str = Field(min_length=1, max_length=4096)


@router.post("/auth/oidc/complete")
def oidc_complete(body: OidcCompletion, request: Request, db=Depends(get_db)):
    conf = oidc_conf()
    rows = auth_attempts(db, [digest("oidc:complete:" + trusted_client_ip(request))], limit=20)
    flow = db.scalar(select(OidcFlow).where(OidcFlow.state_sha256 == digest(body.state)).with_for_update())
    if (not flow or flow.expires_at <= now() or flow.config_sha256 != conf.fingerprint()
            or not hmac.compare_digest(flow.browser_secret_sha256, digest(body.browser_secret))):
        auth_failed(db, rows)
        raise HTTPException(401, "Invalid OIDC transaction")
    verifier, nonce = flow.verifier, flow.nonce
    db.delete(flow)
    auth_failed(db, rows)  # commit one-time consumption before untrusted remote I/O
    try:
        subject = oidc.exchange(conf, body.code, verifier, nonce)
    except (httpx.HTTPError, jwt.PyJWTError, ValueError, TypeError, KeyError, AttributeError):
        raise HTTPException(401, "OIDC identity verification failed") from None
    identity = db.scalar(select(OidcIdentity).where(
        OidcIdentity.issuer == conf.issuer, OidcIdentity.subject == subject, OidcIdentity.confirmed.is_(True)))
    if not identity:
        raise HTTPException(401, "OIDC identity is not linked")
    account = lock_user(db, identity.user_id)
    if not account.enabled or account.is_service:
        raise HTTPException(401, "Account disabled")
    access_token = token_for(account, db, "oidc")
    audit(db, account, "security.login", "User", account.id, {"method": "oidc"})
    db.commit()
    return {"access_token": access_token, "token_type": "bearer", "role": account.role}
