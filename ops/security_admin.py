"""Offline security administration. Run only from the trusted deployment host."""
import argparse
import getpass
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select

from app.db import SessionLocal
from app.keyring import decrypt_mfa, encrypt_mfa, read_keyring
from app.models import AuthAttempt, LoginSession, MfaCredential, OidcFlow, OidcIdentity, ServiceToken, User
from app.security import hash_password
from app.service import audit
from reconcilex_config import secret_value


def bootstrap(username):
    if not 3 <= len(username) <= 100:
        raise RuntimeError("Invalid username length")
    read_keyring("MFA_KEYRING", required=True, fernet=True)
    password = secret_value("BOOTSTRAP_PASSWORD")
    if password is None:
        password = getpass.getpass("New security administrator password: ")
        if password != getpass.getpass("Confirm password: "):
            raise RuntimeError("Passwords do not match")
    if not 12 <= len(password) <= 200:
        raise RuntimeError("Password must contain 12–200 characters")
    with SessionLocal.begin() as db:
        if db.scalar(select(User.id).where(User.username == username)):
            raise RuntimeError("Username already exists; will not overwrite")
        account = User(username=username, role="security_admin", password_hash=hash_password(password))
        db.add(account)
        db.flush()
        audit(db, None, "security.bootstrap", "User", account.id)
    print("Security administrator created. Enroll TOTP before using privileged routes.")


def reencrypt():
    active, _ = read_keyring("MFA_KEYRING", required=True, fernet=True)
    count = 0
    with SessionLocal.begin() as db:
        # Same lock order as login/enrollment: account first, credential second.
        accounts = db.scalars(select(User).where(User.id.in_(
            select(MfaCredential.user_id))).order_by(User.id).with_for_update()).all()
        for account in accounts:
            item = db.get(MfaCredential, account.id)
            if item and not item.encrypted_secret.startswith(active + "."):
                item.encrypted_secret = encrypt_mfa(decrypt_mfa(item.encrypted_secret))
                count += 1
        audit(db, None, "security.mfa_keys_rotated", "Security", "keyring", {"count": count})
    print(f"Re-encrypted {count} MFA credentials; retain prior keys until backup retention expires.")


def recover_account(username, confirmation, mode):
    if confirmation != username:
        raise RuntimeError("Explicit matching --confirm-username is required")
    with SessionLocal.begin() as db:
        account = db.scalar(select(User).where(User.username == username).with_for_update())
        if not account or account.is_service:
            raise RuntimeError("Human account not found")
        if mode == "reset-mfa":
            item = db.get(MfaCredential, account.id)
        else:
            item = db.get(OidcIdentity, account.id)
        if item:
            db.delete(item)
        account.token_epoch += 1
        audit(db, None, "security.offline_" + mode.replace("-", "_"), "User", account.id)
    print("Recovery action recorded; all prior sessions revoked. Re-enroll before privileged use.")


def prune():
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=30)
    with SessionLocal.begin() as db:
        counts = {}
        for model, condition in [
            (LoginSession, LoginSession.expires_at < cutoff),
            (ServiceToken, ServiceToken.expires_at < cutoff),
            (OidcFlow, OidcFlow.expires_at < now),
            (AuthAttempt, AuthAttempt.window_start < cutoff),
        ]:
            counts[model.__tablename__] = db.execute(delete(model).where(condition)).rowcount
        audit(db, None, "security.expired_state_pruned", "Security", "auth", counts)
    print("Expired authentication state pruned; immutable audit retained.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    new = sub.add_parser("bootstrap")
    new.add_argument("--username", required=True)
    sub.add_parser("reencrypt-mfa")
    sub.add_parser("prune")
    for name in ("reset-mfa", "unlink-oidc"):
        recovery = sub.add_parser(name)
        recovery.add_argument("--username", required=True)
        recovery.add_argument("--confirm-username", required=True)
    args = parser.parse_args()
    if args.command == "bootstrap":
        bootstrap(args.username)
    elif args.command == "reencrypt-mfa":
        reencrypt()
    elif args.command == "prune":
        prune()
    else:
        recover_account(args.username, args.confirm_username, args.command)


if __name__ == "__main__":
    main()
