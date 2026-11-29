"""RFC 6238 TOTP, with replay fencing in the locked credential row."""
import base64
import hashlib
import hmac
import os
import secrets
import time
from urllib.parse import quote, urlencode

from app.keyring import decrypt_mfa

ROLES = {"operator", "controller", "analyst", "admin", "auditor", "security_admin"}


def mandatory_roles():
    raw = os.getenv("MFA_REQUIRED_ROLES", "")
    roles = {item.strip() for item in raw.split(",") if item.strip()}
    if roles - ROLES:
        raise RuntimeError("Unknown role in MFA_REQUIRED_ROLES")
    # Security administrators are privileged and must always enroll or use SSO.
    return roles | {"security_admin"}


def new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def totp(secret, step):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.digest(key, step.to_bytes(8, "big"), hashlib.sha1)
    offset = digest[-1] & 15
    number = int.from_bytes(digest[offset:offset + 4], "big") & 0x7fffffff
    return f"{number % 1_000_000:06d}"


def consume_code(credential, code, now=None):
    if not isinstance(code, str) or len(code) != 6 or not code.isascii() or not code.isdigit():
        return False
    step = int(time.time() if now is None else now) // 30
    secret = decrypt_mfa(credential.encrypted_secret)
    for candidate in (step, step - 1, step + 1):
        if candidate >= 0 and (credential.last_step is None or candidate > credential.last_step):
            if hmac.compare_digest(code, totp(secret, candidate)):
                credential.last_step = candidate
                return True
    return False


def uri(username, secret):
    return "otpauth://totp/" + quote("ReconcileX:" + username, safe="") + "?" + urlencode({
        "secret": secret, "issuer": "ReconcileX", "algorithm": "SHA1", "digits": 6, "period": 30,
    })
