"""Read fresh, independently rotated signing/encryption keys from secret files."""
import json
import re
from cryptography.fernet import Fernet, InvalidToken
from reconcilex_config import secret_value

KEY_ID = re.compile(r"^[A-Za-z0-9_-]{1,40}$")


def read_keyring(name, *, required=False, fernet=False):
    raw = secret_value(name, required=required)
    if not raw:
        return None
    try:
        obj = json.loads(raw)
        if set(obj) != {"active", "keys"} or not isinstance(obj["keys"], dict):
            raise ValueError
        active, keys = obj["active"], obj["keys"]
        if not isinstance(active, str) or active not in keys or not 1 <= len(keys) <= 8:
            raise ValueError
        for kid, key in keys.items():
            if not isinstance(kid, str) or not KEY_ID.fullmatch(kid) or not isinstance(key, str):
                raise ValueError
            if fernet:
                Fernet(key.encode("ascii"))
            elif len(key.encode("utf-8")) < 32:
                raise ValueError
        if len(set(keys.values())) != len(keys):
            raise ValueError
        return active, keys
    except (TypeError, KeyError, ValueError, UnicodeError, AttributeError):
        raise RuntimeError(f"Invalid {name} structure or key") from None


def signing_keys():
    ring = read_keyring("JWT_KEYRING")
    if ring:
        if secret_value("JWT_SECRET"):
            raise RuntimeError("Use JWT_KEYRING or JWT_SECRET, not both")
        return ring
    secret = secret_value("JWT_SECRET", required=True)
    if not secret or len(secret) < 32:
        raise RuntimeError("JWT_SECRET must be set and contain at least 32 characters")
    return "default", {"default": secret}


def encrypt_mfa(secret):
    active, keys = read_keyring("MFA_KEYRING", required=True, fernet=True)
    return active + "." + Fernet(keys[active].encode()).encrypt(secret.encode()).decode()


def decrypt_mfa(value):
    _, keys = read_keyring("MFA_KEYRING", required=True, fernet=True)
    try:
        kid, token = value.split(".", 1)
        return Fernet(keys[kid].encode()).decrypt(token.encode()).decode()
    except (KeyError, ValueError, InvalidToken, UnicodeError):
        raise RuntimeError("MFA credential cannot be decrypted") from None
