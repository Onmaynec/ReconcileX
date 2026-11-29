"""Single configured OIDC issuer; authorization code + PKCE, no auto-provisioning."""
import base64
import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass
from urllib.parse import urlencode, urlsplit

import httpx
import jwt
from reconcilex_config import secret_value


@dataclass(frozen=True)
class Settings:
    issuer: str
    client_id: str
    client_secret: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    redirect_uri: str
    required_acr: str

    def fingerprint(self):
        # Configuration changes invalidate in-flight login flows; no plaintext secret persisted.
        return hashlib.sha256(json.dumps(self.__dict__, sort_keys=True).encode()).hexdigest()


def https_url(value, *, query=False):
    try:
        parts = urlsplit(value)
        if (parts.scheme != "https" or not parts.hostname or parts.username or parts.password
                or parts.fragment or (parts.query and not query) or len(value) > 500):
            raise ValueError
        return value
    except (TypeError, ValueError):
        raise RuntimeError("OIDC endpoints must be explicit HTTPS URLs without credentials") from None


def settings():
    if os.getenv("OIDC_ENABLED", "0") == "0":
        return None
    if os.getenv("OIDC_ENABLED") != "1":
        raise RuntimeError("OIDC_ENABLED must be 0 or 1")
    values = {key: os.getenv("OIDC_" + key.upper(), "") for key in (
        "issuer", "client_id", "authorization_endpoint", "token_endpoint",
        "jwks_uri", "redirect_uri", "required_acr")}
    if any(not value or len(value) > 500 for value in values.values()):
        raise RuntimeError("OIDC requires explicit issuer/endpoints/client/redirect and MFA assurance ACR")
    for name in ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri", "redirect_uri"):
        values[name] = https_url(values[name])
    return Settings(**values, client_secret=secret_value("OIDC_CLIENT_SECRET", required=True))


def challenge(verifier):
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")


def authorization_url(conf, state, nonce, verifier):
    return conf.authorization_endpoint + "?" + urlencode({
        "response_type": "code", "scope": "openid", "client_id": conf.client_id,
        "redirect_uri": conf.redirect_uri, "state": state, "nonce": nonce,
        "code_challenge": challenge(verifier), "code_challenge_method": "S256",
        "acr_values": conf.required_acr,
    })


def json_response(client, method, url, **kwargs):
    with client.stream(method, url, **kwargs) as response:
        response.raise_for_status()
        chunks, total = [], 0
        for chunk in response.iter_bytes():
            total += len(chunk)
            if total > 262144:
                raise ValueError("OIDC response exceeds limit")
            chunks.append(chunk)
        result = json.loads(b"".join(chunks))
    if not isinstance(result, dict):
        raise ValueError("OIDC response is not a JSON object")
    return result


def exchange(conf, code, verifier, nonce):
    """No redirects, caller-controlled URLs, discovery, email linking or arbitrary JOSE algorithms."""
    ca = os.getenv("OIDC_CA_BUNDLE") or True
    with httpx.Client(timeout=10.0, follow_redirects=False, trust_env=False, verify=ca) as client:
        reply = json_response(client, "POST", conf.token_endpoint,
                              auth=(conf.client_id, conf.client_secret),
                              data={"grant_type": "authorization_code", "code": code,
                                    "redirect_uri": conf.redirect_uri, "code_verifier": verifier})
        raw = reply.get("id_token")
        if not isinstance(raw, str) or len(raw) > 16384:
            raise ValueError("Invalid ID token")
        header = jwt.get_unverified_header(raw)
        if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str):
            raise jwt.InvalidTokenError("Invalid ID token header")
        jwks = json_response(client, "GET", conf.jwks_uri)
    matches = [key for key in jwks.get("keys", []) if isinstance(key, dict) and
               key.get("kid") == header["kid"] and key.get("kty") == "RSA" and
               key.get("use", "sig") == "sig" and key.get("alg", "RS256") == "RS256" and
               "verify" in key.get("key_ops", ["verify"])]
    if len(matches) != 1:
        raise jwt.InvalidTokenError("Unknown/ambiguous signing key")
    key = jwt.PyJWK.from_dict(matches[0], algorithm="RS256").key
    if key.key_size < 2048:
        raise jwt.InvalidTokenError("Insufficient RSA key size")
    claims = jwt.decode(raw, key, algorithms=["RS256"], audience=conf.client_id,
                        issuer=conf.issuer, leeway=30,
                        options={"require": ["iss", "aud", "sub", "exp", "iat", "nonce", "acr"]})
    if (not isinstance(claims["nonce"], str) or not hmac.compare_digest(claims["nonce"], nonce)
            or claims["acr"] != conf.required_acr
            or not isinstance(claims["sub"], str) or not 1 <= len(claims["sub"]) <= 255
            or type(claims["iat"]) is not int or time.time() - claims["iat"] > 600):
        raise jwt.InvalidTokenError("Invalid identity assurance, nonce or age")
    if (isinstance(claims["aud"], list) and len(claims["aud"]) > 1 and
            claims.get("azp") != conf.client_id) or (
            "azp" in claims and claims["azp"] != conf.client_id):
        raise jwt.InvalidTokenError("Invalid authorized party")
    return claims["sub"]
