"""HTTP acceptance against the optional enterprise Compose profile (synthetic only)."""
import os
import time
import httpx
from app.mfa import totp


def main():
    password = os.environ["CI_ENTERPRISE_PASSWORD"]
    with httpx.Client(base_url="http://127.0.0.1:8000", timeout=15) as client:
        login = {"username": "ci-security-admin", "password": password}
        response = client.post("/api/v1/auth/token", json=login)
        assert response.status_code == 200
        initial = response.json()
        assert initial["mfa_enrollment_required"]
        headers = {"Authorization": "Bearer " + initial["access_token"]}
        assert client.get("/api/v1/security/accounts", headers=headers).status_code == 403
        setup = client.post("/api/v1/auth/mfa/setup", headers=headers, json={"password": password})
        assert setup.status_code == 200
        secret = setup.json()["secret"]
        step = int(time.time()) // 30
        confirm = client.post("/api/v1/auth/mfa/confirm", headers=headers,
                              json={"password": password, "otp": totp(secret, step)})
        assert confirm.status_code == 200
        assert client.get("/api/v1/auth/sessions", headers=headers).status_code == 401
        response = client.post("/api/v1/auth/token", json={**login, "otp": totp(secret, step + 1)})
        assert response.status_code == 200
        headers = {"Authorization": "Bearer " + response.json()["access_token"]}
        assert client.get("/api/v1/security/accounts", headers=headers).status_code == 200
        assert client.get("/api/v1/sources", headers=headers).status_code == 403
        assert client.post("/api/v1/auth/logout-all", headers=headers).status_code == 200
        assert client.get("/api/v1/security/accounts", headers=headers).status_code == 401
    print("enterprise_profile_verified: MFA, session fencing, segregated role (no secrets)")


if __name__ == "__main__":
    main()
