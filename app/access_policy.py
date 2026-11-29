"""Closed-world HTTP policy; financial object/source checks remain in the handlers."""
ALL = frozenset({"operator", "controller", "analyst", "admin", "auditor"})
HUMAN = ALL | {"security_admin"}
READ = frozenset({"operator", "controller", "auditor"})
CONFIG = READ | {"admin"}
AUDIT = frozenset({"auditor", "controller", "admin"})
ADMIN = frozenset({"admin"})
SECURITY = frozenset({"security_admin"})
OPERATOR = frozenset({"operator"})
CONTROLLER = frozenset({"controller"})
OPERATIONS = OPERATOR | CONTROLLER

PUBLIC = {("POST", "/auth/token"), ("POST", "/auth/oidc/start"), ("POST", "/auth/oidc/complete")}
POLICY = {}


def allow(method, paths, roles, scope=None):
    for path in paths.split():
        key = (method, path)
        if key in POLICY:
            raise RuntimeError("Duplicate access policy")
        POLICY[key] = (roles, scope)


allow("GET", "/auth/sessions /auth/mfa", HUMAN)
allow("POST", "/auth/logout-all /auth/change-password /auth/sessions/{session_id}/revoke "
      "/auth/mfa/setup /auth/mfa/confirm /auth/mfa/disable /auth/oidc/approve", HUMAN)
allow("GET", "/security/accounts /security/accounts/{user_id}/tokens /security/events", SECURITY)
allow("POST", "/security/accounts "
      "/security/accounts/{user_id}/disable /security/accounts/{user_id}/enable "
      "/security/accounts/{user_id}/oidc /security/tokens/{token_id}/revoke", SECURITY)
allow("POST", "/service-accounts/{user_id}/tokens", CONTROLLER)
allow("GET", "/sources", ALL, "sources:read")
allow("GET", "/periods", ALL, "periods:read")
allow("GET", "/reports/period/{period_id}", ALL, "reports:read")
allow("GET", "/records", READ, "records:read")
allow("GET", "/issues", READ, "issues:read")
allow("GET", "/match-groups/{group_id}", READ, "groups:read")
allow("GET", "/exports/records.csv", READ)
allow("GET", "/imports/{batch_id}/file /imports/rejections/{rejection_id}/file", CONFIG)
allow("GET", "/profiles /rules", CONFIG)
allow("GET", "/audit /periods/{period_id}/snapshots", AUDIT)
allow("GET", "/admin/users /admin/grants /admin/metrics", ADMIN)
allow("POST", "/sources /profiles /periods /rules /admin/users /admin/users/{user_id}/reset-password "
      "/admin/users/{user_id}/disable /admin/users/{user_id}/enable /admin/grants /admin/grants/revoke", ADMIN)
allow("POST", "/imports/preview /imports/commit /match-groups", OPERATOR)
allow("POST", "/reconciliation/run /reconciliation/jobs/{job_id}/retry /issues/{issue_id}/assign "
      "/issues/{issue_id}/resolve", OPERATIONS)
allow("GET", "/reconciliation/jobs/{job_id}", OPERATIONS | ADMIN)
allow("POST", "/match-groups/{group_id}/approve /match-groups/{group_id}/cancel "
      "/periods/{period_id}/close /periods/{period_id}/reopen", CONTROLLER)

SERVICE_SCOPES = frozenset(scope for _, scope in POLICY.values() if scope)
ENROLLMENT_ROUTES = {("POST", path) for path in
                     ("/auth/mfa/setup", "/auth/mfa/confirm", "/auth/logout-all",
                      "/auth/sessions/{session_id}/revoke", "/auth/change-password")} | {
                         ("GET", "/auth/sessions"), ("GET", "/auth/mfa")}
