"""Persistent sessions, MFA, service principals and explicitly linked OIDC identities."""
import sqlalchemy as sa
from alembic import op
from app.models import LoginSession, MfaCredential, ServiceToken, OidcIdentity, OidcFlow

revision = "0007_enterprise_security"
down_revision = "0006_worker_reliability"
branch_labels = None
depends_on = None

TABLES = (LoginSession, MfaCredential, ServiceToken, OidcIdentity, OidcFlow)


def upgrade():
    bind = op.get_bind()
    if "is_service" not in {c["name"] for c in sa.inspect(bind).get_columns("users")}:
        op.add_column("users", sa.Column("is_service", sa.Boolean(), nullable=False,
                                        server_default=sa.false()))
    for model in TABLES:
        model.__table__.create(bind, checkfirst=True)


def downgrade():
    # Reverting would silently remove MFA enforcement and service identity state.
    raise RuntimeError("Security schema cannot be downgraded safely; restore a verified previous backup")
