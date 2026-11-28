"""Durable job retry scheduling and independent heartbeat leases."""
import sqlalchemy as sa
from alembic import op

revision = "0006_worker_reliability"
down_revision = "0005_performance"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    columns = {c["name"] for c in sa.inspect(bind).get_columns("reconcile_jobs")}
    if "available_at" not in columns:
        op.add_column("reconcile_jobs", sa.Column("available_at", sa.DateTime(timezone=True)))
    if "retry_count" not in columns:
        op.add_column("reconcile_jobs", sa.Column("retry_count", sa.Integer(),
                      nullable=False, server_default=sa.text("0")))
    if "ix_jobs_dispatch" not in {i["name"] for i in sa.inspect(bind).get_indexes("reconcile_jobs")}:
        op.create_index("ix_jobs_dispatch", "reconcile_jobs", ["state", "available_at", "created_at"])
    if not sa.inspect(bind).has_table("reconcile_job_leases"):
        op.create_table(
            "reconcile_job_leases",
            sa.Column("job_id", sa.Uuid(), sa.ForeignKey("reconcile_jobs.id", ondelete="CASCADE"),
                      primary_key=True),
            sa.Column("token", sa.Uuid(), nullable=False),
            sa.Column("heartbeat_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        )


def downgrade():
    # Never silently discard scheduled retries or running lease state.
    bind = op.get_bind()
    pending = bind.execute(sa.text("SELECT count(*) FROM reconcile_jobs WHERE state IN "
                                  "('running','dead_letter') OR available_at IS NOT NULL")).scalar()
    if pending:
        raise RuntimeError("Resolve scheduled, dead-letter and running jobs before downgrade")
    op.drop_table("reconcile_job_leases")
    op.drop_index("ix_jobs_dispatch", table_name="reconcile_jobs")
    op.drop_column("reconcile_jobs", "retry_count")
    op.drop_column("reconcile_jobs", "available_at")
