"""Add indexes for scoped record keysets and reconciliation reports.

Revision ID: 0005_performance
Revises: 0004_session_epoch
"""
from alembic import op
import sqlalchemy as sa

revision = "0005_performance"
down_revision = "0004_session_epoch"
branch_labels = None
depends_on = None

INDEXES = (
    ("records", "ix_records_scope_date_id", ("source_id", "period_id", "booked_date", "id")),
    ("records", "ix_records_scope_kind_date_id", ("source_id", "period_id", "kind", "booked_date", "id")),
    ("match_groups", "ix_match_scope_state", ("period_id", "source_id", "state")),
    ("reconcile_issues", "ix_issue_scope_state_record", ("period_id", "source_id", "state", "record_id")),
)


def upgrade():
    # Fresh installs use current ORM metadata in revision 0001.
    for table, name, columns in INDEXES:
        existing = {index["name"] for index in sa.inspect(op.get_bind()).get_indexes(table)}
        if name not in existing:
            op.create_index(name, table, list(columns))


def downgrade():
    for table, name, _ in reversed(INDEXES):
        op.drop_index(name, table_name=table)
