"""How the last attempt to scan each image ended, also for images never scanned successfully."""

import sqlalchemy as sa
from alembic import op

revision = "0002_last_attempts"
down_revision = "0001_image_scans"
branch_labels = None
depends_on = None

_TABLE = "plugin_trivy__image_scans"
_INDEX = "ix_plugin_trivy__image_scans_last_attempted_at"
# Of the last completed scan, which an image may not have.
_COMPLETED = {
    "report": sa.Text(),
    "vulnerabilities": sa.JSON(),
    "duration_seconds": sa.Float(),
    "scanned_at": sa.DateTime(timezone=True),
}


def upgrade() -> None:
    with op.batch_alter_table(_TABLE) as table:
        # The defaults are right for a worker of the previous version, which records only
        # completed scans, and knows neither column.
        table.add_column(sa.Column("status", sa.String(16), nullable=False, server_default="completed"))
        table.add_column(
            sa.Column("last_attempted_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now())
        )
        for name, column_type in _COMPLETED.items():
            table.alter_column(name, existing_type=column_type, nullable=True)
    op.execute(f"UPDATE {_TABLE} SET last_attempted_at = scanned_at")  # noqa: S608
    op.create_index(_INDEX, _TABLE, ["last_attempted_at"])


def downgrade() -> None:
    op.drop_index(_INDEX, _TABLE)
    op.execute(f"DELETE FROM {_TABLE} WHERE scanned_at IS NULL")  # noqa: S608
    with op.batch_alter_table(_TABLE) as table:
        for name, column_type in _COMPLETED.items():
            table.alter_column(name, existing_type=column_type, nullable=False)
        table.drop_column("last_attempted_at")
        table.drop_column("status")
