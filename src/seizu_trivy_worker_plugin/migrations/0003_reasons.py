"""Why the last attempt to scan each image failed or was refused."""

import sqlalchemy as sa
from alembic import op

revision = "0003_reasons"
down_revision = "0002_last_attempts"
branch_labels = None
depends_on = None

_TABLE = "plugin_trivy__image_scans"


def upgrade() -> None:
    op.add_column(_TABLE, sa.Column("reason", sa.String(32), nullable=True))


def downgrade() -> None:
    op.drop_column(_TABLE, "reason")
