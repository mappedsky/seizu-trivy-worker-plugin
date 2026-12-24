"""The platform each image was last asked to be scanned for."""

import sqlalchemy as sa
from alembic import op

revision = "0004_requested_platforms"
down_revision = "0003_reasons"
branch_labels = None
depends_on = None

_TABLE = "plugin_trivy__image_scans"


def upgrade() -> None:
    op.add_column(_TABLE, sa.Column("requested_platform", sa.Text, nullable=True))


def downgrade() -> None:
    op.drop_column(_TABLE, "requested_platform")
