"""The last scan of each image."""

import sqlalchemy as sa
from alembic import op

revision = "0001_image_scans"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "plugin_trivy__image_scans",
        sa.Column("digest", sa.String(71), primary_key=True),
        sa.Column("image", sa.Text(), nullable=False),
        sa.Column("report", sa.Text(), nullable=False),
        sa.Column("vulnerabilities", sa.JSON(), nullable=False),
        sa.Column("duration_seconds", sa.Float(), nullable=False),
        sa.Column("scanned_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("full_scanned_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_plugin_trivy__image_scans_scanned_at", "plugin_trivy__image_scans", ["scanned_at"])


def downgrade() -> None:
    op.drop_table("plugin_trivy__image_scans")
