"""Keep cloud resource type separate from Inventory asset class."""

import sqlalchemy as sa
from alembic import op

revision = "012"
down_revision = "011"
branch_labels = None
depends_on = None


def upgrade():
    for table in ("findings", "findings_staging"):
        op.add_column(table, sa.Column("cloud_resource_type", sa.Text(), nullable=True))
    op.create_index("ix_findings_tenable_asset_id", "findings", ["tenable_asset_id"])


def downgrade():
    op.drop_index("ix_findings_tenable_asset_id", table_name="findings")
    for table in ("findings_staging", "findings"):
        op.drop_column(table, "cloud_resource_type")
