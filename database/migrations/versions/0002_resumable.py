"""Mark investigations that the API must not pick up after a restart."""

from alembic import op

revision = "0002"
down_revision = "0001"


def upgrade() -> None:
    op.execute("ALTER TABLE investigations ADD COLUMN resumable boolean NOT NULL DEFAULT true")


def downgrade() -> None:
    op.execute("ALTER TABLE investigations DROP COLUMN resumable")
