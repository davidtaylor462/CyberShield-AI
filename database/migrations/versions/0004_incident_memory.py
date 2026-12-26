"""Incidents the owner has marked (milestone 4)."""

from alembic import op

revision = "0004"
down_revision = "0003"


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS vector")
    op.execute("""CREATE TABLE incident_memory (
        id uuid PRIMARY KEY,
        investigation_id uuid UNIQUE REFERENCES investigations(id),
        scope text NOT NULL DEFAULT 'live',
        simulated boolean NOT NULL,
        outcome text NOT NULL CHECK (outcome IN ('real_attack', 'false_alarm')),
        note text,
        facts text[] NOT NULL,
        content jsonb NOT NULL,
        embedding vector(384),
        marked_at timestamptz NOT NULL DEFAULT now())""")


def downgrade() -> None:
    op.execute("DROP TABLE incident_memory")
