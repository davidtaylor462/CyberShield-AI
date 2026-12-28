"""Alerts that arrive on their own (milestone 5)."""

from alembic import op

revision = "0005"
down_revision = "0004"


def upgrade() -> None:
    op.execute("""CREATE TABLE intake_groups (
        id uuid PRIMARY KEY,
        key text NOT NULL,
        level integer NOT NULL,
        alert jsonb NOT NULL,
        first_seen timestamptz NOT NULL,
        status text NOT NULL DEFAULT 'waiting'
            CHECK (status IN ('waiting', 'started', 'expired')),
        escalation boolean NOT NULL DEFAULT false,
        started_at timestamptz,
        investigation_id uuid REFERENCES investigations(id))""")
    op.execute("CREATE INDEX intake_groups_key ON intake_groups (key, first_seen)")
    op.execute("""CREATE TABLE intake_counters (
        name text PRIMARY KEY,
        value bigint NOT NULL)""")


def downgrade() -> None:
    op.execute("DROP TABLE intake_counters")
    op.execute("DROP TABLE intake_groups")
