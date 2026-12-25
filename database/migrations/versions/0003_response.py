"""Response actions and the simulated environment (milestone 2)."""

from alembic import op

revision = "0003"
down_revision = "0002"

STATUSES = "'queued', 'running', 'completed', 'completed_partial', 'failed'"


def _status_check(statuses: str) -> None:
    op.execute("ALTER TABLE investigations DROP CONSTRAINT investigations_status_check")
    op.execute(
        "ALTER TABLE investigations ADD CONSTRAINT investigations_status_check "
        f"CHECK (status IN ({statuses}))"
    )


def upgrade() -> None:
    op.execute("""CREATE TABLE response_actions (
        id uuid PRIMARY KEY,
        investigation_id uuid NOT NULL REFERENCES investigations(id),
        candidate_id text NOT NULL,
        position integer NOT NULL,
        action text NOT NULL,
        target_type text NOT NULL,
        target text NOT NULL,
        evidence_ids text[] NOT NULL,
        inventory text,
        criticality integer,
        other_events integer,
        recommended boolean,
        reason text,
        decision text CHECK (decision IN ('approve', 'reject')),
        note text,
        decided_at timestamptz,
        execution_status text CHECK (execution_status IN ('done', 'already_in_place', 'failed')),
        execution_error text,
        executed_at timestamptz,
        verification text CHECK (verification IN ('verified', 'not_verified')),
        verified_at timestamptz,
        created_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (investigation_id, candidate_id))""")
    op.execute("""CREATE TABLE environment_state (
        target_type text NOT NULL,
        target text NOT NULL,
        property text NOT NULL,
        action_id uuid NOT NULL REFERENCES response_actions(id),
        set_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (target_type, target, property))""")
    op.execute("ALTER TABLE assets ADD COLUMN responds boolean NOT NULL DEFAULT true")
    _status_check(f"{STATUSES}, 'awaiting_approval'")


def downgrade() -> None:
    _status_check(STATUSES)
    op.execute("ALTER TABLE assets DROP COLUMN responds")
    op.execute("DROP TABLE environment_state")
    op.execute("DROP TABLE response_actions")
