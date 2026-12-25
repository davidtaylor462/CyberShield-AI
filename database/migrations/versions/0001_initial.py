"""Initial schema (docs/database.md)."""

from alembic import op

revision = "0001"
down_revision = None

TABLES = [
    """CREATE TABLE alerts (
        id uuid PRIMARY KEY,
        source text NOT NULL,
        external_id text NOT NULL,
        severity text NOT NULL,
        occurred_at timestamptz NOT NULL,
        received_at timestamptz NOT NULL DEFAULT now(),
        payload jsonb NOT NULL,
        UNIQUE (source, external_id))""",
    """CREATE TABLE investigations (
        id uuid PRIMARY KEY,
        alert_id uuid NOT NULL REFERENCES alerts(id),
        status text NOT NULL DEFAULT 'queued' CHECK (status IN
            ('queued', 'running', 'completed', 'completed_partial', 'failed')),
        verdict text,
        confidence text,
        risk_score integer,
        severity text,
        error text,
        created_at timestamptz NOT NULL DEFAULT now(),
        finished_at timestamptz)""",
    """CREATE TABLE evidence (
        investigation_id uuid NOT NULL REFERENCES investigations(id),
        id text NOT NULL,
        kind text NOT NULL,
        category text NOT NULL,
        observed_at timestamptz,
        summary text NOT NULL,
        data jsonb NOT NULL,
        PRIMARY KEY (investigation_id, id))""",
    """CREATE TABLE findings (
        id uuid PRIMARY KEY,
        investigation_id uuid NOT NULL REFERENCES investigations(id),
        agent text NOT NULL,
        statement text NOT NULL,
        basis text NOT NULL,
        confidence text NOT NULL,
        evidence_ids text[] NOT NULL)""",
    """CREATE TABLE agent_runs (
        id uuid PRIMARY KEY,
        investigation_id uuid NOT NULL REFERENCES investigations(id),
        agent text NOT NULL,
        model text NOT NULL,
        input_tokens integer NOT NULL,
        output_tokens integer NOT NULL,
        latency_ms integer NOT NULL,
        stop_reason text,
        error text,
        started_at timestamptz NOT NULL DEFAULT now())""",
    """CREATE TABLE reports (
        investigation_id uuid PRIMARY KEY REFERENCES investigations(id),
        content jsonb NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now())""",
    """CREATE TABLE audit_log (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        at timestamptz NOT NULL DEFAULT now(),
        actor text NOT NULL,
        action text NOT NULL,
        object_type text NOT NULL,
        object_id text NOT NULL,
        detail jsonb NOT NULL DEFAULT '{}')""",
    """CREATE TABLE log_events (
        id text PRIMARY KEY,
        occurred_at timestamptz NOT NULL,
        category text NOT NULL,
        user_name text,
        host text,
        source_ip text,
        message text NOT NULL,
        data jsonb NOT NULL DEFAULT '{}')""",
    "CREATE INDEX log_events_time ON log_events (occurred_at)",
    "CREATE INDEX log_events_user ON log_events (user_name)",
    "CREATE INDEX log_events_ip ON log_events (source_ip)",
    """CREATE TABLE assets (
        name text PRIMARY KEY,
        type text NOT NULL CHECK (type IN ('user', 'host')),
        owner text,
        criticality integer NOT NULL CHECK (criticality BETWEEN 1 AND 4),
        privilege integer NOT NULL CHECK (privilege BETWEEN 0 AND 2))""",
]


def upgrade() -> None:
    for statement in TABLES:
        op.execute(statement)


def downgrade() -> None:
    for name in (
        "assets",
        "log_events",
        "audit_log",
        "reports",
        "agent_runs",
        "findings",
        "evidence",
        "investigations",
        "alerts",
    ):
        op.execute(f"DROP TABLE {name}")
