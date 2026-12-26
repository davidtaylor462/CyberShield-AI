import psycopg
import pytest
from psycopg.errors import InsufficientPrivilege

from tests.conftest import plain


@pytest.fixture
def app_conn(clean, urls):
    with psycopg.connect(plain(urls["app"]), autocommit=True) as conn:
        yield conn


@pytest.fixture
def tools_conn(clean, urls):
    with psycopg.connect(plain(urls["tools"]), autocommit=True) as conn:
        yield conn


@pytest.mark.parametrize("sql", ["UPDATE audit_log SET actor = 'x'", "DELETE FROM audit_log"])
def test_app_role_cannot_change_audit_log(app_conn, sql):
    with pytest.raises(InsufficientPrivilege):
        app_conn.execute(sql)


def test_tools_role_reads_telemetry(tools_conn):
    tools_conn.execute("SELECT * FROM log_events")
    tools_conn.execute("SELECT * FROM assets")


@pytest.mark.parametrize(
    "sql",
    [
        "INSERT INTO assets (name, type, criticality, privilege) VALUES ('x', 'host', 1, 0)",
        "SELECT * FROM alerts",
    ],
)
def test_tools_role_can_do_nothing_else(tools_conn, sql):
    with pytest.raises(InsufficientPrivilege):
        tools_conn.execute(sql)


@pytest.fixture
def responder_conn(clean, urls):
    with psycopg.connect(plain(urls["responder"]), autocommit=True) as conn:
        yield conn


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE response_actions SET target = 'x'",
        "UPDATE response_actions SET action = 'x'",
        "UPDATE response_actions SET evidence_ids = '{}'",
        "DELETE FROM response_actions",
        "INSERT INTO environment_state (target_type, target, property, action_id) "
        "VALUES ('host', 'h', 'isolated', gen_random_uuid())",
        "UPDATE environment_state SET target = 'x'",
    ],
)
def test_app_role_cannot_rewrite_actions_or_apply_them(app_conn, sql):
    with pytest.raises(InsufficientPrivilege):
        app_conn.execute(sql)


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE response_actions SET decision = 'approve'",
        "SELECT * FROM alerts",
        "DELETE FROM environment_state",
    ],
)
def test_responder_can_only_apply(responder_conn, sql):
    with pytest.raises(InsufficientPrivilege):
        responder_conn.execute(sql)


def test_only_the_app_reads_incident_memory(app_conn, tools_conn, responder_conn):
    app_conn.execute("SELECT * FROM incident_memory")
    for conn in (tools_conn, responder_conn):
        with pytest.raises(InsufficientPrivilege):
            conn.execute("SELECT * FROM incident_memory")
