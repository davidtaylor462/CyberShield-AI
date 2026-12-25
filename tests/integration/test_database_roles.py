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
