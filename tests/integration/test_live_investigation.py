"""An alert from Wazuh, investigated without anyone submitting it."""

from datetime import timedelta

from intelligence.intake.rules import Limits
from orchestration.intake import Intake
from tests.integration.test_marks import api, run  # noqa: F401  (api is a fixture)
from tests.wazuh import line


async def investigate(api, *messages):  # noqa: F811
    intake = Intake(api.app.state.engine, Limits(settle=timedelta(0)))
    for message in messages:
        await intake.accept(message)
    [investigation] = await intake.start_due()
    api.app.state.runner.start(investigation)
    await api.app.state.runner.wait_idle()
    detail = (await api.get(f"/api/investigations/{investigation}")).json()
    report = (await api.get(f"/api/investigations/{investigation}/report")).json()
    return detail, report


def event_ids(report):
    return {item["data"]["id"] for item in report["evidence"] if item["kind"] == "log_event"}


ALERT = line(id="9.9", level=10, description="sshd: brute force")


async def test_events_sharing_only_the_host_are_evidence(api):  # noqa: F811
    other = line(id="9.1", level=3, user=None, ip=None)
    _, report = await investigate(api, other, ALERT)
    assert event_ids(report) == {"wz-9.1", "wz-9.9"}


async def test_at_most_fifty_related_events_highest_first(api):  # noqa: F811
    low = [line(id=f"1.{n}", level=3) for n in range(60)]
    _, report = await investigate(api, line(id="2.1", level=8), *low, ALERT)
    # The model's own search finds up to 50 more, so only check what code must include.
    assert {"wz-9.9", "wz-2.1"} <= event_ids(report)


async def test_related_events_are_capped_and_ordered(api):  # noqa: F811
    from sqlalchemy.ext.asyncio import AsyncSession

    from database import repository
    from intelligence.intake.mapping import read

    intake = Intake(api.app.state.engine, Limits())
    for n in range(60):
        await intake.accept(line(id=f"1.{n}", level=3))
    await intake.accept(line(id="2.1", level=8))
    alert = read(ALERT).alert
    async with AsyncSession(api.app.state.engine) as session:
        found = await repository.related_events(session, alert)
    assert len(found) == 50 and found[0].id == "wz-2.1"


async def test_events_outside_an_hour_or_unrelated_are_left_out(api):  # noqa: F811
    from sqlalchemy.ext.asyncio import AsyncSession

    from database import repository
    from intelligence.intake.mapping import read

    intake = Intake(api.app.state.engine, Limits())
    await intake.accept(line(id="1.1", at="2026-12-26T08:00:00+0000"))
    await intake.accept(line(id="1.2", user="other", ip="203.0.113.9", host="elsewhere"))
    await intake.accept(line(id="1.3", at="2026-12-26T09:30:00+0000"))
    async with AsyncSession(api.app.state.engine) as session:
        found = await repository.related_events(session, read(ALERT).alert)
    assert [event.id for event in found] == ["wz-1.3"]


async def test_a_live_alert_in_simulated_mode_ends_inconclusive(api):  # noqa: F811
    detail, report = await investigate(api, ALERT)
    assert (detail["status"], detail["verdict"]) == ("completed", "inconclusive"), detail["error"]
    assert detail["simulated"] is True and detail["actions"] == []
    assert "no judgement was made" in report["summary"]


async def test_other_alerts_get_no_related_events(api):  # noqa: F811
    # Shares only the host with the demo alert, whose own searches filter by user.
    intake = Intake(api.app.state.engine, Limits())
    await intake.accept(line(id="1.1", at="2026-12-20T02:10:00+0000", user=None, ip=None))
    investigation = await run(api)
    report = (await api.get(f"/api/investigations/{investigation}/report")).json()
    assert "wz-1.1" not in event_ids(report)
