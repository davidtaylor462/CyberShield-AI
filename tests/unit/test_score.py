import pytest

from contracts import AssetRecord
from intelligence.risk_engine.score import score


def asset(criticality, privilege):
    return AssetRecord(name="a", type="host", criticality=criticality, privilege=privilege)


@pytest.mark.parametrize(
    "verdict,criticality,privilege,expected,severity",
    [
        ("malicious", 4, 1, 75, "critical"),
        ("suspicious", 4, 1, 50, "high"),
        ("benign", 4, 1, 8, "low"),
        ("inconclusive", 4, 1, 33, "medium"),
        ("malicious", 4, 2, 90, "critical"),
    ],
)
def test_score(verdict, criticality, privilege, expected, severity):
    result = score(verdict, [asset(criticality, privilege)])
    assert (result.score, result.severity) == (expected, severity)


def test_highest_criticality_and_privilege_are_taken_across_assets():
    result = score("malicious", [asset(4, 0), asset(1, 2)])
    assert (result.criticality, result.privilege) == (4, 2)


@pytest.mark.parametrize("assets", [[], [None]])
def test_unknown_asset_counts_as_two_and_is_noted(assets):
    result = score("malicious", assets)
    assert result.criticality == 2 and result.score == 30
    assert result.uncertainties
