from evaluation import scenarios
from evaluation.measures import Run, kind_of, summarise


def run(**overrides):
    values = {
        "scenario": "a",
        "kind": "attack",
        "number": 1,
        "status": "completed",
        "verdict": "malicious",
        "severity": "high",
        "failed": False,
        "failures": (),
        "seconds": 10.0,
        "input_tokens": 100,
        "output_tokens": 10,
        "cost_usd": 0.5,
    }
    return Run(**(values | overrides))


def test_kinds():
    kinds = [kind_of(scenarios.load(name).expect.verdicts) for name in scenarios.NAMES]
    assert (kinds.count("attack"), kinds.count("harmless")) == (5, 5)


def test_missed_and_false_alarms_are_counted_separately():
    found = summarise(
        [
            run(),
            run(scenario="b", verdict="benign"),
            run(scenario="c", verdict="inconclusive"),
            run(scenario="d", kind="harmless", verdict="suspicious"),
            run(scenario="e", kind="harmless", verdict="benign"),
        ]
    )
    assert (found.attacks, found.missed) == (3, 2)
    assert (found.harmless, found.false_alarms) == (2, 1)


def test_a_failed_run_is_neither_a_miss_nor_right():
    found = summarise([run(failed=True, verdict="inconclusive")])
    assert (found.failed, found.attacks, found.missed) == (1, 0, 0)
    assert (found.passed, found.total) == (0, 1)


def test_unstable_lists_scenarios_whose_verdict_changed():
    found = summarise(
        [
            run(),
            run(number=2, verdict="suspicious"),
            run(scenario="b"),
            run(scenario="b", number=2, failed=True, verdict="inconclusive"),
        ]
    )
    assert found.unstable == ("a",)


def test_medians_and_totals():
    found = summarise([run(seconds=1.0, cost_usd=0.1), run(seconds=3.0, cost_usd=0.5), run()])
    assert (found.median_seconds, found.median_cost) == (3.0, 0.5)
    assert found.total_cost == 1.1


def test_unknown_cost_stays_unknown():
    found = summarise([run(), run(cost_usd=None)])
    assert found.median_cost is None and found.total_cost is None


def test_the_models_that_answered_are_reported():
    found = summarise([run(models=("b", "a")), run(models=("a",))])
    assert found.answered == ("a", "b")
