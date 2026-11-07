"""Sentetik senaryo çerçevesinin doğrulaması.

Her senaryo kendi beklentisi (önem aralığı, sinyaller, güven aralığı) ile
karşılaştırılır; ayrıca etiket/risk tutarlılığı kontrol edilir.
"""

import pytest

from vesperguard.scenarios import SCENARIO_NAMES, run_all_scenarios, run_scenario


@pytest.mark.parametrize("name", SCENARIO_NAMES)
def test_scenario_meets_expectation(name):
    result = run_scenario(name)
    assert result.passed, f"{name}: {result.failures}"


def test_all_scenarios_run_and_are_unique():
    results = run_all_scenarios()
    assert len(results) == len(SCENARIO_NAMES)
    assert len({result.name for result in results}) == len(SCENARIO_NAMES)


def test_positive_scenarios_reach_at_least_low_threshold():
    for result in run_all_scenarios():
        if result.positive:
            assert result.peak_risk >= 40, (
                f"{result.name} pozitif etiketli ama peak risk {result.peak_risk}"
            )


def test_negative_scenarios_do_not_exceed_medium_band():
    for result in run_all_scenarios():
        if not result.positive:
            assert result.peak_risk <= 45, (
                f"{result.name} negatif etiketli ama peak risk {result.peak_risk}"
            )


def test_scenario_results_are_deterministic():
    first = run_all_scenarios()
    second = run_all_scenarios()
    for a, b in zip(first, second):
        assert (a.name, a.peak_risk, a.signals) == (b.name, b.peak_risk, b.signals)


def test_unknown_scenario_raises():
    import pytest as _pytest

    with _pytest.raises(KeyError):
        run_scenario("YOK_BOYLE_SENARYO")