"""Sentetik benchmark metriklerinin doğrulaması."""

from vesperguard.benchmark import (
    DISCLAIMER,
    compute_metrics,
    format_benchmark_table,
    run_benchmark,
)


def test_benchmark_report_shape():
    report = run_benchmark()
    assert report["type"] == "synthetic"
    assert DISCLAIMER in report["disclaimer"]
    assert report["dataset_size"] == 14
    assert len(report["thresholds"]) == 5
    default_thresholds = [metric["threshold"] for metric in report["thresholds"]]
    assert default_thresholds == [40, 50, 60, 70, 80]
    assert len(report["cases"]) == 14


def test_benchmark_metrics_at_low_threshold():
    report = run_benchmark()
    metrics = {m["threshold"]: m for m in report["thresholds"]}
    at40 = metrics[40]
    assert at40["recall"] == 1.0          # tüm pozitifler yakalanır
    assert at40["fpr"] is not None and at40["fpr"] > 0  # yetersiz-baseline senaryosu FP üretir
    assert at40["tp"] == 7


def test_benchmark_metrics_at_high_threshold():
    report = run_benchmark()
    metrics = {m["threshold"]: m for m in report["thresholds"]}
    at60 = metrics[60]
    assert at60["fpr"] == 0.0
    assert at60["recall"] < 1.0           # öğrenilmiş-baseline gateway değişimi kaçar
    assert at60["fn"] >= 1


def test_benchmark_is_deterministic():
    first = run_benchmark()
    second = run_benchmark()
    assert first["thresholds"] == second["thresholds"]
    assert [c["peak_risk"] for c in first["cases"]] == [c["peak_risk"] for c in second["cases"]]


def test_compute_metrics_confusion_matrix():
    cases = [
        {"label": "positive", "peak_risk": 80},
        {"label": "positive", "peak_risk": 30},
        {"label": "negative", "peak_risk": 80},
        {"label": "negative", "peak_risk": 10},
    ]
    metrics = compute_metrics(cases, 50)
    assert (metrics.tp, metrics.fn, metrics.fp, metrics.tn) == (1, 1, 1, 1)
    assert metrics.precision == 0.5
    assert metrics.recall == 0.5
    assert metrics.f1 == 0.5
    assert metrics.fpr == 0.5
    assert metrics.fnr == 0.5


def test_format_benchmark_table_mentions_synthetic_nature():
    table = format_benchmark_table(run_benchmark())
    assert "SENTETIK" in table
    assert "eşik" in table