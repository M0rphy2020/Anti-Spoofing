"""Sentetik tespit benchmark'ı.

Senaryo çerçevesinden (vesperguard.scenarios) etiketli sentetik veri kümesi
üretilir; risk eşiğine göre ikili sınıflandırma metrikleri hesaplanır:

- TP / TN / FP / FN
- precision / recall / F1
- false positive rate (FPR) / false negative rate (FNR)

ÖNEMLİ UYARI: Bu benchmark tamamen sentetik senaryolar üzerinde çalışır.
Buradaki sayılar gerçek dünyada ölçülmüş bir doğruluk oranı TEMSİL ETMEZ;
yalnızca eşik değişiminin sınıflandırma davranışını karşılaştırmak için
kullanılmalıdır. Veri kümesi deterministiktir (rastgelelik yoktur).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Sequence

from . import config
from .scenarios import SCENARIOS, run_all_scenarios


DISCLAIMER = (
    "SENTETIK BENCHMARK: Sonuçlar yapay senaryolar üzerindedir ve gerçek "
    "dünya doğruluk oranını temsil etmez."
)


@dataclass(frozen=True)
class ThresholdMetrics:
    threshold: int
    tp: int
    tn: int
    fp: int
    fn: int
    precision: float | None
    recall: float | None
    f1: float | None
    fpr: float | None
    fnr: float | None

    def to_dict(self) -> dict[str, object]:
        return {
            "threshold": self.threshold,
            "tp": self.tp,
            "tn": self.tn,
            "fp": self.fp,
            "fn": self.fn,
            "precision": None if self.precision is None else round(self.precision, 3),
            "recall": None if self.recall is None else round(self.recall, 3),
            "f1": None if self.f1 is None else round(self.f1, 3),
            "fpr": None if self.fpr is None else round(self.fpr, 3),
            "fnr": None if self.fnr is None else round(self.fnr, 3),
        }


def _ratio(numerator: int, denominator: int) -> float | None:
    if denominator <= 0:
        return None
    return numerator / denominator


def compute_metrics(cases: Sequence[dict[str, object]], threshold: int) -> ThresholdMetrics:
    tp = tn = fp = fn = 0
    for case in cases:
        predicted = int(case["peak_risk"]) >= threshold
        actual = case["label"] == "positive"
        if predicted and actual:
            tp += 1
        elif predicted and not actual:
            fp += 1
        elif not predicted and actual:
            fn += 1
        else:
            tn += 1
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = (
        None
        if precision is None or recall is None or (precision + recall) == 0
        else 2 * precision * recall / (precision + recall)
    )
    fpr = _ratio(fp, fp + tn)
    fnr = _ratio(fn, fn + tp)
    return ThresholdMetrics(
        threshold=threshold,
        tp=tp,
        tn=tn,
        fp=fp,
        fn=fn,
        precision=precision,
        recall=recall,
        f1=f1,
        fpr=fpr,
        fnr=fnr,
    )


def run_benchmark(thresholds: Iterable[int] | None = None) -> dict[str, object]:
    """Tüm senaryoları çalıştırıp eşik başına metrikleri üretir."""
    threshold_tuple = tuple(thresholds) if thresholds else config.BENCHMARK_DEFAULT_THRESHOLDS
    results = run_all_scenarios()
    cases = [result.to_dict() for result in results]
    metrics = [compute_metrics(cases, int(threshold)) for threshold in threshold_tuple]
    return {
        "type": "synthetic",
        "disclaimer": DISCLAIMER,
        "dataset_size": len(cases),
        "positive_count": sum(1 for case in cases if case["label"] == "positive"),
        "negative_count": sum(1 for case in cases if case["label"] == "negative"),
        "thresholds": [metric.to_dict() for metric in metrics],
        "cases": cases,
    }


def format_benchmark_table(report: dict[str, object]) -> str:
    """Benchmark raporunu insan-okur tabloya çevirir."""
    lines = [
        "VesperGuard Sentetik Benchmark",
        DISCLAIMER,
        f"Veri kümesi: {report['dataset_size']} senaryo "
        f"({report['positive_count']} pozitif / {report['negative_count']} negatif)",
        "",
        f"{'eşik':>5} | {'TP':>3} {'TN':>3} {'FP':>3} {'FN':>3} | "
        f"{'prec':>6} {'recall':>6} {'F1':>6} {'FPR':>6} {'FNR':>6}",
        "-" * 66,
    ]
    for metric in report["thresholds"]:
        def fmt(value: object) -> str:
            return "-" if value is None else f"{value:.3f}"

        lines.append(
            f"{metric['threshold']:>5} | {metric['tp']:>3} {metric['tn']:>3} "
            f"{metric['fp']:>3} {metric['fn']:>3} | "
            f"{fmt(metric['precision']):>6} {fmt(metric['recall']):>6} "
            f"{fmt(metric['f1']):>6} {fmt(metric['fpr']):>6} {fmt(metric['fnr']):>6}"
        )
    lines.append("")
    lines.append("Not: FP/FN sayıları hangi senaryoların eşik altında/üstünde")
    lines.append("karar verdiğini gösterir; 'cases' alanında senaryo başına")
    lines.append("peak risk ve sinyaller bulunur.")
    return "\n".join(lines)