"""Evaluation reports: a canonical dictionary, JSON and text renderings.

The canonical report holds only values that are a function of the dataset, the
parameter mode and the scanner's findings. It has no timestamps, durations,
tool version or file-system paths, so two runs on any machine give the same
bytes. The text rendering adds the wall-clock time, which is not canonical.
"""

import json
from collections import defaultdict

from vulnsight.eval.benchmark import BENCHMARK_SCHEMA_VERSION
from vulnsight.eval.metrics import LINE_TOLERANCE, Counts
from vulnsight.eval.runner import RunResult

REPORT_SCHEMA_VERSION = "1.0"
_DIGITS = 6


def _ratios(counts: Counts) -> dict:
    return {
        "tp": counts.tp,
        "fp": counts.fp,
        "fn": counts.fn,
        "precision": round(counts.precision, _DIGITS),
        "recall": round(counts.recall, _DIGITS),
        "f1": round(counts.f1, _DIGITS),
    }


def _plain(counts: Counts) -> dict:
    return {"tp": counts.tp, "fp": counts.fp, "fn": counts.fn}


def build_report(run: RunResult) -> dict:
    """Build the canonical report of a run as plain JSON-ready data."""

    dataset = run.dataset
    executions = {e.case_id: e for e in run.executions}
    results = {r.case_id: r for r in run.evaluation.cases}
    by_category = defaultdict(lambda: Counts())
    by_label = defaultdict(lambda: Counts())
    case_counts = defaultdict(int)
    cases = []

    for fixture in dataset.fixtures:
        result = results[fixture.case_id]
        counts = result.counts
        by_category[fixture.category] += counts
        by_label[fixture.label] += counts
        case_counts[fixture.label] += 1
        cases.append(
            {
                "case_id": fixture.case_id,
                "category": fixture.category,
                "label": fixture.label,
                **_plain(counts),
                "matched": [m.expected_id for m in result.matches],
                "missed": [e.expected_id for e in result.unmatched_expected],
                "false_positives": [
                    {
                        "rule_id": f.rule_id,
                        "cwe": f.cwe,
                        "file": f.location.file,
                        "line": f.location.line,
                        "confidence": f.confidence.value,
                    }
                    for f in result.unmatched_actual
                ],
                "files_scanned": executions[fixture.case_id].files_scanned,
                "finding_count": executions[fixture.case_id].finding_count,
                "warning_count": executions[fixture.case_id].warning_count,
            }
        )

    return {
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "benchmark": {
            "name": dataset.name,
            "version": dataset.version,
            "cwe": dataset.cwe,
            "schema_version": BENCHMARK_SCHEMA_VERSION,
            "case_count": len(dataset.fixtures),
            "vulnerable_cases": case_counts["vulnerable"],
            "safe_cases": case_counts["safe"],
            "content_sha256": dataset.content_sha256,
        },
        "parameter_mode": run.parameter_mode.value,
        "line_tolerance": LINE_TOLERANCE,
        "metrics": _ratios(run.evaluation.counts),
        "by_category": {k: _plain(by_category[k]) for k in sorted(by_category)},
        "by_label": {k: _plain(by_label[k]) for k in sorted(by_label)},
        "cases": cases,
    }


def report_json(run: RunResult) -> str:
    """Deterministic JSON: sorted keys, 2-space indent, ASCII, final newline."""

    return (
        json.dumps(
            build_report(run),
            sort_keys=True,
            indent=2,
            ensure_ascii=True,
            allow_nan=False,
        )
        + "\n"
    )


def report_text(run: RunResult) -> str:
    """A readable summary. Includes the run time, so it is not canonical."""

    report = build_report(run)
    bench = report["benchmark"]
    m = report["metrics"]
    lines = [
        "VulnSight evaluation",
        f"Benchmark: {bench['name']} {bench['version']} ({bench['cwe']}), "
        f"{bench['case_count']} cases "
        f"({bench['vulnerable_cases']} vulnerable, {bench['safe_cases']} safe)",
        f"Parameter mode: {report['parameter_mode']}",
        f"Line tolerance: {report['line_tolerance']}",
        "",
        f"TP {m['tp']}  FP {m['fp']}  FN {m['fn']}",
        f"Precision {m['precision']:.3f}  Recall {m['recall']:.3f}  F1 {m['f1']:.3f}",
        "",
        "By category (TP / FP / FN):",
    ]

    for name, c in report["by_category"].items():
        lines.append(f"  {name:<20} {c['tp']:>3} {c['fp']:>3} {c['fn']:>3}")

    misses = [c["case_id"] for c in report["cases"] if c["missed"]]
    extras = [c["case_id"] for c in report["cases"] if c["false_positives"]]
    lines += [
        "",
        "Missed in: " + (", ".join(misses) or "none"),
        "False positives in: " + (", ".join(extras) or "none"),
        "",
        f"Run time: {run.duration_seconds:.2f} s (not part of the JSON report)",
    ]

    return "\n".join(lines) + "\n"
