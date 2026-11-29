"""Evaluation: benchmark models, metrics (M2.1) and the CWE-78 benchmark (M2.2)."""

from vulnsight.eval.benchmark import (
    BENCHMARK_SCHEMA_VERSION,
    Benchmark,
    BenchmarkCase,
    ExpectedFinding,
)
from vulnsight.eval.dataset import (
    DEFAULT_BENCHMARK,
    CaseFixture,
    Dataset,
    DatasetError,
    builtin_benchmarks,
    builtin_path,
    load_dataset,
)
from vulnsight.eval.metrics import (
    LINE_TOLERANCE,
    CaseResult,
    Counts,
    EvaluationResult,
    Match,
    evaluate,
    evaluate_case,
    is_compatible,
)
from vulnsight.eval.report import build_report, report_json, report_text
from vulnsight.eval.runner import BenchmarkRunError, RunResult, run_benchmark

__all__ = [
    "BENCHMARK_SCHEMA_VERSION",
    "LINE_TOLERANCE",
    "Benchmark",
    "BenchmarkRunError",
    "CaseFixture",
    "DEFAULT_BENCHMARK",
    "Dataset",
    "DatasetError",
    "RunResult",
    "build_report",
    "builtin_benchmarks",
    "builtin_path",
    "load_dataset",
    "report_json",
    "report_text",
    "run_benchmark",
    "BenchmarkCase",
    "CaseResult",
    "Counts",
    "EvaluationResult",
    "ExpectedFinding",
    "Match",
    "evaluate",
    "evaluate_case",
    "is_compatible",
]
