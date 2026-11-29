"""Evaluation report: canonical content, determinism and the golden baselines."""

import json
from pathlib import Path

import pytest

from vulnsight.eval.dataset import load_dataset
from vulnsight.eval.report import report_json, report_text
from vulnsight.eval.runner import run_benchmark
from vulnsight.scanner.policy import ParameterMode

GOLDEN = Path(__file__).parent / "golden"


@pytest.fixture(scope="module")
def packaged():
    dataset_root = (
        Path(__file__).resolve().parents[1]
        / "vulnsight"
        / "eval"
        / "data"
        / "cwe78-micro"
    )
    return load_dataset(dataset_root)


@pytest.mark.parametrize(
    "mode",
    [ParameterMode.STRICT, ParameterMode.RECALL],
)
def test_report_matches_the_golden_baseline(packaged, mode):
    text = report_json(run_benchmark(packaged, parameter_mode=mode))
    expected = (
        (GOLDEN / f"eval_cwe78_micro_{mode.value}.json")
        .read_bytes()
        .decode("utf-8")
        .replace("\r\n", "\n")
    )

    assert text == expected


def test_report_json_is_deterministic(packaged):
    first = report_json(run_benchmark(packaged))
    second = report_json(run_benchmark(packaged))

    assert first == second


def test_report_text_contains_run_summary(packaged):
    text = report_text(run_benchmark(packaged))

    assert "CWE-78" in text
    assert "Precision" in text
    assert "Recall" in text


def test_report_json_has_expected_structure(packaged):
    report = json.loads(report_json(run_benchmark(packaged)))

    assert report["benchmark"]["case_count"] >= 60
    assert "metrics" in report
