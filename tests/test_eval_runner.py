"""Running a dataset through the real ScanEngine (M2.2)."""

import os
from dataclasses import replace

import pytest

from tests.eval_support import SAFE, VULN, make_dataset
from vulnsight.engine import ScanEngine
from vulnsight.eval import (
    BenchmarkRunError,
    Dataset,
    load_dataset,
    run_benchmark,
)
from vulnsight.scan_result import (
    IssueLevel,
    ScanIssue,
    ScanMetadata,
    ScanResult,
    ScanStatus,
)
from vulnsight.scanner.policy import ParameterMode


@pytest.fixture
def tiny(tmp_path):
    return load_dataset(make_dataset(tmp_path / "d"))


def test_successful_run_scores_findings(tiny):
    run = run_benchmark(tiny)
    counts = run.evaluation.counts

    assert (counts.tp, counts.fp, counts.fn) == (1, 0, 0)
    assert run.parameter_mode is ParameterMode.STRICT
    assert [e.case_id for e in run.executions] == ["bad", "good"]
    assert [e.finding_count for e in run.executions] == [1, 0]
    assert all(e.files_scanned == 1 for e in run.executions)


def test_clean_scan_with_no_findings_is_valid_and_counts_as_a_miss(tmp_path):
    root = make_dataset(
        tmp_path / "d",
        {"c": ("vulnerable", {"a.py": "x = 1\nprint(x)\n"}, [("a.py", 2)])},
    )
    run = run_benchmark(load_dataset(root))

    assert (run.evaluation.counts.tp, run.evaluation.counts.fn) == (0, 1)


def test_false_positive_is_counted(tmp_path):
    root = make_dataset(tmp_path / "d", {"c": ("safe", {"a.py": VULN}, [])})
    run = run_benchmark(load_dataset(root))

    assert run.evaluation.counts.fp == 1


def test_syntax_error_fixture_is_a_failed_scan_not_zero_findings(tmp_path):
    root = make_dataset(
        tmp_path / "d",
        {
            "c": (
                "vulnerable",
                {"a.py": "import os\nos.system(input(\n"},
                [("a.py", 2)],
            )
        },
    )

    with pytest.raises(BenchmarkRunError, match="case 'c'.*(failed|partial)"):
        run_benchmark(load_dataset(root))


class FixedEngine:
    """An engine double that returns one prepared ScanResult."""

    def __init__(self, result):
        self.result = result

    def __call__(self, *, parameter_mode):
        return self

    def scan_path(self, path):
        return self.result


def _issue():
    return ScanIssue(IssueLevel.ERROR, "parse-error", "boom")


@pytest.mark.parametrize("status", [ScanStatus.FAILED, ScanStatus.PARTIAL])
def test_failed_and_partial_results_are_rejected(tiny, status):
    result = ScanResult(
        status=status,
        issues=(_issue(),),
        metadata=ScanMetadata(files_scanned=0),
    )

    with pytest.raises(BenchmarkRunError) as info:
        run_benchmark(tiny, engine_factory=FixedEngine(result))

    assert status.value in str(info.value)
    assert "parse-error" in str(info.value)
    assert info.value.case_id == "bad"


def test_fewer_files_analysed_than_materialized_is_rejected(tiny):
    result = ScanResult(
        status=ScanStatus.COMPLETE,
        metadata=ScanMetadata(files_scanned=0),
    )

    with pytest.raises(BenchmarkRunError, match="0 of 1 files"):
        run_benchmark(tiny, engine_factory=FixedEngine(result))


def test_warning_count_excludes_errors(tiny):
    result = ScanResult(
        status=ScanStatus.COMPLETE,
        issues=(
            ScanIssue(IssueLevel.WARNING, "warning-one", "First warning"),
            ScanIssue(IssueLevel.WARNING, "warning-two", "Second warning"),
        ),
        metadata=ScanMetadata(files_scanned=1),
    )

    class WarningEngine:
        def __call__(self, *, parameter_mode):
            return self

        def scan_path(self, path):
            return result

    run = run_benchmark(tiny, engine_factory=WarningEngine())

    assert all(execution.warning_count == 2 for execution in run.executions)


def test_modes_are_passed_to_the_engine_and_recorded(tmp_path):
    param = "import os\ndef run(cmd):\n    os.system(cmd)\n"
    root = make_dataset(
        tmp_path / "d", {"c": ("vulnerable", {"a.py": param}, [("a.py", 3)])}
    )
    dataset = load_dataset(root)

    strict = run_benchmark(dataset, parameter_mode=ParameterMode.STRICT)
    recall = run_benchmark(dataset, parameter_mode=ParameterMode.RECALL)

    assert strict.evaluation.counts.fn == 1
    assert recall.evaluation.counts.tp == 1
    assert recall.parameter_mode is ParameterMode.RECALL


def test_workspace_is_removed_and_dataset_directory_untouched(tmp_path):
    root = make_dataset(tmp_path / "d")
    before = sorted(str(p) for p in root.rglob("*"))
    used = []

    class Spy(ScanEngine):
        def scan_path(self, path):
            used.append(path)
            return super().scan_path(path)

    run_benchmark(load_dataset(root), engine_factory=Spy)

    assert sorted(str(p) for p in root.rglob("*")) == before
    assert used and not any(os.path.exists(p) for p in used)
    assert not any(str(root) in p for p in used)


def test_bad_arguments(tiny):
    with pytest.raises(TypeError):
        run_benchmark("nope")

    with pytest.raises(TypeError):
        run_benchmark(tiny, parameter_mode="strict")


def test_run_is_repeatable(tiny):
    first = run_benchmark(tiny)
    second = run_benchmark(tiny)

    assert first.evaluation == second.evaluation
    assert first.executions == second.executions


def test_replacing_a_fixture_changes_the_result(tiny):
    swapped = tuple(
        replace(f, files=(("a.py", SAFE),)) if f.case_id == "bad" else f
        for f in tiny.fixtures
    )
    # Same expected finding, but the source no longer contains the sink.
    changed = Dataset(
        tiny.name,
        tiny.version,
        tiny.cwe,
        tiny.description,
        tiny.benchmark,
        swapped,
    )

    assert run_benchmark(changed).evaluation.counts.fn == 1


def test_warning_count_counts_only_warnings(tiny):
    from vulnsight.scan_result import IssueLevel, ScanIssue, ScanMetadata

    warning = ScanIssue(IssueLevel.WARNING, "skipped", "a warning")
    error = ScanIssue(IssueLevel.ERROR, "oops", "an error")
    complete = ScanResult(
        status=ScanStatus.COMPLETE,
        issues=(warning, ScanIssue(IssueLevel.WARNING, "other", "w2")),
        metadata=ScanMetadata(files_scanned=1),
    )
    run = run_benchmark(tiny, engine_factory=FixedEngine(complete))

    assert [e.warning_count for e in run.executions] == [2, 2]

    # An error makes a scan partial, which is rejected, so it can never be
    # counted as a warning either.
    partial = ScanResult(
        status=ScanStatus.PARTIAL,
        issues=(warning, error),
        metadata=ScanMetadata(files_scanned=1),
    )

    with pytest.raises(BenchmarkRunError):
        run_benchmark(tiny, engine_factory=FixedEngine(partial))

    assert complete.warnings == tuple(complete.issues)
    assert len(partial.issues) == 2 and len(partial.warnings) == 1
