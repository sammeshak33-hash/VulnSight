"""Run a dataset through the scan engine and score it with ``evaluate()``.

Each case is written to its own directory inside a private temporary
workspace and scanned with the normal ``ScanEngine``. The benchmark source is
only ever read by the scanner's parser; it is never imported or executed.

A scan that is not ``complete`` is an error for the whole run. It is never
turned into "zero findings", because that would count every expected finding
of the case as a miss and make a broken scan look like a weak detector. A
complete scan with no findings is a valid result.
"""

import os
import tempfile
import time
from dataclasses import dataclass

from vulnsight.engine import ScanEngine
from vulnsight.eval.dataset import CaseFixture, Dataset
from vulnsight.eval.metrics import EvaluationResult, evaluate
from vulnsight.scan_result import IssueLevel, ScanStatus
from vulnsight.scanner.policy import ParameterMode


class BenchmarkRunError(RuntimeError):
    """A case could not be scanned completely, so no score can be given."""

    def __init__(self, case_id: str, message: str):
        super().__init__(f"case {case_id!r}: {message}")
        self.case_id = case_id


@dataclass(frozen=True)
class CaseExecution:
    """What the scan of one case did. Counts only, no paths or times."""

    case_id: str
    files_scanned: int
    finding_count: int
    warning_count: int


@dataclass(frozen=True)
class RunResult:
    """An evaluation plus how it was produced.

    ``duration_seconds`` is wall-clock time and is not part of any canonical
    report.
    """

    dataset: Dataset
    parameter_mode: ParameterMode
    evaluation: EvaluationResult
    executions: tuple[CaseExecution, ...]
    duration_seconds: float


def _materialize(fixture: CaseFixture, directory: str) -> None:
    os.mkdir(directory)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)

    for name, text in fixture.files:
        # Names were validated as plain file names; exclusive creation also
        # refuses to write through anything that already exists.
        descriptor = os.open(os.path.join(directory, name), flags, 0o600)

        with os.fdopen(descriptor, "wb") as handle:
            handle.write(text.encode("utf-8"))


def _describe(result) -> str:
    codes = sorted({i.code for i in result.issues if i.level == IssueLevel.ERROR})
    detail = ", ".join(codes) if codes else "no error code"

    return f"scan status is {result.status.value} ({detail})"


def run_benchmark(
    dataset: Dataset,
    *,
    parameter_mode: ParameterMode = ParameterMode.STRICT,
    engine_factory=ScanEngine,
) -> RunResult:
    """Scan every case of ``dataset`` and evaluate the findings.

    Raises ``BenchmarkRunError`` if any scan is failed or partial, or did not
    analyse every fixture file.
    """

    if not isinstance(dataset, Dataset):
        raise TypeError("dataset must be a Dataset")

    if not isinstance(parameter_mode, ParameterMode):
        raise TypeError("parameter_mode must be a ParameterMode")

    started = time.monotonic()
    engine = engine_factory(parameter_mode=parameter_mode)
    predictions = {}
    executions = []

    with tempfile.TemporaryDirectory(prefix="vulnsight-eval-") as workspace:
        for fixture in dataset.fixtures:
            directory = os.path.join(workspace, fixture.case_id)
            _materialize(fixture, directory)
            result = engine.scan_path(directory)

            if result.status is not ScanStatus.COMPLETE:
                raise BenchmarkRunError(fixture.case_id, _describe(result))

            scanned = result.metadata.files_scanned

            if scanned != len(fixture.files):
                raise BenchmarkRunError(
                    fixture.case_id,
                    f"{scanned} of {len(fixture.files)} files were analysed",
                )

            predictions[fixture.case_id] = result.findings
            executions.append(
                CaseExecution(
                    case_id=fixture.case_id,
                    files_scanned=scanned,
                    finding_count=len(result.findings),
                    warning_count=len(result.warnings),
                )
            )

    evaluation = evaluate(dataset.benchmark, predictions)

    return RunResult(
        dataset=dataset,
        parameter_mode=parameter_mode,
        evaluation=evaluation,
        executions=tuple(executions),
        duration_seconds=time.monotonic() - started,
    )
