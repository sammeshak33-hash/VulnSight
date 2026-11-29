"""The ``vulnsight eval`` command, and regressions for ``vulnsight scan``."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.eval_support import SAFE, VULN, can_symlink, make_dataset, write
from vulnsight import cli
from vulnsight.cli import main
from vulnsight.eval import builtin_path

ROOT = Path(__file__).resolve().parent.parent


def run(capsys, *argv):
    code = main(list(argv))
    captured = capsys.readouterr()

    return code, captured.out, captured.err


def test_default_text_report(capsys):
    code, out, err = run(capsys, "eval")

    assert code == 0 and err == ""
    assert "Benchmark: cwe78-micro" in out
    assert "Parameter mode: strict" in out


def test_json_report_and_mode_selection(capsys):
    code, out, _ = run(capsys, "eval", "--format", "json", "--parameter-mode", "recall")
    report = json.loads(out)

    assert code == 0
    assert report["parameter_mode"] == "recall"
    assert out.endswith("}\n")


def test_named_benchmark_equals_default(capsys):
    _, default, _ = run(capsys, "eval", "--format", "json")
    _, named, _ = run(capsys, "eval", "--benchmark", "cwe78-micro", "--format", "json")

    assert default == named


def test_json_output_is_identical_across_invocations(capsys):
    _, first, _ = run(capsys, "eval", "--format", "json")
    _, second, _ = run(capsys, "eval", "--format", "json")

    assert first == second


def test_unknown_benchmark_is_a_usage_error(capsys):
    code, out, err = run(capsys, "eval", "--benchmark", "nope")

    assert code == 2 and out == "" and "unknown benchmark" in err


def test_benchmark_and_path_are_mutually_exclusive(capsys):
    code, _, err = run(
        capsys, "eval", "--benchmark", "cwe78-micro", "--benchmark-path", "x"
    )

    assert code == 2 and "not allowed with" in err


def test_benchmark_path_runs_a_custom_dataset(tmp_path, capsys):
    root = make_dataset(tmp_path / "d")
    code, out, _ = run(
        capsys, "eval", "--benchmark-path", str(root), "--format", "json"
    )

    assert code == 0
    assert json.loads(out)["benchmark"]["name"] == "tiny"


def test_missing_and_invalid_benchmark_path_exit_4(tmp_path, capsys):
    code, out, err = run(capsys, "eval", "--benchmark-path", str(tmp_path / "nope"))
    assert code == 4 and out == "" and "invalid benchmark" in err

    root = make_dataset(tmp_path / "d")
    (root / "benchmark.json").write_text("{")
    code, out, err = run(capsys, "eval", "--benchmark-path", str(root))
    assert code == 4 and out == "" and "benchmark.json" in err


def test_scan_that_is_not_complete_exits_4_without_a_report(tmp_path, capsys):
    root = make_dataset(
        tmp_path / "d",
        {"c": ("vulnerable", {"a.py": "import os\nos.system(input(\n"}, [("a.py", 2)])},
    )
    code, out, err = run(capsys, "eval", "--benchmark-path", str(root))

    assert code == 4 and out == "" and "evaluation stopped" in err


def test_output_file_is_written_and_stdout_stays_empty(tmp_path, capsys):
    target = tmp_path / "report.json"
    code, out, err = run(capsys, "eval", "--format", "json", "-o", str(target))

    assert code == 0 and out == ""
    assert "Report written" in err
    assert json.loads(target.read_text())["benchmark"]["case_count"] >= 60
    assert b"\r" not in target.read_bytes()


def test_failed_run_leaves_existing_output_untouched(tmp_path, capsys):
    root = make_dataset(
        tmp_path / "d",
        {"c": ("vulnerable", {"a.py": "def (\n"}, [("a.py", 1)])},
    )
    target = tmp_path / "r.json"
    target.write_text("keep")
    code, _, _ = run(capsys, "eval", "--benchmark-path", str(root), "-o", str(target))

    assert code == 4 and target.read_text() == "keep"


def test_output_cannot_overwrite_a_dataset_file(tmp_path, capsys):
    root = make_dataset(tmp_path / "d")
    before = (root / "benchmark.json").read_bytes()
    code, _, err = run(
        capsys,
        "eval",
        "--benchmark-path",
        str(root),
        "-o",
        str(root / "benchmark.json"),
    )
    assert code == 2 and "overwrite a benchmark file" in err
    assert (root / "benchmark.json").read_bytes() == before

    code, _, err = run(
        capsys,
        "eval",
        "--benchmark-path",
        str(root),
        "-o",
        str(root / "cases" / "bad" / "a.py"),
    )
    assert code == 2


def test_output_cannot_overwrite_a_packaged_file(capsys):
    target = os.path.join(builtin_path("cwe78-micro"), "manifest.json")
    code, _, err = run(capsys, "eval", "-o", target)

    assert code == 2 and "overwrite" in err


def test_output_through_a_link_to_a_dataset_file_is_refused(tmp_path, capsys):
    if not can_symlink(tmp_path):
        pytest.skip("symbolic links are not available")

    root = make_dataset(tmp_path / "d")
    link = tmp_path / "link.json"
    os.symlink(root / "manifest.json", link)
    code, _, _ = run(capsys, "eval", "--benchmark-path", str(root), "-o", str(link))

    assert code == 2


def test_symlinked_benchmark_directory_is_rejected(tmp_path, capsys):
    if not can_symlink(tmp_path):
        pytest.skip("symbolic links are not available")

    root = make_dataset(tmp_path / "d")
    link = tmp_path / "link"
    os.symlink(root, link, target_is_directory=True)
    code, _, err = run(capsys, "eval", "--benchmark-path", str(link))

    assert code == 4 and "symbolic link" in err


def test_empty_arguments_are_usage_errors(capsys):
    assert run(capsys, "eval", "--benchmark-path", "")[0] == 2
    assert run(capsys, "eval", "-o", "")[0] == 2


def test_internal_error_exits_4(monkeypatch, capsys):
    def boom(*args, **kwargs):
        raise RuntimeError("kaboom")

    monkeypatch.setattr(cli, "run_benchmark", boom)
    code, _, err = run(capsys, "eval")

    assert code == 4 and "internal error (RuntimeError)" in err


def test_help_lists_both_commands(capsys):
    assert main(["--help"]) == 0

    out = capsys.readouterr().out
    assert "scan" in out and "eval" in out


def test_module_invocation_in_a_subprocess():
    done = subprocess.run(
        [sys.executable, "-m", "vulnsight", "eval", "--format", "json"],
        capture_output=True,
        text=True,
        cwd=ROOT,
        env={**os.environ, "PYTHONPATH": str(ROOT)},
    )

    assert done.returncode == 0
    assert json.loads(done.stdout)["benchmark"]["name"] == "cwe78-micro"


# -- scan regressions ---------------------------------------------------


def test_scan_exit_codes_and_report_are_unchanged(tmp_path, capsys):
    write(tmp_path / "ok.py", SAFE)
    assert run(capsys, "scan", str(tmp_path / "ok.py"))[0] == 0

    write(tmp_path / "bad.py", VULN)
    code, out, _ = run(capsys, "scan", str(tmp_path / "bad.py"))
    assert code == 1 and "CWE-78" in out and "VulnSight scan" in out

    write(tmp_path / "broken.py", "def (\n")
    assert run(capsys, "scan", str(tmp_path))[0] == 3

    code, out, err = run(capsys, "scan", str(tmp_path / "missing"))
    assert code == 4

    assert run(capsys, "scan")[0] == 2
    assert run(capsys, "scan", "")[0] == 2


def test_scan_output_protection_still_works(tmp_path, capsys):
    source = tmp_path / "bad.py"
    write(source, VULN)
    code, _, err = run(capsys, "scan", str(source), "-o", str(source))

    assert code == 2 and "overwrite a file that is being scanned" in err
    assert source.read_bytes() == VULN.encode()


def test_scan_json_to_file(tmp_path, capsys):
    write(tmp_path / "bad.py", VULN)
    out = tmp_path / "r.json"
    code, stdout, _ = run(
        capsys, "scan", str(tmp_path / "bad.py"), "--format", "json", "-o", str(out)
    )

    assert code == 1 and stdout == ""
    assert json.loads(out.read_text())["status"] == "complete"


def test_enumeration_failure_refuses_to_write_the_output(tmp_path, capsys, monkeypatch):
    root = make_dataset(tmp_path / "d")
    target = tmp_path / "report.json"
    target.write_text("keep")
    real = os.scandir

    def flaky(path="."):
        if os.fspath(path) == str(root / "cases"):
            raise PermissionError(13, "Permission denied", str(path))

        return real(path)

    monkeypatch.setattr("vulnsight.eval.dataset.os.scandir", flaky)
    code, out, err = run(
        capsys, "eval", "--benchmark-path", str(root), "-o", str(target)
    )

    assert code == 4 and out == ""
    assert "cannot check the benchmark files" in err
    assert target.read_text() == "keep"


def test_without_output_no_enumeration_is_needed(tmp_path, capsys, monkeypatch):
    root = make_dataset(tmp_path / "d")

    def boom(*args, **kwargs):
        raise AssertionError("dataset_files must not run without --output")

    monkeypatch.setattr(cli, "dataset_files", boom)

    assert run(capsys, "eval", "--benchmark-path", str(root))[0] == 0
