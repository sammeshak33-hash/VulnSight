"""Helpers that build tiny valid datasets on disk for the M2.2 tests."""

import json
import os
from pathlib import Path

VULN = "import os\nos.system(input())\n"
SAFE = "import os\nos.system('ls')\n"


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))


def make_dataset(root, cases=None, **overrides):
    """cases: {case_id: (label, {file: text}, [(file, line), ...])}."""

    cases = cases or {
        "bad": ("vulnerable", {"a.py": VULN}, [("a.py", 2)]),
        "good": ("safe", {"a.py": SAFE}, []),
    }
    root = Path(root)
    manifest = {
        "manifest_version": "1.0",
        "name": "tiny",
        "version": "1.0.0",
        "cwe": "CWE-78",
        "description": "tiny test dataset",
        "cases": [],
    }
    benchmark = {"schema_version": "1.0", "cases": []}

    for case_id, (label, files, expected) in sorted(cases.items()):
        manifest["cases"].append(
            {
                "case_id": case_id,
                "category": "test",
                "description": f"case {case_id}",
                "label": label,
            }
        )
        benchmark["cases"].append(
            {
                "case_id": case_id,
                "language": "python",
                "expected_findings": [
                    {"expected_id": f"e{i}", "cwe": "CWE-78", "file": f, "line": n}
                    for i, (f, n) in enumerate(expected, 1)
                ],
            }
        )

        for name, text in files.items():
            write(root / "cases" / case_id / name, text)

    manifest.update(overrides)
    write(root / "manifest.json", json.dumps(manifest, indent=2))
    write(root / "benchmark.json", json.dumps(benchmark, indent=2))

    return root


def can_symlink(tmp_path):
    probe = tmp_path / "probe-link"

    try:
        os.symlink(tmp_path, probe, target_is_directory=True)
    except (OSError, NotImplementedError):
        return False

    probe.unlink()

    return True
