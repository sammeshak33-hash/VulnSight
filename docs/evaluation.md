# Evaluation (M2.1 foundation and M2.2 benchmark)

`vulnsight.eval` scores findings against a benchmark of expected findings. It is deterministic, immutable and has no dependencies. It does not run scanners, read datasets or print reports: the micro-benchmark and the `eval` command are M2.2, and the Bandit and Semgrep adapters are M2.3.

```python
from vulnsight.eval import Benchmark, BenchmarkCase, ExpectedFinding, evaluate
from vulnsight.findings import Language

benchmark = Benchmark(
    (
        BenchmarkCase(
            "cmd-001",
            Language.PYTHON,
            (ExpectedFinding("e1", "CWE-78", file="app.py", line=12),),
        ),
    )
)
result = evaluate(benchmark, {"cmd-001": findings})  # findings: a sequence of Finding
result.counts, result.precision, result.recall, result.f1
```

## Who may call it

Evaluation takes `Finding` sequences, never a `ScanResult`. **The caller must only evaluate completed scans.** A `partial` or `failed` scan is missing findings, and scoring it would report scan errors as false negatives (and a failed scan with no findings would look like a clean one). Checking `ScanResult.status` is the caller's job.

## Models (`vulnsight.eval.benchmark`)

| Type | Fields |
|---|---|
| `ExpectedFinding` | `expected_id`, `cwe` (`CWE-<digits>`), optional `file`, optional `line` (integer ≥ 1, never a bool) |
| `BenchmarkCase` | `case_id`, `language` (the existing `Language` enum), `expected_findings` (a tuple, sorted by `expected_id`) |
| `Benchmark` | `cases` (a tuple, sorted by `case_id`) |

`None` for `file` or `line` means *not specified*: it puts no constraint on matching. It never means "no file" or "no line". Files are normalized to `/`; case is kept. An empty `expected_findings` is valid (nothing should be reported). Duplicate `expected_id` values in a case and duplicate `case_id` values in a benchmark are rejected. Models are frozen, and input order never matters.

### JSON

`Benchmark.to_json()` and `Benchmark.from_json(text)` use the standard library only. The format is `{"schema_version": "1.0", "cases": [...]}` with sorted keys, 2-space indent, ASCII only, no trailing newline, and explicit `null` for unspecified `file` and `line` (they may be absent on input). Parsing is strict: duplicate keys, `NaN`, `Infinity`, unknown or missing keys, wrong types, booleans as lines, and other schema versions are rejected with `ValueError`. This schema is separate from the `ScanResult` schema; the codec and the Finding schema are unchanged. Evaluation results have no JSON form in M2.1.

## Matching (`vulnsight.eval.metrics`)

An expected and an actual finding are compatible when all of these hold:

- the CWE is equal;
- the file is equal, if the expected finding names one (exact, case-sensitive; an actual finding with no file never matches a named file);
- the actual starting line differs from the expected line by at most `LINE_TOLERANCE = 5`, if the expected finding names a line. The end line and columns are not used.

Nothing else is compared. `finding_id` and `fingerprint` are never used, and there is no CWE filter or hierarchy.

The matching is **one-to-one with maximum cardinality**: no other matching has more pairs. Among such matchings, expected findings with more specified location parts (file and line, so 0, 1 or 2) get priority, then the canonical order (CWE, file, line, `expected_id`) decides. In practice: an expectation that names file and line wins a contested finding over a loose one, yet never at the price of fewer matches. Line distance is not optimized: an actual finding is paired with the first compatible one in canonical order, unless an alternating path is needed to keep the matching maximal.

Actual findings are sorted by a total order over their content (CWE, file, line, columns, `rule_id`, then the remaining fields as canonical JSON, excluding `finding_id` and `fingerprint`). Input indices are never used, so any permutation of the inputs gives an equal result. Only content-identical findings tie, and those are interchangeable. Duplicate actual findings are kept: each unmatched one is a false positive.

## Metrics

- **TP** = matched pairs, **FP** = unmatched actual findings, **FN** = unmatched expected findings.
- `precision = TP / (TP + FP)`, `recall = TP / (TP + FN)`, `f1 = 2TP / (2TP + FP + FN)`.
- A zero denominator gives `0.0`. That makes "undefined" look like "zero": a case with no expectations has recall `0.0`. Read the counts next to the ratios.
- Aggregation is **micro**: counts are summed over cases, then ratios are computed. Macro averages are not provided.
- There is no TN, accuracy or specificity, because no negative universe is defined.

Result types are frozen, and their collections have one canonical order that is **enforced on construction**, so a result built by hand equals the one `evaluate()` returns, whatever order its inputs came in:

- `CaseResult.matches`: by the canonical key of the matched expected finding (more specific first, then CWE, file, line and `expected_id`), then by the matched finding's canonical order.
- `CaseResult.unmatched_expected`: by `expected_id`.
- `CaseResult.unmatched_actual`: by the canonical finding order described above.
- `EvaluationResult.cases`: by `case_id`.

Only ordered sequences (a list or a tuple) are accepted. Sets, dictionaries, dictionary views and iterators are rejected with `ValueError`, so an arbitrary iteration order can never enter a result. Collections are stored as tuples (a list passed in is copied) and their element types are validated, so later changes to the caller's lists cannot alter a stored result. `Benchmark.from_dict()` also rejects dictionaries with non-string keys.

`evaluate_case(case, findings)` returns a `CaseResult` with `matches` (each `Match` has the `ExpectedFinding` and the `Finding`, and `expected_id`), `unmatched_expected`, `unmatched_actual` and `counts`. `evaluate(benchmark, predictions)` returns an `EvaluationResult` with `cases` (sorted by `case_id`), `counts`, `precision`, `recall` and `f1`.

## Input checks

`evaluate` raises `ValueError` for: a prediction mapping that lacks a case, or names an unknown case; a non-mapping; a non-string key; a prediction that is not a sequence of `Finding` values; and a finding whose language differs from the case language. An explicit empty sequence is valid. Integer counts reject booleans.

## Limits

- Matching is by starting line within a fixed tolerance; there is no column or span matching.
- Only exact CWE equality counts, so a parent or child CWE does not match.
- The tolerance is a module constant, not a parameter.

# CWE-78 micro-benchmark and `vulnsight eval` (M2.2)

M2.2 adds a hand-written CWE-78 (OS command injection) benchmark, a runner that scores the real scanner on it, a report, and the `vulnsight eval` command. It reuses the M2.1 `Benchmark`, `BenchmarkCase`, `ExpectedFinding` and `evaluate()` unchanged, and the unchanged `ScanEngine`.

## Invocation

```powershell
vulnsight eval
vulnsight eval --parameter-mode recall
vulnsight eval --format json --output report.json
vulnsight eval --benchmark-path path\to\dataset
python -m vulnsight eval
```

| Option | Meaning |
|---|---|
| `--benchmark NAME` | A built-in benchmark. Default `cwe78-micro`. |
| `--benchmark-path DIR` | A dataset directory instead. Cannot be combined with `--benchmark`. |
| `--parameter-mode` | `strict` (default) or `recall` (experimental). Recorded in the report. |
| `--format` | `text` (default) or `json`. |
| `-o`, `--output FILE` | Write the report to a file (temporary file, then replace). Refused if it would overwrite a file of the benchmark. |

Exit codes: 0 evaluation finished, 2 usage error, 4 invalid dataset, a scan that was not complete, a write error or an internal error. Codes 1 and 3 are not used: findings are what is being measured, not a verdict. The `scan` command is unchanged.

## Dataset layout and methodology

The dataset is in `vulnsight/eval/data/cwe78-micro/` (packaged with the wheel):

```text
manifest.json            name, version, CWE, and per case: category, description, label
benchmark.json           the M2.1 Benchmark, schema 1.0 (expected findings only)
cases/<case_id>/*.py     the source of each case
```

Benchmark schema 1.0 holds only expected findings, so the source and the audit labels live next to it in the manifest and `cases/`; the schema is unchanged. Each case is a small Python program. Vulnerable cases have one expected finding per real sink call (CWE-78, file, line of the call start); safe cases have none. A finding counts as correct under the M2.1 rules (same CWE, same file, line within 5).

The loader (`vulnsight.eval.dataset`) only reads text. It rejects a linked or junction root, unexpected entries, links, non-regular files, nested directories, files that resolve outside the dataset, bad file names, oversized files (64 KiB), invalid UTF-8, a BOM, and inconsistencies (label against expected findings, expected file or line that does not exist, CWE other than the manifest's). Line endings are normalised to LF so a Windows checkout gives the same content and digest. Nothing is imported, compiled or executed.

The runner (`vulnsight.eval.runner`) writes each case into a private temporary directory with exclusive-create writes, scans that directory with `ScanEngine`, and passes all findings to `evaluate()`. A scan that is `failed` or `partial`, or that analysed fewer files than the case has, raises `BenchmarkRunError` and stops the run; it is never read as zero findings. A complete scan with no findings is valid.

### Case taxonomy (88 cases: 51 vulnerable, 37 safe, 54 expected findings)

| Category | Cases | Label | What it tests |
|---|---|---|---|
| direct-source | 10 | vulnerable | a source reaches a covered sink directly |
| propagation | 17 | vulnerable | taint through assignment, formatting, concatenation, containers, receivers |
| control-flow | 5 | vulnerable | taint across branches, loops, try and with |
| interprocedural | 6 | vulnerable | taint through functions, methods and classes (some are expected misses) |
| uncovered-sink | 7 | vulnerable | real injections through sinks the detector does not model |
| multi-site | 6 | vulnerable | several sinks in one file, or several files |
| constant-command | 7 | safe | constant command strings |
| argument-only | 4 | safe | list arguments without a shell |
| unused-taint | 6 | safe | tainted value read but not used in a command |
| numeric-conversion | 4 | safe | value converted by `int`, `float` and similar |
| validated-guard | 4 | safe | value validated by an allowlist, `isalnum`, lookup or regex |
| inert-text | 5 | safe | sink names only in comments, strings or other APIs |
| other-cwe | 4 | safe | unrelated code |
| edge-case | 2 | safe | imports only and similar |
| multi-file-clean | 1 | safe | several clean files |

## Report format

`--format json` prints deterministic JSON (sorted keys, 2-space indent, ASCII, one final newline). Fields: `report_schema_version` ("1.0"), `benchmark` (`name`, `version`, `cwe`, `schema_version`, `case_count`, `vulnerable_cases`, `safe_cases`, `content_sha256`), `parameter_mode`, `line_tolerance`, `metrics` (`tp`, `fp`, `fn`, `precision`, `recall`, `f1`, rounded to 6 digits), `by_category`, `by_label`, and `cases` (per case: counts, `matched`, `missed`, `false_positives` with rule, CWE, file, line and confidence, and `files_scanned`, `finding_count`, `warning_count`). It holds no timestamps, durations, tool version or paths. The text format adds the run time, which is not canonical. Golden copies of both baselines are in `tests/golden/eval_cwe78_micro_*.json`; regenerate them with `vulnsight eval --parameter-mode MODE --format json -o tests/golden/eval_cwe78_micro_MODE.json` only when a change of the baseline is intended.

## Baseline results (VulnSight, this version)

| Mode | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| strict | 43 | 4 | 11 | 0.915 | 0.796 | 0.851 |
| recall | 45 | 4 | 9 | 0.918 | 0.833 | 0.874 |

- False positives (both modes): the four `validated-guard` cases. The analysis is flow-insensitive and does not understand validation.
- Misses (both modes): the seven `uncovered-sink` cases, `function-returns-input` and `instance-attribute`. In strict mode also `parameter-passthrough` and `method-parameter-passthrough`, which `recall` mode finds.
- Safe cases have no true negatives in the metrics (M2.1 has none), so safe cases influence only precision.

## Limitations

- Small and hand-written by the project author: it shows which behaviours are covered, not performance on real code. It is not a sample of real-world projects, and the numbers must not be quoted as general accuracy.
- Ground truth is a judgement. List-argument calls without a shell are labelled safe, though argument injection into the program is possible. `shlex.quote` cases are left out because their safety depends on the platform.
- Cases were written with knowledge of the detector. The uncovered-sink and validated-guard categories were added to show known gaps, but the dataset can still favour the detector's design.
- Python and CWE-78 only. Matching is line-based (M2.1 limits apply).
- The dataset directory is trusted not to change while it loads. Each file is opened without following a link where the platform allows it (`O_NOFOLLOW`, POSIX only) and the opened file is compared with the checked one, so swapping the file itself is detected. Swapping a parent directory in that short window is not detected; closing that gap needs directory-relative opens, which Windows lacks.
- Baselines for Bandit and Semgrep are M2.3 and are not included.
