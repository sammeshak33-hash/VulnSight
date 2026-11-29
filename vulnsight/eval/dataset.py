"""Benchmark datasets: a ``Benchmark`` together with the source it is scored on.

A ``Benchmark`` (schema 1.0, see ``benchmark.py``) only says what a scanner
should report. A ``Dataset`` adds the small programs those expectations are
about, plus a name, a version and a label for every case. Loading a dataset only
reads files. Nothing in it is ever imported or executed.

On-disk layout of a dataset directory::

    manifest.json       identity, version, CWE and one entry per case
    benchmark.json      the M2.1 Benchmark (expected findings), schema 1.0
    cases/<case_id>/*.py   the fixtures of each case (flat, no subdirectories)

The loader accepts nothing else: unknown entries, subdirectories, symbolic
links, junctions, files that resolve outside the dataset, oversized files and
bad file names are all rejected, so a dataset directory cannot reach any other
part of the file system.

Trust note: the dataset directory is assumed not to be modified by another
process while it is being loaded. Each file is checked and then opened, and the
opened handle is compared with the checked file, which catches the file itself
being swapped in between. Swapping a *parent* directory for a link in that short
window is not detected: closing it would need directory-relative opens
(``dir_fd``), which Windows does not offer, and a portable guard cannot be
complete. The benchmark is local, user-chosen data, and loading it only reads
text, so this is documented rather than hidden.
"""

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

from vulnsight.engine import is_link_like
from vulnsight.eval.benchmark import (
    Benchmark,
    _no_duplicate_keys,
    _object,
    _reject_constant,
)
from vulnsight.findings import Language

MANIFEST_VERSION = "1.0"
MANIFEST_FILE = "manifest.json"
BENCHMARK_FILE = "benchmark.json"
CASES_DIR = "cases"
DEFAULT_BENCHMARK = "cwe78-micro"

MAX_CASES = 10_000
MAX_FILES_PER_CASE = 32
MAX_FILE_BYTES = 64 * 1024
MAX_JSON_BYTES = 4 * 1024 * 1024

LABELS = ("vulnerable", "safe")

_SLUG = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_FILE_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\.py")
_CWE = re.compile(r"CWE-[0-9]+")


class DatasetError(ValueError):
    """A dataset is malformed, unsafe or inconsistent."""


def _text(name: str, value: Any, limit: int = 500) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise DatasetError(
            f"{name} must be non-empty text of at most {limit} characters"
        )

    return value


def _slug(name: str, value: Any) -> str:
    if not isinstance(value, str) or len(value) > 64 or not _SLUG.fullmatch(value):
        raise DatasetError(
            f"{name} must be lower-case letters, digits and single hyphens "
            "(at most 64 characters)"
        )

    return value


@dataclass(frozen=True)
class CaseFixture:
    """The source files of one case and its audit label.

    ``files`` is a tuple of ``(file name, text)`` pairs sorted by name. File
    names are plain ``*.py`` names (no directories), and texts use ``\\n`` line
    endings.
    """

    case_id: str
    category: str
    description: str
    label: str
    files: tuple[tuple[str, str], ...]

    def __post_init__(self):
        _slug("case_id", self.case_id)
        _slug(f"case {self.case_id!r} category", self.category)
        _text(f"case {self.case_id!r} description", self.description)

        if self.label not in LABELS:
            raise DatasetError(
                f"case {self.case_id!r} label must be one of: " + ", ".join(LABELS)
            )

        if isinstance(self.files, (str, bytes)) or not hasattr(self.files, "__iter__"):
            raise DatasetError(f"case {self.case_id!r} files must be a sequence")

        files = tuple(self.files)

        if not 1 <= len(files) <= MAX_FILES_PER_CASE:
            raise DatasetError(
                f"case {self.case_id!r} needs 1 to {MAX_FILES_PER_CASE} files"
            )

        seen = set()

        for item in files:
            if not (isinstance(item, tuple) and len(item) == 2):
                raise DatasetError(f"case {self.case_id!r} files must be (name, text)")

            name, text = item

            if not isinstance(name, str) or not _FILE_NAME.fullmatch(name):
                raise DatasetError(
                    f"case {self.case_id!r} has an unsafe file name: {name!r}"
                )

            if name in seen:
                raise DatasetError(f"case {self.case_id!r} repeats file {name!r}")

            seen.add(name)
            _check_source(self.case_id, name, text)

        object.__setattr__(self, "files", tuple(sorted(files)))

    def file_text(self, name: str) -> str | None:
        for file_name, text in self.files:
            if file_name == name:
                return text

        return None

    def line_count(self, name: str) -> int:
        """Number of lines in a file (a final newline does not add one)."""

        text = self.file_text(name)

        return 0 if text is None else len(text.splitlines())


def _check_source(case_id: str, name: str, text: Any) -> None:
    where = f"case {case_id!r} file {name!r}"

    if not isinstance(text, str) or not text.strip():
        raise DatasetError(f"{where} must not be empty")

    if "\r" in text or "\x00" in text or text.startswith("\ufeff"):
        raise DatasetError(
            f"{where} must use LF line endings and contain no null character "
            "or byte order mark"
        )

    try:
        size = len(text.encode("utf-8"))
    except UnicodeEncodeError:
        raise DatasetError(f"{where} is not valid text") from None

    if size > MAX_FILE_BYTES:
        raise DatasetError(f"{where} is larger than {MAX_FILE_BYTES} bytes")


@dataclass(frozen=True)
class Dataset:
    """A named, versioned benchmark with its fixtures. Immutable and validated."""

    name: str
    version: str
    cwe: str
    description: str
    benchmark: Benchmark
    fixtures: tuple[CaseFixture, ...]

    def __post_init__(self):
        _slug("name", self.name)
        _text("version", self.version, 32)
        _text("description", self.description, 1000)

        if not isinstance(self.cwe, str) or not _CWE.fullmatch(self.cwe):
            raise DatasetError("cwe must look like 'CWE-78'")

        if not isinstance(self.benchmark, Benchmark):
            raise DatasetError("benchmark must be a Benchmark")

        if isinstance(self.fixtures, (str, bytes)) or not hasattr(
            self.fixtures, "__iter__"
        ):
            raise DatasetError("fixtures must be a sequence")

        fixtures = tuple(self.fixtures)

        for fixture in fixtures:
            if not isinstance(fixture, CaseFixture):
                raise DatasetError("fixtures must hold CaseFixture values")

        ids = [fixture.case_id for fixture in fixtures]

        if len(set(ids)) != len(ids):
            raise DatasetError("duplicate fixture case_id")

        if not 1 <= len(fixtures) <= MAX_CASES:
            raise DatasetError(f"a dataset needs 1 to {MAX_CASES} cases")

        benchmark_ids = {case.case_id for case in self.benchmark.cases}

        if set(ids) != benchmark_ids:
            raise DatasetError(
                "fixtures and benchmark cases differ: "
                + ", ".join(sorted(set(ids) ^ benchmark_ids))
            )

        by_id = {fixture.case_id: fixture for fixture in fixtures}

        for case in self.benchmark.cases:
            self._check_case(case, by_id[case.case_id])

        object.__setattr__(
            self, "fixtures", tuple(sorted(fixtures, key=lambda f: f.case_id))
        )

    def _check_case(self, case, fixture):
        if case.language is not Language.PYTHON:
            raise DatasetError(f"case {case.case_id!r} must be a Python case")

        if (fixture.label == "vulnerable") != bool(case.expected_findings):
            raise DatasetError(
                f"case {case.case_id!r} is labelled {fixture.label!r} but has "
                f"{len(case.expected_findings)} expected finding(s)"
            )

        for expected in case.expected_findings:
            where = f"case {case.case_id!r} expected {expected.expected_id!r}"

            if expected.cwe != self.cwe:
                raise DatasetError(f"{where} is {expected.cwe}, not {self.cwe}")

            if expected.file is None or expected.line is None:
                raise DatasetError(f"{where} must name a file and a line")

            if fixture.file_text(expected.file) is None:
                raise DatasetError(f"{where} names a file that is not a fixture")

            if expected.line > fixture.line_count(expected.file):
                raise DatasetError(f"{where} names a line past the end of the file")

    def fixture(self, case_id: str) -> CaseFixture:
        for fixture in self.fixtures:
            if fixture.case_id == case_id:
                return fixture

        raise KeyError(case_id)

    @property
    def content_sha256(self) -> str:
        """A hash of everything that defines the dataset, independent of paths."""

        document = {
            "benchmark": self.benchmark.to_dict(),
            "manifest": {
                "name": self.name,
                "version": self.version,
                "cwe": self.cwe,
                "description": self.description,
                "cases": [
                    {
                        "case_id": f.case_id,
                        "category": f.category,
                        "description": f.description,
                        "label": f.label,
                    }
                    for f in self.fixtures
                ],
            },
            "fixtures": {
                f.case_id: {name: text for name, text in f.files} for f in self.fixtures
            },
        }
        data = json.dumps(
            document, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        )

        return hashlib.sha256(data.encode("ascii")).hexdigest()


# -- loading -----------------------------------------------------------


def load_dataset(root) -> Dataset:
    """Read and validate the dataset directory ``root``.

    Raises ``DatasetError`` for anything wrong. The files are only read as
    text; nothing is imported, compiled or run.
    """

    reader = _Reader(root)
    reader.check_layout()
    manifest = reader.manifest()
    benchmark = reader.benchmark()
    fixtures = reader.fixtures(manifest["cases"])

    return Dataset(
        name=manifest["name"],
        version=manifest["version"],
        cwe=manifest["cwe"],
        description=manifest["description"],
        benchmark=benchmark,
        fixtures=fixtures,
    )


class _Reader:
    """Safe, read-only access to one dataset directory."""

    def __init__(self, root):
        try:
            root = os.fspath(root)
        except TypeError:
            raise DatasetError("the dataset path must be a path") from None

        if not isinstance(root, str) or not root or "\x00" in root:
            raise DatasetError("the dataset path must be a non-empty path")

        try:
            info = os.lstat(root)
        except FileNotFoundError:
            raise DatasetError("the dataset directory does not exist") from None
        except OSError as error:
            raise DatasetError(
                f"the dataset directory cannot be read: {error.strerror}"
            ) from None

        if is_link_like(info):
            raise DatasetError("the dataset directory is a symbolic link or junction")

        if not stat.S_ISDIR(info.st_mode):
            raise DatasetError("the dataset path is not a directory")

        self.root = root
        self.real_root = os.path.normcase(os.path.realpath(root))

    # -- low level ---------------------------------------------------

    def _entries(self, relative):
        """Return ``{name: lstat}`` of a directory, never following links."""

        path = os.path.join(self.root, *relative)

        try:
            with os.scandir(path) as scanner:
                return {
                    entry.name: entry.stat(follow_symlinks=False) for entry in scanner
                }
        except OSError as error:
            raise DatasetError(
                f"{'/'.join(relative) or '.'} cannot be listed: {error.strerror}"
            ) from None

    def _read(self, relative, limit):
        """Read one regular file inside the dataset as strict UTF-8 text."""

        label = "/".join(relative)
        path = os.path.join(self.root, *relative)

        try:
            info = os.lstat(path)
        except OSError as error:
            raise DatasetError(f"{label} cannot be read: {error.strerror}") from None

        if is_link_like(info):
            raise DatasetError(f"{label} is a symbolic link or junction")

        if not stat.S_ISREG(info.st_mode):
            raise DatasetError(f"{label} is not a regular file")

        real = os.path.normcase(os.path.realpath(path))

        if os.path.commonpath([real, self.real_root]) != self.real_root:
            raise DatasetError(f"{label} resolves outside the dataset")

        if info.st_size > limit:
            raise DatasetError(f"{label} is larger than {limit} bytes")

        data = self._open_and_read(path, label, info, limit)

        if len(data) > limit:
            raise DatasetError(f"{label} is larger than {limit} bytes")

        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise DatasetError(f"{label} is not valid UTF-8") from None

        if text.startswith("\ufeff"):
            raise DatasetError(f"{label} starts with a byte order mark")

        # A checkout may have converted line endings. The dataset is defined
        # with LF, so the content (and its hash) is the same everywhere.
        return text.replace("\r\n", "\n").replace("\r", "\n")

    def _open_and_read(self, path, label, checked, limit):
        """Open the file that was just checked and make sure it is that file.

        ``checked`` is the ``lstat`` result from the checks above. Between that
        check and the open, the last path component could be swapped for a link
        or another file. So the file is opened without following a link where
        the platform can do that (``O_NOFOLLOW``, POSIX only), and the opened
        handle is compared with the checked file. Swaps of a parent directory
        are not detected: see the trust note in the module documentation.
        """

        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)

        try:
            descriptor = os.open(path, flags)
        except OSError as error:
            raise DatasetError(f"{label} cannot be read: {error.strerror}") from None

        try:
            opened = os.fstat(descriptor)

            if not stat.S_ISREG(opened.st_mode):
                raise DatasetError(f"{label} is not a regular file")

            if (
                checked.st_ino
                and opened.st_ino
                and not os.path.samestat(checked, opened)
            ):
                raise DatasetError(f"{label} changed while it was being read")

            with os.fdopen(descriptor, "rb") as handle:
                descriptor = None

                return handle.read(limit + 1)
        except OSError as error:
            raise DatasetError(f"{label} cannot be read: {error.strerror}") from None
        finally:
            if descriptor is not None:
                os.close(descriptor)

    # -- structure -----------------------------------------------------

    def check_layout(self):
        entries = self._entries(())
        wanted = {MANIFEST_FILE, BENCHMARK_FILE, CASES_DIR}

        for name in sorted(set(entries) - wanted):
            raise DatasetError(f"unexpected entry in the dataset directory: {name}")

        for name in sorted(wanted - set(entries)):
            raise DatasetError(f"the dataset directory has no {name}")

        if is_link_like(entries[CASES_DIR]) or not stat.S_ISDIR(
            entries[CASES_DIR].st_mode
        ):
            raise DatasetError(f"{CASES_DIR} must be a real directory")

    def _json(self, name):
        text = self._read((name,), MAX_JSON_BYTES)

        try:
            return text, json.loads(
                text,
                parse_constant=_reject_constant,
                object_pairs_hook=_no_duplicate_keys,
            )
        except (ValueError, RecursionError) as error:
            raise DatasetError(f"{name} is not valid JSON: {error}") from None

    def manifest(self):
        _, data = self._json(MANIFEST_FILE)

        try:
            fields = _object(
                data,
                "manifest",
                {"manifest_version", "name", "version", "cwe", "description", "cases"},
                set(),
            )

            if fields["manifest_version"] != MANIFEST_VERSION:
                raise DatasetError(
                    f"unsupported manifest_version {fields['manifest_version']!r}"
                )

            if not isinstance(fields["cases"], list):
                raise DatasetError("manifest.cases must be a list")

            cases = [
                _object(
                    item,
                    f"manifest.cases[{index}]",
                    {"case_id", "category", "description", "label"},
                    set(),
                )
                for index, item in enumerate(fields["cases"])
            ]
        except DatasetError as error:
            raise DatasetError(f"{MANIFEST_FILE}: {error}") from None
        except ValueError as error:
            raise DatasetError(f"{MANIFEST_FILE}: {error}") from None

        return {**fields, "cases": cases}

    def benchmark(self):
        text = self._read((BENCHMARK_FILE,), MAX_JSON_BYTES)

        try:
            return Benchmark.from_json(text)
        except ValueError as error:
            raise DatasetError(f"{BENCHMARK_FILE}: {error}") from None

    def fixtures(self, manifest_cases):
        listed = [item["case_id"] for item in manifest_cases]

        if len(set(listed)) != len(listed):
            raise DatasetError(f"{MANIFEST_FILE}: duplicate case_id")

        if len(listed) > MAX_CASES:
            raise DatasetError(f"{MANIFEST_FILE}: more than {MAX_CASES} cases")

        folders = self._entries((CASES_DIR,))

        for name in sorted(set(folders) - set(listed)):
            raise DatasetError(f"{CASES_DIR}/{name} is not listed in the manifest")

        fixtures = []

        for item in manifest_cases:
            case_id = _slug("case_id", item["case_id"])

            if case_id not in folders:
                raise DatasetError(f"{CASES_DIR}/{case_id} is missing")

            info = folders[case_id]

            if is_link_like(info) or not stat.S_ISDIR(info.st_mode):
                raise DatasetError(f"{CASES_DIR}/{case_id} must be a real directory")

            files = []
            members = self._entries((CASES_DIR, case_id))

            if len(members) > MAX_FILES_PER_CASE:
                raise DatasetError(
                    f"{CASES_DIR}/{case_id} has more than {MAX_FILES_PER_CASE} files"
                )

            for name in sorted(members):
                if not _FILE_NAME.fullmatch(name):
                    raise DatasetError(
                        f"{CASES_DIR}/{case_id}/{name} is not an allowed file name"
                    )

                files.append(
                    (name, self._read((CASES_DIR, case_id, name), MAX_FILE_BYTES))
                )

            fixtures.append(
                CaseFixture(
                    case_id=case_id,
                    category=item["category"],
                    description=item["description"],
                    label=item["label"],
                    files=tuple(files),
                )
            )

        return tuple(fixtures)


def dataset_files(root) -> list[str]:
    """Every file, and every link of any kind, in a dataset directory.

    Used to protect dataset entries from being replaced by a report. Links to
    files and links or junctions to directories are listed as entries, and are
    never followed or entered. Real subdirectories are entered. The order is
    deterministic (sorted by name at each level).

    Raises ``DatasetError``, with the original error as its cause, if any
    directory cannot be listed. A partial list is never returned, because a
    caller that protects files from being overwritten must not be told that a
    list is complete when it is not.
    """

    try:
        top = os.fspath(root)
    except TypeError:
        raise DatasetError("the dataset path must be a path") from None

    found = []
    pending = [top]

    while pending:
        directory = pending.pop()

        try:
            with os.scandir(directory) as scanner:
                entries = sorted(
                    ((e.name, e.stat(follow_symlinks=False)) for e in scanner),
                    key=lambda item: item[0],
                )
        except (OSError, ValueError) as error:
            reason = getattr(error, "strerror", None) or error

            raise DatasetError(f"cannot list {directory!r}: {reason}") from error

        subdirectories = []

        for name, info in entries:
            path = os.path.join(directory, name)

            if is_link_like(info) or not stat.S_ISDIR(info.st_mode):
                found.append(path)
            else:
                subdirectories.append(path)

        pending.extend(reversed(subdirectories))

    return found


# -- packaged datasets ---------------------------------------------------


def _packaged_root() -> Path:
    base = resources.files("vulnsight.eval").joinpath("data")

    if not isinstance(base, Path):
        raise DatasetError("the packaged benchmarks are not on the file system")

    return base


def builtin_benchmarks() -> list[str]:
    """Names of the benchmarks shipped with VulnSight, sorted."""

    base = _packaged_root()

    if not base.is_dir():
        return []

    return sorted(
        entry.name
        for entry in base.iterdir()
        if entry.is_dir() and (entry / MANIFEST_FILE).is_file()
    )


def builtin_path(name: str) -> str:
    """The directory of the packaged benchmark ``name``."""

    if name not in builtin_benchmarks():
        raise DatasetError(
            f"unknown benchmark {name!r}; available: "
            + (", ".join(builtin_benchmarks()) or "none")
        )

    return str(_packaged_root() / name)
