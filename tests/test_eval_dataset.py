"""Dataset loading and validation (M2.2), including the packaged CWE-78 set."""

import json
import os
import re
import subprocess
import sys

import pytest

from tests.eval_support import SAFE, VULN, can_symlink, make_dataset, write
from vulnsight.eval import (
    Benchmark,
    CaseFixture,
    Dataset,
    DatasetError,
    builtin_benchmarks,
    builtin_path,
    load_dataset,
)

# -- loading ---------------------------------------------------------


def test_loads_a_valid_dataset(tmp_path):
    dataset = load_dataset(make_dataset(tmp_path / "d"))

    assert dataset.name == "tiny"
    assert [f.case_id for f in dataset.fixtures] == ["bad", "good"]
    assert dataset.fixture("bad").label == "vulnerable"
    assert dataset.fixture("bad").files == (("a.py", VULN),)


def test_digest_is_stable_and_changes_with_content(tmp_path):
    first = load_dataset(make_dataset(tmp_path / "a")).content_sha256
    again = load_dataset(make_dataset(tmp_path / "b")).content_sha256
    assert first == again and re.fullmatch(r"[0-9a-f]{64}", first)

    changed = make_dataset(tmp_path / "c")
    write(changed / "cases" / "good" / "a.py", "import os\nos.system('pwd')\n")
    assert load_dataset(changed).content_sha256 != first


def test_crlf_checkout_gives_the_same_content(tmp_path):
    plain = load_dataset(make_dataset(tmp_path / "a")).content_sha256
    crlf = make_dataset(tmp_path / "b")

    for path in (crlf / "cases").glob("*/a.py"):
        path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))

    assert load_dataset(crlf).content_sha256 == plain


def test_loading_never_runs_the_source(tmp_path):
    marker = tmp_path / "ran"
    code = f"open({str(marker)!r}, 'w').write('x')\nimport os\nos.system(input())\n"
    root = make_dataset(
        tmp_path / "d", {"c": ("vulnerable", {"a.py": code}, [("a.py", 3)])}
    )
    load_dataset(root)

    assert not marker.exists()


# -- layout and file problems ---------------------------------------


def test_missing_directory_and_file_path(tmp_path):
    with pytest.raises(DatasetError, match="does not exist"):
        load_dataset(tmp_path / "nope")

    (tmp_path / "f").write_text("x")

    with pytest.raises(DatasetError, match="not a directory"):
        load_dataset(tmp_path / "f")


@pytest.mark.parametrize("missing", ["manifest.json", "benchmark.json"])
def test_missing_required_file(tmp_path, missing):
    root = make_dataset(tmp_path / "d")
    (root / missing).unlink()

    with pytest.raises(DatasetError, match=missing):
        load_dataset(root)


def test_missing_fixture_file_and_directory(tmp_path):
    root = make_dataset(tmp_path / "d")
    (root / "cases" / "bad" / "a.py").unlink()

    with pytest.raises(DatasetError):
        load_dataset(root)

    root = make_dataset(tmp_path / "e")
    (root / "cases" / "bad" / "a.py").unlink()
    (root / "cases" / "bad").rmdir()

    with pytest.raises(DatasetError, match="missing"):
        load_dataset(root)


def test_unexpected_entries_are_rejected(tmp_path):
    root = make_dataset(tmp_path / "d")
    write(root / "extra.txt", "x")

    with pytest.raises(DatasetError, match="unexpected entry"):
        load_dataset(root)

    root = make_dataset(tmp_path / "e")
    write(root / "cases" / "stray" / "a.py", SAFE)

    with pytest.raises(DatasetError, match="not listed"):
        load_dataset(root)

    root = make_dataset(tmp_path / "f")
    write(root / "cases" / "bad" / "sub" / "b.py", SAFE)

    with pytest.raises(DatasetError, match="not an allowed|regular"):
        load_dataset(root)


@pytest.mark.parametrize("name", ["a.txt", "..py", "a b.py", ".hidden.py"])
def test_bad_fixture_file_names(tmp_path, name):
    root = make_dataset(tmp_path / "d")
    write(root / "cases" / "good" / name, SAFE)

    with pytest.raises(DatasetError):
        load_dataset(root)


def test_invalid_json_duplicate_keys_and_nan(tmp_path):
    root = make_dataset(tmp_path / "d")
    (root / "manifest.json").write_text("{not json")

    with pytest.raises(DatasetError, match="manifest.json"):
        load_dataset(root)

    root = make_dataset(tmp_path / "e")
    text = (root / "manifest.json").read_text()
    (root / "manifest.json").write_text(
        text.replace('"name"', '"name": "x", "name"', 1)
    )

    with pytest.raises(DatasetError, match="manifest.json"):
        load_dataset(root)

    root = make_dataset(tmp_path / "f")
    (root / "benchmark.json").write_text('{"schema_version": NaN}')

    with pytest.raises(DatasetError, match="benchmark.json"):
        load_dataset(root)


def test_unsupported_versions(tmp_path):
    root = make_dataset(tmp_path / "d", manifest_version="9.9")

    with pytest.raises(DatasetError, match="manifest_version"):
        load_dataset(root)

    root = make_dataset(tmp_path / "e")
    text = (root / "benchmark.json").read_text().replace('"1.0"', '"2.0"', 1)
    (root / "benchmark.json").write_text(text)

    with pytest.raises(DatasetError, match="benchmark.json"):
        load_dataset(root)


def test_manifest_unknown_and_missing_fields(tmp_path):
    with pytest.raises(DatasetError, match="manifest.json"):
        load_dataset(make_dataset(tmp_path / "d", surprise=1))

    root = make_dataset(tmp_path / "e")
    data = json.loads((root / "manifest.json").read_text())
    del data["cwe"]
    (root / "manifest.json").write_text(json.dumps(data))

    with pytest.raises(DatasetError, match="manifest.json"):
        load_dataset(root)


def test_invalid_utf8_bom_null_and_empty_and_oversize(tmp_path):
    for index, data in enumerate(
        [b"\xff\xfe", b"\xef\xbb\xbfx = 1\n", b"x = 1\x00\n", b"  \n", b"#" * 70000]
    ):
        root = make_dataset(tmp_path / f"d{index}")
        (root / "cases" / "good" / "a.py").write_bytes(data)

        with pytest.raises(DatasetError):
            load_dataset(root)


# -- semantic consistency -------------------------------------------


def test_label_must_agree_with_expected_findings(tmp_path):
    root = make_dataset(tmp_path / "d", {"c": ("safe", {"a.py": VULN}, [("a.py", 2)])})

    with pytest.raises(DatasetError, match="labelled 'safe'"):
        load_dataset(root)

    root = make_dataset(tmp_path / "e", {"c": ("vulnerable", {"a.py": VULN}, [])})

    with pytest.raises(DatasetError, match="labelled 'vulnerable'"):
        load_dataset(root)


def test_expected_file_and_line_must_exist(tmp_path):
    root = make_dataset(
        tmp_path / "d", {"c": ("vulnerable", {"a.py": VULN}, [("b.py", 2)])}
    )

    with pytest.raises(DatasetError, match="not a fixture"):
        load_dataset(root)

    root = make_dataset(
        tmp_path / "e", {"c": ("vulnerable", {"a.py": VULN}, [("a.py", 3)])}
    )

    with pytest.raises(DatasetError, match="past the end"):
        load_dataset(root)


def test_expected_cwe_must_match_manifest(tmp_path):
    with pytest.raises(DatasetError, match="not CWE-89"):
        load_dataset(make_dataset(tmp_path / "d", cwe="CWE-89"))


def test_models_validate_directly():
    with pytest.raises(DatasetError):
        CaseFixture("Bad Id", "c", "d", "safe", (("a.py", SAFE),))

    with pytest.raises(DatasetError):
        CaseFixture("ok", "c", "d", "maybe", (("a.py", SAFE),))

    with pytest.raises(DatasetError):
        CaseFixture("ok", "c", "d", "safe", (("../a.py", SAFE),))

    with pytest.raises(DatasetError):
        CaseFixture("ok", "c", "d", "safe", (("a.py", SAFE), ("a.py", SAFE)))

    with pytest.raises(DatasetError, match="differ"):
        Dataset(
            "n",
            "1",
            "CWE-78",
            "d",
            Benchmark(()),
            (CaseFixture("x", "c", "d", "safe", (("a.py", SAFE),)),),
        )


# -- path traversal and links ----------------------------------------


def test_symlinked_root_file_and_directory_are_rejected(tmp_path):
    if not can_symlink(tmp_path):
        pytest.skip("symbolic links are not available")

    import os

    root = make_dataset(tmp_path / "d")
    link = tmp_path / "link"
    os.symlink(root, link, target_is_directory=True)

    with pytest.raises(DatasetError, match="symbolic link"):
        load_dataset(link)

    secret = tmp_path / "secret.py"
    secret.write_text(SAFE)
    (root / "cases" / "good" / "a.py").unlink()
    os.symlink(secret, root / "cases" / "good" / "a.py")

    with pytest.raises(DatasetError, match="symbolic link"):
        load_dataset(root)

    root = make_dataset(tmp_path / "e")
    outside = tmp_path / "outside"
    write(outside / "a.py", SAFE)
    (root / "cases" / "good" / "a.py").unlink()
    (root / "cases" / "good").rmdir()
    os.symlink(outside, root / "cases" / "good", target_is_directory=True)

    with pytest.raises(DatasetError, match="real directory"):
        load_dataset(root)

    root = make_dataset(tmp_path / "f")
    (root / "cases").rename(tmp_path / "moved")
    os.symlink(tmp_path / "moved", root / "cases", target_is_directory=True)

    with pytest.raises(DatasetError, match="real directory"):
        load_dataset(root)


def test_traversal_case_id_in_manifest_is_rejected(tmp_path):
    root = make_dataset(tmp_path / "d")
    data = json.loads((root / "manifest.json").read_text())
    data["cases"][0]["case_id"] = "../escape"
    (root / "manifest.json").write_text(json.dumps(data))

    with pytest.raises(DatasetError):
        load_dataset(root)


# -- the packaged benchmark -------------------------------------------


def test_builtin_names_and_unknown_name():
    assert "cwe78-micro" in builtin_benchmarks()

    with pytest.raises(DatasetError, match="unknown benchmark"):
        builtin_path("../etc")


@pytest.fixture(scope="module")
def packaged():
    return load_dataset(builtin_path("cwe78-micro"))


def test_packaged_dataset_size_and_uniqueness(packaged):
    ids = [f.case_id for f in packaged.fixtures]

    assert len(ids) >= 60 and len(set(ids)) == len(ids)
    assert packaged.cwe == "CWE-78"
    labels = {f.label for f in packaged.fixtures}
    assert labels == {"vulnerable", "safe"}


def test_packaged_fixtures_are_distinct_and_parse(packaged):
    import ast

    seen = {}

    for fixture in packaged.fixtures:
        key = tuple(fixture.files)
        assert key not in seen, f"{fixture.case_id} duplicates {seen.get(key)}"
        seen[key] = fixture.case_id

        for _, text in fixture.files:
            ast.parse(text)


def test_packaged_expected_lines_hold_a_command_sink(packaged):
    # The expected line is where the sink call starts: a call to something.
    sink = re.compile(
        r"\b(system|popen|call|run|Popen|check_call|check_output|execl|spawnlp"
        r"|getoutput|getstatusoutput|create_subprocess_shell)\("
    )

    for case in packaged.benchmark.cases:
        fixture = packaged.fixture(case.case_id)

        for expected in case.expected_findings:
            lines = fixture.file_text(expected.file).splitlines()
            assert sink.search(lines[expected.line - 1]), (
                case.case_id,
                lines[expected.line - 1],
            )


def test_packaged_manifest_matches_benchmark_ids(packaged):
    assert {f.case_id for f in packaged.fixtures} == {
        c.case_id for c in packaged.benchmark.cases
    }


# -- BOM regressions (actual UTF-8 BOM bytes) ----------------------------

BOM = b"\xef\xbb\xbf"

# Windows reparse tag of a directory junction (IO_REPARSE_TAG_MOUNT_POINT).
MOUNT_POINT_REPARSE_TAG = 0xA0000003


@pytest.mark.parametrize("name", ["manifest.json", "benchmark.json"])
def test_bom_prefixed_json_files_are_rejected(tmp_path, name):
    root = make_dataset(tmp_path / "d")
    path = root / name
    path.write_bytes(BOM + path.read_bytes())

    with pytest.raises(DatasetError, match="byte order mark"):
        load_dataset(root)


def test_bom_prefixed_fixture_source_is_rejected(tmp_path):
    root = make_dataset(tmp_path / "d")
    path = root / "cases" / "good" / "a.py"
    path.write_bytes(BOM + path.read_bytes())

    with pytest.raises(DatasetError, match="byte order mark"):
        load_dataset(root)


def test_bom_free_dataset_still_loads(tmp_path):
    assert len(load_dataset(make_dataset(tmp_path / "d")).fixtures) == 2


def test_bom_check_uses_the_real_character_not_mojibake():
    import inspect

    import vulnsight.eval.dataset as module

    source = inspect.getsource(module)

    assert "\\ufeff" in source
    assert "ï»¿" not in source


# -- dataset_files -------------------------------------------------------


def test_dataset_files_lists_regular_files_in_sorted_order(tmp_path):
    from vulnsight.eval.dataset import dataset_files

    root = make_dataset(tmp_path / "d")
    found = dataset_files(root)

    assert found == [
        str(root / "benchmark.json"),
        str(root / "manifest.json"),
        str(root / "cases" / "bad" / "a.py"),
        str(root / "cases" / "good" / "a.py"),
    ]
    assert found == dataset_files(root)


def test_dataset_files_lists_file_and_directory_links_without_entering(tmp_path):
    import os

    from vulnsight.eval.dataset import dataset_files

    if not can_symlink(tmp_path):
        pytest.skip("symbolic links are not available")

    root = make_dataset(tmp_path / "d")
    outside = tmp_path / "outside"
    write(outside / "deep" / "x.py", SAFE)
    os.symlink(outside, root / "dirlink", target_is_directory=True)
    os.symlink(root / "manifest.json", root / "filelink")
    found = dataset_files(root)

    assert str(root / "dirlink") in found
    assert str(root / "filelink") in found
    assert not any("deep" in p or "x.py" in p for p in found)


def test_dataset_files_does_not_follow_a_link_loop(tmp_path):
    import os

    from vulnsight.eval.dataset import dataset_files

    if not can_symlink(tmp_path):
        pytest.skip("symbolic links are not available")

    root = make_dataset(tmp_path / "d")
    os.symlink(root, root / "loop", target_is_directory=True)
    found = dataset_files(root)

    assert str(root / "loop") in found
    assert len(found) == 5


def test_a_directory_link_cannot_bypass_output_protection(tmp_path, capsys):
    import os

    from vulnsight.cli import main

    if not can_symlink(tmp_path):
        pytest.skip("symbolic links are not available")

    root = make_dataset(tmp_path / "d")
    target = tmp_path / "somedir"
    target.mkdir()
    os.symlink(target, root / "dirlink", target_is_directory=True)
    code = main(["eval", "--benchmark-path", str(root), "-o", str(root / "dirlink")])

    assert code == 2
    assert "overwrite a benchmark file" in capsys.readouterr().err
    assert (root / "dirlink").is_symlink()


def test_dataset_files_raises_on_a_traversal_error(tmp_path, monkeypatch):
    import os

    from vulnsight.eval import dataset as module

    root = make_dataset(tmp_path / "d")
    real = os.scandir
    bad = str(root / "cases")

    def flaky(path="."):
        if os.fspath(path) == bad:
            raise PermissionError(13, "Permission denied", bad)

        return real(path)

    monkeypatch.setattr(module.os, "scandir", flaky)

    with pytest.raises(DatasetError, match="cannot list") as info:
        module.dataset_files(root)

    assert isinstance(info.value.__cause__, PermissionError)


def test_dataset_files_raises_for_a_missing_root(tmp_path):
    from vulnsight.eval.dataset import dataset_files

    with pytest.raises(DatasetError):
        dataset_files(tmp_path / "nope")


# -- reading: the check-then-open window ----------------------------------


def test_file_swapped_for_another_file_before_open_is_detected(tmp_path, monkeypatch):
    import os

    from vulnsight.eval import dataset as module

    root = make_dataset(tmp_path / "d")
    victim = root / "cases" / "good" / "a.py"
    real_open = os.open

    def swapping_open(path, *args, **kwargs):
        if os.fspath(path) == str(victim):
            replacement = tmp_path / "other.py"
            replacement.write_text(SAFE)
            os.replace(replacement, victim)

        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(module.os, "open", swapping_open)

    if not os.lstat(victim).st_ino:
        pytest.skip("this file system gives no file identity")

    with pytest.raises(DatasetError, match="changed while"):
        load_dataset(root)


def test_file_swapped_for_a_link_before_open_is_not_followed(tmp_path, monkeypatch):
    import os

    from vulnsight.eval import dataset as module

    if not can_symlink(tmp_path) or not hasattr(os, "O_NOFOLLOW"):
        pytest.skip("needs symbolic links and O_NOFOLLOW")

    root = make_dataset(tmp_path / "d")
    victim = root / "cases" / "good" / "a.py"
    secret = tmp_path / "secret.py"
    secret.write_text(SAFE)
    real_open = os.open

    def swapping_open(path, *args, **kwargs):
        if os.fspath(path) == str(victim):
            victim.unlink()
            os.symlink(secret, victim)

        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(module.os, "open", swapping_open)

    with pytest.raises(DatasetError):
        load_dataset(root)


@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows junctions")
def test_dataset_files_lists_a_real_windows_junction_without_entering_it(tmp_path):
    from vulnsight.eval.dataset import dataset_files

    target = tmp_path / "junction-target"
    write(target / "inside.py", SAFE)
    root = make_dataset(tmp_path / "d")
    junction = root / "linked"
    outcome = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(junction), str(target)],
        capture_output=True,
        check=False,
    )

    if outcome.returncode != 0:
        pytest.skip("cannot create a junction here")

    # A real junction has the mount-point reparse tag. A symbolic link has a
    # different tag, and a plain directory has none (the attribute is 0).
    assert os.lstat(junction).st_reparse_tag == MOUNT_POINT_REPARSE_TAG
    assert not junction.is_symlink()

    found = dataset_files(root)

    assert str(junction) in found
    assert not any("inside.py" in path for path in found)
    assert not any(path.startswith(str(junction) + os.sep) for path in found)
    # The ordinary files of the dataset are still listed.
    assert str(root / "manifest.json") in found
    assert found == dataset_files(root)
