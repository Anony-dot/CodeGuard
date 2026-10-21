import pytest

from codeguard import Severity, scan_file, scan_paths


@pytest.fixture
def project(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "bad.py").write_text("eval(x)\n")
    (tmp_path / "pkg" / "good.py").write_text("print('hello')\n")
    (tmp_path / "pkg" / "notes.txt").write_text("eval(x)\n")
    (tmp_path / "venv").mkdir()
    (tmp_path / "venv" / "lib.py").write_text("eval(x)\n")
    (tmp_path / "pkg" / "__pycache__").mkdir()
    (tmp_path / "pkg" / "__pycache__" / "cached.py").write_text("eval(x)\n")
    return tmp_path


def test_scans_directory_and_skips_default_excludes(project):
    result = scan_paths([project])
    assert result.files_scanned == 2
    assert [f.rule_id for f in result.findings] == ["CG001"]
    assert result.findings[0].path.endswith("bad.py")


def test_custom_exclude_patterns(project):
    result = scan_paths([project], exclude=["bad.py"])
    assert result.files_scanned == 1
    assert result.findings == []


def test_explicit_file_is_scanned_even_if_in_excluded_dir(project):
    result = scan_paths([project / "venv" / "lib.py"])
    assert result.files_scanned == 1
    assert len(result.findings) == 1


def test_overlapping_paths_are_not_scanned_twice(project):
    result = scan_paths([project, project / "pkg" / "bad.py"])
    assert result.files_scanned == 2
    assert len(result.findings) == 1


def test_missing_path_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        scan_paths([tmp_path / "nope"])


def test_ignore_rules(project):
    assert scan_paths([project], ignore_rules=["CG001"]).findings == []


def test_unreadable_file_is_reported_not_fatal(tmp_path):
    (tmp_path / "ok.py").write_text("print(1)\n")
    (tmp_path / "binary.py").write_bytes(b"\xff\xfe\x00 not utf-8 \x80\x81")
    result = scan_paths([tmp_path])
    assert result.files_scanned == 1
    assert len(result.errors) == 1
    assert "binary.py" in result.errors[0]


def test_syntax_error_file_counts_as_scanned(tmp_path):
    (tmp_path / "broken.py").write_text("def (:\n")
    result = scan_paths([tmp_path])
    assert result.files_scanned == 1
    assert [f.rule_id for f in result.findings] == ["CG000"]


def test_encoding_declaration_is_honoured(tmp_path):
    path = tmp_path / "latin.py"
    path.write_bytes("# -*- coding: latin-1 -*-\nname = 'caf\xe9'\neval(name)\n".encode("latin-1"))
    assert [f.rule_id for f in scan_file(path)] == ["CG001"]


def test_results_sorted_and_summarised(tmp_path):
    (tmp_path / "b.py").write_text("def f(a=[]):\n    pass\neval(x)\n")
    (tmp_path / "a.py").write_text("eval(x)\n")
    result = scan_paths([tmp_path])
    paths = [f.path for f in result.findings]
    assert paths == sorted(paths)
    assert result.counts_by_severity() == {"high": 2, "medium": 0, "low": 1}


def test_at_least_filters_by_severity(tmp_path):
    (tmp_path / "m.py").write_text("def f(a=[]):\n    pass\neval(x)\n")
    result = scan_paths([tmp_path])
    assert len(result.at_least(Severity.LOW).findings) == 2
    high_only = result.at_least(Severity.HIGH)
    assert [f.rule_id for f in high_only.findings] == ["CG001"]
    assert high_only.files_scanned == result.files_scanned
