import json

import pytest

from codeguard import __version__
from codeguard.cli import main


@pytest.fixture
def dirty(tmp_path):
    path = tmp_path / "dirty.py"
    path.write_text("def f(a=[]):\n    pass\n\neval(x)\n")
    return path


@pytest.fixture
def clean(tmp_path):
    path = tmp_path / "clean.py"
    path.write_text("print('hi')\n")
    return path


def test_findings_give_exit_code_1(dirty, capsys):
    assert main(["scan", str(dirty)]) == 1
    out = capsys.readouterr().out
    assert "CG001" in out and "CG012" in out
    assert "2 issues found (1 high, 1 low)" in out
    assert "fix:" in out


def test_clean_scan_exits_0(clean, capsys):
    assert main(["scan", str(clean)]) == 0
    assert "no issues found" in capsys.readouterr().out


def test_no_hints(dirty, capsys):
    main(["scan", "--no-hints", str(dirty)])
    assert "fix:" not in capsys.readouterr().out


def test_json_output(dirty, capsys):
    assert main(["scan", "-f", "json", str(dirty)]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["tool"] == "codeguard"
    assert data["version"] == __version__
    assert data["summary"] == {
        "files_scanned": 1,
        "total": 2,
        "by_severity": {"high": 1, "medium": 0, "low": 1},
    }
    assert {f["rule_id"] for f in data["findings"]} == {"CG001", "CG012"}


def test_min_severity_filters_findings(dirty, capsys):
    assert main(["scan", "--min-severity", "high", str(dirty)]) == 1
    out = capsys.readouterr().out
    assert "CG001" in out and "CG012" not in out


def test_fail_on_threshold(dirty):
    only_low = ["scan", "--ignore", "CG001", str(dirty)]
    assert main(only_low) == 1
    assert main(only_low + ["--fail-on", "medium"]) == 0
    assert main(["scan", "--fail-on", "never", str(dirty)]) == 0


def test_ignore_flag_accepts_commas_and_repeats(dirty, capsys):
    assert main(["scan", "--ignore", "cg001,CG012", str(dirty)]) == 0


def test_unknown_rule_id_is_a_usage_error(dirty, capsys):
    with pytest.raises(SystemExit) as exc:
        main(["scan", "--ignore", "CG999", str(dirty)])
    assert exc.value.code == 2
    assert "CG999" in capsys.readouterr().err


def test_missing_path_exits_2(tmp_path, capsys):
    assert main(["scan", str(tmp_path / "missing")]) == 2
    assert "path not found" in capsys.readouterr().err


def test_output_file(dirty, tmp_path, capsys):
    report = tmp_path / "report.json"
    assert main(["scan", "-f", "json", "-o", str(report), str(dirty)]) == 1
    assert capsys.readouterr().out == ""
    assert json.loads(report.read_text())["summary"]["total"] == 2


def test_unwritable_output_exits_2(dirty, tmp_path, capsys):
    assert main(["scan", "-o", str(tmp_path / "no_such_dir" / "r.txt"), str(dirty)]) == 2
    assert "cannot write" in capsys.readouterr().err


def test_default_path_is_current_directory(dirty, monkeypatch, capsys):
    monkeypatch.chdir(dirty.parent)
    assert main(["scan"]) == 1
    assert "dirty.py" in capsys.readouterr().out


def test_rules_command(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert all(f"CG{n:03d}" in out for n in range(13))


def test_no_command_prints_help(capsys):
    assert main([]) == 2
    assert "usage:" in capsys.readouterr().out


def test_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out
