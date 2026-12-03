import sys

import pytest

from mauditor.cli.arguments import main

def test_valid_directory(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(
        sys,
        "argv",
        ["mauditor", str(tmp_path)]
    )

    exit_code = main()

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "completed successfully" in captured.out or "validated successfully" in captured.out

def test_nonexistent_directory(monkeypatch, tmp_path):
    target = tmp_path / "missing"

    monkeypatch.setattr(
        sys,
        "argv",
        ["mauditor", str(target)]
    )

    with pytest.raises(SystemExit) as error:
        main()

    assert error.value.code == 2

def test_file_instead_of_directory(monkeypatch, tmp_path):
    target = tmp_path / "example.py"
    target.touch()

    monkeypatch.setattr(
        sys,
        "argv",
        ["mauditor", str(target)]
    )

    with pytest.raises(SystemExit) as error:
        main()

    assert error.value.code == 2

@pytest.mark.parametrize(
    ("report_option", "expected_message"),
    [
        ("enable", "enabled"),
        ("disable", "disabled"),
    ],
)
def test_report_option(
    monkeypatch,
    capsys,
    report_option,
    expected_message,
):
    monkeypatch.setattr(
        sys,
        "argv",
        ["mauditor", "--report", report_option],
    )

    exit_code = main()
    captured = capsys.readouterr()

    assert exit_code == 0
    assert f"Report generation has been {expected_message}." in captured.out

def test_enable_and_disable_together(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "mauditor",
            "--rules",
            "--disable",
            "SEC001",
            "--enable",
            "SEC002",
        ],
    )

    with pytest.raises(SystemExit) as error:
        main()

    assert error.value.code == 2

def test_disable_without_rules(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        ["mauditor", "--disable", "SEC001"],
    )

    with pytest.raises(SystemExit) as error:
        main()

    assert error.value.code == 2

def test_enable_without_rules(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        ["mauditor", "--enable", "SEC001"],
    )

    with pytest.raises(SystemExit) as error:
        main()

    assert error.value.code == 2

def test_default_target_directory(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        ["mauditor"],
    )

    exit_code = main()

    captured = capsys.readouterr()

    assert exit_code == 0
    assert f"Target:  {tmp_path}" in captured.out