
import pytest

from mauditor.cli import arguments


@pytest.fixture(autouse=True)
def mock_config(monkeypatch):
    monkeypatch.setattr(arguments, "get_config", lambda: {
        "rules": {"disabled": []},
        "severity": {"minimum": "LOW"},
        "report": {"enabled": True, "output": "reports/report.json"},
        "output": {"colors": True, "show_summary": True},
    })


def run_cli(monkeypatch, args):
    monkeypatch.setattr("sys.argv", ["maudit", *args])
    return arguments.main()


def test_disable_single_rule(monkeypatch, capsys):
    monkeypatch.setattr(
        arguments,
        "disable_rules",
        lambda rule_ids: ["SEC006"],
    )

    run_cli(monkeypatch, ["--rules", "--disable", "SEC006"])

    assert "Successfully disabled: SEC006" in capsys.readouterr().out


def test_disable_multiple_rules(monkeypatch, capsys):
    monkeypatch.setattr(
        arguments,
        "disable_rules",
        lambda rule_ids: ["SEC006", "SEC010"],
    )

    run_cli(
        monkeypatch,
        ["--rules", "--disable", "SEC006", "SEC010"],
    )

    assert "Successfully disabled: SEC006, SEC010" in capsys.readouterr().out


def test_disable_all_rules(monkeypatch, capsys):
    monkeypatch.setattr(
        arguments,
        "disable_rules",
        lambda rule_ids: [f"SEC{i:03}" for i in range(1, 139)],
    )

    run_cli(monkeypatch, ["--rules", "--disable", "all"])

    assert "All rules were successfully disabled." in capsys.readouterr().out


def test_enable_single_rule(monkeypatch, capsys):
    monkeypatch.setattr(
        arguments,
        "enable_rules",
        lambda rule_ids: ["SEC006"],
    )

    run_cli(monkeypatch, ["--rules", "--enable", "SEC006"])

    assert "Successfully enabled: SEC006" in capsys.readouterr().out


def test_enable_multiple_rules(monkeypatch, capsys):
    monkeypatch.setattr(
        arguments,
        "enable_rules",
        lambda rule_ids: ["SEC006", "SEC010"],
    )

    run_cli(
        monkeypatch,
        ["--rules", "--enable", "SEC006", "SEC010"],
    )

    assert "Successfully enabled: SEC006, SEC010" in capsys.readouterr().out


def test_enable_all_rules(monkeypatch, capsys):
    monkeypatch.setattr(
        arguments,
        "enable_rules",
        lambda rule_ids: [f"SEC{i:03}" for i in range(1, 139)],
    )

    run_cli(monkeypatch, ["--rules", "--enable", "all"])

    assert "All rules were successfully enabled." in capsys.readouterr().out


def test_disable_already_disabled_rules(monkeypatch, capsys):
    monkeypatch.setattr(arguments, "disable_rules", lambda rule_ids: [])

    run_cli(monkeypatch, ["--rules", "--disable", "SEC006"])

    assert "All specified rules were already disabled." in capsys.readouterr().out


def test_enable_already_enabled_rules(monkeypatch, capsys):
    monkeypatch.setattr(arguments, "enable_rules", lambda rule_ids: [])

    run_cli(monkeypatch, ["--rules", "--enable", "SEC006"])

    assert "All specified rules were already enabled." in capsys.readouterr().out


@pytest.mark.parametrize(
    "args",
    [
        ["--disable", "SEC006"],
        ["--enable", "SEC006"],
    ],
)
def test_rule_management_requires_rules_flag(monkeypatch, args):
    with pytest.raises(SystemExit) as error:
        run_cli(monkeypatch, args)

    assert error.value.code == 2


def test_disable_and_enable_cannot_be_used_together(monkeypatch):
    with pytest.raises(SystemExit) as error:
        run_cli(
            monkeypatch,
            [
                "--rules",
                "--disable", "SEC006",
                "--enable", "SEC010",
            ],
        )

    assert error.value.code == 2


def test_writer_value_error_is_reported_as_cli_error(monkeypatch):
    def raise_error(rule_ids):
        raise ValueError("Invalid rule ID: SEC999")

    monkeypatch.setattr(arguments, "disable_rules", raise_error)

    with pytest.raises(SystemExit) as error:
        run_cli(monkeypatch, ["--rules", "--disable", "SEC999"])

    assert error.value.code == 2


def test_enable_value_error_is_reported_as_cli_error(monkeypatch):
    def raise_error(rule_ids):
        raise ValueError("Invalid rule ID: SEC999")

    monkeypatch.setattr(arguments, "enable_rules", raise_error)

    with pytest.raises(SystemExit) as error:
        run_cli(monkeypatch, ["--rules", "--enable", "SEC999"])

    assert error.value.code == 2
