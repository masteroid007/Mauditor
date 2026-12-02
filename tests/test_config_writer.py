
import tomllib

import pytest

from mauditor.config import writer
from mauditor.core.rules.registry import Registry


@pytest.fixture
def config_file(tmp_path, monkeypatch):
    config_dir = tmp_path / "Mauditor"
    config_path = config_dir / "config.toml"

    monkeypatch.setattr(writer, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(writer, "CONFIG_PATH", config_path)

    config = {
        "rules": {"disabled": []},
        "severity": {"minimum": "LOW"},
        "report": {"enabled": True, "output": "reports/report.json"},
        "output": {"colors": True, "show_summary": True},
    }

    monkeypatch.setattr(writer, "get_config", lambda: config.copy())

    return config_path, config


def test_disable_single_rule(config_file):
    config_path, config = config_file

    disabled = writer.disable_rules(["SEC006"])

    assert disabled == ["SEC006"]

    saved = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert saved["rules"]["disabled"] == ["SEC006"]


def test_disable_multiple_rules(config_file):
    config_path, _ = config_file

    disabled = writer.disable_rules(["SEC006", "SEC010", "SEC024"])

    assert disabled == ["SEC006", "SEC010", "SEC024"]

    saved = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert saved["rules"]["disabled"] == [
        "SEC006",
        "SEC010",
        "SEC024",
    ]


def test_disable_all_rules(config_file):
    config_path, _ = config_file

    disabled = writer.disable_rules(["all"])
    expected = list(Registry.default().get_all_rules())

    assert set(disabled) == set(expected)

    saved = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert set(saved["rules"]["disabled"]) == set(expected)


def test_enable_single_rule(config_file):
    config_path, config = config_file
    config["rules"]["disabled"] = ["SEC006"]

    monkeypatch_config = config.copy()
    monkeypatch_config["rules"] = {"disabled": ["SEC006"]}

    # Simula una configurazione già salvata.
    from unittest.mock import patch

    with patch.object(writer, "get_config", return_value=monkeypatch_config):
        enabled = writer.enable_rules(["SEC006"])

    assert enabled == ["SEC006"]

    saved = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert saved["rules"]["disabled"] == []


def test_enable_multiple_rules(config_file):
    config_path, _ = config_file
    initial = {
        "rules": {"disabled": ["SEC006", "SEC010", "SEC024"]},
        "severity": {"minimum": "LOW"},
        "report": {"enabled": True, "output": "reports/report.json"},
        "output": {"colors": True, "show_summary": True},
    }

    from unittest.mock import patch

    with patch.object(writer, "get_config", return_value=initial):
        enabled = writer.enable_rules(["SEC006", "SEC024"])

    assert enabled == ["SEC006", "SEC024"]

    saved = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert saved["rules"]["disabled"] == ["SEC010"]


def test_enable_all_rules(config_file):
    config_path, _ = config_file
    expected = list(Registry.default().get_all_rules())

    initial = {
        "rules": {"disabled": expected.copy()},
        "severity": {"minimum": "LOW"},
        "report": {"enabled": True, "output": "reports/report.json"},
        "output": {"colors": True, "show_summary": True},
    }

    from unittest.mock import patch

    with patch.object(writer, "get_config", return_value=initial):
        enabled = writer.enable_rules(["all"])

    assert set(enabled) == set(expected)

    saved = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert saved["rules"]["disabled"] == []


@pytest.mark.parametrize(
    "function",
    [writer.disable_rules, writer.enable_rules],
)
def test_invalid_rule_id(function):
    with pytest.raises(ValueError):
        function(["SEC999"])


def test_duplicate_rule_ids_are_removed(config_file):
    config_path, _ = config_file

    disabled = writer.disable_rules(["SEC006", "SEC006", "sec006"])

    assert disabled == ["SEC006"]

    saved = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert saved["rules"]["disabled"].count("SEC006") == 1


def test_already_disabled_rule_is_not_reported_as_new(config_file):
    config_path, _ = config_file
    initial = {
        "rules": {"disabled": ["SEC006"]},
        "severity": {"minimum": "LOW"},
        "report": {"enabled": True, "output": "reports/report.json"},
        "output": {"colors": True, "show_summary": True},
    }

    from unittest.mock import patch

    with patch.object(writer, "get_config", return_value=initial):
        disabled = writer.disable_rules(["SEC006"])

    assert disabled == []


def test_already_enabled_rule_is_not_reported_as_new(config_file):
    config_path, _ = config_file

    enabled = writer.enable_rules(["SEC006"])

    assert enabled == []


def test_disable_rule_ids_are_case_insensitive(config_file):
    config_path, _ = config_file

    writer.disable_rules(["sec006"])

    saved = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert "SEC006" in saved["rules"]["disabled"]


def test_enable_rule_ids_are_case_insensitive(config_file):
    config_path, _ = config_file

    initial = {
        "rules": {"disabled": ["SEC006"]},
        "severity": {"minimum": "LOW"},
        "report": {"enabled": True, "output": "reports/report.json"},
        "output": {"colors": True, "show_summary": True},
    }

    from unittest.mock import patch

    with patch.object(writer, "get_config", return_value=initial):
        enabled = writer.enable_rules(["sec006"])

    saved = tomllib.loads(config_path.read_text(encoding="utf-8"))

    assert enabled == ["SEC006"]
    assert "SEC006" not in saved["rules"]["disabled"]


def test_existing_disabled_rules_are_preserved(config_file):
    config_path, _ = config_file
    initial = {
        "rules": {"disabled": ["SEC010"]},
        "severity": {"minimum": "LOW"},
        "report": {"enabled": True, "output": "reports/report.json"},
        "output": {"colors": True, "show_summary": True},
    }

    from unittest.mock import patch

    with patch.object(writer, "get_config", return_value=initial):
        writer.disable_rules(["SEC006"])

    saved = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert set(saved["rules"]["disabled"]) == {"SEC006", "SEC010"}