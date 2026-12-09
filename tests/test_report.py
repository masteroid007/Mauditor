import json
from pathlib import Path

import pytest

from mauditor import __version__
from mauditor.core.models import Finding, Severity
from mauditor.core.report import Report


@pytest.fixture
def report_config(monkeypatch, tmp_path):
    config = {
        "rules": {
            "disabled": ["SEC010"],
        },
        "severity": {
            "minimum": "LOW",
        },
        "report": {
            "output": str(tmp_path / "reports" / "report.json"),
        },
    }

    monkeypatch.setattr(
        "mauditor.core.report.get_config",
        lambda: config,
    )

    return config


@pytest.fixture
def findings():
    return [
        Finding(
            rule_id="SEC001",
            message="Critical issue",
            file_path=Path("test.py"),
            line=10,
            severity=Severity.CRITICAL,
            cwe_id="CWE-78",
            category="Command Injection",
        ),
        Finding(
            rule_id="SEC002",
            message="Medium issue",
            file_path=Path("test.py"),
            line=20,
            severity=Severity.MEDIUM,
            cwe_id="CWE-89",
            category="SQL Injection",
        ),
        Finding(
            rule_id="SEC010",
            message="Disabled rule",
            file_path=Path("test.py"),
            line=30,
            severity=Severity.HIGH,
            cwe_id="CWE-79",
            category="XSS",
        ),
    ]


def test_report_filters_disabled_rules(report_config, findings):
    report = Report(findings, 1.234, "project")

    assert len(report.findings) == 2
    assert all(f.rule_id != "SEC010" for f in report.findings)


def test_generate_metadata(report_config, findings):
    report = Report(findings, 1.234, "project")

    metadata = report.generate_metadata()

    assert metadata["tool"] == "Mauditor"
    assert metadata["version"] == __version__
    assert metadata["target"] == "project"
    assert metadata["scan_duration"] == 1.23
    assert metadata["filter"] == "LOW"
    assert metadata["disabled_rules"] == ["SEC010"]
    assert isinstance(metadata["generated_at"], str)


def test_generate_summary(report_config, findings):
    report = Report(findings, 1.234, "project")

    summary = report.generate_summary()

    assert summary == {
        "total_findings": 2,
        "critical": 1,
        "high": 0,
        "medium": 1,
        "low": 0,
        "info": 0,
    }


def test_generate_finding(report_config, findings):
    report = Report(findings, 1.234, "project")

    finding = report.generate_finding(report.findings[0], 1)

    assert finding == {
        "index": 1,
        "rule_id": "SEC001",
        "category": "Command Injection",
        "cwe_id": "CWE-78",
        "message": "Critical issue",
        "location": "test.py",
        "line": 10,
        "severity": "CRITICAL",
    }


def test_generate_json(report_config, findings):
    report = Report(findings, 1.234, "project")

    result = report.generate_json()

    assert set(result.keys()) == {
        "metadata",
        "summary",
        "findings",
    }
    assert result["summary"]["total_findings"] == 2
    assert len(result["findings"]) == 2


def test_write_json_creates_file(report_config, findings):
    report = Report(findings, 1.234, "project")

    report_path = report.write_json()

    path = Path(report_path)

    assert path.exists()
    assert path.is_file()

    with path.open(encoding="utf-8") as file:
        data = json.load(file)

    assert data["summary"]["total_findings"] == 2
    assert len(data["findings"]) == 2


def test_report_with_empty_findings(report_config):
    report = Report([], 0.5, "project")

    result = report.generate_json()

    assert result["summary"]["total_findings"] == 0
    assert result["findings"] == []

def test_write_json_uses_custom_output_path(report_config, findings, tmp_path):
    custom_path = tmp_path / "custom" / "security.json"
    report_config["report"]["output"] = str(custom_path)

    report = Report(findings, 1.234, "project")
    report_path = report.write_json()

    assert Path(report_path) == custom_path
    assert custom_path.exists()


def test_write_json_uses_default_path(monkeypatch, findings, tmp_path):
    monkeypatch.chdir(tmp_path)

    monkeypatch.setattr(
        "mauditor.core.report.get_config",
        lambda: {},
    )

    report = Report(findings, 1.234, "project")
    report_path = report.write_json()

    assert Path(report_path) == Path("reports/report.json")
    assert Path(report_path).exists()