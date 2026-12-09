
import sys
from pathlib import Path

import pytest

from mauditor.cli.arguments import main
from mauditor.core.models import Finding, Severity


@pytest.fixture
def cli_setup(monkeypatch, tmp_path):
    state = {
        "config": {
            "rules": {
                "disabled": [],
            },
            "severity": {
                "minimum": "LOW",
            },
            "report": {
                "enabled": True,
                "output": str(tmp_path / "report.json"),
            },
            "output": {
                "colors": False,
                "show_summary": False,
            },
        },
        "findings": [
            Finding(
                rule_id="SEC001",
                message="Low issue",
                file_path=Path("app.py"),
                line=10,
                severity=Severity.LOW,
                cwe_id="CWE-78",
                category="Command Injection",
            ),
            Finding(
                rule_id="SEC002",
                message="High issue",
                file_path=Path("app.py"),
                line=20,
                severity=Severity.HIGH,
                cwe_id="CWE-89",
                category="SQL Injection",
            ),
            Finding(
                rule_id="SEC003",
                message="Critical issue",
                file_path=Path("app.py"),
                line=30,
                severity=Severity.CRITICAL,
                cwe_id="CWE-79",
                category="XSS",
            ),
        ],
        "report": None,
        "write_called": False,
    }

    class FakeAuditor:
        def run(self, target):
            return state["findings"]

    class FakeReport:
        def __init__(self, findings, scan_duration, directory):
            self.findings = findings
            self.scan_duration = scan_duration
            self.directory = directory
            state["report"] = self

        def write_json(self):
            state["write_called"] = True
            return str(tmp_path / "report.json")

    monkeypatch.setattr(
        "mauditor.cli.arguments.get_config",
        lambda: state["config"],
    )
    monkeypatch.setattr(
        "mauditor.cli.arguments.Auditor",
        FakeAuditor,
    )
    monkeypatch.setattr(
        "mauditor.cli.arguments.Report",
        FakeReport,
    )

    monkeypatch.setattr(
        "mauditor.cli.arguments.print_header",
        lambda target: None,
    )
    monkeypatch.setattr(
        "mauditor.cli.arguments.print_finding",
        lambda index, finding: None,
    )
    monkeypatch.setattr(
        "mauditor.cli.arguments.print_summary",
        lambda findings, duration: None,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        ["maudit", str(tmp_path)],
    )

    return state


def test_report_enabled(cli_setup):
    state = cli_setup

    result = main()

    assert result == 1
    assert state["report"] is not None
    assert state["write_called"] is True


def test_report_disabled(cli_setup):
    state = cli_setup
    state["config"]["report"]["enabled"] = False

    result = main()

    assert result == 1
    assert state["report"] is None
    assert state["write_called"] is False


def test_report_respects_severity_filter(cli_setup):
    state = cli_setup
    state["config"]["severity"]["minimum"] = "HIGH"

    result = main()

    assert result == 1
    assert state["write_called"] is True

    report_findings = state["report"].findings

    assert len(report_findings) == 2
    assert all(
        finding.severity in (Severity.HIGH, Severity.CRITICAL)
        for finding in report_findings
    )


def test_report_excludes_disabled_rules(cli_setup):
    state = cli_setup
    state["config"]["rules"]["disabled"] = ["SEC002"]

    result = main()

    assert result == 1
    assert state["write_called"] is True

    report_findings = state["report"].findings

    assert len(report_findings) == 2
    assert all(
        finding.rule_id != "SEC002"
        for finding in report_findings
    )
