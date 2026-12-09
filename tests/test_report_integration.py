import json
from pathlib import Path

from mauditor.core.models import Finding, Severity
from mauditor.core.report import Report


def test_report_json_integration(monkeypatch, tmp_path):
    output_path = tmp_path / "reports" / "report.json"

    config = {
        "rules": {
            "disabled": ["SEC010"],
        },
        "severity": {
            "minimum": "LOW",
        },
        "report": {
            "output": str(output_path),
        },
    }

    monkeypatch.setattr(
        "mauditor.core.report.get_config",
        lambda: config,
    )

    findings = [
        Finding(
            rule_id="SEC001",
            message="Critical issue",
            file_path=Path("app.py"),
            line=15,
            severity=Severity.CRITICAL,
            cwe_id="CWE-78",
            category="Command Injection",
        ),
        Finding(
            rule_id="SEC010",
            message="Disabled rule",
            file_path=Path("app.py"),
            line=25,
            severity=Severity.HIGH,
            cwe_id="CWE-79",
            category="XSS",
        ),
    ]

    report = Report(findings, 2.456, "my-project")
    report_path = report.write_json()

    assert Path(report_path).exists()

    with open(report_path, encoding="utf-8") as file:
        data = json.load(file)

    assert data["metadata"]["tool"] == "Mauditor"
    assert data["metadata"]["target"] == "my-project"
    assert data["metadata"]["scan_duration"] == 2.46

    assert data["summary"]["total_findings"] == 1
    assert data["summary"]["critical"] == 1
    assert data["summary"]["high"] == 0

    assert len(data["findings"]) == 1
    assert data["findings"][0]["rule_id"] == "SEC001"
    assert data["findings"][0]["severity"] == "CRITICAL"