
from types import SimpleNamespace

from mauditor.cli.arguments import filter_findings
from mauditor.core.models import Severity


def make_finding(rule_id, severity=Severity.HIGH):
    return SimpleNamespace(
        rule_id=rule_id,
        severity=severity,
    )


def make_config(disabled=None, minimum="LOW"):
    return {
        "rules": {
            "disabled": disabled or [],
        },
        "severity": {
            "minimum": minimum,
        },
    }


def test_disabled_rule_is_filtered_out():
    findings = [
        make_finding("SEC006"),
        make_finding("SEC010"),
    ]

    config = make_config(disabled=["SEC006"])

    result = filter_findings(findings, config)

    assert [finding.rule_id for finding in result] == ["SEC010"]


def test_enabled_rule_is_included():
    findings = [
        make_finding("SEC006"),
        make_finding("SEC010"),
    ]

    config = make_config()

    result = filter_findings(findings, config)

    assert len(result) == 2


def test_multiple_disabled_rules_are_filtered():
    findings = [
        make_finding("SEC006"),
        make_finding("SEC010"),
        make_finding("SEC024"),
    ]

    config = make_config(disabled=["SEC006", "SEC024"])

    result = filter_findings(findings, config)

    assert [finding.rule_id for finding in result] == ["SEC010"]


def test_all_disabled_rules_are_filtered():
    findings = [
        make_finding("SEC001"),
        make_finding("SEC006"),
        make_finding("SEC138"),
    ]

    config = make_config(
        disabled=["SEC001", "SEC006", "SEC138"]
    )

    result = filter_findings(findings, config)

    assert result == []


def test_disabling_one_rule_does_not_affect_others():
    findings = [
        make_finding("SEC006"),
        make_finding("SEC010"),
        make_finding("SEC024"),
    ]

    config = make_config(disabled=["SEC010"])

    result = filter_findings(findings, config)

    assert {finding.rule_id for finding in result} == {
        "SEC006",
        "SEC024",
    }


def test_severity_filter_still_works_with_disabled_rules():
    findings = [
        make_finding("SEC006", Severity.HIGH),
        make_finding("SEC010", Severity.LOW),
        make_finding("SEC024", Severity.CRITICAL),
    ]

    config = make_config(
        disabled=["SEC006"],
        minimum="HIGH",
    )

    result = filter_findings(findings, config)

    assert [finding.rule_id for finding in result] == ["SEC024"]


def test_disabled_rules_and_severity_filter_are_independent():
    findings = [
        make_finding("SEC006", Severity.HIGH),
        make_finding("SEC010", Severity.CRITICAL),
        make_finding("SEC024", Severity.MEDIUM),
    ]

    config = make_config(
        disabled=["SEC010"],
        minimum="MEDIUM",
    )

    result = filter_findings(findings, config)

    assert {finding.rule_id for finding in result} == {
        "SEC006",
        "SEC024",
    }