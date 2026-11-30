
from pathlib import Path

import pytest

from mauditor.core.models import DataAnalysis, Finding, Severity
from mauditor.core.rules.registry import Registry


@pytest.fixture(scope="module")
def registry():
    return Registry.default()


@pytest.fixture
def empty_analysis():
    return DataAnalysis(file_path=Path("sample.py"))


@pytest.fixture(scope="module")
def all_rules(registry):
    return registry.get_all_rules()


def test_all_rules_are_registered(all_rules):
    expected_ids = {
        f"SEC{i:03d}" for i in range(1, 139)
    }

    assert set(all_rules.keys()) == expected_ids


@pytest.mark.parametrize(
    "rule_id",
    [f"SEC{i:03d}" for i in range(1, 139)],
)
def test_rule_has_valid_metadata(rule_id, all_rules):
    rule_class = all_rules[rule_id]
    rule = rule_class()

    assert rule.rule_id == rule_id
    assert isinstance(rule.description, str)
    assert rule.description.strip()

    assert isinstance(rule.severity, Severity)

    assert isinstance(rule.category, str)
    assert rule.category.strip()

    assert isinstance(rule.cwe_id, str)
    assert rule.cwe_id.strip()


@pytest.mark.parametrize(
    "rule_id",
    [f"SEC{i:03d}" for i in range(1, 139)],
)
def test_rule_executes_without_errors(
    rule_id,
    all_rules,
    empty_analysis,
):
    rule = all_rules[rule_id]()

    findings = rule.check(empty_analysis)

    assert isinstance(findings, list)


@pytest.mark.parametrize(
    "rule_id",
    [f"SEC{i:03d}" for i in range(1, 139)],
)
def test_rule_returns_valid_findings(
    rule_id,
    all_rules,
    empty_analysis,
):
    rule = all_rules[rule_id]()

    findings = rule.check(empty_analysis)

    for finding in findings:
        assert isinstance(finding, Finding)

        assert finding.rule_id == rule.rule_id
        assert finding.severity == rule.severity
        assert finding.category == rule.category
        assert finding.cwe_id == rule.cwe_id

        assert isinstance(finding.message, str)
        assert finding.message.strip()

        assert isinstance(finding.file_path, Path)


def test_registry_returns_a_copy(registry):
    rules = registry.get_all_rules()

    rules.clear()

    assert len(registry.get_all_rules()) == 138


def test_all_rule_ids_are_unique(all_rules):
    rule_ids = [
        rule_class().rule_id
        for rule_class in all_rules.values()
    ]

    assert len(rule_ids) == len(set(rule_ids))
