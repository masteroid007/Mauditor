
import pytest

from mauditor.core.engine import inspect_ast, parse_file
from mauditor.core.rules.resource_management import (
    MissingHttpTimeoutRule,
    MissingSocketTimeoutRule,
    UnboundedResourceConsumptionRule,
    UnsafeRecursiveProcessingRule,
    MissingArchiveResourceLimitsRule,
)
from mauditor.core.rules.engine import RulesEngine
from mauditor.core.rules.registry import Registry


def run_rule(rule_class, tmp_path, source):
    file_path = tmp_path / "sample.py"

    parsed = parse_file(source)
    analysis = inspect_ast({file_path: parsed})[file_path]

    registry = Registry()
    registry.register(rule_class().rule_id, rule_class)

    engine = RulesEngine(registry)

    return engine.run(analysis)


@pytest.mark.parametrize(
    ("rule_class", "unsafe_code", "safe_code"),
    [
        (
            MissingHttpTimeoutRule,
            """
import requests

requests.get("https://example.com")
""",
            """
import requests

requests.get("https://example.com", timeout=10)
""",
        ),
        (
            MissingSocketTimeoutRule,
            """
import socket

socket.create_connection(("example.com", 80))
""",
            """
import socket

socket.create_connection(("example.com", 80), timeout=5)
""",
        ),
        (
            UnboundedResourceConsumptionRule,
            """
def collect_data(data):
    while True:
        list.append(data)
""",
            """
def collect_data(data):
    for item in data:
        pass
""",
        ),
        (
            UnsafeRecursiveProcessingRule,
            """
import json

def parse_json():
    data = json.loads(request.data)
    return parse_json(data)
""",
            """
import json

def parse_json(data):
    return json.loads(data)
""",
        ),
        (
            MissingArchiveResourceLimitsRule,
            """
from zipfile import ZipFile

ZipFile.extractall("archive.zip", "output")
""",
            """
import json

json.loads("{}")
""",
        ),
    ],
)
def test_resource_rules_detect_unsafe_patterns_and_ignore_safe_code(
    rule_class,
    unsafe_code,
    safe_code,
    tmp_path,
):
    unsafe_findings = run_rule(rule_class, tmp_path, unsafe_code)

    rule = rule_class()

    finding = next(
        (
            finding
            for finding in unsafe_findings
            if finding.rule_id == rule.rule_id
        ),
        None,
    )

    assert finding is not None
    assert finding.severity == rule.severity
    assert finding.cwe_id == rule.cwe_id
    assert finding.category == rule.category

    safe_findings = run_rule(rule_class, tmp_path, safe_code)

    assert safe_findings == []