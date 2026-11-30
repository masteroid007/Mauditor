
import pytest

from mauditor.core.engine import inspect_ast, parse_file
from mauditor.core.rules.config import (
    DebugModeEnabledRule,
    InsecureHostBindingRule,
    DisabledSecurityChecksRule,
    InsecureDefaultConfigRule,
    ExposedSensitiveConfigRule,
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
            DebugModeEnabledRule,
            """
DEBUG = True
""",
            """
DEBUG = False
""",
        ),
        (
            InsecureHostBindingRule,
            """
app.run(host="0.0.0.0")
""",
            """
app.run(host="127.0.0.1")
""",
        ),
        (
            DisabledSecurityChecksRule,
            """
SECURITY_DISABLED = True
""",
            """
SECURITY_DISABLED = False
""",
        ),
        (
            InsecureDefaultConfigRule,
            """
SECRET_KEY = "dev"
""",
            """
SECRET_KEY = "a-long-random-secret-value"
""",
        ),
        (
            ExposedSensitiveConfigRule,
            """
SECRET_KEY = "hardcoded-secret"
""",
            """
import os

SECRET_KEY = os.environ.get("SECRET_KEY")
""",
        ),
    ],
)
def test_configuration_rules_detect_insecure_settings_and_ignore_safe_code(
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