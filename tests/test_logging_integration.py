
import pytest

from mauditor.core.engine import inspect_ast, parse_file
from mauditor.core.rules.logging_errors import (
    LogSecretsRule,
    LogAuthTokensRule,
    ExposeExceptionDetailsRule,
    UnsafeErrorPathRule,
    LogPiiRule,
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
            LogSecretsRule,
            """
import logging

password = "example-password"
logging.info(f"User password: {password}")
""",
            """
import logging

logging.info("User logged in successfully")
""",
        ),
        (
            LogAuthTokensRule,
            """
import logging

access_token = "example-token"
logging.debug(f"Access token: {access_token}")
""",
            """
import logging

logging.debug("Authentication completed")
""",
        ),
        (
            ExposeExceptionDetailsRule,
            """
from flask import jsonify

try:
    operation()
except Exception as e:
    return jsonify({"error": str(e)})
""",
            """
from flask import jsonify

try:
    operation()
except Exception:
    return jsonify({"error": "Internal server error"})
""",
        ),
        (
            UnsafeErrorPathRule,
            """
raise ValueError(f"Error in {__file__}")
""",
            """
raise ValueError("Invalid input")
""",
        ),
        (
            LogPiiRule,
            """
import logging

ssn = "123-45-6789"
logging.info(f"Processing SSN: {ssn}")
""",
            """
import logging

logging.info("Processing request")
""",
        ),
    ],
)
def test_logging_rules_detect_sensitive_data_and_ignore_safe_code(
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