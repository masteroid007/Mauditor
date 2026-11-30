
import pytest

from mauditor.core.engine import inspect_ast, parse_file
from mauditor.core.rules.auth import (
    OrdinaryPasswordComparisonRule,
    MissingPasswordHashingRule,
    WeakPasswordHashParamsRule,
    HardcodedAuthCredentialsRule,
    MissingAuthCheckRule,
    InsecureSessionConfigRule,
    MissingSessionExpirationRule,
    InsecureJwtVerificationRule,
    DisabledJwtSignatureVerificationRule,
    WeakAuthTokenGenRule,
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
            OrdinaryPasswordComparisonRule,
            """
password = stored_password == supplied_password
""",
            """
import hmac
password_matches = hmac.compare_digest(
    stored_password,
    supplied_password,
)
""",
        ),
        (
            MissingPasswordHashingRule,
            """
password = "plain-text-password"
""",
            """
from werkzeug.security import generate_password_hash

password = generate_password_hash(raw_password)
""",
        ),
        (
            WeakPasswordHashParamsRule,
            """
import hashlib

hashlib.scrypt(password, salt=salt, n=1024)
""",
            """
import hashlib

hashlib.scrypt(password, salt=salt, n=16384)
""",
        ),
        (
            HardcodedAuthCredentialsRule,
            """
admin_password = "admin123"
""",
            """
import os

admin_password = os.environ.get("ADMIN_PASSWORD")
""",
        ),
        (
            MissingAuthCheckRule,
            """
def admin_delete_user():
    delete_user()
""",
            """
@login_required
def admin_delete_user():
    delete_user()
""",
        ),
        (
            InsecureSessionConfigRule,
            """
SESSION_COOKIE_SECURE = False
""",
            """
SESSION_COOKIE_SECURE = True
""",
        ),
        (
            MissingSessionExpirationRule,
            """
PERMANENT_SESSION_LIFETIME = 31536000
""",
            """
PERMANENT_SESSION_LIFETIME = 86400
""",
        ),
        (
            InsecureJwtVerificationRule,
            """
import jwt

jwt.decode(token, key, algorithms=["none"])
""",
            """
import jwt

jwt.decode(token, key, algorithms=["HS256"])
""",
        ),
        (
            DisabledJwtSignatureVerificationRule,
            """
import jwt

jwt.decode(
    token,
    key,
    options={"verify_signature": False},
)
""",
            """
import jwt

jwt.decode(
    token,
    key,
    options={"verify_signature": True},
)
""",
        ),
        (
            WeakAuthTokenGenRule,
            """
import random

token = random.randint(1000, 9999)
""",
            """
import secrets

token = secrets.token_urlsafe(32)
""",
        ),
    ],
)
def test_auth_rules_detect_vulnerabilities_and_ignore_safe_code(
    rule_class,
    unsafe_code,
    safe_code,
    tmp_path,
):
    unsafe_findings = run_rule(
        rule_class,
        tmp_path,
        unsafe_code,
    )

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

    safe_findings = run_rule(
        rule_class,
        tmp_path,
        safe_code,
    )

    assert safe_findings == []