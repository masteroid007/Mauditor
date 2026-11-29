from pathlib import Path
from types import SimpleNamespace
import pytest

from mauditor.core.models import DataAnalysis, Severity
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


def make_analysis(*, variables=None, calls=None, functions=None):
    return SimpleNamespace(
        file_path=Path("sample.py"),
        info_variables=variables or [],
        info_calls=calls or [],
        info_functions=functions or [],
        info_imports=[],
        info_import_from=[],
    )


def test_sec091_ordinary_password_comparison():
    rule = OrdinaryPasswordComparisonRule()
    assert rule.rule_id == "SEC091"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(variables=[{"name": "user_password", "value": "input_pass == stored_pass", "line": 10}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(variables=[{"name": "user_password", "value": "hmac.compare_digest(input_pass, stored_pass)", "line": 10}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec092_missing_password_hashing():
    rule = MissingPasswordHashingRule()
    assert rule.rule_id == "SEC092"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(variables=[{"name": "password", "value": "'raw_plain_password'", "line": 12}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(variables=[{"name": "password", "value": "generate_password_hash(raw_pass)", "line": 12}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec093_weak_password_hash_params():
    rule = WeakPasswordHashParamsRule()
    assert rule.rule_id == "SEC093"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "scrypt", "keywords": [{"n": "1024"}], "line": 14}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "scrypt", "keywords": [{"n": "32768"}], "line": 14}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec094_hardcoded_auth_credentials():
    rule = HardcodedAuthCredentialsRule()
    assert rule.rule_id == "SEC094"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(variables=[{"name": "admin_password", "value": "'AdminPass123!'", "line": 16}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(variables=[{"name": "admin_password", "value": "os.getenv('ADMIN_PASS')", "line": 16}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec095_missing_auth_check():
    rule = MissingAuthCheckRule()
    assert rule.rule_id == "SEC095"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(functions=[{"name": "admin_delete_user", "decorators": [], "start_line": 18}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(functions=[{"name": "admin_delete_user", "decorators": ["@login_required"], "start_line": 18}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec096_insecure_session_config():
    rule = InsecureSessionConfigRule()
    assert rule.rule_id == "SEC096"
    assert rule.severity == Severity.MEDIUM

    analysis_pos = make_analysis(variables=[{"name": "SESSION_COOKIE_SECURE", "value": "False", "line": 20}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(variables=[{"name": "SESSION_COOKIE_SECURE", "value": "True", "line": 20}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec097_missing_session_expiration():
    rule = MissingSessionExpirationRule()
    assert rule.rule_id == "SEC097"
    assert rule.severity == Severity.MEDIUM

    analysis_pos = make_analysis(variables=[{"name": "PERMANENT_SESSION_LIFETIME", "value": "9999999", "line": 22}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(variables=[{"name": "PERMANENT_SESSION_LIFETIME", "value": "86400", "line": 22}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec098_insecure_jwt_verification():
    rule = InsecureJwtVerificationRule()
    assert rule.rule_id == "SEC098"
    assert rule.severity == Severity.CRITICAL

    analysis_pos = make_analysis(calls=[{"name": "jwt.decode", "keywords": [{"algorithms": "['none']"}], "line": 24}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "jwt.decode", "keywords": [{"algorithms": "['HS256']"}], "line": 24}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec099_disabled_jwt_signature_verification():
    rule = DisabledJwtSignatureVerificationRule()
    assert rule.rule_id == "SEC099"
    assert rule.severity == Severity.CRITICAL

    analysis_pos = make_analysis(calls=[{"name": "jwt.decode", "keywords": [{"options": "{'verify_signature': False}"}], "line": 26}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "jwt.decode", "keywords": [{"options": "{'verify_signature': True}"}], "line": 26}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec100_weak_auth_token_gen():
    rule = WeakAuthTokenGenRule()
    assert rule.rule_id == "SEC100"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(variables=[{"name": "auth_token", "value": "str(uuid.uuid1())", "line": 28}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(variables=[{"name": "auth_token", "value": "secrets.token_hex(32)", "line": 28}])
    assert len(rule.check(analysis_neg)) == 0
