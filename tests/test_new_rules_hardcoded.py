from pathlib import Path
from types import SimpleNamespace
import pytest

from mauditor.core.models import DataAnalysis, Severity
from mauditor.core.rules.hardcoded_secrets import (
    HardcodedAwsKeyRule,
    HardcodedGoogleApiKeyRule,
    HardcodedGithubTokenRule,
    HardcodedJwtSecretRule,
    HardcodedSmtpCredentialsRule,
    HardcodedRedisCredentialsRule,
    HardcodedCloudStorageCredentialsRule,
    HardcodedEncryptionPasswordRule,
)


def make_analysis(*, variables=None, calls=None):
    return SimpleNamespace(
        file_path=Path("sample.py"),
        info_variables=variables or [],
        info_calls=calls or [],
        info_imports=[],
        info_import_from=[],
    )


def test_sec049_hardcoded_aws_key():
    rule = HardcodedAwsKeyRule()
    assert rule.rule_id == "SEC049"
    assert rule.severity == Severity.CRITICAL

    # Positive
    analysis_pos = make_analysis(variables=[{"name": "aws_access_key_id", "value": "'AKIAIOSFODNN7EXAMPLE'", "line": 10}])
    findings = rule.check(analysis_pos)
    assert len(findings) >= 1

    # Negative
    analysis_neg = make_analysis(variables=[{"name": "aws_access_key_id", "value": "os.environ['AWS_KEY']", "line": 10}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec050_hardcoded_google_api_key():
    rule = HardcodedGoogleApiKeyRule()
    assert rule.rule_id == "SEC050"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(variables=[{"name": "google_api_key", "value": "'AIzaSyA123456789'", "line": 12}])
    findings = rule.check(analysis_pos)
    assert len(findings) >= 1

    # Negative
    analysis_neg = make_analysis(variables=[{"name": "google_api_key", "value": "os.getenv('GKEY')", "line": 12}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec051_hardcoded_github_token():
    rule = HardcodedGithubTokenRule()
    assert rule.rule_id == "SEC051"
    assert rule.severity == Severity.CRITICAL

    # Positive
    analysis_pos = make_analysis(variables=[{"name": "github_token", "value": "'ghp_123456789012345678901234567890123456'", "line": 14}])
    findings = rule.check(analysis_pos)
    assert len(findings) >= 1

    # Negative
    analysis_neg = make_analysis(variables=[{"name": "github_token", "value": "os.getenv('GH_TOKEN')", "line": 14}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec052_hardcoded_jwt_secret():
    rule = HardcodedJwtSecretRule()
    assert rule.rule_id == "SEC052"
    assert rule.severity == Severity.CRITICAL

    # Positive
    analysis_pos = make_analysis(variables=[{"name": "jwt_secret", "value": "'super-secret-key'", "line": 16}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(variables=[{"name": "jwt_secret", "value": "os.environ['JWT_SECRET']", "line": 16}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec053_hardcoded_smtp_credentials():
    rule = HardcodedSmtpCredentialsRule()
    assert rule.rule_id == "SEC053"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(variables=[{"name": "smtp_pass", "value": "'smtp_password_123'", "line": 18}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(variables=[{"name": "smtp_pass", "value": "get_smtp_password()", "line": 18}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec054_hardcoded_redis_credentials():
    rule = HardcodedRedisCredentialsRule()
    assert rule.rule_id == "SEC054"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(variables=[{"name": "redis_password", "value": "'redis_secret'", "line": 20}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(variables=[{"name": "redis_password", "value": "os.getenv('REDIS_PASS')", "line": 20}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec055_hardcoded_cloud_storage_credentials():
    rule = HardcodedCloudStorageCredentialsRule()
    assert rule.rule_id == "SEC055"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(variables=[{"name": "s3_secret_key", "value": "'s3-secret-key-value'", "line": 22}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(variables=[{"name": "s3_secret_key", "value": "get_s3_key()", "line": 22}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec056_hardcoded_encryption_password():
    rule = HardcodedEncryptionPasswordRule()
    assert rule.rule_id == "SEC056"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(variables=[{"name": "passphrase", "value": "'my-hardcoded-passphrase'", "line": 24}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(variables=[{"name": "passphrase", "value": "input('Enter passphrase')", "line": 24}])
    assert len(rule.check(analysis_neg)) == 0
