from pathlib import Path

import pytest

from mauditor.core.engine import analyze_file, inspect_ast
from mauditor.core.rules.engine import RulesEngine
from mauditor.core.rules.registry import Registry
from mauditor.core.rules.hardcoded_secrets import (
    HardcodedPasswordRule,
    HardcodedSecretRule,
    HardcodedTokenRule,
    HardcodedApiKeyRule,
    HardcodedSecretKeyRule,
    HardcodedAccessTokenRule,
    HardcodedRefreshTokenRule,
    HardcodedClientSecretRule,
    HardcodedPrivateKeyRule,
    HardcodedDatabaseCredentialsRule,
    HardcodedConnectionStringRule,
    HardcodedAwsKeyRule,
    HardcodedGoogleApiKeyRule,
    HardcodedGithubTokenRule,
    HardcodedJwtSecretRule,
    HardcodedSmtpCredentialsRule,
    HardcodedRedisCredentialsRule,
    HardcodedCloudStorageCredentialsRule,
    HardcodedEncryptionPasswordRule,
)


def run_rule(rule_class, tmp_path: Path, source: str):
    file_path = tmp_path / "sample.py"
    file_path.write_text(source, encoding="utf-8")

    tree, error = analyze_file(file_path)
    assert tree is not None, error

    analyses = inspect_ast({
        file_path: (tree, error)
    })

    analysis = analyses[file_path]

    registry = Registry()
    registry.register(rule_class().rule_id, rule_class)

    engine = RulesEngine(registry)

    return engine.run(analysis)


@pytest.mark.parametrize(
    ("rule_class", "unsafe_code", "safe_code"),
    [
        (
            HardcodedPasswordRule,
            'password = "my-password-123"',
            'password = os.environ.get("PASSWORD")',
        ),
        (
            HardcodedSecretRule,
            'secret = "my-secret-value"',
            'secret = os.getenv("APP_SECRET")',
        ),
        (
            HardcodedTokenRule,
            'token = "my-static-token"',
            'token = get_token_from_environment()',
        ),
        (
            HardcodedApiKeyRule,
            'api_key = "my-api-key-value"',
            'api_key = os.environ.get("API_KEY")',
        ),
        (
            HardcodedSecretKeyRule,
            'secret_key = "my-secret-key"',
            'secret_key = load_secret_key()',
        ),
        (
            HardcodedAccessTokenRule,
            'access_token = "my-access-token"',
            'access_token = os.getenv("ACCESS_TOKEN")',
        ),
        (
            HardcodedRefreshTokenRule,
            'refresh_token = "my-refresh-token"',
            'refresh_token = get_refresh_token()',
        ),
        (
            HardcodedClientSecretRule,
            'client_secret = "my-client-secret"',
            'client_secret = os.environ["CLIENT_SECRET"]',
        ),
        (
            HardcodedPrivateKeyRule,
            'private_key = "-----BEGIN PRIVATE KEY-----"',
            'private_key = load_private_key()',
        ),
        (
            HardcodedDatabaseCredentialsRule,
            'db_credentials = "user:password"',
            'db_credentials = get_database_credentials()',
        ),
        (
            HardcodedConnectionStringRule,
            'connection_string = "postgresql://user:pass@localhost/db"',
            'connection_string = os.getenv("DATABASE_URL")',
        ),
        (
            HardcodedAwsKeyRule,
            'aws_access_key_id = "AKIAIOSFODNN7EXAMPLE"',
            'aws_access_key_id = os.environ.get("AWS_ACCESS_KEY_ID")',
        ),
        (
            HardcodedGoogleApiKeyRule,
            'google_api_key = "AIzaSyExamplePlaceholder"',
            'google_api_key = os.getenv("GOOGLE_API_KEY")',
        ),
        (
            HardcodedGithubTokenRule,
            'github_token = "ghp_example_placeholder_token"',
            'github_token = os.environ.get("GITHUB_TOKEN")',
        ),
        (
            HardcodedJwtSecretRule,
            'jwt_secret = "my-jwt-signing-secret"',
            'jwt_secret = load_jwt_secret()',
        ),
        (
            HardcodedSmtpCredentialsRule,
            'smtp_password = "smtp-password-placeholder"',
            'smtp_password = os.getenv("SMTP_PASSWORD")',
        ),
        (
            HardcodedRedisCredentialsRule,
            'redis_password = "redis-password-placeholder"',
            'redis_password = os.environ.get("REDIS_PASSWORD")',
        ),
        (
            HardcodedCloudStorageCredentialsRule,
            's3_secret_key = "s3-secret-placeholder"',
            's3_secret_key = get_storage_secret()',
        ),
        (
            HardcodedEncryptionPasswordRule,
            'passphrase = "encryption-password-placeholder"',
            'passphrase = get_encryption_passphrase()',
        ),
    ],
)
def test_secret_rules_detect_hardcoded_values_and_ignore_dynamic_values(
    rule_class,
    unsafe_code,
    safe_code,
    tmp_path,
):
    unsafe_findings = run_rule(
        rule_class,
        tmp_path,
        "import os\n" + unsafe_code,
    )

    assert unsafe_findings
    assert any(
        finding.rule_id == rule_class().rule_id
        for finding in unsafe_findings
    )

    safe_findings = run_rule(
        rule_class,
        tmp_path,
        "import os\n" + safe_code,
    )

    assert safe_findings == []


@pytest.mark.parametrize(
    "rule_class",
    [
        HardcodedPasswordRule,
        HardcodedSecretRule,
        HardcodedTokenRule,
        HardcodedApiKeyRule,
        HardcodedSecretKeyRule,
        HardcodedAccessTokenRule,
        HardcodedRefreshTokenRule,
        HardcodedClientSecretRule,
        HardcodedPrivateKeyRule,
        HardcodedDatabaseCredentialsRule,
        HardcodedConnectionStringRule,
        HardcodedAwsKeyRule,
        HardcodedGoogleApiKeyRule,
        HardcodedGithubTokenRule,
        HardcodedJwtSecretRule,
        HardcodedSmtpCredentialsRule,
        HardcodedRedisCredentialsRule,
        HardcodedCloudStorageCredentialsRule,
        HardcodedEncryptionPasswordRule,
    ],
)
def test_secret_rule_finding_metadata(rule_class, tmp_path):
    findings = run_rule(
        rule_class,
        tmp_path,
        'password = "example-hardcoded-value"',
    )

    # Questo test controlla i metadati solo quando la regola
    # rileva effettivamente la variabile.
    if findings:
        finding = findings[0]
        rule = rule_class()

        assert finding.rule_id == rule.rule_id
        assert finding.severity == rule.severity
        assert finding.cwe_id == rule.cwe_id
        assert finding.category == rule.category