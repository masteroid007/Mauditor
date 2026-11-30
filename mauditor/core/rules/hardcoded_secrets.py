from __future__ import annotations

import re

from mauditor.core.models import DataAnalysis, Finding, Severity
from .base import (
    BaseRule,
    _hardcoded_findings,
    _is_string_literal,
    _keyword_arguments,
    _literal_string,
    _make_finding,
)


class HardcodedPasswordRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC010",
            "Hardcoded password detected.",
            Severity.HIGH,
            cwe_id="CWE-259",
            category="Hardcoded Secrets & Credentials",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        return _hardcoded_findings(
            data_analysis,
            self.rule_id,
            self.description,
            self.severity,
            {"password", "passwd", "pwd"},
            cwe_id=self.cwe_id,
            category=self.category,
        )


class HardcodedSecretRule(BaseRule):
    def __init__(self):
        super().__init__("SEC011", "Hardcoded secret detected.", Severity.HIGH, cwe_id="CWE-798", category="Hardcoded Secrets & Credentials")

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        return _hardcoded_findings(
            data_analysis, self.rule_id, self.description, self.severity, {"secret"}
        )


class HardcodedTokenRule(BaseRule):
    def __init__(self):
        super().__init__("SEC012", "Hardcoded token detected.", Severity.HIGH, cwe_id="CWE-798", category="Hardcoded Secrets & Credentials")

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        return _hardcoded_findings(
            data_analysis, self.rule_id, self.description, self.severity, {"token"}
        )


class HardcodedApiKeyRule(BaseRule):
    def __init__(self):
        super().__init__("SEC013", "Hardcoded API key detected.", Severity.HIGH, cwe_id="CWE-798", category="Hardcoded Secrets & Credentials")

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        return _hardcoded_findings(
            data_analysis, self.rule_id, self.description, self.severity, {"api_key", "apikey"}
        )


class HardcodedSecretKeyRule(BaseRule):
    def __init__(self):
        super().__init__("SEC014", "Hardcoded secret key detected.", Severity.HIGH, cwe_id="CWE-321", category="Hardcoded Secrets & Credentials")

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        return _hardcoded_findings(
            data_analysis, self.rule_id, self.description, self.severity,
            {"secret_key", "secretkey"},
        )


class HardcodedAccessTokenRule(BaseRule):
    def __init__(self):
        super().__init__("SEC015", "Hardcoded access token detected.", Severity.HIGH, cwe_id="CWE-798", category="Hardcoded Secrets & Credentials")

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        return _hardcoded_findings(
            data_analysis, self.rule_id, self.description, self.severity,
            {"access_token", "accesstoken"},
        )


class HardcodedRefreshTokenRule(BaseRule):
    def __init__(self):
        super().__init__("SEC016", "Hardcoded refresh token detected.", Severity.HIGH, cwe_id="CWE-798", category="Hardcoded Secrets & Credentials")

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        return _hardcoded_findings(
            data_analysis, self.rule_id, self.description, self.severity,
            {"refresh_token", "refreshtoken"},
        )


class HardcodedClientSecretRule(BaseRule):
    def __init__(self):
        super().__init__("SEC017", "Hardcoded client secret detected.", Severity.HIGH, cwe_id="CWE-798", category="Hardcoded Secrets & Credentials")

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        return _hardcoded_findings(
            data_analysis, self.rule_id, self.description, self.severity,
            {"client_secret", "clientsecret"},
        )


class HardcodedPrivateKeyRule(BaseRule):
    def __init__(self):
        super().__init__("SEC018", "Hardcoded private key detected.", Severity.CRITICAL, cwe_id="CWE-321", category="Hardcoded Secrets & Credentials")

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        return _hardcoded_findings(
            data_analysis, self.rule_id, self.description, self.severity,
            {"private_key", "privatekey"},
        )


class HardcodedDatabaseCredentialsRule(BaseRule):
    def __init__(self):
        super().__init__("SEC019", "Hardcoded database credentials detected.", Severity.CRITICAL, cwe_id="CWE-798", category="Hardcoded Secrets & Credentials")

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        return _hardcoded_findings(
            data_analysis, self.rule_id, self.description, self.severity,
            {"db_credentials", "dbcredentials", "database_credentials"},
        )


class HardcodedConnectionStringRule(BaseRule):
    def __init__(self):
        super().__init__("SEC020", "Hardcoded connection string detected.", Severity.HIGH, cwe_id="CWE-798", category="Hardcoded Secrets & Credentials")

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        return _hardcoded_findings(
            data_analysis, self.rule_id, self.description, self.severity,
            {"connection_string", "connectionstring"},
        )


class HardcodedAwsKeyRule(BaseRule):
    def __init__(self):
        super().__init__("SEC049", "Hardcoded AWS access key detected.", Severity.CRITICAL, cwe_id="CWE-798", category="Hardcoded Secrets & Credentials")

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = _hardcoded_findings(
            data_analysis, self.rule_id, self.description, self.severity,
            {"aws_access_key_id", "aws_secret_access_key", "aws_key", "aws_secret_key"},
            cwe_id=self.cwe_id, category=self.category,
        )
        for var in getattr(data_analysis, "info_variables", []) or []:
            val = _literal_string(var.get("value"))
            if val and re.search(r"AKIA[0-9A-Z]{16}", val):
                findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, var["line"], self.severity, self.cwe_id, self.category))
        return findings


class HardcodedGoogleApiKeyRule(BaseRule):
    def __init__(self):
        super().__init__("SEC050", "Hardcoded Google API key detected.", Severity.HIGH, cwe_id="CWE-798", category="Hardcoded Secrets & Credentials")

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = _hardcoded_findings(
            data_analysis, self.rule_id, self.description, self.severity,
            {"google_api_key", "gcp_api_key", "gservices_key"},
            cwe_id=self.cwe_id, category=self.category,
        )
        for var in getattr(data_analysis, "info_variables", []) or []:
            val = _literal_string(var.get("value"))
            if val and val.startswith("AIzaSy"):
                findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, var["line"], self.severity, self.cwe_id, self.category))
        return findings


class HardcodedGithubTokenRule(BaseRule):
    def __init__(self):
        super().__init__("SEC051", "Hardcoded GitHub token detected.", Severity.CRITICAL, cwe_id="CWE-798", category="Hardcoded Secrets & Credentials")

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = _hardcoded_findings(
            data_analysis, self.rule_id, self.description, self.severity,
            {"github_token", "gh_token", "github_pat"},
            cwe_id=self.cwe_id, category=self.category,
        )
        for var in getattr(data_analysis, "info_variables", []) or []:
            val = _literal_string(var.get("value"))
            if val and any(val.startswith(prefix) for prefix in ("ghp_", "gho_", "ghu_", "ghs_", "ghr_")):
                findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, var["line"], self.severity, self.cwe_id, self.category))
        return findings


class HardcodedJwtSecretRule(BaseRule):
    def __init__(self):
        super().__init__("SEC052", "Hardcoded JWT secret detected.", Severity.CRITICAL, cwe_id="CWE-798", category="Hardcoded Secrets & Credentials")

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        return _hardcoded_findings(
            data_analysis, self.rule_id, self.description, self.severity,
            {"jwt_secret", "jwt_key", "jwt_secret_key", "jwt_signature_key"},
            cwe_id=self.cwe_id, category=self.category,
        )


class HardcodedSmtpCredentialsRule(BaseRule):
    def __init__(self):
        super().__init__("SEC053", "Hardcoded SMTP credentials detected.", Severity.HIGH, cwe_id="CWE-798", category="Hardcoded Secrets & Credentials")

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        return _hardcoded_findings(
            data_analysis, self.rule_id, self.description, self.severity,
            {"smtp_pass", "smtp_password", "smtp_user", "mail_password", "email_pass"},
            cwe_id=self.cwe_id, category=self.category,
        )


class HardcodedRedisCredentialsRule(BaseRule):
    def __init__(self):
        super().__init__("SEC054", "Hardcoded Redis credentials detected.", Severity.HIGH, cwe_id="CWE-798", category="Hardcoded Secrets & Credentials")

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = _hardcoded_findings(
            data_analysis, self.rule_id, self.description, self.severity,
            {"redis_password", "redis_pass"},
            cwe_id=self.cwe_id, category=self.category,
        )
        for var in getattr(data_analysis, "info_variables", []) or []:
            if var.get("name", "").lower() == "redis_url":
                val = _literal_string(var.get("value"))
                if val and "redis://" in val and ":" in val.split("@")[0]:
                    findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, var["line"], self.severity, self.cwe_id, self.category))
        return findings


class HardcodedCloudStorageCredentialsRule(BaseRule):
    def __init__(self):
        super().__init__("SEC055", "Hardcoded cloud storage credentials detected.", Severity.HIGH, cwe_id="CWE-798", category="Hardcoded Secrets & Credentials")

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        return _hardcoded_findings(
            data_analysis, self.rule_id, self.description, self.severity,
            {"azure_storage_key", "s3_secret_key", "gcs_credentials", "storage_account_key"},
            cwe_id=self.cwe_id, category=self.category,
        )


class HardcodedEncryptionPasswordRule(BaseRule):
    def __init__(self):
        super().__init__("SEC056", "Hardcoded encryption password detected.", Severity.HIGH, cwe_id="CWE-259", category="Hardcoded Secrets & Credentials")

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        return _hardcoded_findings(
            data_analysis, self.rule_id, self.description, self.severity,
            {"encryption_key", "encryption_password", "cipher_key", "passphrase", "aes_key"},
            cwe_id=self.cwe_id, category=self.category,
        )
