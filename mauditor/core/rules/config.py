from __future__ import annotations

from mauditor.core.models import DataAnalysis, Finding, Severity
from .base import (
    BaseRule,
    _call_keywords,
    _call_name,
    _is_string_literal,
    _literal_string,
    _make_finding,
)


class DebugModeEnabledRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC119",
            "Debug mode enabled in production-like configuration detected.",
            Severity.MEDIUM,
            cwe_id="CWE-489",
            category="Configuration Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for var in getattr(data_analysis, "info_variables", []) or []:
            name = var.get("name")
            val = str(var.get("value", ""))
            if name in {"DEBUG", "app.debug"} and val == "True":
                findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, var["line"], self.severity, self.cwe_id, self.category))
        for call in getattr(data_analysis, "info_calls", []) or []:
            keywords = _call_keywords(call)
            if keywords.get("debug") == "True":
                findings.append(_make_finding(self, data_analysis, call))
        return findings


class InsecureHostBindingRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC120",
            "Insecure host binding configuration detected.",
            Severity.MEDIUM,
            cwe_id="CWE-668",
            category="Configuration Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        insecure_hosts = {"0.0.0.0", "::"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            keywords = _call_keywords(call)
            host = _literal_string(keywords.get("host"))
            if host in insecure_hosts:
                findings.append(_make_finding(self, data_analysis, call))
        for var in getattr(data_analysis, "info_variables", []) or []:
            if var.get("name") in {"HOST", "SERVER_HOST"} and _literal_string(var.get("value")) in insecure_hosts:
                findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, var["line"], self.severity, self.cwe_id, self.category))
        return findings


class DisabledSecurityChecksRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC121",
            "Disabled security checks detected.",
            Severity.HIGH,
            cwe_id="CWE-639",
            category="Configuration Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        disabled_flags = {"SECURITY_DISABLED", "DISABLE_AUTH", "VERIFY_SSL", "TESTING", "PRESERVE_CONTEXT_ON_EXCEPTION"}
        for var in getattr(data_analysis, "info_variables", []) or []:
            name = var.get("name")
            val = str(var.get("value", ""))
            if name in disabled_flags and val in {"True", "False"}:
                if name == "VERIFY_SSL" and val == "False":
                    findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, var["line"], self.severity, self.cwe_id, self.category))
                elif name in {"SECURITY_DISABLED", "DISABLE_AUTH"} and val == "True":
                    findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, var["line"], self.severity, self.cwe_id, self.category))
        return findings


class InsecureDefaultConfigRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC122",
            "Insecure default configuration values detected.",
            Severity.MEDIUM,
            cwe_id="CWE-1188",
            category="Configuration Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        weak_secrets = {"dev", "change-me", "secret", "12345", "password", "default"}
        for var in getattr(data_analysis, "info_variables", []) or []:
            if var.get("name") == "SECRET_KEY":
                val = _literal_string(var.get("value"))
                if val and val.lower() in weak_secrets:
                    findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, var["line"], self.severity, self.cwe_id, self.category))
        return findings


class ExposedSensitiveConfigRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC123",
            "Sensitive configuration values exposed in source code detected.",
            Severity.HIGH,
            cwe_id="CWE-522",
            category="Configuration Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        sensitive_configs = {"SECRET_KEY", "DATABASE_URL", "SQLALCHEMY_DATABASE_URI", "API_SECRET"}
        for var in getattr(data_analysis, "info_variables", []) or []:
            name = var.get("name")
            if name in sensitive_configs:
                val = var.get("value")
                if _is_string_literal(val) and "getenv" not in str(val) and "environ" not in str(val):
                    findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, var["line"], self.severity, self.cwe_id, self.category))
        return findings
