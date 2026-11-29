from __future__ import annotations

from mauditor.core.models import DataAnalysis, Finding, Severity
from .base import (
    BaseRule,
    _call_name,
    _make_finding,
    _resolved_call_name,
)


class LogSecretsRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC124",
            "Logging passwords or secrets detected.",
            Severity.HIGH,
            cwe_id="CWE-532",
            category="Logging and Error Handling",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        log_funcs = {"info", "debug", "warning", "error", "critical", "log", "print"}
        secret_terms = {"password", "passwd", "pwd", "secret", "api_key", "secret_key"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            cname = _call_name(call)
            if cname in log_funcs or "logger" in _resolved_call_name(call, data_analysis):
                args = call.get("args", [])
                args_str = " ".join(args).lower()
                if any(st in args_str for st in secret_terms):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class LogAuthTokensRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC125",
            "Logging authentication tokens detected.",
            Severity.HIGH,
            cwe_id="CWE-532",
            category="Logging and Error Handling",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        log_funcs = {"info", "debug", "warning", "error", "critical", "log", "print"}
        token_terms = {"access_token", "auth_header", "jwt_token", "bearer_token", "refresh_token"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            cname = _call_name(call)
            if cname in log_funcs or "logger" in _resolved_call_name(call, data_analysis):
                args = call.get("args", [])
                args_str = " ".join(args).lower()
                if any(tt in args_str for tt in token_terms):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class ExposeExceptionDetailsRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC126",
            "Exposing sensitive exception details detected.",
            Severity.MEDIUM,
            cwe_id="CWE-209",
            category="Logging and Error Handling",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            cname = _call_name(call)
            name = _resolved_call_name(call, data_analysis)
            if cname in {"jsonify", "response", "HttpResponse", "json"} or name == "traceback.format_exc":
                args = call.get("args", [])
                if args and ("str(e)" in str(args) or "format_exc()" in str(args)):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class UnsafeErrorPathRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC127",
            "Unsafe error message containing internal paths detected.",
            Severity.LOW,
            cwe_id="CWE-209",
            category="Logging and Error Handling",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            cname = _call_name(call)
            if cname in {"Exception", "ValueError", "RuntimeError", "raise"}:
                args = call.get("args", [])
                if args and any(p in str(args[0]) for p in ("__file__", "os.getcwd()", "abspath(")):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class LogPiiRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC128",
            "Logging sensitive personal information detected.",
            Severity.MEDIUM,
            cwe_id="CWE-532",
            category="Logging and Error Handling",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        log_funcs = {"info", "debug", "warning", "error", "critical", "log", "print"}
        pii_terms = {"ssn", "credit_card", "card_number", "cvv", "social_security"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            cname = _call_name(call)
            if cname in log_funcs or "logger" in _resolved_call_name(call, data_analysis):
                args = call.get("args", [])
                args_str = " ".join(args).lower()
                if any(pt in args_str for pt in pii_terms):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings
