from __future__ import annotations

from mauditor.core.models import DataAnalysis, Finding, Severity
from .base import (
    BaseRule,
    _call_keywords,
    _call_name,
    _hardcoded_findings,
    _is_string_literal,
    _literal_false,
    _literal_string,
    _make_finding,
    _resolved_call_name,
)


class OrdinaryPasswordComparisonRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC091",
            "Password comparison using ordinary equality detected.",
            Severity.MEDIUM,
            cwe_id="CWE-208",
            category="Authentication and Authorization",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        password_terms = {"password", "passwd", "pwd", "token", "secret", "hash"}
        for var in getattr(data_analysis, "info_variables", []) or []:
            name = str(var.get("name", "")).lower()
            val = str(var.get("value", ""))
            if any(term in name for term in password_terms) and any(op in val for op in ("==", "!=")):
                if "compare_digest" not in val:
                    findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, var["line"], self.severity, self.cwe_id, self.category))
        return findings


class MissingPasswordHashingRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC092",
            "Missing password hashing before assignment or storage detected.",
            Severity.CRITICAL,
            cwe_id="CWE-256",
            category="Authentication and Authorization",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        hash_terms = {"hash", "argon2", "bcrypt", "pbkdf2", "sha256", "generate_password_hash", "make_password"}
        for var in getattr(data_analysis, "info_variables", []) or []:
            name = str(var.get("name", "")).lower()
            val = str(var.get("value", ""))
            if ("password" in name or "passwd" in name) and not any(h in val.lower() for h in hash_terms):
                if _is_string_literal(val) or val.startswith("request.") or "input" in val:
                    findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, var["line"], self.severity, self.cwe_id, self.category))
        return findings


class WeakPasswordHashParamsRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC093",
            "Weak password hashing configuration parameters detected.",
            Severity.HIGH,
            cwe_id="CWE-916",
            category="Authentication and Authorization",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            if "scrypt" in name or _call_name(call) == "scrypt":
                keywords = _call_keywords(call)
                n_val = keywords.get("n") or keywords.get("N")
                if n_val and n_val.isdigit() and int(n_val) < 16384:
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class HardcodedAuthCredentialsRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC094",
            "Hardcoded authentication credentials detected.",
            Severity.CRITICAL,
            cwe_id="CWE-798",
            category="Authentication and Authorization",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        return _hardcoded_findings(
            data_analysis, self.rule_id, self.description, self.severity,
            {"admin_password", "default_password", "admin_pass", "default_user", "admin_user"},
            cwe_id=self.cwe_id, category=self.category,
        )


class MissingAuthCheckRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC095",
            "Missing authentication checks in sensitive functions detected.",
            Severity.HIGH,
            cwe_id="CWE-306",
            category="Authentication and Authorization",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        sensitive_prefixes = ("admin_", "delete_user", "update_role", "reset_password", "grant_privilege")
        auth_decorators = {"login_required", "authenticated", "requires_auth", "permission_required"}
        for func in getattr(data_analysis, "info_functions", []) or []:
            fname = func.get("name", "")
            if any(fname.startswith(prefix) for prefix in sensitive_prefixes):
                decorators = [str(d) for d in func.get("decorators", [])]
                if not any(any(auth in dec for auth in auth_decorators) for dec in decorators):
                    findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, func.get("start_line", 1), self.severity, self.cwe_id, self.category))
        return findings


class InsecureSessionConfigRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC096",
            "Insecure session configuration detected.",
            Severity.MEDIUM,
            cwe_id="CWE-614",
            category="Authentication and Authorization",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        insecure_vars = {"SESSION_COOKIE_SECURE", "SESSION_COOKIE_HTTPONLY", "REMEMBER_COOKIE_SECURE", "REMEMBER_COOKIE_HTTPONLY"}
        for var in getattr(data_analysis, "info_variables", []) or []:
            name = var.get("name")
            if name in insecure_vars and _literal_false(var.get("value")):
                findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, var["line"], self.severity, self.cwe_id, self.category))
        return findings


class MissingSessionExpirationRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC097",
            "Missing session expiration configuration detected.",
            Severity.MEDIUM,
            cwe_id="CWE-613",
            category="Authentication and Authorization",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for var in getattr(data_analysis, "info_variables", []) or []:
            name = var.get("name")
            val = str(var.get("value", ""))
            if name == "PERMANENT_SESSION_LIFETIME" and (val.isdigit() and int(val) > 2592000):
                findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, var["line"], self.severity, self.cwe_id, self.category))
            elif name == "SESSION_PERMANENT" and val == "True":
                findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, var["line"], self.severity, self.cwe_id, self.category))
        return findings


class InsecureJwtVerificationRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC098",
            "Insecure JWT verification detected.",
            Severity.CRITICAL,
            cwe_id="CWE-347",
            category="Authentication and Authorization",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            if name == "jwt.decode" or _call_name(call) == "decode":
                keywords = _call_keywords(call)
                alg = keywords.get("algorithms") or keywords.get("algorithm")
                if alg and ("none" in str(alg).lower() or "NONE" in str(alg)):
                    findings.append(_make_finding(self, data_analysis, call))
                elif _literal_false(keywords.get("verify")):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class DisabledJwtSignatureVerificationRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC099",
            "Disabled JWT signature verification detected.",
            Severity.CRITICAL,
            cwe_id="CWE-347",
            category="Authentication and Authorization",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            if name == "jwt.decode" or _call_name(call) == "decode":
                keywords = _call_keywords(call)
                options = keywords.get("options")
                if options and ("verify_signature" in str(options) and ("False" in str(options) or "0" in str(options))):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class WeakAuthTokenGenRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC100",
            "Weak authentication token generation detected.",
            Severity.HIGH,
            cwe_id="CWE-330",
            category="Authentication and Authorization",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        weak_token_generators = {"uuid.uuid1", "time.time", "random.randint", "random.choice"}
        token_vars = {"token", "auth_token", "reset_token", "session_token"}
        for var in getattr(data_analysis, "info_variables", []) or []:
            name = str(var.get("name", "")).lower()
            val = str(var.get("value", ""))
            if any(tv in name for tv in token_vars) and any(gen in val for gen in weak_token_generators):
                findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, var["line"], self.severity, self.cwe_id, self.category))
        return findings
