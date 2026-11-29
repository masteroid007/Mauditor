from __future__ import annotations

from mauditor.core.models import DataAnalysis, Finding, Severity
from .base import (
    BaseRule,
    _call_keywords,
    _call_name,
    _is_dynamic_expression,
    _is_user_controlled,
    _literal_false,
    _literal_string,
    _make_finding,
    _resolved_call_name,
)


class XssHtmlGenerationRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC101",
            "Cross-site scripting risk in HTML generation detected.",
            Severity.HIGH,
            cwe_id="CWE-79",
            category="Web Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        html_tags = ("<html", "<body", "<div", "<span", "<h1", "<p", "<a ", "<script", "<table")
        for var in getattr(data_analysis, "info_variables", []) or []:
            val = str(var.get("value", ""))
            if _is_dynamic_expression(val) and any(tag in val.lower() for tag in html_tags):
                findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, var["line"], self.severity, self.cwe_id, self.category))
        return findings


class UnsafeHtmlRenderingRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC102",
            "Unsafe HTML rendering using Markup without sanitization detected.",
            Severity.HIGH,
            cwe_id="CWE-79",
            category="Web Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        markup_funcs = {"Markup", "markupsafe.Markup", "flask.Markup", "jinja2.Markup"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            cname = _call_name(call)
            if name in markup_funcs or cname == "Markup":
                args = call.get("args", [])
                if args and (_literal_string(args[0]) is None or _is_user_controlled(args[0], data_analysis)):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class UnsafeRedirectDestinationRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC103",
            "Unsafe redirect destination detected.",
            Severity.MEDIUM,
            cwe_id="CWE-601",
            category="Web Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        redirect_funcs = {"redirect", "flask.redirect", "HttpResponseRedirect"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            cname = _call_name(call)
            if name in redirect_funcs or cname in redirect_funcs:
                args = call.get("args", [])
                if args and _is_user_controlled(args[0], data_analysis):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class OpenRedirectRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC104",
            "Open redirect pattern detected.",
            Severity.MEDIUM,
            cwe_id="CWE-601",
            category="Web Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        redirect_funcs = {"redirect", "flask.redirect", "HttpResponseRedirect", "redirect_to"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            cname = _call_name(call)
            if name in redirect_funcs or cname in redirect_funcs:
                args = call.get("args", [])
                if args and (_is_user_controlled(args[0], data_analysis) or _literal_string(args[0]) is None):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class MissingCsrfProtectionRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC105",
            "Missing CSRF protection indicator detected.",
            Severity.HIGH,
            cwe_id="CWE-352",
            category="Web Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for func in getattr(data_analysis, "info_functions", []) or []:
            decorators = [str(d) for d in func.get("decorators", [])]
            if any("csrf_exempt" in dec for dec in decorators):
                findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, func.get("start_line", 1), self.severity, self.cwe_id, self.category))
        for var in getattr(data_analysis, "info_variables", []) or []:
            if var.get("name") == "WTF_CSRF_ENABLED" and _literal_false(var.get("value")):
                findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, var["line"], self.severity, self.cwe_id, self.category))
        return findings


class InsecureCookieConfigRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC106",
            "Insecure cookie configuration detected.",
            Severity.MEDIUM,
            cwe_id="CWE-614",
            category="Web Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            if _call_name(call) == "set_cookie":
                keywords = _call_keywords(call)
                if _literal_false(keywords.get("secure")) or _literal_false(keywords.get("httponly")):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class MissingSecureCookieAttributesRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC107",
            "Missing secure cookie attributes detected.",
            Severity.MEDIUM,
            cwe_id="CWE-614",
            category="Web Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            if _call_name(call) == "set_cookie":
                keywords = _call_keywords(call)
                if "httponly" not in keywords or "secure" not in keywords:
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class MissingSecurityHeadersRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC108",
            "Missing HTTP security headers detected.",
            Severity.MEDIUM,
            cwe_id="CWE-693",
            category="Web Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for var in getattr(data_analysis, "info_variables", []) or []:
            name = str(var.get("name", ""))
            val = str(var.get("value", ""))
            if name in {"X_FRAME_OPTIONS", "CONTENT_SECURITY_POLICY"} and (val in {"'ALLOWALL'", "'*'"} or "ALLOWALL" in val):
                findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, var["line"], self.severity, self.cwe_id, self.category))
        return findings


class UnsafeCorsConfigRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC109",
            "Unsafe CORS configuration detected.",
            Severity.HIGH,
            cwe_id="CWE-942",
            category="Web Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            if name in {"CORS", "flask_cors.CORS"} or _call_name(call) == "CORS":
                keywords = _call_keywords(call)
                args = call.get("args", [])
                origins = keywords.get("origins") or (args[1] if len(args) > 1 else None)
                supports_credentials = keywords.get("supports_credentials")
                if origins and ("*" in str(origins) or "'*'" in str(origins)) and supports_credentials == "True":
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class SsrfPatternRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC110",
            "Server-side request forgery pattern detected.",
            Severity.HIGH,
            cwe_id="CWE-918",
            category="Web Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        net_funcs = {"requests.get", "requests.post", "requests.request", "httpx.get", "httpx.post", "urllib.request.urlopen"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            cname = _call_name(call)
            if name in net_funcs or cname in {"get", "post", "urlopen"}:
                args = call.get("args", [])
                keywords = _call_keywords(call)
                url_arg = keywords.get("url") or (args[0] if args else None)
                if url_arg and _is_user_controlled(url_arg, data_analysis):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings
