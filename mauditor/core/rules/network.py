from __future__ import annotations

from mauditor.core.models import DataAnalysis, Finding, Severity
from .base import (
    BaseRule,
    _call_keywords,
    _call_name,
    _hardcoded_findings,
    _is_requests_call,
    _is_string_literal,
    _is_user_controlled,
    _literal_false,
    _literal_string,
    _make_finding,
    _requests_url_argument,
    _resolved_call_name,
)


class InsecureTLSRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC024", "TLS certificate verification is disabled (verify=False).",
            Severity.HIGH,
            cwe_id="CWE-295",
            category="Network Security"
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            if (
                _is_requests_call(call, data_analysis)
                and _literal_false(_call_keywords(call).get("verify", ""))
            ):
                findings.append(_make_finding(self, data_analysis, call))
        return findings


class InsecureHTTPRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC025", "An unencrypted HTTP URL is used in a requests call.",
            Severity.MEDIUM,
            cwe_id="CWE-319",
            category="Network Security"
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            if not _is_requests_call(call, data_analysis):
                continue
            expression = _requests_url_argument(call)
            url = _literal_string(expression)
            if url and url.lower().startswith("http://"):
                findings.append(_make_finding(self, data_analysis, call))
        return findings


class SSRFRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC026",
            "A request destination may be derived from user-controlled input; validate and restrict destinations.",
            Severity.HIGH,
            cwe_id="CWE-918",
            category="Network Security"
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            if not _is_requests_call(call, data_analysis):
                continue
            expression = _requests_url_argument(call)
            if (
                expression
                and _literal_string(expression) is None
                and _is_user_controlled(expression, data_analysis)
            ):
                findings.append(_make_finding(self, data_analysis, call))
        return findings


class HttpWithoutTlsRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC067",
            "HTTP request without TLS detected.",
            Severity.MEDIUM,
            cwe_id="CWE-319",
            category="Network Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        net_funcs = {"urlopen", "httpx.get", "httpx.post", "ClientSession.get", "ClientSession.post"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            cname = _call_name(call)
            if name in net_funcs or cname in {"urlopen", "get", "post"}:
                args = call.get("args", [])
                if args:
                    url = _literal_string(args[0])
                    if url and url.lower().startswith("http://"):
                        findings.append(_make_finding(self, data_analysis, call))
        return findings


class DisabledCertVerificationRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC068",
            "Disabled TLS certificate verification detected.",
            Severity.HIGH,
            cwe_id="CWE-295",
            category="Network Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            keywords = _call_keywords(call)
            if _literal_false(keywords.get("verify")) or _literal_false(keywords.get("ssl")) or _literal_false(keywords.get("ssl_verify")):
                findings.append(_make_finding(self, data_analysis, call))
        return findings


class DisabledHostnameVerificationRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC069",
            "Disabled hostname verification detected.",
            Severity.HIGH,
            cwe_id="CWE-297",
            category="Network Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            keywords = _call_keywords(call)
            if _literal_false(keywords.get("check_hostname")):
                findings.append(_make_finding(self, data_analysis, call))
        for var in getattr(data_analysis, "info_variables", []) or []:
            if var.get("name", "").endswith("check_hostname") and _literal_false(var.get("value")):
                findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, var["line"], self.severity, self.cwe_id, self.category))
        return findings


class InsecureSslContextRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC070",
            "Insecure SSL context configuration detected.",
            Severity.HIGH,
            cwe_id="CWE-326",
            category="Network Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        insecure_protocols = {"PROTOCOL_SSLv23", "PROTOCOL_SSLv2", "PROTOCOL_SSLv3", "PROTOCOL_TLSv1"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            if "SSLContext" in name:
                args = call.get("args", [])
                if args and any(proto in str(args[0]) for proto in insecure_protocols):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class DeprecatedTlsVersionRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC071",
            "Use of deprecated TLS version detected.",
            Severity.HIGH,
            cwe_id="CWE-326",
            category="Network Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        deprecated = {"TLSv1", "TLSv1_1", "PROTOCOL_TLSv1_1"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            args = [str(a) for a in call.get("args", [])]
            keywords = _call_keywords(call)
            if any(any(d in a for d in deprecated) for a in args) or any(any(d in v for d in deprecated) for v in keywords.values()):
                findings.append(_make_finding(self, data_analysis, call))
        return findings


class InsecureFtpRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC072",
            "Insecure FTP connection detected.",
            Severity.MEDIUM,
            cwe_id="CWE-319",
            category="Network Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            if name == "ftplib.FTP" or _call_name(call) == "FTP":
                findings.append(_make_finding(self, data_analysis, call))
        return findings


class TelnetUsageRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC073",
            "Telnet connection detected.",
            Severity.MEDIUM,
            cwe_id="CWE-319",
            category="Network Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            if name == "telnetlib.Telnet" or _call_name(call) == "Telnet":
                findings.append(_make_finding(self, data_analysis, call))
        return findings


class UnsafeSocketConfigRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC074",
            "Unsafe socket configuration detected.",
            Severity.MEDIUM,
            cwe_id="CWE-200",
            category="Network Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            if _call_name(call) == "bind":
                args = call.get("args", [])
                if args and any(ip in str(args[0]) for ip in ("0.0.0.0", "''", '""')):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class HardcodedNetworkCredentialsRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC075",
            "Hardcoded network credentials detected.",
            Severity.HIGH,
            cwe_id="CWE-798",
            category="Network Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        return _hardcoded_findings(
            data_analysis, self.rule_id, self.description, self.severity,
            {"ftp_user", "ftp_password", "ssh_password", "proxy_auth", "proxy_password"},
            cwe_id=self.cwe_id, category=self.category,
        )


class InsecureNetworkProtocolRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC076",
            "Insecure network protocol configuration detected.",
            Severity.MEDIUM,
            cwe_id="CWE-200",
            category="Network Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            if _call_name(call) in {"set_ciphers", "ciphers"}:
                args = call.get("args", [])
                if args and any(cipher in str(args[0]).upper() for cipher in ("ALL", "COMPAT", "@SECLEVEL=0")):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings
