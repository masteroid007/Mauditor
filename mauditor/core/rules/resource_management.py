from __future__ import annotations

from mauditor.core.models import DataAnalysis, Finding, Severity
from .base import (
    BaseRule,
    _call_keywords,
    _call_name,
    _make_finding,
    _resolved_call_name,
)


class MissingHttpTimeoutRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC129",
            "Missing timeout in HTTP request detected.",
            Severity.MEDIUM,
            cwe_id="CWE-400",
            category="Resource Management",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        http_funcs = {"get", "post", "put", "patch", "delete", "head", "options", "request"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            if name.startswith("requests.") and _call_name(call) in http_funcs:
                keywords = _call_keywords(call)
                if "timeout" not in keywords:
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class MissingSocketTimeoutRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC130",
            "Missing timeout in socket connection detected.",
            Severity.MEDIUM,
            cwe_id="CWE-400",
            category="Resource Management",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            cname = _call_name(call)
            if name in {"socket.socket.connect", "create_connection"} or cname in {"connect", "create_connection"}:
                keywords = _call_keywords(call)
                if "timeout" not in keywords:
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class UnboundedResourceConsumptionRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC131",
            "Unbounded resource consumption pattern detected.",
            Severity.HIGH,
            cwe_id="CWE-400",
            category="Resource Management",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for func in getattr(data_analysis, "info_functions", []) or []:
            body_str = str(func.get("body", {}).get("unparsed", ""))
            if "while True:" in body_str and ("list.append" in body_str or "set.add" in body_str or ".extend(" in body_str):
                findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, func.get("start_line", 1), self.severity, self.cwe_id, self.category))
        return findings


class UnsafeRecursiveProcessingRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC132",
            "Unsafe recursive processing of untrusted data detected.",
            Severity.MEDIUM,
            cwe_id="CWE-674",
            category="Resource Management",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for func in getattr(data_analysis, "info_functions", []) or []:
            fname = func.get("name", "")
            body_str = str(func.get("body", {}).get("unparsed", ""))
            if fname in body_str and any(keyword in body_str for keyword in ("request.", "input(", "json.loads(")):
                findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, func.get("start_line", 1), self.severity, self.cwe_id, self.category))
        return findings


class MissingArchiveResourceLimitsRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC133",
            "Missing resource limits in archive processing detected.",
            Severity.MEDIUM,
            cwe_id="CWE-400",
            category="Resource Management",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            cname = _call_name(call)
            if cname in {"extract", "extractall"} and ("ZipFile" in name or "tar" in name.lower()):
                findings.append(_make_finding(self, data_analysis, call))
        return findings