from __future__ import annotations

from mauditor.core.models import DataAnalysis, Finding, Severity
from .base import (
    BaseRule,
    _call_name,
    _is_user_controlled,
    _literal_string,
    _make_finding,
    _resolved_call_name,
)


class UnsafeBuiltinsUsageRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC134",
            "Unsafe use of __builtins__ detected.",
            Severity.MEDIUM,
            cwe_id="CWE-94",
            category="Python-Specific Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for var in getattr(data_analysis, "info_variables", []) or []:
            name = str(var.get("name", ""))
            val = str(var.get("value", ""))
            if "__builtins__" in name or "__builtins__" in val:
                findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, var["line"], self.severity, self.cwe_id, self.category))
        for call in getattr(data_analysis, "info_calls", []) or []:
            if "__builtins__" in str(call.get("args", [])):
                findings.append(_make_finding(self, data_analysis, call))
        return findings


class SysPathManipulationRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC135",
            "Modification of sys.path using untrusted or relative input detected.",
            Severity.MEDIUM,
            cwe_id="CWE-426",
            category="Python-Specific Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = str(call.get("name", ""))
            if "sys.path.append" in name or "sys.path.insert" in name:
                args = call.get("args", [])
                if args:
                    arg_val = args[-1]
                    if _is_user_controlled(arg_val, data_analysis) or _literal_string(arg_val) is None or str(arg_val).strip() in {"'.'", '"."', "''", '""'}:
                        findings.append(_make_finding(self, data_analysis, call))
        return findings


class SysModulesManipulationRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC136",
            "Unsafe sys.modules manipulation detected.",
            Severity.MEDIUM,
            cwe_id="CWE-94",
            category="Python-Specific Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for var in getattr(data_analysis, "info_variables", []) or []:
            name = str(var.get("name", ""))
            if "sys.modules" in name:
                findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, var["line"], self.severity, self.cwe_id, self.category))
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = str(call.get("name", ""))
            if "sys.modules" in name and ("pop" in name or "clear" in name):
                findings.append(_make_finding(self, data_analysis, call))
        return findings


class DangerousInspectUsageRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC137",
            "Dangerous use of inspect for dynamic execution detected.",
            Severity.LOW,
            cwe_id="CWE-94",
            category="Python-Specific Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        inspect_funcs = {"inspect.currentframe", "inspect.stack", "inspect.getsource", "inspect.getmembers"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            resolved = _resolved_call_name(call, data_analysis)
            cname = _call_name(call)
            if resolved in inspect_funcs or cname in {"currentframe", "getsource"}:
                findings.append(_make_finding(self, data_analysis, call))
        return findings


class UnsafeRunpyUsageRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC138",
            "Unsafe use of Python's runpy module detected.",
            Severity.MEDIUM,
            cwe_id="CWE-94",
            category="Python-Specific Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        runpy_funcs = {"runpy.run_module", "runpy.run_path", "run_module", "run_path"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            resolved = _resolved_call_name(call, data_analysis)
            cname = _call_name(call)
            if resolved in runpy_funcs or cname in {"run_module", "run_path"}:
                args = call.get("args", [])
                if args and (_literal_string(args[0]) is None or _is_user_controlled(args[0], data_analysis)):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings
