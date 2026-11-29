from __future__ import annotations

from mauditor.core.models import DataAnalysis, Finding, Severity
from .base import (
    BaseRule,
    _call_keywords,
    _call_name,
    _has_keyword_argument,
    _is_dynamic_expression,
    _is_user_controlled,
    _literal_string,
    _make_finding,
    _resolved_call_name,
)


class OsSystemUsageRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC111",
            "Use of os.system() detected.",
            Severity.HIGH,
            cwe_id="CWE-78",
            category="Dangerous Functions",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            if _resolved_call_name(call, data_analysis) == "os.system" or _call_name(call) == "system":
                args = call.get("args", [])
                if args and (_is_dynamic_expression(args[0]) or _is_user_controlled(args[0], data_analysis)):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class UnsafeSubprocessPopenRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC112",
            "Unsafe subprocess.Popen() usage detected.",
            Severity.HIGH,
            cwe_id="CWE-78",
            category="Dangerous Functions",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            if name == "subprocess.Popen" or _call_name(call) == "Popen":
                if _has_keyword_argument(call.get("keywords", []), "shell", True):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class UnsafeSubprocessRunRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC113",
            "Unsafe subprocess.run() usage detected.",
            Severity.HIGH,
            cwe_id="CWE-78",
            category="Dangerous Functions",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            if name == "subprocess.run" or _call_name(call) == "run":
                if _has_keyword_argument(call.get("keywords", []), "shell", True):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class ShellTrueUsageRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC114",
            "Use of shell=True in process execution detected.",
            Severity.HIGH,
            cwe_id="CWE-78",
            category="Dangerous Functions",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        proc_funcs = {"Popen", "run", "call", "check_call", "check_output"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            if _call_name(call) in proc_funcs:
                if _has_keyword_argument(call.get("keywords", []), "shell", True):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class OsPopenRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC115",
            "Dangerous os.popen() usage detected.",
            Severity.HIGH,
            cwe_id="CWE-78",
            category="Dangerous Functions",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        popen_funcs = {"os.popen", "os.popen2", "os.popen3", "os.popen4"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            if name in popen_funcs or _call_name(call) in {"popen", "popen2", "popen3", "popen4"}:
                findings.append(_make_finding(self, data_analysis, call))
        return findings


class UnsafeProcessExecutionUserInputRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC116",
            "Unsafe process execution with user input detected.",
            Severity.CRITICAL,
            cwe_id="CWE-78",
            category="Dangerous Functions",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        proc_funcs = {"Popen", "run", "call", "check_call", "check_output", "system", "popen"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            if _call_name(call) in proc_funcs:
                args = call.get("args", [])
                if args:
                    arg_str = str(args[0])
                    if _is_user_controlled(arg_str, data_analysis):
                        if "shlex.quote" not in arg_str:
                            findings.append(_make_finding(self, data_analysis, call))
        return findings


class DangerousCtypesUsageRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC117",
            "Dangerous ctypes usage detected.",
            Severity.HIGH,
            cwe_id="CWE-111",
            category="Dangerous Functions",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        ctypes_funcs = {"CDLL", "WinDLL", "OleDLL", "ctypes.CDLL", "ctypes.WinDLL", "ctypes.cast", "ctypes.string_at"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            if name in ctypes_funcs or _call_name(call) in {"CDLL", "WinDLL", "OleDLL"}:
                findings.append(_make_finding(self, data_analysis, call))
        return findings


class UnsafeDynamicCodeWrapperRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC118",
            "Unsafe dynamic code execution through wrappers detected.",
            Severity.HIGH,
            cwe_id="CWE-94",
            category="Dangerous Functions",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for func in getattr(data_analysis, "info_functions", []) or []:
            body_str = str(func.get("body", {}).get("unparsed", ""))
            if any(sink in body_str for sink in ("eval(", "exec(", "os.system(")):
                pos_args = func.get("args", {}).get("positional", {}).get("args", [])
                if pos_args and any(arg in body_str for arg in pos_args):
                    findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, func.get("start_line", 1), self.severity, self.cwe_id, self.category))
        return findings
