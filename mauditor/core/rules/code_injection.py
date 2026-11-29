from __future__ import annotations

from mauditor.core.models import DataAnalysis, Finding, Severity
from .base import (
    BaseRule,
    _call_name,
    _call_keywords,
    _has_keyword_argument,
    _is_dynamic_expression,
    _is_string_literal,
    _is_user_controlled,
    _literal_string,
    _make_finding,
    _resolved_call_name,
)


class EvalRule(BaseRule):
    def __init__(self):
        super().__init__("SEC001", "Use of the eval() function detected.", Severity.HIGH, cwe_id="CWE-95", category="Code Injection")

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        return [
            _make_finding(self, data_analysis, call)
            for call in getattr(data_analysis, "info_calls", []) or []
            if _call_name(call) == "eval"
        ]


class ExecRule(BaseRule):
    def __init__(self):
        super().__init__("SEC002", "Use of the exec() function detected.", Severity.HIGH, cwe_id="CWE-94", category="Code Injection")

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        return [
            _make_finding(self, data_analysis, call)
            for call in getattr(data_analysis, "info_calls", []) or []
            if _call_name(call) == "exec"
        ]


class CompileRule(BaseRule):
    def __init__(self):
        super().__init__("SEC003", "Use of the compile() function detected.", Severity.MEDIUM, cwe_id="CWE-94", category="Code Injection")

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        return [
            _make_finding(self, data_analysis, call)
            for call in getattr(data_analysis, "info_calls", []) or []
            if _call_name(call) == "compile"
        ]


class OsSystemRule(BaseRule):
    def __init__(self):
        super().__init__("SEC004", "Use of os.system() detected.", Severity.HIGH, cwe_id="CWE-78", category="Code Injection")

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        return [
            _make_finding(self, data_analysis, call)
            for call in getattr(data_analysis, "info_calls", []) or []
            if _resolved_call_name(call, data_analysis) == "os.system"
        ]


class CommandInjectionRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC005", "Potential command injection: subprocess is called with shell=True.",
            Severity.CRITICAL,
            cwe_id="CWE-78",
            category="Code Injection",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        subprocess_functions = {"Popen", "run", "call", "check_call", "check_output"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            cname = _call_name(call)
            if name == "os.system":
                findings.append(_make_finding(self, data_analysis, call))
            elif (
                (name.startswith("subprocess.") or name in subprocess_functions)
                and cname in subprocess_functions
                and _has_keyword_argument(call.get("keywords", []), "shell", True)
            ):
                findings.append(_make_finding(self, data_analysis, call))
        return findings


SubprocessShellRule = CommandInjectionRule


class DynamicImportRule(BaseRule):
    def __init__(self):
        super().__init__("SEC007", "Use of dynamic __import__() detected.", Severity.MEDIUM, cwe_id="CWE-470", category="Code Injection")

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        return [
            _make_finding(self, data_analysis, call)
            for call in getattr(data_analysis, "info_calls", []) or []
            if _call_name(call) == "__import__"
        ]


class UnsafeEvalInputRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC029",
            "Unsafe eval() usage with untrusted or dynamic input detected.",
            Severity.CRITICAL,
            cwe_id="CWE-95",
            category="Code Injection",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            if _call_name(call) == "eval":
                args = call.get("args", [])
                if args and (_literal_string(args[0]) is None or _is_user_controlled(args[0], data_analysis)):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class UnsafeExecInputRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC030",
            "Unsafe exec() usage with untrusted or dynamic input detected.",
            Severity.CRITICAL,
            cwe_id="CWE-94",
            category="Code Injection",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            if _call_name(call) == "exec":
                args = call.get("args", [])
                if args and (_literal_string(args[0]) is None or _is_user_controlled(args[0], data_analysis)):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class DynamicCodeCompilationRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC031",
            "Dynamic code compilation using compile() with dynamic input detected.",
            Severity.HIGH,
            cwe_id="CWE-94",
            category="Code Injection",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            if _call_name(call) == "compile":
                args = call.get("args", [])
                if args and (_literal_string(args[0]) is None or _is_user_controlled(args[0], data_analysis)):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class UnsafeCompileExecutionRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC032",
            "Unsafe compile() execution pattern detected.",
            Severity.HIGH,
            cwe_id="CWE-94",
            category="Code Injection",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _call_name(call)
            if name in {"eval", "exec"}:
                args = call.get("args", [])
                if args and "compile(" in args[0]:
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class DynamicGetattrExecutionRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC033",
            "Dynamic function execution through getattr() detected.",
            Severity.LOW,
            cwe_id="CWE-470",
            category="Code Injection",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = str(call.get("name", ""))
            if "getattr(" in name or (name == "getattr" and len(call.get("args", [])) > 1):
                args = call.get("args", [])
                attr_arg = args[1] if len(args) > 1 else None
                if attr_arg and (_literal_string(attr_arg) is None or _is_user_controlled(attr_arg, data_analysis)):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class UnsafeImportUsageRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC034",
            "Unsafe __import__() with dynamic module name detected.",
            Severity.MEDIUM,
            cwe_id="CWE-470",
            category="Code Injection",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            if _call_name(call) == "__import__":
                args = call.get("args", [])
                if args and (_literal_string(args[0]) is None or _is_user_controlled(args[0], data_analysis)):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class DynamicModuleLoadingRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC035",
            "Dynamic module loading from untrusted input detected.",
            Severity.MEDIUM,
            cwe_id="CWE-470",
            category="Code Injection",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        target_funcs = {"importlib.import_module", "import_module", "importlib.util.module_from_spec"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            resolved = _resolved_call_name(call, data_analysis)
            if resolved in target_funcs or _call_name(call) == "import_module":
                args = call.get("args", [])
                if args and (_literal_string(args[0]) is None or _is_user_controlled(args[0], data_analysis)):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class UnsafeTemplateEvaluationRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC036",
            "Unsafe template evaluation detected.",
            Severity.HIGH,
            cwe_id="CWE-1336",
            category="Code Injection",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        template_funcs = {"render_template_string", "Template.render", "from_string", "Environment.from_string"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            cname = _call_name(call)
            if cname in {"render_template_string", "from_string"} or name in template_funcs:
                args = call.get("args", [])
                if args and (_literal_string(args[0]) is None or _is_user_controlled(args[0], data_analysis)):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class DynamicallyGeneratedCodeRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC037",
            "Dynamically generated Python code detected.",
            Severity.HIGH,
            cwe_id="CWE-94",
            category="Code Injection",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        code_snippets = {"def ", "import ", "class ", "lambda ", "exec(", "eval("}
        for variable in getattr(data_analysis, "info_variables", []) or []:
            val = str(variable.get("value", ""))
            if _is_dynamic_expression(val) and any(snippet in val for snippet in code_snippets):
                findings.append(
                    Finding(
                        self.rule_id,
                        self.description,
                        data_analysis.file_path,
                        variable.get("line", 1),
                        self.severity,
                        cwe_id=self.cwe_id,
                        category=self.category,
                    )
                )
        return findings


class UnsafeExpressionEvaluationRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC038",
            "Unsafe expression evaluation detected.",
            Severity.HIGH,
            cwe_id="CWE-95",
            category="Code Injection",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        unsafe_eval_funcs = {"numexpr.evaluate", "pd.eval", "df.eval", "df.query", "sympy.sympify", "sympify"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            resolved = _resolved_call_name(call, data_analysis)
            cname = _call_name(call)
            if resolved in unsafe_eval_funcs or cname in {"sympify"}:
                args = call.get("args", [])
                if args and (_literal_string(args[0]) is None or _is_user_controlled(args[0], data_analysis)):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings
