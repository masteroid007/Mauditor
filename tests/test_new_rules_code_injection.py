from pathlib import Path
from types import SimpleNamespace
import pytest

from mauditor.core.models import DataAnalysis, Severity
from mauditor.core.rules.code_injection import (
    UnsafeEvalInputRule,
    UnsafeExecInputRule,
    DynamicCodeCompilationRule,
    UnsafeCompileExecutionRule,
    DynamicGetattrExecutionRule,
    UnsafeImportUsageRule,
    DynamicModuleLoadingRule,
    UnsafeTemplateEvaluationRule,
    DynamicallyGeneratedCodeRule,
    UnsafeExpressionEvaluationRule,
)


def make_analysis(*, variables=None, calls=None):
    return SimpleNamespace(
        file_path=Path("sample.py"),
        info_variables=variables or [],
        info_calls=calls or [],
        info_imports=[],
        info_import_from=[],
    )


def test_sec029_unsafe_eval_input():
    rule = UnsafeEvalInputRule()
    assert rule.rule_id == "SEC029"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "eval", "args": ["user_input"], "line": 10}])
    findings_pos = rule.check(analysis_pos)
    assert len(findings_pos) == 1
    assert findings_pos[0].rule_id == "SEC029"

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "eval", "args": ["'1 + 1'"], "line": 10}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec030_unsafe_exec_input():
    rule = UnsafeExecInputRule()
    assert rule.rule_id == "SEC030"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "exec", "args": ["dynamic_code"], "line": 12}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "exec", "args": ["'print(1)'"], "line": 12}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec031_dynamic_code_compilation():
    rule = DynamicCodeCompilationRule()
    assert rule.rule_id == "SEC031"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "compile", "args": ["code_var", "'<string>'", "'exec'"], "line": 15}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "compile", "args": ["'x = 1'", "'<string>'", "'exec'"], "line": 15}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec032_unsafe_compile_execution():
    rule = UnsafeCompileExecutionRule()
    assert rule.rule_id == "SEC032"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "eval", "args": ["compile(src, '', 'eval')"], "line": 20}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "eval", "args": ["'1 + 1'"], "line": 20}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec033_dynamic_getattr_execution():
    rule = DynamicGetattrExecutionRule()
    assert rule.rule_id == "SEC033"
    assert rule.severity == Severity.MEDIUM

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "getattr", "args": ["obj", "user_attr"], "line": 25}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "getattr", "args": ["obj", "'safe_method'"], "line": 25}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec034_unsafe_import_usage():
    rule = UnsafeImportUsageRule()
    assert rule.rule_id == "SEC034"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "__import__", "args": ["mod_name"], "line": 30}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "__import__", "args": ["'os'"], "line": 30}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec035_dynamic_module_loading():
    rule = DynamicModuleLoadingRule()
    assert rule.rule_id == "SEC035"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "importlib.import_module", "args": ["user_mod"], "line": 35}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "importlib.import_module", "args": ["'math'"], "line": 35}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec036_unsafe_template_evaluation():
    rule = UnsafeTemplateEvaluationRule()
    assert rule.rule_id == "SEC036"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "render_template_string", "args": ["user_template"], "line": 40}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "render_template_string", "args": ["'<h1>Hello</h1>'"], "line": 40}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec037_dynamically_generated_code():
    rule = DynamicallyGeneratedCodeRule()
    assert rule.rule_id == "SEC037"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(variables=[{"name": "code", "value": "f'def {func_name}(): pass'", "line": 45}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(variables=[{"name": "text", "value": "'def is a keyword'", "line": 45}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec038_unsafe_expression_evaluation():
    rule = UnsafeExpressionEvaluationRule()
    assert rule.rule_id == "SEC038"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "numexpr.evaluate", "args": ["user_expr"], "line": 50}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "numexpr.evaluate", "args": ["'2 + 2'"], "line": 50}])
    assert len(rule.check(analysis_neg)) == 0
