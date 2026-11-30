from pathlib import Path

import pytest

from mauditor.core.engine import analyze_file, inspect_ast
from mauditor.core.rules.code_injection import (
    UnsafeEvalInputRule,
    UnsafeExecInputRule,
    DynamicCodeCompilationRule,
    UnsafeImportUsageRule,
    UnsafeTemplateEvaluationRule,
)
from mauditor.core.rules.engine import RulesEngine
from mauditor.core.rules.registry import Registry


def run_rule(rule_class, tmp_path: Path, source: str):
    file_path = tmp_path / "sample.py"
    file_path.write_text(source, encoding="utf-8")

    tree, error = analyze_file(file_path)

    assert tree is not None, error

    analyses = inspect_ast({
        file_path: (tree, error)
    })

    analysis = analyses[file_path]

    registry = Registry()
    rule = rule_class()
    registry.register(rule.rule_id, rule_class)

    engine = RulesEngine(registry)

    return engine.run(analysis)


@pytest.mark.parametrize(
    ("rule_class", "unsafe_code", "safe_code"),
    [
        (
            UnsafeEvalInputRule,
            "result = eval(user_input)",
            'result = eval("1 + 1")',
        ),
        (
            UnsafeExecInputRule,
            "exec(dynamic_code)",
            'exec("print(1)")',
        ),
        (
            DynamicCodeCompilationRule,
            'code = compile(source, "<string>", "exec")',
            'code = compile("x = 1", "<string>", "exec")',
        ),
        (
            UnsafeImportUsageRule,
            "module = __import__(module_name)",
            'module = __import__("math")',
        ),
        (
            UnsafeTemplateEvaluationRule,
            "render_template_string(user_template)",
            'render_template_string("<h1>Hello</h1>")',
        ),
    ],
)
def test_rules_detect_vulnerabilities_and_ignore_safe_code(
    rule_class,
    unsafe_code,
    safe_code,
    tmp_path,
):
    unsafe_findings = run_rule(
        rule_class,
        tmp_path,
        unsafe_code,
    )

    assert len(unsafe_findings) == 1
    assert unsafe_findings[0].rule_id == rule_class().rule_id

    safe_findings = run_rule(
        rule_class,
        tmp_path,
        safe_code,
    )

    assert safe_findings == []