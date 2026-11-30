
import pytest

from mauditor.core.engine import inspect_ast, parse_file
from mauditor.core.rules.python_specific import (
    UnsafeBuiltinsUsageRule,
    SysPathManipulationRule,
    SysModulesManipulationRule,
    DangerousInspectUsageRule,
    UnsafeRunpyUsageRule,
)
from mauditor.core.rules.engine import RulesEngine
from mauditor.core.rules.registry import Registry


def run_rule(rule_class, tmp_path, source):
    file_path = tmp_path / "sample.py"

    parsed = parse_file(source)
    analysis = inspect_ast({file_path: parsed})[file_path]

    registry = Registry()
    registry.register(rule_class().rule_id, rule_class)

    engine = RulesEngine(registry)

    return engine.run(analysis)


@pytest.mark.parametrize(
    ("rule_class", "unsafe_code", "safe_code"),
    [
        (
            UnsafeBuiltinsUsageRule,
            """
namespace = __builtins__
""",
            """
namespace = {"value": 10}
""",
        ),
        (
            SysPathManipulationRule,
            """
import sys

user_path = input()
sys.path.append(user_path)
""",
            """
import sys

sys.path.append("/usr/local/lib/python3.12")
""",
        ),
        (
    SysModulesManipulationRule,
    """
import sys

sys.modules.pop("os")
""",
    """
import sys

module_count = len(sys.path)
""",
),
        (
            DangerousInspectUsageRule,
            """
import inspect

frame = inspect.currentframe()
""",
            """
import inspect

value = inspect.isclass(str)
""",
        ),
        (
            UnsafeRunpyUsageRule,
            """
import runpy

module_path = input()
runpy.run_path(module_path)
""",
            """
import runpy

runpy.run_path("trusted_script.py")
""",
        ),
    ],
)
def test_python_specific_rules_detect_unsafe_patterns_and_ignore_safe_code(
    rule_class,
    unsafe_code,
    safe_code,
    tmp_path,
):
    unsafe_findings = run_rule(rule_class, tmp_path, unsafe_code)

    rule = rule_class()

    finding = next(
        (
            finding
            for finding in unsafe_findings
            if finding.rule_id == rule.rule_id
        ),
        None,
    )

    assert finding is not None
    assert finding.severity == rule.severity
    assert finding.cwe_id == rule.cwe_id
    assert finding.category == rule.category

    safe_findings = run_rule(rule_class, tmp_path, safe_code)

    assert safe_findings == []