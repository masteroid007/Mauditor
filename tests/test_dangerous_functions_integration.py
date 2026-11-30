
import pytest

from mauditor.core.engine import inspect_ast, parse_file
from mauditor.core.rules.dangerous_functions import (
    OsSystemUsageRule,
    UnsafeSubprocessPopenRule,
    UnsafeSubprocessRunRule,
    ShellTrueUsageRule,
    OsPopenRule,
    UnsafeProcessExecutionUserInputRule,
    DangerousCtypesUsageRule,
    UnsafeDynamicCodeWrapperRule,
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
            OsSystemUsageRule,
            """
import os

command = input("Command: ")
os.system(command)
""",
            """
import os

os.system("echo hello")
""",
        ),
        (
            UnsafeSubprocessPopenRule,
            """
import subprocess

subprocess.Popen("echo hello", shell=True)
""",
            """
import subprocess

subprocess.Popen(["echo", "hello"], shell=False)
""",
        ),
        (
            UnsafeSubprocessRunRule,
            """
import subprocess

subprocess.run("echo hello", shell=True)
""",
            """
import subprocess

subprocess.run(["echo", "hello"], shell=False)
""",
        ),
        (
            ShellTrueUsageRule,
            """
import subprocess

subprocess.call("echo hello", shell=True)
""",
            """
import subprocess

subprocess.call(["echo", "hello"], shell=False)
""",
        ),
        (
            OsPopenRule,
            """
import os

os.popen("echo hello")
""",
            """
import subprocess

subprocess.run(["echo", "hello"], check=True)
""",
        ),
        (
            UnsafeProcessExecutionUserInputRule,
            """
import subprocess

command = input("Command: ")
subprocess.run(command)
""",
            """
import subprocess

subprocess.run(["echo", "hello"])
""",
        ),
        (
            DangerousCtypesUsageRule,
            """
import ctypes

library = ctypes.CDLL("example.dll")
""",
            """
import ctypes

value = ctypes.sizeof(ctypes.c_int)
""",
        ),
        (
            UnsafeDynamicCodeWrapperRule,
            """
def execute_code(code):
    return eval(code)
""",
            """
def execute_code(code):
    return str(code)
""",
        ),
    ],
)
def test_dangerous_function_rules_detect_vulnerabilities_and_ignore_safe_code(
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

    safe_findings = run_rule(
        rule_class,
        tmp_path,
        safe_code,
    )

    assert safe_findings == []
