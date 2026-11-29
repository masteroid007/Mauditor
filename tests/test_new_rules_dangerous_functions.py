from pathlib import Path
from types import SimpleNamespace
import pytest

from mauditor.core.models import DataAnalysis, Severity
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


def make_analysis(*, variables=None, calls=None, functions=None):
    return SimpleNamespace(
        file_path=Path("sample.py"),
        info_variables=variables or [],
        info_calls=calls or [],
        info_functions=functions or [],
        info_imports=[],
        info_import_from=[],
    )


def test_sec111_os_system_usage():
    rule = OsSystemUsageRule()
    assert rule.rule_id == "SEC111"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "os.system", "args": [f"user_input"], "line": 10}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "os.system", "args": ["'ls -la'"], "line": 10}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec112_unsafe_subprocess_popen():
    rule = UnsafeSubprocessPopenRule()
    assert rule.rule_id == "SEC112"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "subprocess.Popen", "args": ["'cmd'"], "keywords": [{"shell": "True"}], "line": 12}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "subprocess.Popen", "args": ["'cmd'"], "keywords": [{"shell": "False"}], "line": 12}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec113_unsafe_subprocess_run():
    rule = UnsafeSubprocessRunRule()
    assert rule.rule_id == "SEC113"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "subprocess.run", "args": ["'cmd'"], "keywords": [{"shell": "True"}], "line": 14}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "subprocess.run", "args": ["['cmd', 'arg']"], "line": 14}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec114_shell_true_usage():
    rule = ShellTrueUsageRule()
    assert rule.rule_id == "SEC114"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "subprocess.check_call", "args": ["'cmd'"], "keywords": [{"shell": "True"}], "line": 16}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "subprocess.check_call", "args": ["['cmd']"], "line": 16}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec115_os_popen():
    rule = OsPopenRule()
    assert rule.rule_id == "SEC115"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "os.popen", "args": ["'dir'"], "line": 18}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "subprocess.Popen", "args": [["cmd"]], "line": 18}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec116_unsafe_process_execution_user_input():
    rule = UnsafeProcessExecutionUserInputRule()
    assert rule.rule_id == "SEC116"
    assert rule.severity == Severity.CRITICAL

    analysis_pos = make_analysis(calls=[{"name": "subprocess.run", "args": ["'ls ' + request.args.get('filename')"], "line": 20}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "subprocess.run", "args": [["ls", "fixed.txt"]], "line": 20}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec117_dangerous_ctypes_usage():
    rule = DangerousCtypesUsageRule()
    assert rule.rule_id == "SEC117"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "ctypes.CDLL", "args": ["'lib.so'"], "line": 22}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "math.sqrt", "args": ["'16'"], "line": 22}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec118_unsafe_dynamic_code_wrapper():
    rule = UnsafeDynamicCodeWrapperRule()
    assert rule.rule_id == "SEC118"
    assert rule.severity == Severity.HIGH

    # Positive: a function whose body contains eval() called with a parameter
    analysis_pos = make_analysis(functions=[{
        "name": "run_expression",
        "args": {"positional": {"args": ["expr"], "default_values": {}}},
        "body": {"unparsed": "return eval(expr)"},
        "start_line": 24,
    }])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative: a function whose body has no code execution sinks
    analysis_neg = make_analysis(functions=[{
        "name": "sum_values",
        "args": {"positional": {"args": ["values"], "default_values": {}}},
        "body": {"unparsed": "return sum(values)"},
        "start_line": 24,
    }])
    assert len(rule.check(analysis_neg)) == 0
