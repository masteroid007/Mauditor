from pathlib import Path
from types import SimpleNamespace
import pytest

from mauditor.core.models import DataAnalysis, Severity
from mauditor.core.rules.config import (
    DebugModeEnabledRule,
    InsecureHostBindingRule,
    DisabledSecurityChecksRule,
    InsecureDefaultConfigRule,
    ExposedSensitiveConfigRule,
)
from mauditor.core.rules.logging_errors import (
    LogSecretsRule,
    LogAuthTokensRule,
    ExposeExceptionDetailsRule,
    UnsafeErrorPathRule,
    LogPiiRule,
)
from mauditor.core.rules.resource_management import (
    MissingHttpTimeoutRule,
    MissingSocketTimeoutRule,
    UnboundedResourceConsumptionRule,
    UnsafeRecursiveProcessingRule,
    MissingArchiveResourceLimitsRule,
)
from mauditor.core.rules.python_specific import (
    UnsafeBuiltinsUsageRule,
    SysPathManipulationRule,
    SysModulesManipulationRule,
    DangerousInspectUsageRule,
    UnsafeRunpyUsageRule,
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


def test_sec119_debug_mode_enabled():
    rule = DebugModeEnabledRule()
    assert rule.rule_id == "SEC119"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(variables=[{"name": "DEBUG", "value": "True", "line": 10}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(variables=[{"name": "DEBUG", "value": "False", "line": 10}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec120_insecure_host_binding():
    rule = InsecureHostBindingRule()
    assert rule.rule_id == "SEC120"
    assert rule.severity == Severity.MEDIUM

    analysis_pos = make_analysis(calls=[{"name": "app.run", "keywords": [{"host": "'0.0.0.0'"}], "line": 12}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "app.run", "keywords": [{"host": "'127.0.0.1'"}], "line": 12}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec121_disabled_security_checks():
    rule = DisabledSecurityChecksRule()
    assert rule.rule_id == "SEC121"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(variables=[{"name": "SECURITY_DISABLED", "value": "True", "line": 14}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(variables=[{"name": "SECURITY_DISABLED", "value": "False", "line": 14}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec122_insecure_default_config():
    rule = InsecureDefaultConfigRule()
    assert rule.rule_id == "SEC122"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(variables=[{"name": "SECRET_KEY", "value": "'dev'", "line": 16}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(variables=[{"name": "SECRET_KEY", "value": "os.urandom(24)", "line": 16}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec123_exposed_sensitive_config():
    rule = ExposedSensitiveConfigRule()
    assert rule.rule_id == "SEC123"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(variables=[{"name": "SECRET_KEY", "value": "'hardcoded-secret'", "line": 18}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(variables=[{"name": "SECRET_KEY", "value": "os.environ.get('SECRET_KEY')", "line": 18}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec124_log_secrets():
    rule = LogSecretsRule()
    assert rule.rule_id == "SEC124"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "logging.info", "args": ["f'User password: {user_password}'"], "line": 20}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "logging.info", "args": ["'User logged in'"], "line": 20}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec125_log_auth_tokens():
    rule = LogAuthTokensRule()
    assert rule.rule_id == "SEC125"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "logger.debug", "args": ["f'Bearer token: {access_token}'"], "line": 22}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "logger.debug", "args": ["'Token verified'"], "line": 22}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec126_expose_exception_details():
    rule = ExposeExceptionDetailsRule()
    assert rule.rule_id == "SEC126"
    assert rule.severity == Severity.MEDIUM

    analysis_pos = make_analysis(calls=[{"name": "jsonify", "args": ["{'error': str(e)}"], "line": 24}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "jsonify", "args": ["{'error': 'An internal error occurred'}"], "line": 24}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec127_unsafe_error_path():
    rule = UnsafeErrorPathRule()
    assert rule.rule_id == "SEC127"
    assert rule.severity == Severity.LOW

    analysis_pos = make_analysis(calls=[{"name": "ValueError", "args": ["f'Error in {__file__}'"], "line": 26}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "ValueError", "args": ["'Invalid value provided'"], "line": 26}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec128_log_pii():
    rule = LogPiiRule()
    assert rule.rule_id == "SEC128"
    assert rule.severity == Severity.MEDIUM

    analysis_pos = make_analysis(calls=[{"name": "logging.info", "args": ["f'Processing SSN: {ssn}'"], "line": 28}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "logging.info", "args": ["'Processing request'"], "line": 28}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec129_missing_http_timeout():
    rule = MissingHttpTimeoutRule()
    assert rule.rule_id == "SEC129"
    assert rule.severity == Severity.MEDIUM

    analysis_pos = make_analysis(calls=[{"name": "requests.get", "args": ["'https://example.com'"], "line": 30}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "requests.get", "args": ["'https://example.com'"], "keywords": [{"timeout": "10"}], "line": 30}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec130_missing_socket_timeout():
    rule = MissingSocketTimeoutRule()
    assert rule.rule_id == "SEC130"
    assert rule.severity == Severity.MEDIUM

    analysis_pos = make_analysis(calls=[{"name": "create_connection", "args": ["('host', 80)"], "line": 32}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "create_connection", "args": ["('host', 80)"], "keywords": [{"timeout": "5"}], "line": 32}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec131_unbounded_resource_consumption():
    rule = UnboundedResourceConsumptionRule()
    assert rule.rule_id == "SEC131"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(functions=[{
        "name": "collect_data",
        "body": {"unparsed": "while True:\n    list.append(data)"},
        "start_line": 34,
    }])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(functions=[{
        "name": "collect_data",
        "body": {"unparsed": "for item in data:\n    pass"},
        "start_line": 34,
    }])
    assert len(rule.check(analysis_neg)) == 0


def test_sec132_unsafe_recursive_processing():
    rule = UnsafeRecursiveProcessingRule()
    assert rule.rule_id == "SEC132"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(functions=[{
        "name": "parse_json",
        "body": {"unparsed": "data = json.loads(request.data)\nreturn parse_json(data)"},
        "start_line": 36,
    }])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(functions=[{
        "name": "parse_json",
        "body": {"unparsed": "return json.loads(data)"},
        "start_line": 36,
    }])
    assert len(rule.check(analysis_neg)) == 0


def test_sec133_missing_archive_resource_limits():
    rule = MissingArchiveResourceLimitsRule()
    assert rule.rule_id == "SEC133"
    assert rule.severity == Severity.MEDIUM

    analysis_pos = make_analysis(calls=[{"name": "ZipFile.extractall", "args": ["'/path'"], "line": 38}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "json.loads", "args": ["data"], "line": 38}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec134_unsafe_builtins_usage():
    rule = UnsafeBuiltinsUsageRule()
    assert rule.rule_id == "SEC134"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(variables=[{"name": "__builtins__", "value": "{'eval': None}", "line": 40}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(variables=[{"name": "custom_dict", "value": "{'eval': None}", "line": 40}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec135_sys_path_manipulation():
    rule = SysPathManipulationRule()
    assert rule.rule_id == "SEC135"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "sys.path.append", "args": ["request.args.get('path')"], "line": 42}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "sys.path.append", "args": ["'/abs/path/lib'"], "line": 42}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec136_sys_modules_manipulation():
    rule = SysModulesManipulationRule()
    assert rule.rule_id == "SEC136"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(variables=[{"name": "sys.modules['fake']", "value": "fake_mod", "line": 44}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(variables=[{"name": "my_modules", "value": "{}", "line": 44}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec137_dangerous_inspect_usage():
    rule = DangerousInspectUsageRule()
    assert rule.rule_id == "SEC137"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "inspect.currentframe", "args": [], "line": 46}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "inspect.isclass", "args": ["obj"], "line": 46}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec138_unsafe_runpy_usage():
    rule = UnsafeRunpyUsageRule()
    assert rule.rule_id == "SEC138"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "runpy.run_path", "args": ["user_script"], "line": 48}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "runpy.run_path", "args": ["'fixed_script.py'"], "line": 48}])
    assert len(rule.check(analysis_neg)) == 0
