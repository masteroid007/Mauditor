from pathlib import Path
from types import SimpleNamespace
import pytest

from mauditor.core.models import DataAnalysis, Severity
from mauditor.core.rules.deserialization import (
    UnsafePickleLoadsRule,
    UnsafePickleLoadRule,
    UnsafeYamlDeserializationRule,
    UnsafeObjectDeserializationRule,
    UnsafeJsonObjectConversionRule,
    InsecureSensitiveDataSerializationRule,
)


def make_analysis(*, variables=None, calls=None):
    return SimpleNamespace(
        file_path=Path("sample.py"),
        info_variables=variables or [],
        info_calls=calls or [],
        info_imports=[],
        info_import_from=[],
    )


def test_sec085_unsafe_pickle_loads():
    rule = UnsafePickleLoadsRule()
    assert rule.rule_id == "SEC085"
    assert rule.severity == Severity.CRITICAL

    analysis_pos = make_analysis(calls=[{"name": "pickle.loads", "args": ["request.data"], "line": 10}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "json.loads", "args": ["data"], "line": 10}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec086_unsafe_pickle_load():
    rule = UnsafePickleLoadRule()
    assert rule.rule_id == "SEC086"
    assert rule.severity == Severity.CRITICAL

    analysis_pos = make_analysis(calls=[{"name": "pickle.load", "args": ["request.files['file']"], "line": 12}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "json.load", "args": ["f"], "line": 12}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec087_unsafe_yaml_deserialization():
    rule = UnsafeYamlDeserializationRule()
    assert rule.rule_id == "SEC087"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "yaml.unsafe_load", "args": ["data"], "line": 14}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "yaml.safe_load", "args": ["data"], "line": 14}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec088_unsafe_object_deserialization():
    rule = UnsafeObjectDeserializationRule()
    assert rule.rule_id == "SEC088"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "marshal.loads", "args": ["code_bytes"], "line": 16}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "json.loads", "args": ["data"], "line": 16}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec089_unsafe_json_object_conversion():
    rule = UnsafeJsonObjectConversionRule()
    assert rule.rule_id == "SEC089"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "json.loads", "keywords": [{"object_hook": "custom_hook"}], "line": 18}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "json.loads", "args": ["data"], "line": 18}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec090_insecure_sensitive_data_serialization():
    rule = InsecureSensitiveDataSerializationRule()
    assert rule.rule_id == "SEC090"
    assert rule.severity == Severity.MEDIUM

    analysis_pos = make_analysis(calls=[{"name": "json.dumps", "args": ["user_password_dict"], "line": 20}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "json.dumps", "args": ["public_info_dict"], "line": 20}])
    assert len(rule.check(analysis_neg)) == 0
