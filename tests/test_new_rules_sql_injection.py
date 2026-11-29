from pathlib import Path
from types import SimpleNamespace
import pytest

from mauditor.core.models import DataAnalysis, Severity
from mauditor.core.rules.sql_injection import (
    SqlConcatRule,
    SqlFStringRule,
    SqlFormatMethodRule,
    SqlPercentFormatRule,
    DynamicTableColumnRule,
    UnsafeSQLAlchemyTextRule,
    UnsafeMongoQueryRule,
    NoSqlOperatorInjectionRule,
    UnsafeDbQueryUntrustedInputRule,
    SqlUnsafeWrapperRule,
)


def make_analysis(*, variables=None, calls=None):
    return SimpleNamespace(
        file_path=Path("sample.py"),
        info_variables=variables or [],
        info_calls=calls or [],
        info_imports=[],
        info_import_from=[],
    )


def test_sec039_sql_concat():
    rule = SqlConcatRule()
    assert rule.rule_id == "SEC039"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "execute", "args": ["'SELECT * FROM users WHERE id = ' + user_id"], "line": 10}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "execute", "args": ["'SELECT 1'"], "line": 10}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec040_sql_fstring():
    rule = SqlFStringRule()
    assert rule.rule_id == "SEC040"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "execute", "args": ["f'SELECT * FROM users WHERE id = {user_id}'"], "line": 12}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "execute", "args": ["'SELECT 1'"], "line": 12}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec041_sql_format():
    rule = SqlFormatMethodRule()
    assert rule.rule_id == "SEC041"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "execute", "args": ["'SELECT * FROM users WHERE id = {}'.format(user_id)"], "line": 14}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "execute", "args": ["'SELECT 1'"], "line": 14}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec042_sql_percent():
    rule = SqlPercentFormatRule()
    assert rule.rule_id == "SEC042"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "execute", "args": ["'SELECT * FROM users WHERE id = %s' % user_id"], "line": 16}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "execute", "args": ["'SELECT 1'"], "line": 16}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec043_dynamic_table_column():
    rule = DynamicTableColumnRule()
    assert rule.rule_id == "SEC043"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "execute", "args": ["f'SELECT * FROM {table_name} WHERE id = 1'"], "line": 18}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "execute", "args": ["'SELECT * FROM users WHERE id = 1'"], "line": 18}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec044_unsafe_sqlalchemy_text():
    rule = UnsafeSQLAlchemyTextRule()
    assert rule.rule_id == "SEC044"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "text", "args": ["'SELECT * FROM users WHERE id = ' + user_id"], "line": 20}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "text", "args": ["'SELECT 1'"], "line": 20}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec045_unsafe_mongo_query():
    rule = UnsafeMongoQueryRule()
    assert rule.rule_id == "SEC045"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "find", "args": ["{'$where': 'this.name == \\\"admin\\\"'}"]}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "find", "args": ["{'name': 'test'}"]}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec046_nosql_operator_injection():
    rule = NoSqlOperatorInjectionRule()
    assert rule.rule_id == "SEC046"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "find", "args": ["request.args.get('filter')"]}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "find", "args": ["{'name': 'test'}"]}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec047_unsafe_db_query_untrusted():
    rule = UnsafeDbQueryUntrustedInputRule()
    assert rule.rule_id == "SEC047"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "execute", "args": ["request.args.get('query')"], "line": 24}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "execute", "args": ["'SELECT 1'"], "line": 24}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec048_sql_unsafe_wrapper():
    rule = SqlUnsafeWrapperRule()
    assert rule.rule_id == "SEC048"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "run_query", "args": ["user_sql"], "line": 26}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "execute", "args": ["'SELECT 1'"], "line": 26}])
    assert len(rule.check(analysis_neg)) == 0