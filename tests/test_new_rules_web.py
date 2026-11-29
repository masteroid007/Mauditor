from pathlib import Path
from types import SimpleNamespace
import pytest

from mauditor.core.models import DataAnalysis, Severity
from mauditor.core.rules.web import (
    XssHtmlGenerationRule,
    UnsafeHtmlRenderingRule,
    UnsafeRedirectDestinationRule,
    OpenRedirectRule,
    MissingCsrfProtectionRule,
    InsecureCookieConfigRule,
    MissingSecureCookieAttributesRule,
    MissingSecurityHeadersRule,
    UnsafeCorsConfigRule,
    SsrfPatternRule,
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


def test_sec101_xss_html_generation():
    rule = XssHtmlGenerationRule()
    assert rule.rule_id == "SEC101"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(variables=[{"name": "html", "value": "f'<div>{user_input}</div>'", "line": 10}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(variables=[{"name": "html", "value": "'<div>Static</div>'", "line": 10}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec102_unsafe_html_rendering():
    rule = UnsafeHtmlRenderingRule()
    assert rule.rule_id == "SEC102"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "Markup", "args": ["user_input"], "line": 12}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "Markup", "args": ["'<h1>Static</h1>'"], "line": 12}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec103_unsafe_redirect_destination():
    rule = UnsafeRedirectDestinationRule()
    assert rule.rule_id == "SEC103"
    assert rule.severity == Severity.MEDIUM

    analysis_pos = make_analysis(calls=[{"name": "redirect", "args": ["request.args.get('next')"], "line": 14}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "redirect", "args": ["'/dashboard'"], "line": 14}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec104_open_redirect():
    rule = OpenRedirectRule()
    assert rule.rule_id == "SEC104"
    assert rule.severity == Severity.MEDIUM

    analysis_pos = make_analysis(calls=[{"name": "redirect", "args": ["user_supplied_url"], "line": 16}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "redirect", "args": ["'/safe'"], "line": 16}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec105_missing_csrf_protection():
    rule = MissingCsrfProtectionRule()
    assert rule.rule_id == "SEC105"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(functions=[{"name": "update_profile", "decorators": ["@csrf_exempt"], "start_line": 18}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(variables=[{"name": "WTF_CSRF_ENABLED", "value": "True", "line": 18}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec106_insecure_cookie_config():
    rule = InsecureCookieConfigRule()
    assert rule.rule_id == "SEC106"
    assert rule.severity == Severity.MEDIUM

    analysis_pos = make_analysis(calls=[{"name": "set_cookie", "keywords": [{"secure": "False"}], "line": 20}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "set_cookie", "keywords": [{"secure": "True", "httponly": "True"}], "line": 20}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec107_missing_secure_cookie_attributes():
    rule = MissingSecureCookieAttributesRule()
    assert rule.rule_id == "SEC107"
    assert rule.severity == Severity.MEDIUM

    analysis_pos = make_analysis(calls=[{"name": "set_cookie", "args": ["'name'", "'value'"], "line": 22}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "set_cookie", "keywords": [{"httponly": "True", "secure": "True"}], "line": 22}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec108_missing_security_headers():
    rule = MissingSecurityHeadersRule()
    assert rule.rule_id == "SEC108"
    assert rule.severity == Severity.MEDIUM

    analysis_pos = make_analysis(variables=[{"name": "X_FRAME_OPTIONS", "value": "'ALLOWALL'", "line": 24}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(variables=[{"name": "X_FRAME_OPTIONS", "value": "'DENY'", "line": 24}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec109_unsafe_cors_config():
    rule = UnsafeCorsConfigRule()
    assert rule.rule_id == "SEC109"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "CORS", "keywords": [{"origins": "'*'", "supports_credentials": "True"}], "line": 26}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "CORS", "keywords": [{"origins": "'https://example.com'"}], "line": 26}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec110_ssrf_pattern():
    rule = SsrfPatternRule()
    assert rule.rule_id == "SEC110"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "requests.get", "args": ["request.args.get('url')"], "line": 28}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "requests.get", "args": ["'https://api.example.com'"], "line": 28}])
    assert len(rule.check(analysis_neg)) == 0