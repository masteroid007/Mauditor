
import pytest

from mauditor.core.engine import inspect_ast, parse_file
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
            XssHtmlGenerationRule,
            """
user_input = request.args.get("name")
html = f"<div>{user_input}</div>"
""",
            """
html = "<div>Welcome</div>"
""",
        ),
        (
            UnsafeHtmlRenderingRule,
            """
from markupsafe import Markup

content = request.args.get("content")
html = Markup(content)
""",
            """
from markupsafe import Markup

html = Markup("<strong>Welcome</strong>")
""",
        ),
        (
            UnsafeRedirectDestinationRule,
            """
from flask import redirect

destination = request.args.get("next")
redirect(destination)
""",
            """
from flask import redirect

redirect("/dashboard")
""",
        ),
        (
            OpenRedirectRule,
            """
from flask import redirect

redirect(destination)
""",
            """
from flask import redirect

redirect("/dashboard")
""",
        ),
        (
            MissingCsrfProtectionRule,
            """
from flask import Flask
from flask_wtf.csrf import CSRFProtect

app = Flask(__name__)

@app.route("/update")
@csrf_exempt
def update():
    pass
""",
            """
from flask import Flask

app = Flask(__name__)

@app.route("/update")
def update():
    pass
""",
        ),
        (
            InsecureCookieConfigRule,
            """
response.set_cookie(
    "session",
    "value",
    secure=False,
    httponly=False,
)
""",
            """
response.set_cookie(
    "session",
    "value",
    secure=True,
    httponly=True,
)
""",
        ),
        (
            MissingSecureCookieAttributesRule,
            """
response.set_cookie("session", "value")
""",
            """
response.set_cookie(
    "session",
    "value",
    secure=True,
    httponly=True,
)
""",
        ),
        (
            MissingSecurityHeadersRule,
            """
X_FRAME_OPTIONS = "ALLOWALL"
""",
            """
X_FRAME_OPTIONS = "DENY"
""",
        ),
        (
            UnsafeCorsConfigRule,
            """
from flask_cors import CORS

CORS(
    app,
    origins="*",
    supports_credentials=True,
)
""",
            """
from flask_cors import CORS

CORS(
    app,
    origins="https://example.com",
    supports_credentials=True,
)
""",
        ),
        (
            SsrfPatternRule,
            """
import requests

url = request.args.get("url")
requests.get(url)
""",
            """
import requests

requests.get("https://example.com")
""",
        ),
    ],
)
def test_web_rules_detect_vulnerabilities_and_ignore_safe_code(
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