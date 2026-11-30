from pathlib import Path

import pytest

from mauditor.core.engine import analyze_file, inspect_ast
from mauditor.core.rules.engine import RulesEngine
from mauditor.core.rules.registry import Registry
from mauditor.core.rules.sql_injection import (
    SqlInjectionRule,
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
    registry.register(rule_class().rule_id, rule_class)

    engine = RulesEngine(registry)

    return engine.run(analysis)


@pytest.mark.parametrize(
    ("rule_class", "unsafe_code", "safe_code"),
    [
        (
            SqlInjectionRule,
            """
query = "SELECT * FROM users WHERE id = " + user_id
cursor.execute(query)
""",
            """
cursor.execute("SELECT * FROM users WHERE id = 1")
""",
        ),
        (
            SqlConcatRule,
            """
cursor.execute("SELECT * FROM users WHERE id = " + user_id)
""",
            """
cursor.execute("SELECT * FROM users WHERE id = 1")
""",
        ),
        (
            SqlFStringRule,
            """
cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
""",
            """
cursor.execute("SELECT * FROM users WHERE id = 1")
""",
        ),
        (
            SqlFormatMethodRule,
            """
cursor.execute("SELECT * FROM users WHERE id = {}".format(user_id))
""",
            """
cursor.execute("SELECT * FROM users WHERE id = 1")
""",
        ),
        (
            SqlPercentFormatRule,
            """
cursor.execute("SELECT * FROM users WHERE id = %s" % user_id)
""",
            """
cursor.execute("SELECT * FROM users WHERE id = 1")
""",
        ),
        (
            DynamicTableColumnRule,
            """
cursor.execute(f"SELECT * FROM {table_name}")
""",
            """
cursor.execute("SELECT * FROM users")
""",
        ),
        (
            UnsafeSQLAlchemyTextRule,
            """
query = "SELECT * FROM users WHERE id = " + user_id
text(query)
""",
            """
text("SELECT * FROM users")
""",
        ),
        (
            UnsafeMongoQueryRule,
            """
collection.find({"$where": "this.name == 'admin'"})
""",
            """
collection.find({"name": "admin"})
""",
        ),
        (
            NoSqlOperatorInjectionRule,
            """
collection.find(request.args.get("filter"))
""",
            """
collection.find({"name": "admin"})
""",
        ),
        (
            UnsafeDbQueryUntrustedInputRule,
            """
cursor.execute(request.args.get("query"))
""",
            """
cursor.execute("SELECT * FROM users")
""",
        ),
        (
            SqlUnsafeWrapperRule,
            """
run_query(user_sql)
""",
            """
run_query("SELECT * FROM users")
""",
        ),
    ],
)
def test_sql_injection_rules_detect_vulnerabilities_and_ignore_safe_code(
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
    assert unsafe_findings[0].category == "SQL Injection"
    assert unsafe_findings[0].cwe_id.startswith("CWE-")

    safe_findings = run_rule(
        rule_class,
        tmp_path,
        safe_code,
    )

    assert safe_findings == []