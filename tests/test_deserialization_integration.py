from pathlib import Path

import pytest

from mauditor.core.engine import parse_file, inspect_ast
from mauditor.core.rules.engine import RulesEngine
from mauditor.core.rules.registry import Registry
from mauditor.core.rules.deserialization import (
    PickleRule,
    UnsafeYamlLoadRule,
    UnsafePickleLoadsRule,
    UnsafePickleLoadRule,
    UnsafeYamlDeserializationRule,
    UnsafeObjectDeserializationRule,
    UnsafeJsonObjectConversionRule,
    InsecureSensitiveDataSerializationRule,
)


def run_rule(rule_class, tmp_path: Path, source: str):
    file_path = tmp_path / "sample.py"
    file_path.write_text(source, encoding="utf-8")

    tree, error = parse_file(source)
    assert tree is not None, error

    analyses = inspect_ast({file_path: (tree, error)})
    analysis = analyses[file_path]

    registry = Registry()
    registry.register(rule_class().rule_id, rule_class)

    engine = RulesEngine(registry)
    return engine.run(analysis)


@pytest.mark.parametrize(
    ("rule_class", "unsafe_code", "safe_code"),
    [
        (
            PickleRule,
            """
import pickle
with open("data.pkl", "rb") as file:
    pickle.load(file)
""",
            """
import json
with open("data.json", "r") as file:
    json.load(file)
""",
        ),
        (
            UnsafeYamlLoadRule,
            """
import yaml
yaml.load("name: example")
""",
            """
import yaml
yaml.safe_load("name: example")
""",
        ),
        (
            UnsafePickleLoadsRule,
            """
import pickle
data = request.args.get("data")
pickle.loads(data)
""",
            """
import pickle
pickle.loads(b"trusted-data")
""",
        ),
        (
            UnsafePickleLoadRule,
            """
import pickle
pickle.load(request.files["data"])
""",
            """
import pickle
with open("trusted.pkl", "rb") as file:
    pickle.load(file)
""",
        ),
        (
            UnsafeYamlDeserializationRule,
            """
import yaml
yaml.unsafe_load("name: example")
""",
            """
import yaml
yaml.load("name: example", Loader=yaml.SafeLoader)
""",
        ),
        (
            UnsafeObjectDeserializationRule,
            """
import marshal
marshal.loads(data)
""",
            """
import json
json.loads(data)
""",
        ),
        (
            UnsafeJsonObjectConversionRule,
            """
import json
json.loads(data, object_hook=custom_hook)
""",
            """
import json
json.loads(data)
""",
        ),
        (
            InsecureSensitiveDataSerializationRule,
            """
import json
json.dumps(password)
""",
            """
import json
json.dumps(configuration)
""",
        ),
    ],
)
def test_deserialization_rules_detect_vulnerabilities_and_ignore_safe_code(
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
