from pathlib import Path

import pytest

from mauditor.core.engine import parse_file, inspect_ast
from mauditor.core.rules.engine import RulesEngine
from mauditor.core.rules.registry import Registry
from mauditor.core.rules.filesystem import (
    PathTraversalRule,
    InsecureTempFileRule,
    UserControlledPathTraversalRule,
    UnsafeFilePermissionsRule,
    InsecureTempFileCreationRule,
    UnsafeZipExtractRule,
    UnsafeTarExtractRule,
    SymlinkRiskRule,
    UnsafeFileDeletionRule,
    InsecureFileOpeningRule,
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
            PathTraversalRule,
            """
import requests
path = request.args.get("file")
open(path)
""",
            """
open("/var/data/report.txt")
""",
        ),
        (
            InsecureTempFileRule,
            """
import tempfile
tempfile.mktemp()
""",
            """
import tempfile
tempfile.NamedTemporaryFile()
""",
        ),
        (
            UserControlledPathTraversalRule,
            """
import os
path = request.args.get("path")
os.path.join("/var/data", path)
""",
            """
import os
os.path.join("/var/data", "report.txt")
""",
        ),
        (
            UnsafeFilePermissionsRule,
            """
import os
os.chmod("file.txt", 0o777)
""",
            """
import os
os.chmod("file.txt", 0o644)
""",
        ),
        (
            InsecureTempFileCreationRule,
            """
open("/tmp/example.txt", "w")
""",
            """
open("/var/data/example.txt", "w")
""",
        ),
        (
            UnsafeZipExtractRule,
            """
import zipfile
zip_file = zipfile.ZipFile("archive.zip")
zip_file.extractall("destination")
""",
            """
import zipfile
zip_file = zipfile.ZipFile("archive.zip")
zip_file.namelist()
""",
        ),
        (
            UnsafeTarExtractRule,
            """
import tarfile
tar = tarfile.open("archive.tar")
tar.extractall("destination")
""",
            """
import tarfile
tar = tarfile.open("archive.tar")
tar.getnames()
""",
        ),
        (
            SymlinkRiskRule,
            """
import os
os.symlink("target", "link")
""",
            """
import os
os.path.exists("target")
""",
        ),
        (
            UnsafeFileDeletionRule,
            """
import os
path = request.args.get("file")
os.remove(path)
""",
            """
import os
os.remove("/var/data/temporary.txt")
""",
        ),
        (
            InsecureFileOpeningRule,
            """
import os
os.open("file.txt", os.O_CREAT | os.O_WRONLY)
""",
            """
import os
os.open("file.txt", os.O_CREAT | os.O_EXCL | os.O_WRONLY)
""",
        ),
    ],
)
def test_filesystem_rules_detect_vulnerabilities_and_ignore_safe_code(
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