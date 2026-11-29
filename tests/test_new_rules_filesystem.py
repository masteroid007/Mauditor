from pathlib import Path
from types import SimpleNamespace
import pytest

from mauditor.core.models import DataAnalysis, Severity
from mauditor.core.rules.filesystem import (
    UserControlledPathTraversalRule,
    UnsafeFilePermissionsRule,
    InsecureTempFileCreationRule,
    UnsafeZipExtractRule,
    UnsafeTarExtractRule,
    SymlinkRiskRule,
    UnsafeFileDeletionRule,
    InsecureFileOpeningRule,
)


def make_analysis(*, variables=None, calls=None):
    return SimpleNamespace(
        file_path=Path("sample.py"),
        info_variables=variables or [],
        info_calls=calls or [],
        info_imports=[],
        info_import_from=[],
    )


def test_sec077_user_controlled_path_traversal():
    rule = UserControlledPathTraversalRule()
    assert rule.rule_id == "SEC077"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "os.path.join", "args": ["'/base'", "request.args.get('path')"], "line": 10}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "os.path.join", "args": ["'/base'", "'static'"], "line": 10}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec078_unsafe_file_permissions():
    rule = UnsafeFilePermissionsRule()
    assert rule.rule_id == "SEC078"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "os.chmod", "args": ["'file.txt'", "0o777"], "line": 12}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "os.chmod", "args": ["'file.txt'", "0o600"], "line": 12}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec079_insecure_temp_file_creation():
    rule = InsecureTempFileCreationRule()
    assert rule.rule_id == "SEC079"
    assert rule.severity == Severity.MEDIUM

    analysis_pos = make_analysis(calls=[{"name": "open", "args": ["'/tmp/my_temp_file.txt'"], "line": 14}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "open", "args": ["'/var/log/app.log'"], "line": 14}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec080_unsafe_zip_extract():
    rule = UnsafeZipExtractRule()
    assert rule.rule_id == "SEC080"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "zip_file.extractall", "args": ["'/target'"], "line": 16}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "json.loads", "args": ["data"], "line": 16}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec081_unsafe_tar_extract():
    rule = UnsafeTarExtractRule()
    assert rule.rule_id == "SEC081"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "tarfile.extractall", "args": ["'/target'"], "line": 18}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "tarfile.extractall", "keywords": [{"filter": "'data'"}], "line": 18}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec082_symlink_risk():
    rule = SymlinkRiskRule()
    assert rule.rule_id == "SEC082"
    assert rule.severity == Severity.MEDIUM

    analysis_pos = make_analysis(calls=[{"name": "os.symlink", "args": ["'/src'", "'/dst'"], "line": 20}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "os.chmod", "args": ["'/path'"], "line": 20}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec083_unsafe_file_deletion():
    rule = UnsafeFileDeletionRule()
    assert rule.rule_id == "SEC083"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "os.remove", "args": ["request.args.get('filename')"], "line": 22}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "os.remove", "args": ["'/tmp/safe.txt'"], "line": 22}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec084_insecure_file_opening():
    rule = InsecureFileOpeningRule()
    assert rule.rule_id == "SEC084"
    assert rule.severity == Severity.MEDIUM

    analysis_pos = make_analysis(calls=[{"name": "os.open", "args": ["'/tmp/file'", "os.O_CREAT"], "line": 24}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "os.open", "args": ["'/tmp/file'", "os.O_CREAT | os.O_EXCL"], "line": 24}])
    assert len(rule.check(analysis_neg)) == 0
