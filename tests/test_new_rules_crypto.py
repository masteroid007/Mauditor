from pathlib import Path
from types import SimpleNamespace
import pytest

from mauditor.core.models import DataAnalysis, Severity
from mauditor.core.rules.crypto import (
    Md5UsageRule,
    Sha1UsageRule,
    WeakCryptoAlgorithmRule,
    EcbModeRule,
    InsecurePaddingRule,
    StaticIvRule,
    HardcodedCryptoKeyRule,
    RandomTokenGenerationRule,
    WeakPasswordHashConfigRule,
    InsecureKeySizeRule,
)


def make_analysis(*, variables=None, calls=None):
    return SimpleNamespace(
        file_path=Path("sample.py"),
        info_variables=variables or [],
        info_calls=calls or [],
        info_imports=[],
        info_import_from=[],
    )


def test_sec057_md5_usage():
    rule = Md5UsageRule()
    assert rule.rule_id == "SEC057"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "hashlib.md5", "args": ["data"], "line": 10}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "hashlib.sha256", "args": ["data"], "line": 10}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec058_sha1_usage():
    rule = Sha1UsageRule()
    assert rule.rule_id == "SEC058"
    assert rule.severity == Severity.MEDIUM

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "hashlib.sha1", "args": ["data"], "line": 12}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "hashlib.sha256", "args": ["data"], "line": 12}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec059_weak_crypto_algorithm():
    rule = WeakCryptoAlgorithmRule()
    assert rule.rule_id == "SEC059"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "DES.new", "args": ["key"], "line": 14}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "AES.new", "args": ["key"], "line": 14}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec060_ecb_mode():
    rule = EcbModeRule()
    assert rule.rule_id == "SEC060"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "AES.new", "args": ["key", "AES.MODE_ECB"], "line": 16}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "AES.new", "args": ["key", "AES.MODE_GCM"], "line": 16}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec061_insecure_padding():
    rule = InsecurePaddingRule()
    assert rule.rule_id == "SEC061"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "padding.PKCS1v15", "args": [], "line": 18}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "padding.OAEP", "args": [], "line": 18}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec062_static_iv():
    rule = StaticIvRule()
    assert rule.rule_id == "SEC062"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "AES.new", "keywords": [{"iv": "'0123456789abcdef'"}], "line": 20}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "AES.new", "keywords": [{"iv": "os.urandom(16)"}], "line": 20}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec063_hardcoded_crypto_key():
    rule = HardcodedCryptoKeyRule()
    assert rule.rule_id == "SEC063"
    assert rule.severity == Severity.CRITICAL

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "Fernet", "args": ["b'secret-fernet-key-value='"], "line": 22}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "Fernet", "args": ["key_var"], "line": 22}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec064_random_token_generation():
    rule = RandomTokenGenerationRule()
    assert rule.rule_id == "SEC064"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(variables=[{"name": "auth_token", "value": "str(random.randint(1000, 9999))", "line": 24}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(variables=[{"name": "auth_token", "value": "secrets.token_hex(16)", "line": 24}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec065_weak_password_hash_config():
    rule = WeakPasswordHashConfigRule()
    assert rule.rule_id == "SEC065"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "hashlib.pbkdf2_hmac", "keywords": [{"iterations": "1000"}], "line": 26}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "hashlib.pbkdf2_hmac", "keywords": [{"iterations": "600000"}], "line": 26}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec066_insecure_key_size():
    rule = InsecureKeySizeRule()
    assert rule.rule_id == "SEC066"
    assert rule.severity == Severity.HIGH

    # Positive
    analysis_pos = make_analysis(calls=[{"name": "rsa.generate_private_key", "keywords": [{"key_size": "1024"}], "line": 28}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    # Negative
    analysis_neg = make_analysis(calls=[{"name": "rsa.generate_private_key", "keywords": [{"key_size": "4096"}], "line": 28}])
    assert len(rule.check(analysis_neg)) == 0
