from pathlib import Path

import pytest

from mauditor.core.engine import analyze_file, inspect_ast
from mauditor.core.rules.crypto import (
    WeakHashAlgorithmRule,
    InsecureRandomRule,
    WeakPasswordHashRule,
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
from mauditor.core.rules.engine import RulesEngine
from mauditor.core.rules.registry import Registry


def run_rule(rule_class, tmp_path: Path, source: str):
    file_path = tmp_path / "sample.py"
    file_path.write_text(source, encoding="utf-8")

    tree, error = analyze_file(file_path)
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
            WeakHashAlgorithmRule,
            "import hashlib\nhashlib.md5(data)",
            "import hashlib\nhashlib.sha256(data)",
        ),
        (
            InsecureRandomRule,
            "import random\nvalue = random.randint(1, 100)",
            "import secrets\nvalue = secrets.randbelow(100)",
        ),
        (
            WeakPasswordHashRule,
            "import hashlib\npassword = input()\ndigest = hashlib.md5(password)",
            "import hashlib\npassword = input()\ndigest = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 200000)",
        ),
        (
            Md5UsageRule,
            "import hashlib\nhashlib.md5(data)",
            "import hashlib\nhashlib.sha256(data)",
        ),
        (
            Sha1UsageRule,
            "import hashlib\nhashlib.sha1(data)",
            "import hashlib\nhashlib.sha256(data)",
        ),
        (
            WeakCryptoAlgorithmRule,
            "from Crypto.Cipher import DES\nDES.new(key, DES.MODE_ECB)",
            "from Crypto.Cipher import AES\nAES.new(key, AES.MODE_CBC)",
        ),
        (
            EcbModeRule,
            "from Crypto.Cipher import AES\nAES.new(key, AES.MODE_ECB)",
            "from Crypto.Cipher import AES\nAES.new(key, AES.MODE_CBC)",
        ),
        (
            InsecurePaddingRule,
            "from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15\nPKCS1v15()",
            "from cryptography.hazmat.primitives.asymmetric.padding import PSS\nPSS(mgf=mgf, salt_length=32)",
        ),
        (
            StaticIvRule,
            'AES.new(key, iv=b"static-iv-value")',
            "AES.new(key, iv=iv)",
        ),
        (
            HardcodedCryptoKeyRule,
            'AES.new(b"hardcoded-encryption-key")',
            "AES.new(encryption_key)",
        ),
        (
            RandomTokenGenerationRule,
            "import random\ntoken = random.randint(1000, 9999)",
            "import secrets\ntoken = secrets.token_hex(32)",
        ),
        (
            WeakPasswordHashConfigRule,
            'import hashlib\nhashlib.pbkdf2_hmac("sha256", password, salt, 1000)',
            'import hashlib\nhashlib.pbkdf2_hmac("sha256", password, salt, 200000)',
        ),
        (
            InsecureKeySizeRule,
            "rsa.generate_private_key(public_exponent=65537, key_size=1024)",
            "rsa.generate_private_key(public_exponent=65537, key_size=4096)",
        ),
    ],
)
def test_crypto_rules_detect_vulnerabilities_and_ignore_safe_code(
    rule_class,
    unsafe_code,
    safe_code,
    tmp_path,
):
    unsafe_findings = run_rule(rule_class, tmp_path, unsafe_code)

    assert unsafe_findings
    assert any(
        finding.rule_id == rule_class().rule_id
        for finding in unsafe_findings
    )

    finding = next(
        finding
        for finding in unsafe_findings
        if finding.rule_id == rule_class().rule_id
    )
    rule = rule_class()

    assert finding.severity == rule.severity
    assert finding.cwe_id == rule.cwe_id
    assert finding.category == rule.category

    safe_findings = run_rule(rule_class, tmp_path, safe_code)

    assert safe_findings == []