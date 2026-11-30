from pathlib import Path

import pytest

from mauditor.core.engine import analyze_file, inspect_ast
from mauditor.core.rules.network import (
    InsecureTLSRule,
    InsecureHTTPRule,
    SSRFRule,
    HttpWithoutTlsRule,
    DisabledCertVerificationRule,
    DisabledHostnameVerificationRule,
    InsecureSslContextRule,
    DeprecatedTlsVersionRule,
    InsecureFtpRule,
    TelnetUsageRule,
    UnsafeSocketConfigRule,
    HardcodedNetworkCredentialsRule,
    InsecureNetworkProtocolRule,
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
            InsecureTLSRule,
            "import requests\nrequests.get('https://example.com', verify=False)",
            "import requests\nrequests.get('https://example.com', verify=True)",
        ),
        (
            InsecureHTTPRule,
            "import requests\nrequests.get('http://example.com')",
            "import requests\nrequests.get('https://example.com')",
        ),
        (
            SSRFRule,
            "import requests\nrequests.get(request.args.get('url'))",
            "import requests\nrequests.get('https://example.com')",
        ),
        (
            HttpWithoutTlsRule,
            "from urllib.request import urlopen\nurlopen('http://example.com')",
            "from urllib.request import urlopen\nurlopen('https://example.com')",
        ),
        (
            DisabledCertVerificationRule,
            "import requests\nrequests.get('https://example.com', verify=False)",
            "import requests\nrequests.get('https://example.com', verify=True)",
        ),
        (
            DisabledHostnameVerificationRule,
            "create_context(check_hostname=False)",
            "create_context(check_hostname=True)",
        ),
        (
            InsecureSslContextRule,
            "import ssl\nssl.SSLContext(ssl.PROTOCOL_TLSv1)",
            "import ssl\nssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)",
        ),
        (
            DeprecatedTlsVersionRule,
            "configure_tls('TLSv1')",
            "configure_tls('TLSv2')",
        ),
        (
            InsecureFtpRule,
            "import ftplib\nftp = ftplib.FTP('example.com')",
            "import ftplib\nftp = ftplib.FTP_TLS('example.com')",
        ),
        (
            TelnetUsageRule,
            "import telnetlib\nconnection = telnetlib.Telnet('example.com')",
            "import socket\nconnection = socket.create_connection(('example.com', 443))",
        ),
        (
            UnsafeSocketConfigRule,
            "server.bind(('0.0.0.0', 8080))",
            "server.bind(('127.0.0.1', 8080))",
        ),
        (
            HardcodedNetworkCredentialsRule,
            "ftp_password = 'example-password'",
            "ftp_password = os.environ.get('FTP_PASSWORD')",
        ),
        (
            InsecureNetworkProtocolRule,
            "context.set_ciphers('ALL')",
            "context.set_ciphers('ECDHE+AESGCM')",
        ),
    ],
)
def test_network_rules_detect_vulnerabilities_and_ignore_safe_code(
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

    safe_findings = run_rule(
        rule_class,
        tmp_path,
        safe_code,
    )

    assert safe_findings == []