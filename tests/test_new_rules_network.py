from pathlib import Path
from types import SimpleNamespace
import pytest

from mauditor.core.models import DataAnalysis, Severity
from mauditor.core.rules.network import (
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


def make_analysis(*, variables=None, calls=None):
    return SimpleNamespace(
        file_path=Path("sample.py"),
        info_variables=variables or [],
        info_calls=calls or [],
        info_imports=[],
        info_import_from=[],
    )


def test_sec067_http_without_tls():
    rule = HttpWithoutTlsRule()
    assert rule.rule_id == "SEC067"
    assert rule.severity == Severity.MEDIUM

    analysis_pos = make_analysis(calls=[{"name": "urlopen", "args": ["'http://example.com'"], "line": 10}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "urlopen", "args": ["'https://example.com'"], "line": 10}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec068_disabled_cert_verification():
    rule = DisabledCertVerificationRule()
    assert rule.rule_id == "SEC068"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "requests.get", "keywords": [{"verify": "False"}], "line": 12}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "requests.get", "keywords": [{"verify": "True"}], "line": 12}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec069_disabled_hostname_verification():
    rule = DisabledHostnameVerificationRule()
    assert rule.rule_id == "SEC069"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "requests.get", "keywords": [{"check_hostname": "False"}], "line": 14}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(variables=[{"name": "some_unrelated_flag", "value": "True", "line": 14}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec070_insecure_ssl_context():
    rule = InsecureSslContextRule()
    assert rule.rule_id == "SEC070"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "ssl.SSLContext", "args": ["ssl.PROTOCOL_SSLv23"], "line": 16}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "ssl.SSLContext", "args": ["ssl.PROTOCOL_TLS"], "line": 16}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec071_deprecated_tls_version():
    rule = DeprecatedTlsVersionRule()
    assert rule.rule_id == "SEC071"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "ssl.SSLContext", "args": ["ssl.PROTOCOL_TLSv1_1"], "line": 18}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "ssl.SSLContext", "args": ["ssl.PROTOCOL_TLS"], "line": 18}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec072_insecure_ftp():
    rule = InsecureFtpRule()
    assert rule.rule_id == "SEC072"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "ftplib.FTP", "args": ["'ftp.example.com'"], "line": 20}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "ftplib.FTP_TLS", "args": ["'ftp.example.com'"], "line": 20}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec073_telnet_usage():
    rule = TelnetUsageRule()
    assert rule.rule_id == "SEC073"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(calls=[{"name": "telnetlib.Telnet", "args": ["'host'"], "line": 22}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "ssh.connect", "args": ["'host'"], "line": 22}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec074_unsafe_socket_config():
    rule = UnsafeSocketConfigRule()
    assert rule.rule_id == "SEC074"
    assert rule.severity == Severity.MEDIUM

    analysis_pos = make_analysis(calls=[{"name": "bind", "args": ["('0.0.0.0', 8080)"], "line": 24}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "bind", "args": ["('127.0.0.1', 8080)"], "line": 24}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec075_hardcoded_network_credentials():
    rule = HardcodedNetworkCredentialsRule()
    assert rule.rule_id == "SEC075"
    assert rule.severity == Severity.HIGH

    analysis_pos = make_analysis(variables=[{"name": "ftp_password", "value": "'ftp_secret'", "line": 26}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(variables=[{"name": "ftp_password", "value": "os.getenv('FTP_PASS')", "line": 26}])
    assert len(rule.check(analysis_neg)) == 0


def test_sec076_insecure_network_protocol():
    rule = InsecureNetworkProtocolRule()
    assert rule.rule_id == "SEC076"
    assert rule.severity == Severity.MEDIUM

    analysis_pos = make_analysis(calls=[{"name": "set_ciphers", "args": ["'ALL'"], "line": 28}])
    findings = rule.check(analysis_pos)
    assert len(findings) == 1

    analysis_neg = make_analysis(calls=[{"name": "set_ciphers", "args": ["'HIGH:!aNULL:!MD5'"], "line": 28}])
    assert len(rule.check(analysis_neg)) == 0