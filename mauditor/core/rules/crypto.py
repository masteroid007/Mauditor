from __future__ import annotations

from mauditor.core.models import DataAnalysis, Finding, Severity
from .base import (
    BaseRule,
    _call_keywords,
    _call_name,
    _is_string_literal,
    _make_finding,
    _resolved_call_name,
)


class WeakHashAlgorithmRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC021",
            "MD5 or SHA-1 detected; do not use these algorithms for security-sensitive hashing.",
            Severity.MEDIUM,
            cwe_id="CWE-328",
            category="Cryptography & Randomness"
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        weak_hashes = {"hashlib.md5", "hashlib.sha1", "md5", "sha1"}
        return [
            _make_finding(self, data_analysis, call)
            for call in getattr(data_analysis, "info_calls", []) or []
            if _resolved_call_name(call, data_analysis) in weak_hashes
        ]


class InsecureRandomRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC022",
            "Python's random module is not suitable for security-sensitive values; use secrets.",
            Severity.MEDIUM,
            cwe_id="CWE-338",
            category="Cryptography & Randomness"
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        functions = {"random", "randint", "randrange", "choice", "choices", "uniform"}
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            if name.startswith("random.") and _call_name(call) in functions:
                findings.append(_make_finding(self, data_analysis, call))
        return findings


class WeakPasswordHashRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC023",
            "A general-purpose hash appears to be used for password hashing; use Argon2id, scrypt, or PBKDF2.",
            Severity.HIGH,
            cwe_id="CWE-916",
            category="Cryptography & Randomness"
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        weak_hashes = {"hashlib.md5", "hashlib.sha1", "md5", "sha1"}
        password_terms = ("password", "passwd", "pwd")

        for call in getattr(data_analysis, "info_calls", []) or []:
            if _resolved_call_name(call, data_analysis) not in weak_hashes:
                continue

            args_text = " ".join(call.get("args", [])).lower()
            related_assignment = any(
                any(term in str(variable.get("name", "")).lower() for term in password_terms)
                and any(
                    weak_name in str(variable.get("value", "")).lower()
                    for weak_name in ("md5", "sha1")
                )
                for variable in getattr(data_analysis, "info_variables", []) or []
            )
            if related_assignment or any(term in args_text for term in password_terms):
                findings.append(_make_finding(self, data_analysis, call))
        return findings


class Md5UsageRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC057",
            "Use of MD5 for security-sensitive hashing detected.",
            Severity.MEDIUM,
            cwe_id="CWE-328",
            category="Cryptography & Randomness",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        md5_names = {"hashlib.md5", "MD5.new", "hashes.MD5", "MD5"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            if _resolved_call_name(call, data_analysis) in md5_names or _call_name(call) == "md5":
                findings.append(_make_finding(self, data_analysis, call))
        return findings


class Sha1UsageRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC058",
            "Use of SHA1 for security-sensitive hashing detected.",
            Severity.MEDIUM,
            cwe_id="CWE-328",
            category="Cryptography & Randomness",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        sha1_names = {"hashlib.sha1", "SHA1.new", "hashes.SHA1", "SHA1"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            if _resolved_call_name(call, data_analysis) in sha1_names or _call_name(call) == "sha1":
                findings.append(_make_finding(self, data_analysis, call))
        return findings


class WeakCryptoAlgorithmRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC059",
            "Use of weak cryptographic algorithm detected.",
            Severity.HIGH,
            cwe_id="CWE-327",
            category="Cryptography & Randomness",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        weak_ciphers = {"DES.new", "ARC4.new", "Blowfish.new", "TripleDES", "pyDes.des", "pyDes.triple_des"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            cname = _call_name(call)
            if name in weak_ciphers or cname in {"DES", "ARC4", "Blowfish", "TripleDES"}:
                findings.append(_make_finding(self, data_analysis, call))
        return findings


class EcbModeRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC060",
            "Use of ECB cipher mode detected.",
            Severity.HIGH,
            cwe_id="CWE-327",
            category="Cryptography & Randomness",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            args = [str(a) for a in call.get("args", [])]
            keywords = _call_keywords(call)
            if any("MODE_ECB" in a or "ECB()" in a for a in args) or any("MODE_ECB" in v or "ECB()" in v for v in keywords.values()):
                findings.append(_make_finding(self, data_analysis, call))
        return findings


class InsecurePaddingRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC061",
            "Use of insecure cryptographic padding detected.",
            Severity.MEDIUM,
            cwe_id="CWE-780",
            category="Cryptography & Randomness",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        insecure_paddings = {"PKCS1v15", "padding.PKCS1v15", "PKCS1_v1_5", "NoPadding"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            resolved = _resolved_call_name(call, data_analysis)
            cname = _call_name(call)
            if resolved in insecure_paddings or cname in insecure_paddings:
                findings.append(_make_finding(self, data_analysis, call))
        return findings


class StaticIvRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC062",
            "Use of static cryptographic initialization vector detected.",
            Severity.HIGH,
            cwe_id="CWE-329",
            category="Cryptography & Randomness",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            keywords = _call_keywords(call)
            if "iv" in keywords or "nonce" in keywords:
                val = keywords.get("iv") or keywords.get("nonce")
                if val and (_is_string_literal(val) or val.startswith("b'") or val.startswith('b"')):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class HardcodedCryptoKeyRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC063",
            "Use of hardcoded encryption key detected.",
            Severity.CRITICAL,
            cwe_id="CWE-321",
            category="Cryptography & Randomness",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        cipher_funcs = {"AES.new", "Fernet", "Cipher"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            cname = _call_name(call)
            if name in cipher_funcs or cname in {"Fernet", "AES"}:
                args = call.get("args", [])
                keywords = _call_keywords(call)
                key_val = keywords.get("key") or (args[0] if args else None)
                if key_val and (_is_string_literal(key_val) or str(key_val).startswith("b'") or str(key_val).startswith('b"')):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class RandomTokenGenerationRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC064",
            "Use of random for security-sensitive token generation detected.",
            Severity.HIGH,
            cwe_id="CWE-338",
            category="Cryptography & Randomness",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        token_keywords = {"token", "secret", "nonce", "key", "auth", "session"}
        for var in getattr(data_analysis, "info_variables", []) or []:
            var_name = str(var.get("name", "")).lower()
            val = str(var.get("value", ""))
            if any(tk in var_name for tk in token_keywords) and "random." in val:
                findings.append(Finding(self.rule_id, self.description, data_analysis.file_path, var["line"], self.severity, self.cwe_id, self.category))
        return findings


class WeakPasswordHashConfigRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC065",
            "Use of weak password hashing configuration detected.",
            Severity.HIGH,
            cwe_id="CWE-916",
            category="Cryptography & Randomness",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            if name == "hashlib.pbkdf2_hmac" or _call_name(call) == "pbkdf2_hmac":
                args = call.get("args", [])
                keywords = _call_keywords(call)
                iters = keywords.get("iterations") or (args[3] if len(args) > 3 else None)
                if iters and iters.isdigit() and int(iters) < 100000:
                    findings.append(_make_finding(self, data_analysis, call))
            elif name == "bcrypt.gensalt" or _call_name(call) == "gensalt":
                keywords = _call_keywords(call)
                rounds = keywords.get("rounds")
                if rounds and rounds.isdigit() and int(rounds) < 10:
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class InsecureKeySizeRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC066",
            "Use of insecure cryptographic key size detected.",
            Severity.HIGH,
            cwe_id="CWE-326",
            category="Cryptography & Randomness",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            cname = _call_name(call)
            if cname in {"generate_private_key", "generate", "generate_key"}:
                keywords = _call_keywords(call)
                key_size = keywords.get("key_size") or keywords.get("bits")
                if key_size and key_size.isdigit() and int(key_size) < 2048:
                    findings.append(_make_finding(self, data_analysis, call))
        return findings
