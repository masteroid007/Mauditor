from __future__ import annotations

from mauditor.core.models import DataAnalysis, Finding, Severity
from .base import (
    BaseRule,
    _call_keywords,
    _call_name,
    _has_keyword_argument,
    _is_user_controlled,
    _make_finding,
    _resolved_call_name,
)


class PickleRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC008", "Use of pickle deserialization detected; only load trusted data.",
            Severity.HIGH,
            cwe_id="CWE-502",
            category="Insecure Deserialization"
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            if name in {"pickle.load", "pickle.loads"}:
                findings.append(_make_finding(self, data_analysis, call))
        return findings


class UnsafeYamlLoadRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC009", "Use of yaml.load() without a safe Loader detected.",
            Severity.HIGH,
            cwe_id="CWE-502",
            category="Insecure Deserialization"
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            if (
                name == "yaml.load"
                and not _has_keyword_argument(call.get("keywords", []), "Loader")
            ):
                findings.append(_make_finding(self, data_analysis, call))
        return findings


class UnsafePickleLoadsRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC085",
            "Unsafe pickle.loads() usage detected.",
            Severity.CRITICAL,
            cwe_id="CWE-502",
            category="Insecure Deserialization",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            if name in {"pickle.loads", "_pickle.loads", "cPickle.loads"} or _call_name(call) == "loads" and "pickle" in name:
                args = call.get("args", [])
                if args and _is_user_controlled(args[0], data_analysis):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class UnsafePickleLoadRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC086",
            "Unsafe pickle.load() usage detected.",
            Severity.CRITICAL,
            cwe_id="CWE-502",
            category="Insecure Deserialization",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            if name in {"pickle.load", "_pickle.load", "cPickle.load"} or _call_name(call) == "load" and "pickle" in name:
                args = call.get("args", [])
                if args and _is_user_controlled(args[0], data_analysis):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class UnsafeYamlDeserializationRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC087",
            "Unsafe YAML deserialization detected.",
            Severity.HIGH,
            cwe_id="CWE-502",
            category="Insecure Deserialization",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []

        unsafe_loaders = {
            "Loader",
            "yaml.Loader",
            "FullLoader",
            "yaml.FullLoader",
            "UnsafeLoader",
            "yaml.UnsafeLoader",
        }

        for call in getattr(data_analysis, "info_calls", []) or []:
            if _call_name(call) not in {
                "load",
                "yaml.load",
                "unsafe_load",
                "yaml.unsafe_load",
            }:
                continue

            if _call_name(call) in {"unsafe_load", "yaml.unsafe_load"}:
                findings.append(_make_finding(self, data_analysis, call))
                continue

            keywords = {}

            for keyword in call.get("keywords", []):
                keywords.update(keyword)

            loader = keywords.get("Loader")

            if loader is None or str(loader) in unsafe_loaders:
                findings.append(_make_finding(self, data_analysis, call))

        return findings


class UnsafeObjectDeserializationRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC088",
            "Unsafe object deserialization using marshal/dill/shelve detected.",
            Severity.HIGH,
            cwe_id="CWE-502",
            category="Insecure Deserialization",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        unsafe_funcs = {"marshal.loads", "marshal.load", "dill.loads", "dill.load", "shelve.open"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            if name in unsafe_funcs:
                findings.append(_make_finding(self, data_analysis, call))
        return findings


class UnsafeJsonObjectConversionRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC089",
            "Unsafe JSON-to-object conversion pattern detected.",
            Severity.MEDIUM,
            cwe_id="CWE-502",
            category="Insecure Deserialization",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            if name in {"json.loads", "json.load"} or _call_name(call) in {"loads", "load"}:
                keywords = _call_keywords(call)
                if "object_hook" in keywords:
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class InsecureSensitiveDataSerializationRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC090",
            "Insecure serialization of sensitive data detected.",
            Severity.MEDIUM,
            cwe_id="CWE-312",
            category="Insecure Deserialization",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        sensitive_terms = {"password", "secret", "token", "private_key", "api_key"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            if name in {"json.dumps", "pickle.dumps", "yaml.dump"} or _call_name(call) in {"dumps", "dump"}:
                args = call.get("args", [])
                if args and any(term in str(args[0]).lower() for term in sensitive_terms):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings
