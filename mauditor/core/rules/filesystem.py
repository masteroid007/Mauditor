from __future__ import annotations

from mauditor.core.models import DataAnalysis, Finding, Severity
from .base import (
    BaseRule,
    _call_keywords,
    _call_name,
    _is_user_controlled,
    _literal_string,
    _make_finding,
    _resolved_call_name,
)


class PathTraversalRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC027",
            "A file path may contain user-controlled input; validate it and constrain it to the intended directory.",
            Severity.HIGH,
            cwe_id="CWE-22",
            category="Filesystem Security"
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        sinks = {"open", "os.open", "pathlib.Path", "pathlib.PurePath"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            if name not in sinks:
                continue

            args = call.get("args", [])
            expression = _call_keywords(call).get("file")
            if expression is None and args:
                expression = args[0]

            if (
                expression
                and _literal_string(expression) is None
                and _is_user_controlled(expression, data_analysis)
            ):
                findings.append(_make_finding(self, data_analysis, call))
        return findings


class InsecureTempFileRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC028",
            "tempfile.mktemp() is insecure; use NamedTemporaryFile() or mkstemp() instead.",
            Severity.MEDIUM,
            cwe_id="CWE-377",
            category="Filesystem Security"
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        return [
            _make_finding(self, data_analysis, call)
            for call in getattr(data_analysis, "info_calls", []) or []
            if _resolved_call_name(call, data_analysis) == "tempfile.mktemp"
        ]


class UserControlledPathTraversalRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC077",
            "Path traversal through user-controlled path detected.",
            Severity.HIGH,
            cwe_id="CWE-22",
            category="Filesystem Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        path_funcs = {"os.path.join", "os.listdir", "os.walk", "shutil.copy", "shutil.move", "shutil.rmtree"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            resolved = _resolved_call_name(call, data_analysis)
            cname = _call_name(call)
            if resolved in path_funcs or cname in {"listdir", "walk", "join", "copy", "move"}:
                args = call.get("args", [])
                if args and any(_is_user_controlled(arg, data_analysis) for arg in args):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class UnsafeFilePermissionsRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC078",
            "Unsafe file permissions set detected.",
            Severity.HIGH,
            cwe_id="CWE-732",
            category="Filesystem Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        unsafe_modes = {
            "0o777", "0o666",
            "777", "666",
            "511", "438",
            "stat.S_IWOTH", "stat.S_IROTH",
        }

        for call in getattr(data_analysis, "info_calls", []) or []:
            if _call_name(call) in {"chmod", "umask", "os.chmod", "os.umask"}:
                args = [str(arg) for arg in call.get("args", [])]

                if any(arg in unsafe_modes for arg in args):
                    findings.append(_make_finding(self, data_analysis, call))

        return findings


class InsecureTempFileCreationRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC079",
            "Insecure temporary file creation detected.",
            Severity.MEDIUM,
            cwe_id="CWE-377",
            category="Filesystem Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            if _call_name(call) == "open":
                args = call.get("args", [])
                if args and any(tmp in str(args[0]) for tmp in ("/tmp/", "/var/tmp/", "gettempdir()")):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class UnsafeZipExtractRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC080",
            "Unsafe extraction of ZIP archive detected.",
            Severity.HIGH,
            cwe_id="CWE-22",
            category="Filesystem Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            cname = _call_name(call)
            if cname in {"extract", "extractall"} and ("ZipFile" in name or "zip_file" in name or "zipfile" in name):
                findings.append(_make_finding(self, data_analysis, call))
        return findings


class UnsafeTarExtractRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC081",
            "Unsafe extraction of TAR archive detected.",
            Severity.HIGH,
            cwe_id="CWE-22",
            category="Filesystem Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            cname = _call_name(call)
            if cname in {"extract", "extractall"} and "tar" in _resolved_call_name(call, data_analysis).lower():
                keywords = _call_keywords(call)
                if "filter" not in keywords:
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class SymlinkRiskRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC082",
            "Symlink-related filesystem risk detected.",
            Severity.MEDIUM,
            cwe_id="CWE-59",
            category="Filesystem Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            if _call_name(call) == "symlink":
                findings.append(_make_finding(self, data_analysis, call))
            elif _call_keywords(call).get("follow_symlinks") == "True":
                findings.append(_make_finding(self, data_analysis, call))
        return findings


class UnsafeFileDeletionRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC083",
            "Unsafe file deletion based on user input detected.",
            Severity.MEDIUM,
            cwe_id="CWE-73",
            category="Filesystem Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        del_funcs = {"os.remove", "os.unlink", "shutil.rmtree", "remove", "unlink", "rmtree"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            cname = _call_name(call)
            if cname in del_funcs or _resolved_call_name(call, data_analysis) in del_funcs:
                args = call.get("args", [])
                if args and _is_user_controlled(args[0], data_analysis):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class InsecureFileOpeningRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC084",
            "Insecure file opening pattern detected.",
            Severity.LOW,
            cwe_id="CWE-377",
            category="Filesystem Security",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            if _call_name(call) == "open" and _resolved_call_name(call, data_analysis) == "os.open":
                args = [str(a) for a in call.get("args", [])]
                if any("O_CREAT" in a for a in args) and not any("O_EXCL" in a for a in args):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings
