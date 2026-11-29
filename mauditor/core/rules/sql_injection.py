from __future__ import annotations

from mauditor.core.models import DataAnalysis, Finding, Severity
from .base import (
    BaseRule,
    _call_name,
    _call_keywords,
    _has_keyword_argument,
    _is_user_controlled,
    _literal_string,
    _make_finding,
    _resolved_call_name,
)


class SqlInjectionRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC006", "Potential SQL injection: query may be built without parameterization.",
            Severity.CRITICAL,
            cwe_id="CWE-89",
            category="SQL Injection",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            if _call_name(call) in {"execute", "executemany"} and self._is_unsafe(call):
                findings.append(_make_finding(self, data_analysis, call))
        return findings

    @staticmethod
    def _is_unsafe(call: dict) -> bool:
        args = call.get("args", [])
        keywords = _call_keywords(call)
        if not args:
            return False
        if len(args) > 1 or any(key in keywords for key in ("params", "parameters")):
            return False
        return _literal_string(args[0]) is None


class SqlConcatRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC039",
            "SQL query built using string concatenation detected.",
            Severity.HIGH,
            cwe_id="CWE-89",
            category="SQL Injection",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        sql_keywords = ("SELECT ", "INSERT ", "UPDATE ", "DELETE ", "WHERE ", "FROM ", "DROP ")
        for call in getattr(data_analysis, "info_calls", []) or []:
            if _call_name(call) in {"execute", "executemany", "raw_query", "query"}:
                args = call.get("args", [])
                if args:
                    arg_str = str(args[0])
                    if "+" in arg_str and any(kw in arg_str.upper() for kw in sql_keywords):
                        findings.append(_make_finding(self, data_analysis, call))
        return findings


class SqlFStringRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC040",
            "SQL query built using f-strings detected.",
            Severity.HIGH,
            cwe_id="CWE-89",
            category="SQL Injection",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        sql_keywords = ("SELECT ", "INSERT ", "UPDATE ", "DELETE ", "WHERE ", "FROM ", "DROP ")
        for call in getattr(data_analysis, "info_calls", []) or []:
            if _call_name(call) in {"execute", "executemany", "raw_query", "query"}:
                args = call.get("args", [])
                if args:
                    arg_str = str(args[0]).strip()
                    if (arg_str.startswith("f'") or arg_str.startswith('f"')) and any(kw in arg_str.upper() for kw in sql_keywords):
                        findings.append(_make_finding(self, data_analysis, call))
        return findings


class SqlFormatMethodRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC041",
            "SQL query built using .format() detected.",
            Severity.HIGH,
            cwe_id="CWE-89",
            category="SQL Injection",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        sql_keywords = ("SELECT ", "INSERT ", "UPDATE ", "DELETE ", "WHERE ", "FROM ", "DROP ")
        for call in getattr(data_analysis, "info_calls", []) or []:
            if _call_name(call) in {"execute", "executemany", "raw_query", "query"}:
                args = call.get("args", [])
                if args:
                    arg_str = str(args[0])
                    if ".format(" in arg_str and any(kw in arg_str.upper() for kw in sql_keywords):
                        findings.append(_make_finding(self, data_analysis, call))
        return findings


class SqlPercentFormatRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC042",
            "SQL query built using % formatting detected.",
            Severity.HIGH,
            cwe_id="CWE-89",
            category="SQL Injection",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        sql_keywords = ("SELECT ", "INSERT ", "UPDATE ", "DELETE ", "WHERE ", "FROM ", "DROP ")
        for call in getattr(data_analysis, "info_calls", []) or []:
            if _call_name(call) in {"execute", "executemany", "raw_query", "query"}:
                args = call.get("args", [])
                if args:
                    arg_str = str(args[0])
                    if "%" in arg_str and any(kw in arg_str.upper() for kw in sql_keywords) and not arg_str.endswith("%'"):
                        findings.append(_make_finding(self, data_analysis, call))
        return findings


class DynamicTableColumnRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC043",
            "Unsafe dynamic table or column names in SQL query detected.",
            Severity.MEDIUM,
            cwe_id="CWE-89",
            category="SQL Injection",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        clause_keywords = ("FROM ", "INTO ", "JOIN ", "UPDATE ", "ORDER BY ", "GROUP BY ")
        for call in getattr(data_analysis, "info_calls", []) or []:
            if _call_name(call) in {"execute", "executemany", "query"}:
                args = call.get("args", [])
                if args:
                    arg_str = str(args[0])
                    if any(clause in arg_str.upper() for clause in clause_keywords):
                        if ".format(" in arg_str or "%" in arg_str or arg_str.startswith("f'") or arg_str.startswith('f"'):
                            findings.append(_make_finding(self, data_analysis, call))
        return findings


class UnsafeSQLAlchemyTextRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC044",
            "Unsafe SQLAlchemy textual query constructed dynamically.",
            Severity.HIGH,
            cwe_id="CWE-89",
            category="SQL Injection",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            name = _resolved_call_name(call, data_analysis)
            if name in {"text", "sqlalchemy.text", "sqlalchemy.sql.expression.text"} or _call_name(call) == "text":
                args = call.get("args", [])
                if args:
                    arg_str = str(args[0])
                    if _literal_string(arg_str) is None:
                        findings.append(_make_finding(self, data_analysis, call))
        return findings


class UnsafeMongoQueryRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC045",
            "Unsafe MongoDB query construction using $where detected.",
            Severity.HIGH,
            cwe_id="CWE-943",
            category="SQL Injection",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        for call in getattr(data_analysis, "info_calls", []) or []:
            if _call_name(call) in {"find", "find_one", "where"}:
                args = call.get("args", [])
                if args and "$where" in str(args[0]):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class NoSqlOperatorInjectionRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC046",
            "Potential NoSQL operator injection in query filter detected.",
            Severity.HIGH,
            cwe_id="CWE-943",
            category="SQL Injection",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        mongo_funcs = {"find", "find_one", "delete_many", "update_many", "count_documents"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            if _call_name(call) in mongo_funcs:
                args = call.get("args", [])
                if args and _is_user_controlled(args[0], data_analysis):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class UnsafeDbQueryUntrustedInputRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC047",
            "Unsafe database query using untrusted input detected.",
            Severity.CRITICAL,
            cwe_id="CWE-89",
            category="SQL Injection",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        db_funcs = {"execute", "executemany", "query", "raw_query", "db.execute"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            if _call_name(call) in db_funcs:
                args = call.get("args", [])
                if args and _is_user_controlled(args[0], data_analysis):
                    findings.append(_make_finding(self, data_analysis, call))
        return findings


class SqlUnsafeWrapperRule(BaseRule):
    def __init__(self):
        super().__init__(
            "SEC048",
            "SQL query executed through unsafe wrapper function detected.",
            Severity.HIGH,
            cwe_id="CWE-89",
            category="SQL Injection",
        )

    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        findings = []
        wrapper_names = {"run_query", "query_db", "exec_sql", "fetch_all", "raw_query"}
        for call in getattr(data_analysis, "info_calls", []) or []:
            if _call_name(call) in wrapper_names:
                args = call.get("args", [])
                if args and _literal_string(args[0]) is None:
                    findings.append(_make_finding(self, data_analysis, call))
        return findings
