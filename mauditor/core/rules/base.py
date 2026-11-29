from abc import ABC, abstractmethod
import ast
import re

from mauditor.core.models import DataAnalysis, Finding, Severity

class BaseRule(ABC):
    def __init__(self, rule_id: str, description: str, severity: Severity, cwe_id: str = "N/A", category: str = "General"):
        self.rule_id = rule_id
        self.description = description
        self.severity = severity
        self.cwe_id = cwe_id
        self.category = category

    @abstractmethod
    def check(self, data_analysis: DataAnalysis) -> list[Finding]:
        """
        Verifica se ci sono violazioni della regola in base all'analisi dei dati.

        Args:
            data_analysis (DataAnalysis): Un oggetto DataAnalysis che contiene le informazioni sull'analisi del file.

        Returns:
            list[Finding]: Una lista di oggetti Finding che rappresentano le violazioni della regola.
        """
        pass

def _call_name(call) -> str:
    """Return the unqualified name of a recorded call."""
    return str(call.get("name", "")).rsplit(".", 1)[-1]


def _has_keyword_argument(args, keyword: str, expected_value=None) -> bool:
    """Return whether call arguments contain the requested keyword/value."""
    if isinstance(args, dict):
        if keyword not in args:
            return False
        return expected_value is None or args[keyword] == expected_value

    if isinstance(args, list):
        for item in args:
            if not isinstance(item, dict) or keyword not in item:
                continue
            value = item[keyword]
            if expected_value is None or value == str(expected_value):
                return True
        return False

    arguments = str(args)
    if expected_value is None:
        return re.search(rf"\b{re.escape(keyword)}\s*=", arguments) is not None
    return re.search(
        rf"\b{re.escape(keyword)}\s*=\s*{re.escape(str(expected_value))}\b",
        arguments,
    ) is not None


def _keyword_arguments(call) -> dict[str, str]:
    """Return keyword arguments from a recorded call."""
    keywords = call.get("keywords", [])
    if isinstance(keywords, dict):
        return {str(key): str(value) for key, value in keywords.items()}
    if isinstance(keywords, list):
        result = {}
        for item in keywords:
            if isinstance(item, dict):
                result.update({str(key): str(value) for key, value in item.items()})
        return result
    return {}


def _is_string_literal(value) -> bool:
    """Return whether a recorded expression is a non-empty string literal."""
    if value is None:
        return False
    expression = str(value).strip()
    if len(expression) < 2 or expression[0] in "fF":
        return False
    return expression[0] in "'\"" and expression[-1] == expression[0]


def _make_finding(rule: BaseRule, data_analysis: DataAnalysis, node: dict) -> Finding:
    """Create a Finding instance for a rule and data analysis."""
    line = node.get("line", node.get("start_line", 1))
    return Finding(
        rule_id=rule.rule_id,
        message=rule.description,
        file_path=data_analysis.file_path,
        line=line,
        severity=rule.severity,
        cwe_id=rule.cwe_id,
        category=rule.category,
    )


def _resolved_call_name(call: dict, analysis: DataAnalysis) -> str:
    """Resolve common aliases created by import and from-import statements."""
    name = str(call.get("name", ""))

    for item in getattr(analysis, "info_imports", []) or []:
        module = item.get("module")
        alias = item.get("asname")
        if not module:
            continue
        if alias and (name == alias or name.startswith(alias + ".")):
            return module + name[len(alias):]
        if not alias and name.startswith(module.split(".", 1)[0] + "."):
            return name

    for item in getattr(analysis, "info_import_from", []) or []:
        module = item.get("module") or ""
        imported = item.get("name") or ""
        alias = item.get("asname") or imported
        if name == alias:
            return f"{module}.{imported}" if module else imported

    return name


def _literal_string(expression) -> str | None:
    """Return a string value only when the expression is a literal."""
    if not isinstance(expression, str):
        return None
    try:
        value = ast.literal_eval(expression)
    except (ValueError, SyntaxError):
        return None
    return value if isinstance(value, str) else None


def _literal_false(expression) -> bool:
    try:
        return ast.literal_eval(str(expression)) is False
    except (ValueError, SyntaxError):
        return False


def _call_keywords(call: dict) -> dict[str, str]:
    return _keyword_arguments(call)


def _is_user_controlled(expression: str, analysis: DataAnalysis) -> bool:
    """Conservative source heuristic for user-controlled input."""
    if not expression:
        return False
    lowered = str(expression).lower()
    sources = (
        "request.args", "request.form", "request.values", "request.json",
        "request.data", "request.post", "request.get", "request.body",
        "request.files", "request.cookies", "request.headers",
        "input(", "os.environ", "getenv(", "sys.argv",
    )
    if any(source in lowered for source in sources):
        return True

    identifiers = set()
    current = ""
    for char in str(expression):
        if char.isalnum() or char == "_":
            current += char
        elif current:
            identifiers.add(current)
            current = ""
    if current:
        identifiers.add(current)

    for variable in getattr(analysis, "info_variables", []) or []:
        variable_name = variable.get("name")
        variable_value = variable.get("value")
        if variable_name in identifiers and isinstance(variable_value, str):
            value = variable_value.lower()
            if any(source in value for source in sources):
                return True
    return False


def _is_dynamic_expression(expression) -> bool:
    """Check if an unparsed AST string represents a dynamic expression (f-string, format, %, concatenation, variable)."""
    if expression is None:
        return False
    expr_str = str(expression).strip()
    if expr_str.startswith("f'") or expr_str.startswith('f"'):
        return True
    if ".format(" in expr_str or "%" in expr_str or "+" in expr_str:
        return True
    if _literal_string(expr_str) is None:
        return True
    return False


def _is_requests_call(call: dict, analysis: DataAnalysis) -> bool:
    name = _resolved_call_name(call, analysis)
    return (
        name.startswith("requests.")
        and _call_name(call) in {
            "get", "post", "put", "patch", "delete",
            "head", "options", "request",
        }
    )


def _requests_url_argument(call: dict) -> str | None:
    keywords = _call_keywords(call)
    if "url" in keywords:
        return keywords["url"]

    args = call.get("args", [])
    if _call_name(call) == "request":
        return args[1] if len(args) > 1 else None
    return args[0] if args else None


def _hardcoded_findings(
    data_analysis: DataAnalysis,
    rule_id: str,
    description: str,
    severity: Severity,
    names: set[str],
    cwe_id: str = "N/A",
    category: str = "General",
) -> list[Finding]:
    findings = []
    for variable in getattr(data_analysis, "info_variables", []) or []:
        name = str(variable.get("name", "")).lower()
        value = variable.get("value")
        if name in names and _is_string_literal(value):
            findings.append(
                Finding(rule_id, description, data_analysis.file_path, variable["line"], severity, cwe_id=cwe_id, category=category)
            )

    for call in getattr(data_analysis, "info_calls", []) or []:
        for name, value in _keyword_arguments(call).items():
            if name.lower() in names and _is_string_literal(value):
                findings.append(
                    Finding(rule_id, description, data_analysis.file_path, call["line"], severity, cwe_id=cwe_id, category=category)
                )
    return findings