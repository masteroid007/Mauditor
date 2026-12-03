
import argparse
from collections import Counter
from pathlib import Path
from time import perf_counter

from colored_print import log

from mauditor import __version__
from mauditor.cli.formatting import hyperlink
from mauditor.config.defaults import get_config
from mauditor.core.auditor import Auditor
from mauditor.core.models import Finding, Severity
from mauditor.core.report import Report
from mauditor.core.rules.registry import Registry
from mauditor.config.writer import disable_rules, enable_rules, set_report, set_severity


SEVERITY_ORDER = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="maudit",
        description=(
            "Mauditor - Python Security Auditor\n\n"
            "A static analysis tool designed to identify potential "
            "security vulnerabilities in Python projects."
        ),
        epilog=(
            "Examples:\n"
            "  maudit ./my-project\n"
            "  maudit /path/to/project\n"
            "  maudit --version\n"
            "  maudit --rules\n"
            "  maudit --noreport ./my-project\n\n"
            "Project:\n"
            "  https://github.com/masteroid007/MasterAuditor"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument(
    "target",
    nargs="?",
    type=Path,
    default=Path("."),
    help="Target directory to audit.",
)

    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="Show the program's version number and exit.",
    )

    parser.add_argument(
        "--rules",
        action="store_true",
        help="Show available security rules.",
    )
    
    parser.add_argument(
        "--disable",
        nargs="+",
        metavar="RULE_ID",
        help="Disable one or more security rules.",
    )
    
    parser.add_argument(
        "--enable",
        nargs="+",
        metavar="RULE_ID",
        help="Enable one or more security rules.",
    )
    
    parser.add_argument(
        "--severity",
        metavar="SEVERITY",
        help="Set a severity filter.",
    )
    
    parser.add_argument(
        "--report",
        metavar="enable|disable",
        help="Enable or disable report generation.",
    )

    return parser


def filter_findings(
    findings: list[Finding],
    config: dict,
) -> list[Finding]:
    disabled_rules = config.get("rules", {}).get("disabled", [])
    minimum = config.get("severity", {}).get("minimum", "LOW")

    if minimum not in SEVERITY_ORDER:
        raise ValueError(f"Invalid minimum severity: {minimum}")

    minimum_level = SEVERITY_ORDER[minimum]

    return [
        finding
        for finding in findings
        if (
            finding.rule_id not in disabled_rules
            and SEVERITY_ORDER[finding.severity.name] >= minimum_level
        )
    ]


def print_rules() -> None:
    registry = Registry.default()
    config = get_config()

    disabled_rules = config.get("rules", {}).get("disabled", [])
    colors = config.get("output", {}).get("colors", True)

    if colors:
        log.pink("=" * 80)
        log.pink("  AVAILABLE SECURITY RULES")
        log.pink("=" * 80)
    else:
        print("=" * 80)
        print("  AVAILABLE SECURITY RULES")
        print("=" * 80)

    for rule_id, rule_class in sorted(
        registry.get_all_rules().items()
    ):
        rule = rule_class()

        status = (
            " (DISABLED)"
            if rule_id in disabled_rules
            else ""
        )

        message = (
            f"{rule_id:<10} | "
            f"{rule.__class__.__name__:<40} | "
            f"Severity: {rule.severity.name:<8}"
            f"{status}"
        )

        if colors:
            log.info(message)
        else:
            print(message)

    if colors:
        log.pink("=" * 80)
        log.success(f"Total rules: {len(registry.get_all_rules())}")
    else:
        print("=" * 80)
        print(f"Total rules: {len(registry.get_all_rules())}")


def print_header(target: Path) -> None:
    config = get_config()
    colors = config.get("output", {}).get("colors", True)

    if colors:
        log.pink("=" * 60)
        log.pink("  MAUDITOR - PYTHON SECURITY AUDITOR")
        log.pink("=" * 60)

        log.info(f"Version: {__version__}")
        log.info(f"Target:  {target.resolve()}")
        log.success("\nStarting security analysis...\n")
    else:
        print("=" * 60)
        print("  MAUDITOR - PYTHON SECURITY AUDITOR")
        print("=" * 60)

        print(f"Version: {__version__}")
        print(f"Target:  {target.resolve()}")
        print("\nStarting security analysis...\n")


def print_finding(index: int, finding: Finding) -> None:
    config = get_config()
    colors = config.get("output", {}).get("colors", True)

    location = hyperlink(
        str(finding.file_path),
        Path(finding.file_path),
    )

    severity = finding.severity
    severity_message = f"Severity: {severity.name}"

    if colors:
        log("-" * 60)
        log.info(f"Finding #{index}")
        log(f"Rule ID:  {finding.rule_id}")
        log(f"Category: {finding.category}")
        log(f"CWE ID:   {finding.cwe_id}")
        log(f"Message:  {finding.message}")
        log(f"Location: {location}")
        log(f"Line:     {finding.line}")

        if severity == Severity.CRITICAL:
            log.critical(severity_message)
        elif severity == Severity.HIGH:
            log.error(severity_message)
        elif severity == Severity.MEDIUM:
            log.warning(severity_message)
        else:
            log.info(severity_message)

    else:
        print("-" * 60)
        print(f"Finding #{index}")
        print(f"Rule ID:  {finding.rule_id}")
        print(f"Category: {finding.category}")
        print(f"CWE ID:   {finding.cwe_id}")
        print(f"Message:  {finding.message}")
        print(f"Location: {location}")
        print(f"Line:     {finding.line}")
        print(severity_message)


def print_summary(
    findings: list[Finding],
    scan_duration: float,
) -> None:
    config = get_config()
    colors = config.get("output", {}).get("colors", True)

    total = len(findings)
    counts = Counter(
        finding.severity for finding in findings
    )

    if colors:
        log("\n" + "=" * 60)
        log.pink("  SCAN SUMMARY")
        log("=" * 60)
    else:
        print("\n" + "=" * 60)
        print("  SCAN SUMMARY")
        print("=" * 60)

    message = f"Total findings: {total}"

    if colors:
        log(message)
    else:
        print(message)

    for severity in Severity:
        count = counts.get(severity, 0)
        message = f"{severity.name:<10}: {count}"

        if colors:
            if severity == Severity.CRITICAL:
                log.critical(message)
            elif severity == Severity.HIGH:
                log.error(message)
            elif severity == Severity.MEDIUM:
                log.warning(message)
            else:
                log.info(message)
        else:
            print(message)

    if colors:
        log("=" * 60)
    else:
        print("=" * 60)

    if total == 0:
        message = (
            "No findings found. Your scan completed successfully."
        )

        if colors:
            log.success(message)
        else:
            print(message)
    else:
        message = f"Scan completed with {total} finding(s)."

        if colors:
            log.warning(message)
        else:
            print(message)

    disabled_rules = config.get("rules", {}).get("disabled", [])

    if disabled_rules:
        message = (
            f"Disabled rules: {', '.join(disabled_rules)}"
        )

        if colors:
            log.info(message)
        else:
            print(message)

    minimum = config.get("severity", {}).get("minimum", "LOW")

    if minimum != "LOW":
        message = (
            f"Findings filtered starting from severity: {minimum}"
        )

        if colors:
            log.info(message)
        else:
            print(message)

    message = f"Scan time: {scan_duration:.2f} seconds"

    if colors:
        log.info(message)
    else:
        print(message)


def main() -> int:
    parser = create_parser()
    args = parser.parse_args()
    config = get_config()
    
    if args.report:
        try:
            set_report(args.report)
        except ValueError as error:
            parser.error(str(error))
        
        status = "enabled" if args.report.lower() == "true" else "disabled"
        print(f"Report generation has been {status}.")
        return 0
    
    if args.severity:
        try:
            set_severity(args.severity)
        except ValueError as error:
            parser.error(str(error))
        
        print(f"Severity filter set to: {args.severity.upper()}")
        return 0
    
    if args.disable and not args.rules:
        parser.error(
            "--disable can only be used together with --rules."
        )
        
    if args.disable and args.enable:
        parser.error("--disable and --enable cannot be used together.")
    
    if args.disable:
        try:
            newly_disabled = disable_rules(args.disable)
        except ValueError as error:
            parser.error(str(error))

        if "all" in [rule.lower() for rule in args.disable]:
            print("All rules were successfully disabled.")
        elif newly_disabled:
            print(
                f"Successfully disabled: {', '.join(newly_disabled)}"
            )
        else:
            print("All specified rules were already disabled.")

        return 0

    if args.enable and not args.rules:
        parser.error(
            "--enable can only be used together with --rules."
        )
    
    if args.enable:
        try:
            newly_enabled = enable_rules(args.enable)
        except ValueError as error:
            parser.error(str(error))

        if "all" in [rule.lower() for rule in args.enable]:
            print("All rules were successfully enabled.")
        elif newly_enabled:
            print(
                f"Successfully enabled: {', '.join(newly_enabled)}"
            )
        else:
            print("All specified rules were already enabled.")

        return 0

    if args.rules:
        print_rules()
        return 0

    target = args.target

    if target is None:
        parser.error(
            "Target path is required. "
            "Please specify a directory to analyze."
        )

    if not target.exists():
        parser.error(f"Target does not exist: {target}")

    if not target.is_dir():
        parser.error(f"Target is not a directory: {target}")

    start_time = perf_counter()

    print_header(target)

    findings = Auditor().run(target)

    filtered_findings = filter_findings(findings, config)

    for index, finding in enumerate(findings, start=1):
        if finding in filtered_findings:
            print_finding(index, finding)

    scan_duration = perf_counter() - start_time

    if config.get("output", {}).get("show_summary", True):
        print_summary(filtered_findings, scan_duration)

    report_enabled = (
        config.get("report", {}).get("enabled", True)
    )

    if report_enabled:
        report = Report(
            findings=findings,
            scan_duration=scan_duration,
            directory=str(target.resolve()),
        )

        report_path = report.write_json("reports")

        if config.get("output", {}).get("colors", True):
            log.success(f"Report generated: {report_path}")
        else:
            print(f"Report generated: {report_path}")

    return 1 if filtered_findings else 0


if __name__ == "__main__":
    raise SystemExit(main())