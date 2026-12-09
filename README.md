
# Mauditor

**A modular security auditing tool for Python projects.**

Mauditor is an open-source command-line security auditing tool designed to analyze Python codebases and identify potential security vulnerabilities through static analysis.

Built around Python's Abstract Syntax Trees (AST), Mauditor provides an extensible rule-based architecture to detect insecure coding practices, exposed credentials, and potentially dangerous operations.

![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)
![Version](https://img.shields.io/badge/version-1.0.0-blue.svg)
![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)

## Features

- **Static Analysis** — Analyze Python source code using Abstract Syntax Trees (AST).
- **138 Security Rules** — Detect a wide range of potentially unsafe coding practices and security vulnerabilities.
- **14 Security Categories** — Organize security checks into dedicated modules.
- **Modular Architecture** — Extensible rule system with a centralized registry and dedicated rules engine.
- **Severity Classification** — Classify findings as CRITICAL, HIGH, MEDIUM, LOW, or INFO.
- **Structured Findings** — Display security issues with rule IDs, CWE identifiers, file locations, and line numbers.
- **Configurable Rules** — Enable or disable individual rules or all security rules directly from the command line.
- **Severity Filtering** — Configure a minimum severity threshold to filter scan results.
- **Global TOML Configuration** — Customize scanner behavior, security rules, reporting, and output settings.
- **JSON Reports** — Generate structured reports containing scan metadata, severity summaries, and detailed findings.
- **Command-Line Interface** — Run security audits directly from your terminal.

## Security Categories

Mauditor currently includes 138 security rules organized into 14 categories.

| Category | Description |
|---|---|
| Code Injection | Detects unsafe dynamic code execution, command execution, and imports. |
| SQL Injection | Identifies potentially unsafe SQL and NoSQL query construction. |
| Hardcoded Secrets & Credentials | Detects hardcoded passwords, API keys, tokens, and private credentials. |
| Cryptography & Randomness | Identifies weak cryptographic algorithms, insecure randomness, and unsafe key management. |
| Network Security | Detects insecure network protocols, TLS configurations, and potential SSRF vulnerabilities. |
| Filesystem Security | Identifies path traversal, unsafe file operations, and insecure temporary file handling. |
| Insecure Deserialization | Detects unsafe object deserialization and insecure data loading. |
| Authentication & Authorization | Identifies weak authentication mechanisms and insecure session configurations. |
| Web Security | Detects potential XSS, CSRF, open redirects, and insecure web configurations. |
| Dangerous Functions | Identifies potentially unsafe operating system and subprocess operations. |
| Configuration Security | Detects insecure application settings and exposed configuration values. |
| Logging & Error Handling | Identifies sensitive information exposure through logs and error handling. |
| Resource Management | Detects missing resource limits and potentially unsafe resource consumption. |
| Python-Specific Security | Identifies potentially dangerous Python-specific operations and behaviors. |

## Requirements

- Python 3.11 or newer.

## Installation

Clone the repository:

```bash
git clone https://github.com/masteroid007/Mauditor.git
cd Mauditor
```

Create and activate a virtual environment:

```bash
python -m venv .venv
```

On Linux and macOS:

```bash
source .venv/bin/activate
```

On Windows:

```powershell
.venv\Scripts\activate
```

Install Mauditor:

```bash
python -m pip install -e .
```

## Usage

Display available commands and options:

```bash
maudit --help
```

Check the installed version:

```bash
maudit --version
```

Display all available security rules:

```bash
maudit --rules
```

### Managing Security Rules

Mauditor allows you to enable and disable security rules directly from the command line.

The `--disable` and `--enable` options must be used together with `--rules`.

**Disable a specific rule:**

```bash
maudit --rules --disable SEC006
```

**Disable multiple rules:**

```bash
maudit --rules --disable SEC006 SEC010 SEC024
```

**Disable all rules:**

```bash
maudit --rules --disable all
```

**Enable a specific rule:**

```bash
maudit --rules --enable SEC006
```

**Enable multiple rules:**

```bash
maudit --rules --enable SEC006 SEC010 SEC024
```

**Enable all rules:**

```bash
maudit --rules --enable all
```

Rule IDs are validated against the registered security rules. Invalid IDs produce an error.

Changes are saved persistently in the global TOML configuration file and apply to subsequent scans. Enabling all rules removes registered rule IDs from the disabled list.

### Severity Filtering

Mauditor allows you to configure the minimum severity level for scan results using the `--severity` argument.

Available severity levels:

- `low`
- `medium`
- `high`
- `critical`

**Set the minimum severity to LOW:**

```bash
maudit --severity low
```

**Set the minimum severity to MEDIUM:**

```bash
maudit --severity medium
```

**Set the minimum severity to HIGH:**

```bash
maudit --severity high
```

**Set the minimum severity to CRITICAL:**

```bash
maudit --severity critical
```

The selected severity threshold is saved persistently in the global TOML configuration file and applies to subsequent scans.

Only findings matching the configured minimum severity or higher are displayed in the terminal and included in the generated JSON report.

### Report Generation

Mauditor allows you to enable or disable automatic JSON report generation directly from the command line.

**Enable report generation:**

```bash
maudit --report enable
```

**Disable report generation:**

```bash
maudit --report disable
```

The selected preference is saved persistently in the global TOML configuration file and applies to subsequent scans.

### Running Security Audits

Analyze a Python project:

```bash
maudit ./my-project
```

Disable JSON report generation for a single scan:

```bash
maudit ./my-project --report disable
```

## Configuration

Mauditor uses a global TOML configuration file shared across all scanned projects.

The configuration file is created automatically when Mauditor is first executed.

Example configuration:

```toml
[rules]
disabled = ["SEC006", "SEC010"]

[severity]
minimum = "LOW"

[report]
enabled = true
output = "reports/report.json"

[output]
colors = true
show_summary = true
```

### Configuration Options

| Section | Option | Description |
|---|---|---|
| `rules` | `disabled` | Security rule IDs excluded from scan results. |
| `severity` | `minimum` | Minimum severity threshold for scan results. |
| `report` | `enabled` | Enables or disables JSON report generation. |
| `report` | `output` | Specifies the JSON report output path. |
| `output` | `colors` | Enables or disables colored terminal output. |
| `output` | `show_summary` | Controls whether the scan summary is displayed. |

## JSON Reports

Mauditor can automatically generate a JSON report after each scan when report generation is enabled.

By default, reports are saved in:

```text
reports/
└── report.json
```

The output path can be customized through the global TOML configuration file.

Each report contains three main sections:

- **Metadata** — Tool name, version, generation timestamp, target directory, scan duration, configured severity filter, and disabled rules.
- **Summary** — Total number of findings and counts grouped by severity.
- **Findings** — Detailed information about each detected issue, including rule ID, category, CWE ID, message, file location, line number, and severity.

The report includes only findings that match the configured minimum severity and enabled security rules.

## Project Architecture

Mauditor follows a modular architecture built around five main components:

- **Scanner** — Discovers Python files in the target directory.
- **Analysis Engine** — Parses source files and extracts structural information through AST analysis.
- **Rules Engine** — Executes registered security rules against analyzed data.
- **Auditor** — Coordinates the scanning, analysis, and rule evaluation workflow.
- **Report** — Generates structured JSON reports from scan results.

Security rules are organized into dedicated modules, making it easier to maintain existing checks and introduce new ones.

## Testing

Mauditor uses pytest for automated testing.

Run the complete test suite from the project root:

```bash
pytest -v
```

To run tests for a specific component:

```bash
pytest tests/test_report.py -v
```

The test suite includes unit tests, CLI tests, and integration tests.

## Contributing

Contributions, suggestions, and bug reports are welcome.

If you want to contribute, feel free to fork the repository and submit a pull request.

## Disclaimer

Mauditor is a static analysis tool intended to help identify potential security issues in Python projects.

Static analysis has inherent limitations. Mauditor may produce false positives and false negatives, and its findings should be reviewed by developers and security professionals.

It does not guarantee the detection of every vulnerability and should not be considered a replacement for comprehensive security testing.

## License

This project is licensed under the **MIT License**.

See the [LICENSE](LICENSE) file for details.