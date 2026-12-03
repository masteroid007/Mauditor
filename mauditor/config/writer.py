
import tomli_w

from mauditor.config.defaults import get_config
from mauditor.config.loader import CONFIG_DIR, CONFIG_PATH
from mauditor.core.rules.registry import Registry


def _save_config(config: dict) -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)

    CONFIG_PATH.write_text(
        tomli_w.dumps(config),
        encoding="utf-8",
    )


def disable_rules(rule_ids: list[str]) -> list[str]:
    registry = Registry.default().get_all_rules()

    normalized_ids = list(dict.fromkeys(
        rule_id.upper() for rule_id in rule_ids
    ))

    if "ALL" in normalized_ids:
        if len(normalized_ids) != 1:
            raise ValueError(
                "'ALL' cannot be combined with individual rule IDs."
            )

        normalized_ids = list(registry.keys())

    invalid_ids = [
        rule_id
        for rule_id in normalized_ids
        if rule_id not in registry
    ]

    if invalid_ids:
        raise ValueError(
            f"Unknown rule ID(s): {', '.join(invalid_ids)}"
        )

    config = get_config()
    disabled = config.get("rules", {}).get("disabled", [])

    newly_disabled = [
        rule_id
        for rule_id in normalized_ids
        if rule_id not in disabled
    ]

    config["rules"]["disabled"] = list(
        dict.fromkeys([*disabled, *normalized_ids])
    )

    _save_config(config)

    return newly_disabled


def enable_rules(rule_ids: list[str]) -> list[str]:
    registry = Registry.default().get_all_rules()

    normalized_ids = list(dict.fromkeys(
        rule_id.upper() for rule_id in rule_ids
    ))

    if "ALL" in normalized_ids:
        if len(normalized_ids) != 1:
            raise ValueError(
                "'ALL' cannot be combined with individual rule IDs."
            )

        normalized_ids = list(registry.keys())

    invalid_ids = [
        rule_id
        for rule_id in normalized_ids
        if rule_id not in registry
    ]

    if invalid_ids:
        raise ValueError(
            f"Unknown rule ID(s): {', '.join(invalid_ids)}"
        )

    config = get_config()
    disabled = config.get("rules", {}).get("disabled", [])

    newly_enabled = [
        rule_id
        for rule_id in normalized_ids
        if rule_id in disabled
    ]

    config["rules"]["disabled"] = [
        rule_id
        for rule_id in disabled
        if rule_id not in normalized_ids
    ]

    _save_config(config)

    return newly_enabled

def set_severity(severity: str) -> None:
    severity = severity.upper()

    if severity not in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]:
        raise ValueError(
            "Severity must be one of: low, medium, high, critical."
        )

    config = get_config()
    config["severity"]["minimum"] = severity

    _save_config(config)

def set_report(enable: str) -> None:
    enable = enable.lower()

    if enable not in ["enable", "disable"]:
        raise ValueError("Report must be 'enable' or 'disable'.")

    config = get_config()
    config["report"]["enabled"] = enable == "enable"

    _save_config(config)