import pytest

from mauditor.config.validator import validate_rules


def test_validate_rules_accepts_valid_config():
    validate_rules({"disabled": ["SEC006", "SEC010"]})


def test_validate_rules_accepts_empty_disabled_list():
    validate_rules({"disabled": []})


def test_validate_rules_accepts_missing_disabled_key():
    validate_rules({})


def test_validate_rules_rejects_non_dict():
    with pytest.raises(TypeError):
        validate_rules(["SEC006"])


def test_validate_rules_rejects_non_list_disabled():
    with pytest.raises(TypeError):
        validate_rules({"disabled": "SEC006"})


def test_validate_rules_rejects_non_string_rule_ids():
    with pytest.raises(TypeError):
        validate_rules({"disabled": ["SEC006", 10]})