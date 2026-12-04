"""Tests for the sigma_matcher engine."""

from __future__ import annotations

import pytest

from tests.sigma_matcher import (
    _field_matches,
    _normalize,
    _parse_field_key,
    _evaluate_selection,
    _tokenize_condition,
    evaluate_rule,
)


class TestNormalize:
    def test_string(self):
        assert _normalize("PowerShell.exe") == "powershell.exe"

    def test_none(self):
        assert _normalize(None) == ""

    def test_int(self):
        assert _normalize(4688) == "4688"


class TestParseFieldKey:
    def test_plain_field(self):
        name, mods = _parse_field_key("Image")
        assert name == "Image"
        assert mods == []

    def test_single_modifier(self):
        name, mods = _parse_field_key("Image|endswith")
        assert name == "Image"
        assert mods == ["endswith"]

    def test_multiple_modifiers(self):
        name, mods = _parse_field_key("CommandLine|contains|all")
        assert name == "CommandLine"
        assert mods == ["contains", "all"]


class TestFieldMatches:
    def test_exact_match(self):
        assert _field_matches("powershell.exe", "powershell.exe", [])

    def test_exact_mismatch(self):
        assert not _field_matches("cmd.exe", "powershell.exe", [])

    def test_contains(self):
        assert _field_matches("c:\\windows\\system32\\cmd.exe", "cmd.exe", ["contains"])

    def test_endswith(self):
        assert _field_matches("c:\\windows\\system32\\cmd.exe", "cmd.exe", ["endswith"])

    def test_startswith(self):
        assert _field_matches("c:\\windows\\system32", "c:\\windows", ["startswith"])

    def test_endswith_no_match(self):
        assert not _field_matches("c:\\windows\\system32\\cmd.exe", "powershell.exe", ["endswith"])


class TestEvaluateSelection:
    def test_single_field_match(self):
        event = {"Image": "powershell.exe", "EventID": "4688"}
        selection = {"Image": "powershell.exe"}
        assert _evaluate_selection(event, selection)

    def test_missing_field(self):
        event = {"EventID": "4688"}
        selection = {"Image": "powershell.exe"}
        assert not _evaluate_selection(event, selection)

    def test_list_values_or(self):
        event = {"Image": "cmd.exe"}
        selection = {"Image": ["powershell.exe", "cmd.exe"]}
        assert _evaluate_selection(event, selection)

    def test_list_values_no_match(self):
        event = {"Image": "notepad.exe"}
        selection = {"Image": ["powershell.exe", "cmd.exe"]}
        assert not _evaluate_selection(event, selection)

    def test_multiple_fields_and(self):
        event = {"Image": "powershell.exe", "EventID": "4688"}
        selection = {"Image": "powershell.exe", "EventID": "4688"}
        assert _evaluate_selection(event, selection)

    def test_multiple_fields_partial_mismatch(self):
        event = {"Image": "powershell.exe", "EventID": "4689"}
        selection = {"Image": "powershell.exe", "EventID": "4688"}
        assert not _evaluate_selection(event, selection)


class TestTokenizeCondition:
    def test_simple(self):
        tokens = _tokenize_condition("selection")
        assert tokens == ["selection"]

    def test_and(self):
        tokens = _tokenize_condition("selection and not filter")
        assert tokens == ["selection", "and", "not", "filter"]

    def test_parentheses(self):
        tokens = _tokenize_condition("(selection1 or selection2) and not filter")
        assert tokens == ["(", "selection1", "or", "selection2", ")", "and", "not", "filter"]


class TestEvaluateRule:
    def test_simple_match(self):
        rule = {
            "detection": {
                "selection": {"Image": "powershell.exe"},
                "condition": "selection",
            }
        }
        event = {"Image": "powershell.exe"}
        assert evaluate_rule(rule, event)

    def test_simple_no_match(self):
        rule = {
            "detection": {
                "selection": {"Image": "powershell.exe"},
                "condition": "selection",
            }
        }
        event = {"Image": "cmd.exe"}
        assert not evaluate_rule(rule, event)

    def test_selection_and_not_filter(self):
        rule = {
            "detection": {
                "selection": {"EventID": "4688"},
                "filter": {"Image": "svchost.exe"},
                "condition": "selection and not filter",
            }
        }
        assert evaluate_rule(rule, {"EventID": "4688", "Image": "powershell.exe"})
        assert not evaluate_rule(rule, {"EventID": "4688", "Image": "svchost.exe"})

    def test_undefined_selection_raises(self):
        rule = {
            "detection": {
                "selection": {"Image": "test.exe"},
                "condition": "nonexistent",
            }
        }
        with pytest.raises(ValueError, match="undefined selection"):
            evaluate_rule(rule, {"Image": "test.exe"})
