"""
Sigma rule matcher engine.

Evaluates Sigma detection logic against JSON log events using a simplified
but faithful implementation of the Sigma specification. Supports:
- Field matching with case-insensitive string comparison
- Modifiers: endswith, contains, startswith, all
- Boolean conditions: and, or, not
- Selection and filter references in the condition expression

This is intentionally kept simple and transparent. It does not attempt to
replicate the full Sigma processing pipeline (which would require pySigma
backends). Instead, it validates that the detection *logic* fires on the
expected telemetry, which is sufficient for a CI gate.
"""

from __future__ import annotations

import re
from typing import Any


def _normalize(value: Any) -> str:
    """Convert a value to a lowercase string for case-insensitive comparison."""
    if value is None:
        return ""
    return str(value).lower()


def _field_matches(
    event_value: str,
    pattern: str,
    modifiers: list[str],
) -> bool:
    """Check if an event field value matches a pattern with Sigma modifiers.

    Args:
        event_value: The normalized (lowercased) value from the log event.
        pattern: The normalized (lowercased) pattern from the Sigma rule.
        modifiers: List of Sigma field modifiers (e.g. ["contains", "all"]).

    Returns:
        True if the event value satisfies the pattern under the given modifiers.
    """
    if "endswith" in modifiers:
        return event_value.endswith(pattern)
    if "startswith" in modifiers:
        return event_value.startswith(pattern)
    if "contains" in modifiers:
        return pattern in event_value
    # Exact match (case-insensitive, already normalized)
    return event_value == pattern


def _parse_field_key(key: str) -> tuple[str, list[str]]:
    """Split a Sigma detection field key into the field name and modifiers.

    Example:
        "CommandLine|contains|all" -> ("CommandLine", ["contains", "all"])
        "Image|endswith"           -> ("Image", ["endswith"])
        "Image"                    -> ("Image", [])

    Args:
        key: The raw field key string from the Sigma detection block.

    Returns:
        A tuple of (field_name, list_of_modifiers).
    """
    parts = key.split("|")
    return parts[0], parts[1:]


def _evaluate_selection(
    event: dict[str, Any],
    selection: dict[str, Any],
) -> bool:
    """Evaluate a single Sigma selection block against a log event.

    A selection is a dictionary of field conditions. All field conditions
    within a single selection must match (implicit AND between fields).
    When a field maps to a list, any value in the list matching is
    sufficient (implicit OR within a field), unless the 'all' modifier
    is present (then every value must match).

    Args:
        event: The log event as a flat dictionary.
        selection: One Sigma selection block from the detection section.

    Returns:
        True if the event satisfies all conditions in the selection.
    """
    for key, expected in selection.items():
        field_name, modifiers = _parse_field_key(key)
        event_value = _normalize(event.get(field_name))

        # If the field is missing from the event and a value is expected, fail
        if field_name not in event and expected is not None:
            return False

        # Normalize expected to a list for uniform handling
        if not isinstance(expected, list):
            expected = [expected]

        patterns = [_normalize(v) for v in expected]

        if "all" in modifiers:
            # Every pattern must match (AND within a list)
            if not all(_field_matches(event_value, p, modifiers) for p in patterns):
                return False
        else:
            # At least one pattern must match (OR within a list)
            if not any(_field_matches(event_value, p, modifiers) for p in patterns):
                return False

    return True


def _tokenize_condition(condition: str) -> list[str]:
    """Tokenize a Sigma condition string into logical components.

    Handles: identifiers, 'and', 'or', 'not', parentheses.

    Args:
        condition: The raw condition string from the Sigma rule.

    Returns:
        List of tokens.
    """
    # Match words (identifiers, keywords) and parentheses
    tokens = re.findall(r"\(|\)|[\w]+", condition)
    return tokens


def evaluate_rule(
    rule: dict[str, Any],
    event: dict[str, Any],
) -> bool:
    """Evaluate a Sigma rule's detection logic against a single log event.

    Parses the detection section, resolves named selections, and evaluates
    the condition expression using recursive descent.

    Args:
        rule: The parsed Sigma rule as a dictionary (from YAML).
        event: The log event as a flat dictionary (from JSON).

    Returns:
        True if the rule's condition matches the event.

    Raises:
        ValueError: If the condition references an undefined selection.
    """
    detection = rule.get("detection", {})
    condition = detection.get("condition", "")

    # Build a lookup of named selections (everything except 'condition')
    selections: dict[str, dict[str, Any]] = {}
    for name, block in detection.items():
        if name == "condition":
            continue
        if isinstance(block, dict):
            selections[name] = block
        elif isinstance(block, list):
            # A list of selection dictionaries means OR between them
            selections[name] = block

    tokens = _tokenize_condition(condition)
    pos = [0]  # Mutable index for recursive descent

    def parse_or() -> bool:
        """Parse OR expressions (lowest precedence)."""
        result = parse_and()
        while pos[0] < len(tokens) and tokens[pos[0]] == "or":
            pos[0] += 1
            right = parse_and()
            result = result or right
        return result

    def parse_and() -> bool:
        """Parse AND expressions."""
        result = parse_not()
        while pos[0] < len(tokens) and tokens[pos[0]] == "and":
            pos[0] += 1
            right = parse_not()
            result = result and right
        return result

    def parse_not() -> bool:
        """Parse NOT prefix."""
        if pos[0] < len(tokens) and tokens[pos[0]] == "not":
            pos[0] += 1
            return not parse_not()
        return parse_primary()

    def parse_primary() -> bool:
        """Parse primary expressions: parenthesized groups or selection names."""
        if pos[0] >= len(tokens):
            return False

        token = tokens[pos[0]]

        if token == "(":
            pos[0] += 1
            result = parse_or()
            if pos[0] < len(tokens) and tokens[pos[0]] == ")":
                pos[0] += 1
            return result

        # Must be a selection identifier
        pos[0] += 1

        # Handle "1 of selection_*" and "all of selection_*" patterns
        if token in ("1", "all") and pos[0] < len(tokens) and tokens[pos[0]] == "of":
            pos[0] += 1  # skip "of"
            if pos[0] < len(tokens):
                pattern = tokens[pos[0]]
                pos[0] += 1
                # Find matching selections
                if pattern.endswith("*"):
                    prefix = pattern[:-1]
                    matching = {
                        k: v for k, v in selections.items() if k.startswith(prefix)
                    }
                elif pattern == "them":
                    matching = selections
                else:
                    matching = {pattern: selections.get(pattern, {})}

                if token == "1":
                    return any(
                        _eval_selection_value(event, v)
                        for v in matching.values()
                    )
                else:  # "all"
                    return all(
                        _eval_selection_value(event, v)
                        for v in matching.values()
                    )
            return False

        if token not in selections:
            raise ValueError(
                f"Condition references undefined selection '{token}'. "
                f"Available: {list(selections.keys())}"
            )
        return _eval_selection_value(event, selections[token])

    return parse_or()


def _eval_selection_value(
    event: dict[str, Any],
    selection_value: Any,
) -> bool:
    """Evaluate a selection value that may be a dict or list of dicts.

    Args:
        event: The log event.
        selection_value: Either a dict (single selection) or a list of dicts
            (OR between multiple selection blocks).

    Returns:
        True if the event matches the selection.
    """
    if isinstance(selection_value, list):
        # List of selection dicts: OR between them
        return any(_evaluate_selection(event, s) for s in selection_value)
    if isinstance(selection_value, dict):
        return _evaluate_selection(event, selection_value)
    return False
