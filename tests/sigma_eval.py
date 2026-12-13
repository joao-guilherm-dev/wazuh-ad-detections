#!/usr/bin/env python3
"""A small, dependency-light Sigma evaluator.

It supports exactly the subset of Sigma used by the rules in rules/sigma/:
field equality, the |contains / |startswith / |endswith modifiers, the |all
list modifier, value lists (OR), and conditions built from the selection names
with: and, or, not, parentheses, "1 of <prefix>*" and "all of <prefix>*".

String matching is case-insensitive, matching Sigma's default behaviour. This is
a test/verification aid, not a full Sigma engine.
"""
from __future__ import annotations

import fnmatch
import re
from typing import Any, Dict, List


# --------------------------- selection matching ---------------------------

def _as_str(value: Any) -> str:
    return str(value)


def _match_scalar(event_value: Any, expected: Any, modifiers: List[str]) -> bool:
    if event_value is None:
        return False
    ev = _as_str(event_value).lower()
    exp = _as_str(expected).lower()
    if "contains" in modifiers:
        return exp in ev
    if "startswith" in modifiers:
        return ev.startswith(exp)
    if "endswith" in modifiers:
        return ev.endswith(exp)
    return ev == exp


def _match_field(event: Dict[str, Any], key: str, expected: Any) -> bool:
    parts = key.split("|")
    field = parts[0]
    modifiers = parts[1:]
    event_value = event.get(field)

    if isinstance(expected, list):
        results = [_match_scalar(event_value, item, modifiers) for item in expected]
        # |all  -> every value must match (AND); otherwise any value (OR)
        return all(results) if "all" in modifiers else any(results)
    return _match_scalar(event_value, expected, modifiers)


def _match_selection(event: Dict[str, Any], selection: Any) -> bool:
    # A selection is a map (AND over its keys) or a list of maps (OR).
    if isinstance(selection, list):
        return any(_match_selection(event, item) for item in selection)
    if isinstance(selection, dict):
        return all(_match_field(event, k, v) for k, v in selection.items())
    raise ValueError(f"unsupported selection type: {type(selection)!r}")


# --------------------------- condition parsing ---------------------------

_TOKEN_RE = re.compile(r"\(|\)|\b(?:and|or|not|of|them)\b|[\w*]+|\d+", re.IGNORECASE)


def _tokenize(condition: str) -> List[str]:
    return _TOKEN_RE.findall(condition)


class _Parser:
    def __init__(self, tokens: List[str], names: Dict[str, bool]):
        self.tokens = tokens
        self.pos = 0
        self.names = names  # selection name -> matched bool

    def _peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _next(self):
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> bool:
        value = self._parse_or()
        if self.pos != len(self.tokens):
            raise ValueError(f"unexpected token: {self._peek()!r}")
        return value

    def _parse_or(self) -> bool:
        value = self._parse_and()
        while (tok := self._peek()) and tok.lower() == "or":
            self._next()
            value = self._parse_and() or value
        return value

    def _parse_and(self) -> bool:
        value = self._parse_not()
        while (tok := self._peek()) and tok.lower() == "and":
            self._next()
            value = self._parse_not() and value
        return value

    def _parse_not(self) -> bool:
        tok = self._peek()
        if tok and tok.lower() == "not":
            self._next()
            return not self._parse_not()
        return self._parse_atom()

    def _parse_atom(self) -> bool:
        tok = self._peek()
        if tok == "(":
            self._next()
            value = self._parse_or()
            if self._next() != ")":
                raise ValueError("missing closing parenthesis")
            return value
        if tok and tok.lower() in ("1", "all"):
            return self._parse_quantifier()
        # bare selection name
        return self._resolve_name(self._next())

    def _parse_quantifier(self) -> bool:
        quant = self._next().lower()          # '1' or 'all'
        of = self._next()
        if of.lower() != "of":
            raise ValueError(f"expected 'of', got {of!r}")
        target = self._next()                 # 'them' or a 'prefix*' pattern
        if target.lower() == "them":
            matches = list(self.names.values())
        else:
            matches = [v for n, v in self.names.items() if fnmatch.fnmatch(n, target)]
        if not matches:
            raise ValueError(f"no selections match {target!r}")
        return all(matches) if quant == "all" else any(matches)

    def _resolve_name(self, name: str) -> bool:
        if name not in self.names:
            raise ValueError(f"unknown selection {name!r}")
        return self.names[name]


def rule_matches(detection: Dict[str, Any], event: Dict[str, Any]) -> bool:
    """Return True if the Sigma `detection` block fires for `event`."""
    condition = detection["condition"]
    if isinstance(condition, list):
        raise ValueError("aggregated/multi conditions are not supported")
    names = {
        name: _match_selection(event, block)
        for name, block in detection.items()
        if name != "condition"
    }
    return _Parser(_tokenize(condition), names).parse()
