"""Verifier module: pure-Python Sigma detection engine to verify True Positive alerts."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class VerificationResult:
    """Outcome of testing a Sigma rule against captured telemetry."""

    passed: bool
    matched_events: list[dict[str, Any]]
    total_events: int
    error_reason: str


class SigmaVerifier:
    """Evaluates Sigma detection logic against normalized JSON telemetry events."""

    def verify(
        self,
        sigma_rule: dict[str, Any],
        telemetry_events: list[dict[str, Any]],
    ) -> VerificationResult:
        """Test whether the Sigma rule triggers on at least one captured telemetry event."""
        if not telemetry_events:
            return VerificationResult(
                passed=False,
                matched_events=[],
                total_events=0,
                error_reason="No telemetry events were captured during the attack window.",
            )

        detection = sigma_rule.get("detection", {})
        condition = str(detection.get("condition", "")).strip()
        selections = {k: v for k, v in detection.items() if k != "condition"}

        matched: list[dict[str, Any]] = []
        try:
            for event in telemetry_events:
                if self._evaluate_condition(condition, selections, event):
                    matched.append(event)
        except Exception as exc:  # noqa: BLE001
            return VerificationResult(
                passed=False,
                matched_events=[],
                total_events=len(telemetry_events),
                error_reason=f"Detection evaluation error: {exc}",
            )

        if matched:
            return VerificationResult(
                passed=True,
                matched_events=matched,
                total_events=len(telemetry_events),
                error_reason="",
            )

        available_fields = sorted({k for ev in telemetry_events for k in ev.keys()})
        sample_cmd = telemetry_events[0].get("CommandLine", "")
        return VerificationResult(
            passed=False,
            matched_events=[],
            total_events=len(telemetry_events),
            error_reason=(
                f"0 of {len(telemetry_events)} telemetry events matched the Sigma rule. "
                f"Available fields: {available_fields}. "
                f"Sample CommandLine: {sample_cmd!r}. "
                "Adjust field names or |contains/|startswith patterns to match the telemetry."
            ),
        )

    def _evaluate_condition(
        self,
        condition: str,
        selections: dict[str, Any],
        event: dict[str, Any],
    ) -> bool:
        """Evaluate a Sigma boolean condition expression against a single event."""
        # Expand '1 of <pattern>' / 'all of <pattern>'
        expr = self._expand_quantifiers(condition, selections, event)

        # Replace selection names with boolean literals
        # Sort longest-first to avoid partial substring replacement
        for sel_name in sorted(selections.keys(), key=len, reverse=True):
            pattern = rf"\b{re.escape(sel_name)}\b"
            if re.search(pattern, expr):
                result = self._match_selection(selections[sel_name], event)
                expr = re.sub(pattern, str(result), expr)

        # Normalize logical operators for safe Python boolean evaluation
        expr = re.sub(r"\band\b", " and ", expr, flags=re.IGNORECASE)
        expr = re.sub(r"\bor\b", " or ", expr, flags=re.IGNORECASE)
        expr = re.sub(r"\bnot\b", " not ", expr, flags=re.IGNORECASE)

        # Strict whitelist check before eval
        sanitized = re.sub(r"\b(True|False|and|or|not)\b|[()\s]", "", expr)
        if sanitized:
            raise ValueError(f"Unsupported tokens in Sigma condition: {sanitized!r}")

        return bool(eval(expr, {"__builtins__": {}}, {}))  # noqa: S307

    def _expand_quantifiers(
        self,
        condition: str,
        selections: dict[str, Any],
        event: dict[str, Any],
    ) -> str:
        """Resolve '1 of them', 'all of them', '1 of sel*', 'all of sel*'."""
        quant_re = re.compile(r"\b(1|all)\s+of\s+(them|[A-Za-z0-9_]+\*?)\b", re.IGNORECASE)

        def _replace(match: re.Match[str]) -> str:
            quantifier = match.group(1).lower()
            target = match.group(2)
            if target.lower() == "them":
                keys = list(selections.keys())
            elif target.endswith("*"):
                prefix = target[:-1]
                keys = [k for k in selections if k.startswith(prefix)]
            else:
                keys = [target] if target in selections else []

            results = [self._match_selection(selections[k], event) for k in keys]
            if not results:
                return "False"
            return str(all(results) if quantifier == "all" else any(results))

        return quant_re.sub(_replace, condition)

    def _match_selection(self, selection_block: Any, event: dict[str, Any]) -> bool:
        """Match a Sigma selection (dict = AND across fields, list of dicts = OR)."""
        if isinstance(selection_block, list):
            return any(self._match_selection(item, event) for item in selection_block)

        if not isinstance(selection_block, dict):
            return False

        for field_spec, expected in selection_block.items():
            if not self._match_field(str(field_spec), expected, event):
                return False
        return True

    def _match_field(self, field_spec: str, expected: Any, event: dict[str, Any]) -> bool:
        """Match a single field specification (with optional Sigma modifiers) against event."""
        parts = field_spec.split("|")
        field_name = parts[0]
        modifiers = [m.lower() for m in parts[1:]]

        if field_name not in event:
            return False

        actual_val = str(event[field_name])
        expected_list = expected if isinstance(expected, list) else [expected]
        require_all = "all" in modifiers

        outcomes = [
            self._match_single_value(actual_val, str(exp), modifiers)
            for exp in expected_list
        ]
        return all(outcomes) if require_all else any(outcomes)

    @staticmethod
    def _match_single_value(actual: str, expected: str, modifiers: list[str]) -> bool:
        """Evaluate a single expected value with Sigma string/regex modifiers."""
        if "re" in modifiers:
            return re.search(expected, actual) is not None

        actual_cmp = actual.lower()
        expected_cmp = expected.lower()

        if "contains" in modifiers:
            return expected_cmp in actual_cmp
        if "startswith" in modifiers:
            return actual_cmp.startswith(expected_cmp)
        if "endswith" in modifiers:
            return actual_cmp.endswith(expected_cmp)

        return actual_cmp == expected_cmp
