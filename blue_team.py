"""Blue Team module: generates and self-heals Sigma detection rules in strict YAML."""

from __future__ import annotations

import logging
import re
import uuid
from datetime import date
from typing import Any

import yaml

from config import DEFAULT_CONFIG, PurpleTeamConfig
from llm_client import LLMParseError, OllamaClient

logger = logging.getLogger(__name__)

BLUE_TEAM_SYSTEM_PROMPT = """You are a Senior Blue Team Detection Engineer writing Sigma rules in strict YAML.
Output ONLY valid YAML for a Sigma rule. No markdown fences, no commentary.
Required fields:
- title
- id (UUIDv4)
- status: experimental
- description
- author: Autonomous Purple Team Agent
- date: YYYY-MM-DD
- tags: (e.g. attack.discovery, attack.t1082)
- logsource:
    category: process_creation
    product: linux
- detection:
    selection:
      CommandLine|contains:
        - '...'
    condition: selection
- falsepositives:
    - Legitimate administrative activity
- level: medium

CRITICAL:
- Match ONLY fields present in the provided telemetry JSON (Image, CommandLine, ParentImage, User, CurrentDirectory).
- Use Sigma modifiers like |contains, |startswith, |endswith accurately.
- Keep detection values faithful to the observed telemetry."""


class BlueTeamAgent:
    """Generates, validates, and repairs Sigma YAML rules using the local LLM."""

    REQUIRED_TOP_LEVEL_KEYS = ("title", "logsource", "detection", "level")

    def __init__(
        self,
        llm_client: OllamaClient,
        config: PurpleTeamConfig = DEFAULT_CONFIG,
    ) -> None:
        self.llm = llm_client
        self.config = config

    def generate_sigma_rule(self, technique_id: str, telemetry_json: str) -> str:
        """Generate an initial Sigma YAML rule from captured telemetry."""
        prompt = (
            f"MITRE ATT&CK Technique: {technique_id}\n"
            f"Today's Date: {date.today().isoformat()}\n"
            f"Captured Telemetry JSON:\n{telemetry_json}\n\n"
            "Write a valid Sigma YAML rule that detects this activity."
        )
        raw = self.llm.generate(prompt=prompt, system_prompt=BLUE_TEAM_SYSTEM_PROMPT)
        return self._clean_and_ensure_metadata(raw, technique_id)

    def repair_sigma_rule(
        self,
        previous_yaml: str,
        error_feedback: str,
        telemetry_json: str,
        technique_id: str,
    ) -> str:
        """Feed validation or detection errors back to the LLM to self-correct the rule."""
        prompt = (
            f"MITRE ATT&CK Technique: {technique_id}\n"
            f"Your previous Sigma YAML rule failed with this error:\n{error_feedback}\n\n"
            f"Previous YAML:\n{previous_yaml}\n\n"
            f"Captured Telemetry JSON:\n{telemetry_json}\n\n"
            "Fix the Sigma YAML rule so it passes YAML validation AND matches the telemetry. "
            "Output ONLY valid YAML."
        )
        raw = self.llm.generate(prompt=prompt, system_prompt=BLUE_TEAM_SYSTEM_PROMPT)
        return self._clean_and_ensure_metadata(raw, technique_id)

    def _clean_and_ensure_metadata(self, raw_response: str, technique_id: str) -> str:
        """Strip markdown fences and ensure standard metadata fields exist if parseable."""
        cleaned = self.llm.strip_markdown_fences(raw_response)
        if "title:" in cleaned and not cleaned.lstrip().startswith(("title:", "---")):
            cleaned = cleaned[cleaned.find("title:") :]

        try:
            parsed = yaml.safe_load(cleaned)
        except yaml.YAMLError:
            # Return raw cleaned text so validator reports exact YAML syntax error to self-heal loop
            return cleaned

        if isinstance(parsed, dict):
            parsed.setdefault("id", str(uuid.uuid4()))
            parsed.setdefault("status", "experimental")
            parsed.setdefault("date", date.today().isoformat())
            if "tags" not in parsed:
                parsed["tags"] = [f"attack.{technique_id.lower()}"]
            return yaml.safe_dump(parsed, sort_keys=False, default_flow_style=False)

        return cleaned

    def validate_sigma_yaml(self, yaml_text: str) -> tuple[bool, dict[str, Any] | None, str]:
        """Validate YAML syntax and Sigma rule structure."""
        try:
            rule = yaml.safe_load(yaml_text)
        except yaml.YAMLError as exc:
            return False, None, f"YAML syntax error: {exc}"

        if not isinstance(rule, dict):
            return False, None, "Sigma rule root must be a YAML mapping/dictionary."

        missing = [k for k in self.REQUIRED_TOP_LEVEL_KEYS if k not in rule]
        if missing:
            return False, None, f"Missing required Sigma keys: {', '.join(missing)}"

        detection = rule.get("detection")
        if not isinstance(detection, dict):
            return False, None, "'detection' must be a YAML mapping."

        condition = detection.get("condition")
        if not isinstance(condition, str) or not condition.strip():
            return False, None, "'detection.condition' must be a non-empty string."

        selection_keys = [k for k in detection.keys() if k != "condition"]
        if not selection_keys:
            return False, None, "'detection' must define at least one selection block."

        # Verify identifiers referenced in condition exist (unless wildcard/them)
        cond_tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_*]*", condition)
        reserved = {"and", "or", "not", "of", "them", "all", "1"}
        for token in cond_tokens:
            if token.lower() in reserved or token.isdigit():
                continue
            if "*" in token:
                prefix = token.rstrip("*")
                if not any(sk.startswith(prefix) for sk in selection_keys):
                    return (
                        False,
                        None,
                        f"Condition wildcard '{token}' matches no selection keys ({selection_keys}).",
                    )
            elif token not in selection_keys:
                return (
                    False,
                    None,
                    f"Condition references undefined selection '{token}'. Available: {selection_keys}",
                )

        return True, rule, "Valid Sigma YAML structure."
