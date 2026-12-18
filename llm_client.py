"""Raw Python Ollama API client with strict JSON/YAML extraction and error handling."""

from __future__ import annotations

import json
import logging
import re
from typing import Any

import requests
import yaml

from config import DEFAULT_CONFIG, PurpleTeamConfig

logger = logging.getLogger(__name__)


class LLMClientError(Exception):
    """Raised when the Ollama API call fails."""


class LLMParseError(Exception):
    """Raised when the LLM output cannot be parsed into valid JSON or YAML."""


class OllamaClient:
    """Minimal, framework-free wrapper around Ollama's /api/generate endpoint."""

    def __init__(self, config: PurpleTeamConfig = DEFAULT_CONFIG) -> None:
        self.config = config
        self.session = requests.Session()

    def generate(
        self,
        prompt: str,
        system_prompt: str,
        temperature: float | None = None,
    ) -> str:
        """Send a prompt to local Ollama and return the raw text response."""
        payload: dict[str, Any] = {
            "model": self.config.ollama_model,
            "prompt": prompt,
            "system": system_prompt,
            "stream": False,
            "options": {
                "temperature": (
                    self.config.ollama_temperature
                    if temperature is None
                    else temperature
                ),
                "num_ctx": self.config.ollama_num_ctx,
            },
        }

        logger.debug("Calling Ollama (%s) at %s", self.config.ollama_model, self.config.ollama_url)
        try:
            response = self.session.post(
                self.config.ollama_url,
                json=payload,
                timeout=self.config.ollama_timeout_sec,
            )
            response.raise_for_status()
        except requests.exceptions.ConnectionError as exc:
            raise LLMClientError(
                f"Cannot connect to Ollama at {self.config.ollama_url}. "
                "Ensure Ollama is running (`ollama serve`)."
            ) from exc
        except requests.exceptions.Timeout as exc:
            raise LLMClientError(
                f"Ollama request timed out after {self.config.ollama_timeout_sec}s."
            ) from exc
        except requests.exceptions.RequestException as exc:
            raise LLMClientError(f"Ollama HTTP request failed: {exc}") from exc

        try:
            data = response.json()
        except ValueError as exc:
            raise LLMClientError(f"Ollama returned non-JSON HTTP body: {response.text[:200]}") from exc

        if "error" in data:
            raise LLMClientError(f"Ollama API error: {data['error']}")

        text = data.get("response", "")
        if not isinstance(text, str) or not text.strip():
            raise LLMClientError("Ollama returned an empty response.")

        return text.strip()

    @staticmethod
    def strip_markdown_fences(text: str) -> str:
        """Remove markdown code fences (e.g. ```json, ```yaml, ```) cleanly."""
        cleaned = text.strip()
        fenced_match = re.search(
            r"```(?:json|yaml|yml|bash|sh)?\s*\n(.*?)```",
            cleaned,
            flags=re.DOTALL | re.IGNORECASE,
        )
        if fenced_match:
            return fenced_match.group(1).strip()

        # Fallback: strip stray leading/trailing backtick lines
        lines = cleaned.splitlines()
        if lines and lines[0].strip().startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        return "\n".join(lines).strip()

    @classmethod
    def extract_json(cls, raw_text: str) -> dict[str, Any]:
        """Extract and parse a JSON object from LLM output."""
        cleaned = cls.strip_markdown_fences(raw_text)

        # Locate outermost JSON object if LLM added surrounding prose
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end != -1 and end > start:
            cleaned = cleaned[start : end + 1]

        try:
            parsed = json.loads(cleaned)
        except json.JSONDecodeError as exc:
            raise LLMParseError(
                f"Failed to parse JSON from LLM output: {exc}. Raw snippet: {raw_text[:250]}"
            ) from exc

        if not isinstance(parsed, dict):
            raise LLMParseError(f"Expected JSON object, got {type(parsed).__name__}.")

        return parsed

    @classmethod
    def extract_yaml(cls, raw_text: str) -> str:
        """Extract clean YAML text from LLM output and verify it parses."""
        cleaned = cls.strip_markdown_fences(raw_text)

        # Strip common YAML document separator chatter before 'title:' if present
        if "title:" in cleaned and not cleaned.lstrip().startswith(("title:", "---")):
            idx = cleaned.find("title:")
            cleaned = cleaned[idx:]

        try:
            parsed = yaml.safe_load(cleaned)
        except yaml.YAMLError as exc:
            raise LLMParseError(
                f"Failed to parse YAML from LLM output: {exc}. Raw snippet: {cleaned[:250]}"
            ) from exc

        if not isinstance(parsed, dict):
            raise LLMParseError(
                f"Expected YAML mapping at root, got {type(parsed).__name__}."
            )

        return cleaned
