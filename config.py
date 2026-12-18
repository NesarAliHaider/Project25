"""Configuration settings for the Autonomous Purple Team Loop AI Agent."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class PurpleTeamConfig:
    """Central configuration loaded from environment variables with safe defaults."""

    # Local Ollama LLM settings (CPU-friendly defaults)
    ollama_url: str = os.environ.get("OLLAMA_URL", "http://localhost:11434/api/generate")
    ollama_model: str = os.environ.get("OLLAMA_MODEL", "qwen2.5-coder:7b")
    ollama_timeout_sec: int = int(os.environ.get("OLLAMA_TIMEOUT", "120"))
    ollama_temperature: float = float(os.environ.get("OLLAMA_TEMPERATURE", "0.1"))
    ollama_num_ctx: int = int(os.environ.get("OLLAMA_NUM_CTX", "4096"))

    # Execution environment: "docker" or "sandbox"
    execution_mode: str = os.environ.get("PURPLE_EXEC_MODE", "sandbox")
    target_container_name: str = os.environ.get("TARGET_CONTAINER", "purple-victim")
    command_timeout_sec: int = int(os.environ.get("COMMAND_TIMEOUT", "30"))

    # Paths
    base_dir: Path = Path(os.environ.get("PURPLE_BASE_DIR", ".")).resolve()
    sandbox_dir: Path = Path(os.environ.get("SANDBOX_DIR", "./sandbox_env")).resolve()
    telemetry_log_path: Path = Path(
        os.environ.get("TELEMETRY_LOG_PATH", "./logs/telemetry.jsonl")
    ).resolve()
    container_log_path: str = os.environ.get(
        "CONTAINER_LOG_PATH", "/var/log/purple_audit.jsonl"
    )
    sigma_output_dir: Path = Path(
        os.environ.get("SIGMA_OUTPUT_DIR", "./sigma_rules")
    ).resolve()

    # Purple loop settings
    max_retries: int = int(os.environ.get("PURPLE_MAX_RETRIES", "3"))
    telemetry_window_buffer_sec: float = float(
        os.environ.get("TELEMETRY_BUFFER_SEC", "2.0")
    )

    # Safety guardrails: substrings strictly forbidden in Red Team commands
    forbidden_command_patterns: tuple[str, ...] = field(
        default=(
            "rm -rf /",
            "rm -rf /*",
            ":(){ :|:& };:",
            "mkfs",
            "dd if=",
            "shutdown",
            "reboot",
            "halt",
            "poweroff",
            "init 0",
            "init 6",
            "> /dev/sda",
            "chmod -R 777 /",
            "chown -R",
            "wget http",
            "curl http",
            "nc -e",
            "bash -i >& /dev/tcp",
        )
    )


DEFAULT_CONFIG = PurpleTeamConfig()
