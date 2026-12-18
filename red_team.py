"""Red Team module: generates safe atomic attack commands via LLM and executes them."""

from __future__ import annotations

import getpass
import json
import logging
import os
import shlex
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from config import DEFAULT_CONFIG, PurpleTeamConfig
from llm_client import LLMParseError, OllamaClient

logger = logging.getLogger(__name__)

RED_TEAM_SYSTEM_PROMPT = """You are a Senior Red Team Engineer simulating MITRE ATT&CK techniques safely on Linux.
Output ONLY a valid JSON object with these exact keys:
{
  "technique_id": "MITRE ID",
  "command": "single safe, non-destructive Linux shell command",
  "description": "brief explanation of what the command simulates"
}
Rules:
- Command MUST be non-destructive, read-only or harmlessly scoped to /tmp or current directory.
- NEVER use rm -rf, mkfs, dd, shutdown, reboot, network exfiltration, or privilege escalation.
- Keep it concise and runnable with /bin/sh -c.
- No markdown fences, no extra text outside JSON."""


@dataclass
class AttackExecutionResult:
    """Result of executing a simulated Red Team command."""

    technique_id: str
    command: str
    description: str
    start_time: float
    end_time: float
    start_iso: str
    end_iso: str
    exit_code: int
    stdout: str
    stderr: str
    execution_mode: str
    success: bool


class SafetyViolationError(Exception):
    """Raised when a generated command matches a forbidden destructive pattern."""


class RedTeamAgent:
    """Generates and safely executes MITRE ATT&CK atomic simulations."""

    def __init__(
        self,
        llm_client: OllamaClient,
        config: PurpleTeamConfig = DEFAULT_CONFIG,
    ) -> None:
        self.llm = llm_client
        self.config = config

    def generate_attack_command(self, technique_id: str) -> tuple[str, str]:
        """Ask the local LLM for a safe atomic command for the given MITRE ATT&CK ID."""
        prompt = (
            f"Generate a safe, non-destructive Linux simulation command for MITRE ATT&CK "
            f"technique {technique_id}. Return JSON only."
        )
        raw_response = self.llm.generate(prompt=prompt, system_prompt=RED_TEAM_SYSTEM_PROMPT)
        data = self.llm.extract_json(raw_response)

        command = str(data.get("command", "")).strip()
        description = str(data.get("description", "Atomic simulation")).strip()
        if not command:
            raise LLMParseError("LLM returned an empty 'command' field.")

        self._validate_command_safety(command)
        return command, description

    def _validate_command_safety(self, command: str) -> None:
        """Ensure the generated command does not contain destructive patterns."""
        lowered = command.lower()
        for pattern in self.config.forbidden_command_patterns:
            if pattern in lowered:
                raise SafetyViolationError(
                    f"Command blocked by safety policy (matched '{pattern}'): {command}"
                )

    def execute_attack(self, technique_id: str) -> AttackExecutionResult:
        """Generate and execute the simulation command in the configured environment."""
        command, description = self.generate_attack_command(technique_id)
        logger.info("[Red Team] Technique %s | Command: %s", technique_id, command)

        mode = self.config.execution_mode.lower()
        start_time = time.time()
        start_iso = datetime.fromtimestamp(start_time, tz=timezone.utc).isoformat()

        if mode == "docker":
            exit_code, stdout, stderr = self._run_in_docker(command, technique_id)
        elif mode == "sandbox":
            exit_code, stdout, stderr = self._run_in_sandbox(command, technique_id)
        else:
            raise ValueError(f"Unsupported execution_mode: {self.config.execution_mode}")

        end_time = time.time()
        end_iso = datetime.fromtimestamp(end_time, tz=timezone.utc).isoformat()

        success = exit_code == 0
        logger.info(
            "[Red Team] Completed with exit_code=%d in %.2fs",
            exit_code,
            end_time - start_time,
        )
        return AttackExecutionResult(
            technique_id=technique_id,
            command=command,
            description=description,
            start_time=start_time,
            end_time=end_time,
            start_iso=start_iso,
            end_iso=end_iso,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            execution_mode=mode,
            success=success,
        )

    def _run_in_docker(self, command: str, technique_id: str) -> tuple[int, str, str]:
        """Execute command inside the target Docker container and log audit telemetry."""
        container = self.config.target_container_name
        log_path = self.config.container_log_path

        # Wrap execution to emit structured JSONL process telemetry inside the container
        quoted_cmd = shlex.quote(command)
        wrapped_script = (
            f"mkdir -p $(dirname {shlex.quote(log_path)}) && "
            f"TS=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ 2>/dev/null || date -u +%Y-%m-%dT%H:%M:%SZ); "
            f"/bin/sh -c {quoted_cmd}; RC=$?; "
            f"printf '{{\"timestamp\":\"%s\",\"event_type\":\"process_creation\","
            f"\"technique_id\":\"%s\",\"Image\":\"/bin/sh\",\"ParentImage\":\"/usr/bin/dockerd\","
            f"\"User\":\"%s\",\"CurrentDirectory\":\"%s\",\"CommandLine\":%s,\"ExitCode\":%d}}\\n' "
            f"\"$TS\" {shlex.quote(technique_id)} \"$(whoami)\" \"$(pwd)\" "
            f"$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' {quoted_cmd} "
            f"2>/dev/null || printf '\"%s\"' \"$(printf '%s' {quoted_cmd} | sed 's/\"/\\\\\"/g')\") "
            f"\"$RC\" >> {shlex.quote(log_path)}; "
            f"exit $RC"
        )

        docker_cmd = ["docker", "exec", container, "/bin/sh", "-c", wrapped_script]
        try:
            proc = subprocess.run(
                docker_cmd,
                capture_output=True,
                text=True,
                timeout=self.config.command_timeout_sec,
            )
            return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
        except subprocess.TimeoutExpired:
            return 124, "", f"Docker command timed out after {self.config.command_timeout_sec}s"
        except FileNotFoundError:
            return 127, "", "Docker CLI not found in PATH."

    def _run_in_sandbox(self, command: str, technique_id: str) -> tuple[int, str, str]:
        """Execute command inside a local sandbox directory and record structured telemetry."""
        sandbox_dir: Path = self.config.sandbox_dir
        sandbox_dir.mkdir(parents=True, exist_ok=True)
        self.config.telemetry_log_path.parent.mkdir(parents=True, exist_ok=True)

        # Extract primary binary for realistic Image field
        tokens = shlex.split(command)
        primary_bin = tokens[0] if tokens else "/bin/sh"
        resolved_bin = self._resolve_binary_path(primary_bin)

        ts_iso = datetime.now(tz=timezone.utc).isoformat()
        try:
            proc = subprocess.run(
                ["/bin/sh", "-c", command],
                cwd=str(sandbox_dir),
                capture_output=True,
                text=True,
                timeout=self.config.command_timeout_sec,
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(sandbox_dir)},
            )
            exit_code = proc.returncode
            stdout = proc.stdout.strip()
            stderr = proc.stderr.strip()
        except subprocess.TimeoutExpired:
            exit_code = 124
            stdout = ""
            stderr = f"Sandbox command timed out after {self.config.command_timeout_sec}s"

        telemetry_record = {
            "timestamp": ts_iso,
            "epoch": time.time(),
            "event_type": "process_creation",
            "technique_id": technique_id,
            "Image": resolved_bin,
            "CommandLine": f"/bin/sh -c {command}",
            "OriginalCommand": command,
            "ParentImage": "/usr/bin/python3",
            "User": getpass.getuser(),
            "CurrentDirectory": str(sandbox_dir),
            "ExitCode": exit_code,
        }

        with self.config.telemetry_log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(telemetry_record) + "\n")

        return exit_code, stdout, stderr

    @staticmethod
    def _resolve_binary_path(binary: str) -> str:
        """Best-effort resolution of a binary name to an absolute Linux path."""
        if binary.startswith("/"):
            return binary
        for prefix in ("/usr/bin", "/bin", "/usr/sbin", "/sbin"):
            candidate = Path(prefix) / binary
            if candidate.exists():
                return str(candidate)
        return f"/usr/bin/{binary}"
