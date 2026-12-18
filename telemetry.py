"""Telemetry collection module: gathers and normalizes logs from the attack window."""

from __future__ import annotations

import json
import logging
import subprocess
from datetime import datetime, timezone
from typing import Any

from config import DEFAULT_CONFIG, PurpleTeamConfig

logger = logging.getLogger(__name__)


class TelemetryCollector:
    """Collects, filters, and normalizes execution telemetry into Sigma-ready JSON."""

    def __init__(self, config: PurpleTeamConfig = DEFAULT_CONFIG) -> None:
        self.config = config

    def collect(self, start_time: float, end_time: float) -> list[dict[str, Any]]:
        """Collect telemetry events within [start_time - buffer, end_time + buffer]."""
        buf = self.config.telemetry_window_buffer_sec
        window_start = start_time - buf
        window_end = end_time + buf

        mode = self.config.execution_mode.lower()
        if mode == "docker":
            raw_lines = self._read_docker_logs()
        else:
            raw_lines = self._read_local_logs()

        events: list[dict[str, Any]] = []
        for line in raw_lines:
            line = line.strip()
            if not line:
                continue
            parsed = self._parse_line(line)
            if parsed is None:
                continue

            event_epoch = self._extract_epoch(parsed)
            if event_epoch is None or (window_start <= event_epoch <= window_end):
                events.append(self._normalize_event(parsed))

        logger.info(
            "[Telemetry] Collected %d event(s) in window [%.2f, %.2f]",
            len(events),
            window_start,
            window_end,
        )
        return events

    def _read_docker_logs(self) -> list[str]:
        """Fetch JSONL telemetry from the target Docker container."""
        cmd = [
            "docker",
            "exec",
            self.config.target_container_name,
            "/bin/sh",
            "-c",
            f"cat {self.config.container_log_path} 2>/dev/null || true",
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            if proc.returncode == 0 and proc.stdout:
                return proc.stdout.splitlines()
        except (subprocess.SubprocessError, FileNotFoundError) as exc:
            logger.warning("Failed to read Docker telemetry: %s", exc)
        return []

    def _read_local_logs(self) -> list[str]:
        """Read telemetry lines from the local JSONL log file."""
        path = self.config.telemetry_log_path
        if not path.exists():
            logger.warning("Local telemetry file does not exist: %s", path)
            return []
        return path.read_text(encoding="utf-8", errors="replace").splitlines()

    @staticmethod
    def _parse_line(line: str) -> dict[str, Any] | None:
        """Parse a JSONL line or fallback plain-text log line."""
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            pass
        return {"raw_log": line, "CommandLine": line}

    @staticmethod
    def _extract_epoch(event: dict[str, Any]) -> float | None:
        """Extract Unix epoch timestamp from 'epoch' or ISO8601 'timestamp'."""
        if isinstance(event.get("epoch"), (int, float)):
            return float(event["epoch"])

        ts = event.get("timestamp")
        if isinstance(ts, str):
            try:
                normalized = ts.replace("Z", "+00:00")
                dt = datetime.fromisoformat(normalized)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.timestamp()
            except ValueError:
                return None
        return None

    @staticmethod
    def _normalize_event(event: dict[str, Any]) -> dict[str, Any]:
        """Normalize event keys to standard Sigma Linux process_creation schema."""
        return {
            "timestamp": event.get("timestamp", ""),
            "event_type": event.get("event_type", "process_creation"),
            "technique_id": event.get("technique_id", ""),
            "Image": event.get("Image", "/bin/sh"),
            "CommandLine": event.get("CommandLine", event.get("raw_log", "")),
            "ParentImage": event.get("ParentImage", ""),
            "User": event.get("User", ""),
            "CurrentDirectory": event.get("CurrentDirectory", ""),
            "ExitCode": event.get("ExitCode", 0),
        }

    @staticmethod
    def to_compact_json(events: list[dict[str, Any]], max_events: int = 10) -> str:
        """Serialize events to compact JSON for CPU-efficient LLM prompting."""
        sliced = events[-max_events:]
        return json.dumps(sliced, indent=2)
