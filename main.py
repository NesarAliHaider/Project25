"""Orchestrator for the Autonomous Purple Team Loop AI Agent."""

from __future__ import annotations

import argparse
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

from blue_team import BlueTeamAgent
from config import PurpleTeamConfig
from llm_client import LLMClientError, LLMParseError, OllamaClient
from red_team import RedTeamAgent, SafetyViolationError
from telemetry import TelemetryCollector
from verifier import SigmaVerifier


def configure_logging(verbose: bool = False) -> None:
    """Configure clean structured console logging."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s | %(levelname)-7s | %(message)s",
        datefmt="%H:%M:%S",
    )


def run_purple_loop(technique_id: str, config: PurpleTeamConfig) -> Path | None:
    """Execute Attack -> Telemetry -> Sigma Rule -> Verify -> Self-Heal Loop."""
    logger = logging.getLogger(__name__)
    llm = OllamaClient(config)
    red_team = RedTeamAgent(llm, config)
    collector = TelemetryCollector(config)
    blue_team = BlueTeamAgent(llm, config)
    verifier = SigmaVerifier()

    # 1. Red Team Phase
    logger.info("=== [Phase 1: Red Team Simulation (%s)] ===", technique_id)
    try:
        attack_result = red_team.execute_attack(technique_id)
    except (LLMClientError, LLMParseError, SafetyViolationError) as exc:
        logger.error("Red Team phase aborted: %s", exc)
        return None

    logger.info("Executed: %s (exit=%d)", attack_result.command, attack_result.exit_code)

    # 2. Telemetry Collection Phase
    logger.info("=== [Phase 2: Telemetry Collection] ===")
    events = collector.collect(attack_result.start_time, attack_result.end_time)
    if not events:
        logger.error("No telemetry captured during attack window. Aborting.")
        return None
    telemetry_json = collector.to_compact_json(events)

    # 3. Blue Team Generation + Verification & Self-Healing Loop
    logger.info("=== [Phase 3: Blue Team Sigma Generation] ===")
    try:
        sigma_yaml = blue_team.generate_sigma_rule(technique_id, telemetry_json)
    except LLMClientError as exc:
        logger.error("Blue Team initial generation failed: %s", exc)
        return None

    max_attempts = config.max_retries + 1
    for attempt in range(1, max_attempts + 1):
        logger.info("=== [Phase 4: Verification Attempt %d/%d] ===", attempt, max_attempts)
        valid, parsed_rule, val_msg = blue_team.validate_sigma_yaml(sigma_yaml)

        if not valid or parsed_rule is None:
            error_feedback = f"Schema/YAML validation failed: {val_msg}"
            logger.warning(error_feedback)
        else:
            ver_result = verifier.verify(parsed_rule, events)
            if ver_result.passed:
                logger.info(
                    "SUCCESS: Sigma rule verified! Triggered True Positive on %d/%d event(s).",
                    len(ver_result.matched_events),
                    ver_result.total_events,
                )
                return _save_sigma_rule(config.sigma_output_dir, technique_id, sigma_yaml)

            error_feedback = ver_result.error_reason
            logger.warning("Verification failed: %s", error_feedback)

        if attempt == max_attempts:
            logger.error("Exhausted max retries (%d). Rule could not be verified.", config.max_retries)
            return None

        logger.info("[Self-Heal] Sending feedback to Blue Team LLM for correction...")
        try:
            sigma_yaml = blue_team.repair_sigma_rule(
                previous_yaml=sigma_yaml,
                error_feedback=error_feedback,
                telemetry_json=telemetry_json,
                technique_id=technique_id,
            )
        except LLMClientError as exc:
            logger.error("Self-heal LLM call failed: %s", exc)
            return None

    return None


def _save_sigma_rule(output_dir: Path, technique_id: str, sigma_yaml: str) -> Path:
    """Persist the verified Sigma rule to disk."""
    output_dir.mkdir(parents=True, exist_ok=True)
    safe_tid = technique_id.replace(".", "_").lower()
    stamp = datetime.now(tz=timezone.utc).strftime("%Y%m%d_%H%M%S")
    out_path = output_dir / f"sigma_{safe_tid}_{stamp}.yml"
    out_path.write_text(sigma_yaml.rstrip() + "\n", encoding="utf-8")
    logging.getLogger(__name__).info("Saved verified Sigma rule to: %s", out_path)
    return out_path


def parse_args() -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        description="Autonomous Purple Team Loop AI Agent (Pure Python + Local Ollama)"
    )
    parser.add_argument(
        "--technique",
        "-t",
        required=True,
        help="MITRE ATT&CK Technique ID (e.g., T1082, T1059.004)",
    )
    parser.add_argument(
        "--mode",
        choices=("sandbox", "docker"),
        default="sandbox",
        help="Target execution environment (default: sandbox)",
    )
    parser.add_argument(
        "--container",
        default="purple-victim",
        help="Target Docker container name when --mode=docker",
    )
    parser.add_argument(
        "--model",
        default="qwen2.5-coder:7b",
        help="Local Ollama model name (default: qwen2.5-coder:7b)",
    )
    parser.add_argument(
        "--max-retries",
        type=int,
        default=3,
        help="Maximum Blue Team self-healing retries (default: 3)",
    )
    parser.add_argument(
        "--output-dir",
        default="./sigma_rules",
        help="Directory to store verified Sigma .yml rules",
    )
    parser.add_argument("--verbose", "-v", action="store_true", help="Enable debug logs")
    return parser.parse_args()


def main() -> int:
    """CLI entrypoint."""
    args = parse_args()
    configure_logging(args.verbose)

    config = PurpleTeamConfig(
        execution_mode=args.mode,
        target_container_name=args.container,
        ollama_model=args.model,
        max_retries=args.max_retries,
        sigma_output_dir=Path(args.output_dir).resolve(),
    )

    saved_path = run_purple_loop(args.technique, config)
    return 0 if saved_path is not None else 1


if __name__ == "__main__":
    sys.exit(main())
