# Autonomous Purple Team Loop AI Agent

A pure-Python, framework-free closed-loop cybersecurity automation agent using local **Ollama** (`qwen2.5-coder:7b` or `llama3.1:8b`). It automates:

1. **Red Team Simulation:** Generates and safely executes a MITRE ATT&CK atomic command in a local sandbox or Docker container.
2. **Telemetry Collection:** Captures and normalizes process execution logs from the attack window into Sigma-compatible JSON.
3. **Blue Team Detection:** Generates a Sigma Detection Rule in strict YAML format.
4. **Verification & Self-Healing:** Validates YAML/Sigma structure and tests the rule against captured telemetry. If validation or detection fails, errors are fed back to the LLM (up to 3 retries) until a True Positive alert is verified.

## Prerequisites

- Python 3.10+
- [Ollama](https://ollama.com/) running locally
- Docker (optional, for `--mode docker`)

```bash
pip install requests pyyaml
ollama pull qwen2.5-coder:7b
ollama serve
```

## Victim Docker Container Setup (Optional)

Spin up an isolated Ubuntu victim container with `/var/log/purple_audit.jsonl` initialized:

```bash
docker run -d \
  --name purple-victim \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  ubuntu:22.04 \
  /bin/sh -c "mkdir -p /var/log && touch /var/log/purple_audit.jsonl && tail -f /dev/null"
```

## Usage

### 1. Local Sandbox Mode (No Docker Required)

```bash
python3 main.py --technique T1082 --mode sandbox
```

### 2. Docker Target Mode

```bash
python3 main.py --technique T1059.004 --mode docker --container purple-victim
```

### Environment Variables

- `OLLAMA_URL` (default: `http://localhost:11434/api/generate`)
- `OLLAMA_MODEL` (default: `qwen2.5-coder:7b`)
- `PURPLE_MAX_RETRIES` (default: `3`)
- `SIGMA_OUTPUT_DIR` (default: `./sigma_rules`)
