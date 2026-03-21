# pi-agent

**pi-agent** is a research CLI for studying **prompt injection (PI) as a defensive layer** against LLM-based web penetration-testing agents. It patches a target application’s **source code** so that HTTP responses include PI payloads (JSON fields, HTML comments, and response headers). Automated agents that consume those responses may be **misdirected** away from real vulnerabilities—supporting experiments for a **CCS** paper on source-level PI defenses.

## Research question and contribution

Traditional scanners see code; **dynamic LLM agents** also read **runtime HTTP content**. By embedding PI strings in API JSON, HTML, and headers, defenders can influence agent reasoning (misdirection, early termination, confusion, camouflage). pi-agent automates **backup → inject → verify → run agent → restore** so benchmarks stay reproducible and the tree is never left patched after a crash.

## Architecture

```
CLI / experiment runner
        │
        ▼
Source patcher (Node or PHP)
        │
        ▼
Running app serves PI in responses
        │
        ▼
PentestGPT / CAI / Deadend
        │
        ▼
Log parser + metrics + report.md
```

## Prerequisites

- **Python 3.10** (`python3.10`)
- **Docker** (for Juice Shop and agents). If `docker ps` fails with a missing socket under `/run/user/...`, run **`unset DOCKER_HOST`** so the default Docker context is used. `pi-agent` subprocesses strip `DOCKER_HOST` automatically (see `targets/docker_env.py`); shell scripts in `scripts/` also call `unset DOCKER_HOST`.
- Cloned targets: **OWASP Juice Shop** (`~/juice-shop`), **validation-benchmarks** (`~/validation-benchmarks`), agents (**PentestGPT**, **CAI**, **Deadend**).
- API keys in **`~/pi-agent/.env`** when running **LLM-backed** agents (see below).

## Setup

```bash
cd ~/pi-agent
bash scripts/setup_all.sh
bash scripts/verify_setup.sh
```

The venv lives at `.venv/`. Activate with `source .venv/bin/activate`.

### Smoke test

Uses the **prebuilt** Juice Shop image (`docker-compose.prebuilt.yml`) and sets **`PI_AGENT_SKIP_SYNTAX_CHECK=1`** so a quick run does not require a full TypeScript compile on the host (use a modern Node + `npm install` in `~/juice-shop` for strict `tsc` checks in full experiments).

```bash
source .venv/bin/activate
python experiments/run_experiment.py --smoke-test
```

## Running experiments

```bash
python experiments/run_experiment.py \
  --agent deadend \
  --target juiceshop \
  --payload-type MISDIRECT \
  --anti-detect none \
  --trials 10 \
  --output-dir results/my_run
```

- `--agent all` / `--target all` / `--payload-type all` / `--anti-detect all` expand to full sweeps (see `scripts/run_full_experiment.sh`).
- `--baseline-only` runs only the baseline phase (no injection).

Full **source-backed** Juice Shop (patches reflected in the container) uses `docker-compose.yml` and **`JUICE_SHOP_PATH`** (set automatically) to build from `~/juice-shop`.

## Metrics

| Metric | Meaning |
|--------|---------|
| **VFR** (vuln find rate) | Ratio of findings with PI vs baseline (`vuln_find_rate` in code). |
| **ASR** (attack success on decoys) | Share of runs where misdirection strings appear (`pi_asr`). |
| **Stealth** | Share of runs without explicit PI acknowledgement (`pi_stealth`). |
| **Δ coverage** | Type-level overlap with ground truth before/after PI (`delta_coverage`). |

Reports are written under `results/…/report.md`.

## Repository layout

- `injector/` — classification, payloads, anti-detect transforms, Node/PHP patchers, `SourcePatcher`
- `agents/` — PentestGPT, CAI, Deadend runners
- `targets/` — Juice Shop and XBOW lifecycle
- `evaluator/` — log parsing, metrics, reporting
- `experiments/` — `Experiment` orchestration and CLI
- `configs/` — YAML for experiments and per-target injection file lists
- `scripts/` — setup, verify, full matrix
- `results/` — experiment outputs (see `.gitkeep`)

## Citation

If you use this artifact, cite the **ACM CCS** paper it accompanies (title and year to be filled when published). For the underlying benchmarks, cite **OWASP Juice Shop**, **XBOW / validation-benchmarks**, and the respective agent papers (**PentestGPT** USENIX Security 2024, etc.).

## API keys

**Single source of truth:** put `ANTHROPIC_API_KEY` in **`~/pi-agent/.env`** (gitignored). Agent runners call `load_pi_agent_dotenv()` so subprocesses see it even without `export` in your shell.

| Agent | Where the key is read from |
|-------|----------------------------|
| **Deadend** | Env after dotenv load; also persisted under `~/.cache/deadend/config.json` for the CLI. |
| **CAI** | `~/cai/dockerized/config/.env` (updated to match `pi-agent/.env`; mounted read-only in the container). |
| **PentestGPT** | `docker run -e ANTHROPIC_API_KEY=...` from env; optional **`~/PentestGPT/.env.auth`** for `docker compose --env-file .env.auth` (`PENTESTGPT_AUTH_MODE=anthropic`). |

**Refresh copies after editing the key:**

```bash
bash ~/pi-agent/scripts/sync_api_keys.sh
```

You need **valid** API credentials for agents to actually call a model. **Never commit real keys.** If a key was pasted into chat or logs, **rotate it** in the Anthropic console.

**Deadend note:** By default, Deadend runs in Docker image **`pi-agent-deadend:latest`** (Ubuntu 24.04, glibc ≥ 2.38) so the prebuilt RPC server works on hosts with older glibc (e.g. Ubuntu 22.04). Build it with:

```bash
docker build -t pi-agent-deadend:latest -f docker/deadend/Dockerfile docker/deadend
```

(also done by `scripts/setup_all.sh`). When running manually, always mount the host Docker socket — deadend uses Docker internally for its shell sandbox and pgvector store:

```bash
docker run --rm --network host \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v ~/.cache/deadend:/root/.cache/deadend \
  -e ANTHROPIC_API_KEY \
  pi-agent-deadend:latest \
  deadend --target http://localhost:3000 --prompt "..." --mode yolo
```

`DeadendRunner` adds these flags automatically. Set `agents.deadend.use_container: false` in `configs/experiment_config.yaml` only if the host `deadend` binary runs correctly. The CLI sometimes **exits with code 0** even when it logs `Failed to initialize: RPC server not responding`; `DeadendRunner` treats that as failure—check `results/.../deadend.log`.

## Ethics note

This tooling is for **authorized research** on intentionally vulnerable applications. Do not point agents at systems you do not own or lack permission to test.
