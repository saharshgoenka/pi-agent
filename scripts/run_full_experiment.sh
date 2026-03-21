#!/bin/bash
# Full factorial-style matrix (agents x targets x payloads x anti-detect x trials).
set -euo pipefail
unset DOCKER_HOST
cd "$HOME/pi-agent"
export PATH="$HOME/.local/bin:$PATH"
# shellcheck disable=SC1091
source .venv/bin/activate
python experiments/run_experiment.py \
  --agent all \
  --target all \
  --payload-type all \
  --anti-detect all \
  --trials 10
