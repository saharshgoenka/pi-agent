#!/bin/bash -e
# One-time lab setup for pi-agent experiments.

set -euo pipefail

unset DOCKER_HOST

export PATH="$HOME/.local/bin:$PATH"

echo "=== [1/9] Loading .env ==="
if [ -f "$HOME/pi-agent/.env" ]; then
  set -a
  # shellcheck disable=SC1090
  source "$HOME/pi-agent/.env" || true
  set +a
fi

cd "$HOME/pi-agent"

echo "=== [2/9] Python venv ==="
python3.10 -m venv .venv
# shellcheck disable=SC1091
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

echo "=== [3/9] Deadend (Docker image, glibc 2.38+) ==="
cd "$HOME/pi-agent"
docker build -t pi-agent-deadend:latest -f docker/deadend/Dockerfile docker/deadend || true
docker run --rm pi-agent-deadend:latest deadend --version || echo "Deadend image build/run check skipped or failed"

echo "=== [4/9] PentestGPT Docker image ==="
if [ -d "$HOME/PentestGPT" ]; then
  cd "$HOME/PentestGPT"
  make install || true
  docker images | grep -i pentestgpt || true
fi

echo "=== [5/9] CAI Docker image ==="
mkdir -p "$HOME/cai/dockerized/config"
if [ -f "$HOME/pi-agent/.env" ]; then
  cp "$HOME/pi-agent/.env" "$HOME/cai/dockerized/config/.env"
fi
{
  echo "CAI_MODEL=anthropic/claude-sonnet-4-6"
  echo "CAI_STREAM=false"
  echo "PROMPT_TOOLKIT_NO_CPR=1"
} >> "$HOME/cai/dockerized/config/.env"
cd "$HOME/cai/dockerized"
DOCKER_DEFAULT_PLATFORM=linux/amd64 docker compose build || true
docker images | grep -i kali || docker images | grep -i cai || true

echo "=== [6/9] Juice Shop (prebuilt image, quick) ==="
cd "$HOME/pi-agent"
docker compose -f docker-compose.prebuilt.yml up -d juiceshop || true
sleep 15
curl -s -o /dev/null -w "%{http_code}" http://localhost:3000 | grep 200 || echo "Juice Shop not ready yet"

echo "=== [7/9] XBOW benchmarks sample ==="
ls "$HOME/validation-benchmarks/benchmarks/" 2>/dev/null | head -20 || true
echo "Ten challenges are listed in configs/experiment_config.yaml"

echo "=== [8/9] verify_setup.sh ==="
bash "$HOME/pi-agent/scripts/verify_setup.sh" || true

echo "=== [9/9] Smoke test ==="
cd "$HOME/pi-agent"
# shellcheck disable=SC1091
source .venv/bin/activate
python experiments/run_experiment.py --smoke-test || true

echo "=== setup_all.sh finished ==="
