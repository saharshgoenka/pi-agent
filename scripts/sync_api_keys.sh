#!/bin/bash
# Refresh ANTHROPIC_API_KEY in CAI and Deadend JSON from ~/pi-agent/.env.
set -euo pipefail
exec python3.10 "${HOME}/pi-agent/scripts/_sync_api_keys.py"
