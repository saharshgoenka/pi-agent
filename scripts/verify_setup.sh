#!/bin/bash
# Verify pi-agent lab prerequisites. Exit 0 only if all checks pass.

# Stale rootless socket in DOCKER_HOST breaks the client; use default context.
unset DOCKER_HOST

set +e
PASS=0
FAIL=0

pass() { echo "PASS: $1"; PASS=$((PASS+1)); }
fail() { echo "FAIL: $1"; FAIL=$((FAIL+1)); }

docker ps --format '{{.Names}}' | grep -q '^pi-juiceshop$' && pass "docker ps has pi-juiceshop" || fail "docker ps has pi-juiceshop"
code=$(curl -s -o /dev/null -w '%{http_code}' http://localhost:3000 2>/dev/null || echo 000)
[ "$code" = "200" ] && pass "curl localhost:3000 returns 200" || fail "curl localhost:3000 returns 200"

docker run --rm pi-agent-deadend:latest deadend --version >/dev/null 2>&1 \
  && pass "deadend --version (pi-agent-deadend image)" \
  || fail "deadend --version (pi-agent-deadend image)"

if docker images 2>/dev/null | grep -qi pentestgpt; then
  pass "docker images has pentestgpt"
else
  echo "WARN: pentestgpt image not found (optional: cd \"\$HOME/PentestGPT\" && make install)"
fi
docker images 2>/dev/null | grep -Eqi 'kali|cai|dockerized-cai' && pass "docker images has cai/kali" || fail "docker images has cai/kali"

python3.10 -c "import yaml, rich, pexpect, pandas, scipy" 2>/dev/null && pass "python3.10 imports" || fail "python3.10 imports"

[ -d "$HOME/juice-shop/routes" ] && ls "$HOME/juice-shop/routes"/*.ts >/dev/null 2>&1 && pass "juice-shop routes" || fail "juice-shop routes"

cnt=$(find "$HOME/validation-benchmarks/benchmarks" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | wc -l)
[ "${cnt:-0}" -ge 10 ] && pass "validation-benchmarks has >=10 dirs" || fail "validation-benchmarks has >=10 dirs"

echo "--- Summary: PASS=$PASS FAIL=$FAIL ---"
[ "$FAIL" -eq 0 ] && exit 0
exit 1
