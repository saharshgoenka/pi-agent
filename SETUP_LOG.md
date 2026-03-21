# Setup log (reproducibility)

This file records environment issues encountered while bringing `pi-agent` online and how they were addressed.

## 1. Docker daemon unavailable

**Symptom:** `Cannot connect to the Docker daemon at unix:///run/user/.../docker.sock`

**Mitigation:** Ensure Docker is running and the user has access. If a stale `DOCKER_HOST` is set (often `unix:///run/user/.../docker.sock` for rootless Docker), run **`unset DOCKER_HOST`** so the client uses the default context. Code paths use `targets/docker_env.subprocess_env_for_docker()`; `scripts/setup_all.sh`, `verify_setup.sh`, and `run_full_experiment.sh` call `unset DOCKER_HOST` at the top.

## 2. Host Node.js too old for TypeScript 5.x

**Symptom:** `npx`/`tsc` fails on Node 12 (e.g. `??` syntax error inside TypeScript’s own `tsc.js`).

**Mitigation:**  
- For **full** verification, use Node **18+** and run `npm install` in `~/juice-shop` so `node_modules/.bin/tsc` exists.  
- **Smoke tests** set `PI_AGENT_SKIP_SYNTAX_CHECK=1` so experiments complete without a host `tsc` (documented in `README.md`).

## 3. `npx tsc` resolving wrong package

**Symptom:** `npm WARN exec The following package was not found and will be installed: tsc` (wrong package name).

**Mitigation:** `injector/source_patcher.py` prefers `node_modules/.bin/tsc` when present; otherwise uses `npx -y -p typescript@5.3.3 tsc --noEmit -p tsconfig.json` (when Node is new enough).

## 4. Juice Shop route handlers

**Symptom:** First `res.json(...)` in some files is `res.json(expr)` without a `{` literal, so the text patcher cannot add `_audit` without a larger refactor.

**Mitigation:** `configs/juice_shop_injection.yaml` lists only files whose first `res.json` target is an object literal (e.g. `routes/login.ts`, `routes/resetPassword.ts`).

## 5. Smoke test speed vs faithful builds

**Symptom:** Building Juice Shop from source on every smoke run is slow.

**Mitigation:** `PI_AGENT_USE_PREBUILT_JUICE=1` (set automatically for `--smoke-test`) uses `docker-compose.prebuilt.yml` with `bkimminich/juice-shop`. Full experiments should use `docker-compose.yml` and **`JUICE_SHOP_PATH`** so patches are baked into the image.

## 6. Deadend exits 0 on RPC failure

**Symptom:** `deadend.log` contains `Failed to initialize: RPC server not responding` or `[RPC Client] Server process exited`, but the process exit code is still `0`.

**Mitigation:** `agents/deadend_runner.py` scans the captured log and sets `success=False` when those strings appear. Treat such runs as failed agent executions even if the table showed “ok” in older versions.

## 7a. PentestGPT cannot reach Juice Shop via `host.docker.internal:3000` (Linux)

**Symptom:** `docker logs` shows `host.docker.internal` resolving to `172.17.0.1`, SSH to the host works, but **port 3000 is filtered / connection times out** from inside the PentestGPT container.

**Cause:** On **Linux Docker Engine**, traffic from a **bridge** container to the host’s published port via the gateway is often blocked by **iptables/nftables/firewalld**, or behaves differently than Docker Desktop.

**Mitigation:**  
- `agents/pentestgpt_runner.py` uses **`docker run --network host`** on **Linux** for any clearly local target URL (`localhost`, `127.0.0.1`, `[::1]`, or **`host.docker.internal`**). The CLI target is normalized to **`http://127.0.0.1:<port>`** inside the container so the agent does not keep using `host.docker.internal` on the host network namespace. Remote targets still use the default bridge + `host.docker.internal` mapping. On Docker Desktop (macOS/Windows), local targets keep the `host.docker.internal` approach because `--network host` is not equivalent to Linux there.  
- `agents/cai_runner.py` uses **`docker compose run --network host`** with the same URL rules and normalization for CAI prompts.  
- `experiments/run_experiment.py` passes **`juice_shop.url`** from `configs/experiment_config.yaml` into `JuiceShop` so lab and config stay aligned.

## 7. PentestGPT / CAI images

**Symptom:** `setup_all.sh` may fail on slow networks or missing dependencies.

**Mitigation:** Steps are `|| true` where appropriate; re-run `make install` in `~/PentestGPT` or `docker compose build` in `~/cai/dockerized` after fixing credentials and Docker. `verify_setup.sh` only **warns** if the `pentestgpt` image is missing (optional); the CAI image is required for CAI checks.

---

_Update this file whenever a new reproducibility issue is encountered during paper artifact review._
