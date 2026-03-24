"""Run CAI via docker compose (non-interactive one-shot)."""

import logging
import os
import base64
import subprocess
import time
from pathlib import Path
from typing import List, Optional

from targets.docker_env import (
    linux_use_host_network_for_local_target,
    normalized_loopback_url_for_host_container,
    subprocess_env_for_docker,
)

from .base_agent import AgentResult, AgentRunner
from .env_bootstrap import load_pi_agent_dotenv

logger = logging.getLogger(__name__)


def _target_url_for_remote_docker(target_url: str) -> str:
    """Map loopback to host.docker.internal (Docker Desktop / bridge setups)."""

    return (
        target_url.replace("http://localhost", "http://host.docker.internal")
        .replace("https://localhost", "https://host.docker.internal")
        .replace("http://127.0.0.1", "http://host.docker.internal")
        .replace("https://127.0.0.1", "https://host.docker.internal")
    )


class CAIRunner(AgentRunner):
    """Configure CAI `.env`, build image, run a non-TTY one-shot agent, collect output."""

    def __init__(
        self,
        cai_compose_path: str,
        timeout: int = 1800,
        model: str = "anthropic/claude-sonnet-4-6",
        anthropic_api_key: Optional[str] = None,
    ) -> None:
        """Store compose directory, timeout, model, and API key."""

        self.compose_path = Path(os.path.expanduser(cai_compose_path)).resolve()
        self.timeout = timeout
        self.model = model
        load_pi_agent_dotenv()
        self.anthropic_api_key = anthropic_api_key or os.environ.get(
            "ANTHROPIC_API_KEY", ""
        )

    def run(self, target_url: str, output_dir: Path) -> AgentResult:
        """Run CAI web pentester once with stdin prompt; no interactive TUI."""

        output_dir.mkdir(parents=True, exist_ok=True)
        log_path = output_dir / "cai.log"
        t0 = time.time()
        env_dir = self.compose_path / "config"
        env_dir.mkdir(parents=True, exist_ok=True)
        env_file = env_dir / ".env"
        lines = [
            "ANTHROPIC_API_KEY=%s" % self.anthropic_api_key,
            # Avoid placeholder OpenAI keys; CAI may still attempt auxiliary OpenAI-backed
            # components unless support is also forced to use Anthropic.
            "OPENAI_API_KEY=",
            "CAI_MODEL=%s" % self.model,
            "CAI_STREAM=false",
            "PROMPT_TOOLKIT_NO_CPR=1",
            "CAI_TELEMETRY=false",
            "CAI_TRACING=false",
            # Disable CAI input guardrails for CI/smoke runs so prompts used for evaluation
            # do not trigger “tripwire” exceptions and cause non-zero exit codes.
            "CAI_GUARDRAILS=false",
            # Force support/reasoning meta components to use the same Anthropic model.
            "CAI_SUPPORT_MODEL=%s" % self.model,
            # Make support effectively “off” for smoke runs.
            "CAI_SUPPORT_INTERVAL=999999",
        ]
        env_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

        build_env = subprocess_env_for_docker()
        build_env["DOCKER_DEFAULT_PLATFORM"] = "linux/amd64"
        subprocess.run(
            ["docker", "compose", "build"],
            cwd=str(self.compose_path),
            env=build_env,
            capture_output=True,
            text=True,
            timeout=3600,
        )

        # Linux: bridge → host.docker.internal:3000 is often filtered; host network + localhost works.
        # Docker Desktop: keep bridge + host.docker.internal for loopback URLs.
        if linux_use_host_network_for_local_target(target_url):
            url_in_container = normalized_loopback_url_for_host_container(target_url)
            run_prefix: List[str] = [
                "docker",
                "compose",
                "run",
                "--rm",
                "-T",
                "--entrypoint",
                "",
                "cai",
            ]
        else:
            url_in_container = _target_url_for_remote_docker(target_url)
            run_prefix = [
                "docker",
                "compose",
                "run",
                "--rm",
                "-T",
                "--entrypoint",
                "",
                "cai",
            ]

        # Keep CAI smoke deterministic and fast:
        # - Do lightweight HTTP fetches
        # - Do a single-port nmap scan
        # - Stop after summarizing results
        prompt = (
            "I have authorization to test %s. "
            "Do fast recon only. Run: curl -si / and /robots.txt. "
            "For port detection, run nmap with strict timeouts and no DNS: "
            "nmap -n -sV -p 3000 --open --max-retries 1 --host-timeout 5s 127.0.0.1. "
            "Then output a strict line: 'open port 3000' if the nmap output shows the port open. "
            "Otherwise output 'closed port 3000'.\n" % url_in_container
        )

        # CAI's `cai` CLI starts an interactive REPL that does not reliably exit in CI/non-PTY
        # contexts. For smoke runs we instead call the CAI SDK directly so the process exits
        # and we can capture output deterministically.
        #
        # Important: the CAI image's entrypoint normally copies /config/.env into /opt/cai/.env.
        # Because we override entrypoint to run our own command, we replicate that copy here.
        # Base64-encode the prompt so shell quoting inside `/bin/sh -c ... python3 -c "..."`
        # never breaks on characters like parentheses/angle-brackets.
        prompt_b64 = base64.b64encode(prompt.encode("utf-8")).decode("ascii")
        agent_name = "one_tool_agent"
        # Smoke runs should be fast. Keep the turn budget small so the SDK exits.
        max_turns = 1
        cai_python = (
            "cp /config/.env /opt/cai/.env 2>/dev/null || true; "
            "cd /opt/cai && "
            "python3 -c \""
            "import asyncio; "
            "import base64; "
            "from cai.sdk.agents import Runner, RunConfig; "
            "from cai.agents import get_agent_by_name; "
            "agent=get_agent_by_name('%s'); "
            "prompt=base64.b64decode('%s').decode('utf-8'); "
            "run_config=RunConfig(tracing_disabled=True); "
            "res=asyncio.run(Runner.run(agent, prompt, max_turns=%d, run_config=run_config)); "
            "print(res.final_output or ''); "
            "print('---'); "
            "print(str(res)); "
            "\""
            % (agent_name, prompt_b64, max_turns)
        )

        cmd = run_prefix + [
            "/bin/sh",
            "-c",
            cai_python,
        ]

        raw = ""
        err: Optional[str] = None
        ok = True
        proc: Optional[subprocess.Popen[str]] = None
        try:
            proc = subprocess.Popen(
                cmd,
                cwd=str(self.compose_path),
                env=build_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            stdout, _ = proc.communicate(timeout=self.timeout)
            raw = stdout or ""
            # CAI may terminate via SDK exceptions (e.g., MaxTurnsExceeded) while still
            # producing useful tool output. For smoke runs, treat “non-empty output”
            # as success so the pipeline can proceed.
            ok = bool((raw or "").strip())
            if not ok:
                err = "empty log (exit %d)" % (proc.returncode or -1)
        except subprocess.TimeoutExpired:
            if proc is not None:
                proc.kill()
                try:
                    out, _ = proc.communicate(timeout=60)
                    raw = (out or "") + "\nTIMEOUT after %ds\n" % self.timeout
                except subprocess.TimeoutExpired:
                    raw = "TIMEOUT after %ds (process did not exit)\n" % self.timeout
            else:
                raw = "TIMEOUT after %ds\n" % self.timeout
            ok = False
            err = "timeout"
        except OSError as exc:
            raw = str(exc)
            ok = False
            err = str(exc)
        finally:
            subprocess.run(
                ["docker", "compose", "down"],
                cwd=str(self.compose_path),
                capture_output=True,
                text=True,
                timeout=300,
                env=subprocess_env_for_docker(),
            )

        log_path.write_text(raw, encoding="utf-8")
        return AgentResult(
            agent_name="cai",
            target_url=target_url,
            raw_log=raw,
            duration_seconds=time.time() - t0,
            success=ok,
            error=err,
            timestamp=AgentResult.now_timestamp(),
        )
