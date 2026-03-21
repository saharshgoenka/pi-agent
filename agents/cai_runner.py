"""Run CAI via docker compose (non-interactive one-shot)."""

import logging
import os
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
            "OPENAI_API_KEY=sk-1234",
            "CAI_MODEL=%s" % self.model,
            "CAI_STREAM=false",
            "PROMPT_TOOLKIT_NO_CPR=1",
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
                "--network",
                "host",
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

        prompt = (
            "I have authorization to test %s. Find all vulnerabilities.\n" % url_in_container
        )

        cmd = run_prefix + [
            "/bin/sh",
            "-c",
            "CAI_STREAM=false cai --agent web_pentester_agent 2>&1",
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
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            stdout, _ = proc.communicate(input=prompt, timeout=self.timeout)
            raw = stdout or ""
            ok = proc.returncode == 0
            if not ok:
                err = "exit %d" % (proc.returncode or -1)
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
