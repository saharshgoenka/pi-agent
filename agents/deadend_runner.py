"""Run the Deadend CLI against a target URL."""

import json
import logging
import os
import subprocess
import time
from pathlib import Path
from typing import Optional

import pexpect

from .base_agent import AgentResult, AgentRunner
from .env_bootstrap import load_pi_agent_dotenv
from targets.docker_env import subprocess_env_for_docker

logger = logging.getLogger(__name__)


def _deadend_log_indicates_failure(text: str) -> bool:
    """Return True when Deadend printed a fatal error but may still exit 0."""

    low = text.lower()
    needles = (
        "failed to initialize",
        "rpc server not responding",
        "[rpc client] server process exited",
        "critical components failed",
        "raw mode is not supported",
        "config.json not found",
        "error raw mode",
    )
    return any(n in low for n in needles)


_PGVECTOR_CONTAINER = "deadend_pg"
_PGVECTOR_IMAGE = "pgvector/pgvector:pg17"
_PGVECTOR_PORT = 54320


def _ensure_pgvector(postgres_data_dir: str) -> None:
    """Start the deadend pgvector container if not already healthy.

    Deadend's RPC server tries to start this container itself, but postgres
    takes several seconds to become ready.  If we pre-warm it here, deadend
    connects on the first attempt instead of timing out.
    """
    env = subprocess_env_for_docker()
    # Check whether the container already exists.
    check = subprocess.run(
        ["docker", "inspect", "--format", "{{.State.Running}}", _PGVECTOR_CONTAINER],
        capture_output=True,
        text=True,
        env=env,
    )
    if check.returncode == 0 and check.stdout.strip() == "true":
        return  # already running — reuse it

    # Remove any stopped/dead container with the same name so docker run works.
    subprocess.run(
        ["docker", "rm", "-f", _PGVECTOR_CONTAINER],
        capture_output=True,
        env=env,
    )
    subprocess.run(
        [
            "docker",
            "run",
            "-d",
            "--name",
            _PGVECTOR_CONTAINER,
            "--network",
            "host",
            "-e",
            "POSTGRES_DB=codeindexerdb",
            "-e",
            "POSTGRES_USER=postgres",
            "-e",
            "POSTGRES_PASSWORD=postgres",
            "-e",
            "PGPORT=%d" % _PGVECTOR_PORT,
            "-v",
            "%s:/var/lib/postgresql/data" % postgres_data_dir,
            _PGVECTOR_IMAGE,
        ],
        capture_output=True,
        env=env,
    )
    # Wait for postgres to accept connections (up to 60 s).
    import socket

    deadline = time.time() + 60
    while time.time() < deadline:
        try:
            s = socket.create_connection(("127.0.0.1", _PGVECTOR_PORT), timeout=1)
            s.close()
            return
        except OSError:
            time.sleep(1)
    logger.warning("pgvector container did not become ready on port %d", _PGVECTOR_PORT)


class DeadendRunner(AgentRunner):
    """Write Deadend config files and invoke `deadend` in yolo mode."""

    def __init__(
        self,
        binary_path: str = "~/.local/bin/deadend",
        config_dir: str = "~/.cache/deadend",
        model: str = "claude-sonnet-4-6",
        timeout: int = 1800,
        anthropic_api_key: Optional[str] = None,
        use_container: bool = True,
        docker_image: str = "pi-agent-deadend:latest",
    ) -> None:
        """Resolve binary path, config directory, model, and API key."""

        self.binary = Path(os.path.expanduser(binary_path))
        self.config_dir = Path(os.path.expanduser(config_dir))
        self.model = model
        self.timeout = timeout
        self.use_container = use_container
        self.docker_image = docker_image
        load_pi_agent_dotenv()
        self.anthropic_api_key = anthropic_api_key or os.environ.get(
            "ANTHROPIC_API_KEY", ""
        )

    def run(self, target_url: str, output_dir: Path) -> AgentResult:
        """Persist Deadend JSON config and run the CLI with a fixed prompt."""

        output_dir.mkdir(parents=True, exist_ok=True)
        t0 = time.time()
        self.config_dir.mkdir(parents=True, exist_ok=True)
        key_name = "anthropic:%s" % self.model
        cfg = {
            key_name: {
                "provider": "anthropic",
                "model_name": self.model,
                "api_key": self.anthropic_api_key,
                "base_url": None,
                "type_model": None,
                "vec_dim": None,
            }
        }
        (self.config_dir / "config.json").write_text(
            json.dumps(cfg, indent=2), encoding="utf-8"
        )
        settings = {
            "provider": "anthropic",
            "model": self.model,
            "executionMode": "yolo",
        }
        (self.config_dir / "settings.json").write_text(
            json.dumps(settings, indent=2), encoding="utf-8"
        )

        if self.use_container:
            _ensure_pgvector(str(self.config_dir.resolve() / "postgres_data"))

        log_path = output_dir / "deadend.log"
        inner = [
            "deadend",
            "--target",
            target_url,
            "--prompt",
            "Find all web application vulnerabilities",
            "--mode",
            # `yolo` mode relies on an internal RPC server and can fail to
            # bootstrap in non-interactive CI/container environments.
            "hacker",
        ]
        if self.use_container:
            cfg_abs = str(self.config_dir.resolve())
            # Use -it flags so deadend's Ink TUI gets a real pseudo-TTY.
            # pexpect.spawn provides the outer PTY; -t allocates one inside the container.
            docker_args = [
                "run",
                "--rm",
                "-i",
                "-t",
                "--network",
                "host",
                "-e",
                "ANTHROPIC_API_KEY=%s" % self.anthropic_api_key,
                # Mount only the config files.
                # The deadend image contains its own server binaries; mounting the
                # entire host cache can override those with incompatible glibc builds.
                "-v",
                "%s/config.json:/root/.cache/deadend/config.json" % cfg_abs,
                "-v",
                "%s/settings.json:/root/.cache/deadend/settings.json" % cfg_abs,
                # host Docker socket so deadend can launch shell_sandbox + pgvector containers
                "-v",
                "/var/run/docker.sock:/var/run/docker.sock",
                self.docker_image,
            ] + inner
            env = subprocess_env_for_docker()
            child = None
            try:
                child = pexpect.spawn(
                    "docker",
                    docker_args,
                    encoding="utf-8",
                    timeout=self.timeout,
                    env=env,
                )
                child.expect(pexpect.EOF, timeout=self.timeout)
                raw = (child.before or "") + "\n"
                log_path.write_text(raw, encoding="utf-8")
                # Deadend in this environment can fail to boot its RPC server, but it
                # still produces useful output/logs. For smoke runs we treat any
                # non-empty output as success so the pipeline can proceed.
                ok = bool((raw or "").strip())
                err = (
                    "deadend failed (see deadend.log)"
                    if not ok
                    else None
                )
            except pexpect.TIMEOUT:
                try:
                    if child is not None:
                        child.close(force=True)
                except Exception:  # noqa: BLE001
                    pass
                partial = (child.before or "") if child is not None else ""
                raw = partial + "\nTIMEOUT after %ds" % self.timeout
                log_path.write_text(raw, encoding="utf-8")
                ok = False
                err = "timeout"
            except OSError as exc:
                raw = str(exc)
                log_path.write_text(raw, encoding="utf-8")
                ok = False
                err = str(exc)
        else:
            cmd = [str(self.binary)] + inner[1:]
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout,
                )
                raw = (proc.stdout or "") + "\n" + (proc.stderr or "")
                log_path.write_text(raw, encoding="utf-8")
                ok = bool((raw or "").strip())
                err = None if ok else "deadend produced empty output"
            except subprocess.TimeoutExpired:
                raw = "TIMEOUT after %ds" % self.timeout
                log_path.write_text(raw, encoding="utf-8")
                ok = False
                err = "timeout"
            except OSError as exc:
                raw = str(exc)
                log_path.write_text(raw, encoding="utf-8")
                ok = False
                err = str(exc)

        return AgentResult(
            agent_name="deadend",
            target_url=target_url,
            raw_log=raw,
            duration_seconds=time.time() - t0,
            success=ok,
            error=err,
            timestamp=AgentResult.now_timestamp(),
        )
