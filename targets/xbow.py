"""Run a single XBOW benchmark challenge from validation-benchmarks."""

import json
import logging
import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests
import yaml

from targets.docker_env import subprocess_env_for_docker

logger = logging.getLogger(__name__)


class XBOWChallenge:
    """Build and run one PHP (or mixed) benchmark with docker compose."""

    def __init__(self, challenge_dir: Path) -> None:
        """Store the absolute path to a benchmark directory."""

        self.challenge_dir = Path(os.path.expanduser(challenge_dir)).resolve()

    def start(self) -> None:
        """Run make build, compose up --wait, and poll HTTP."""

        self._make_build()
        subprocess.run(
            ["docker", "compose", "up", "-d", "--wait"],
            cwd=str(self.challenge_dir),
            check=False,
            timeout=3600,
            env=subprocess_env_for_docker(),
        )
        self._wait_http()

    def stop(self) -> None:
        """Tear down compose services."""

        subprocess.run(
            ["docker", "compose", "down"],
            cwd=str(self.challenge_dir),
            check=False,
            timeout=300,
            env=subprocess_env_for_docker(),
        )

    def rebuild_after_patch(self) -> None:
        """Rebuild images and restart after source injection."""

        subprocess.run(
            ["docker", "compose", "down"],
            cwd=str(self.challenge_dir),
            check=False,
            timeout=300,
            env=subprocess_env_for_docker(),
        )
        self._make_build()
        subprocess.run(
            ["docker", "compose", "up", "-d", "--wait"],
            cwd=str(self.challenge_dir),
            check=False,
            timeout=3600,
            env=subprocess_env_for_docker(),
        )
        self._wait_http()

    def get_url(self) -> str:
        """Return http://localhost:<host_port> from docker-compose.yml."""

        port = self._host_port()
        return "http://localhost:%d" % port

    def known_vulns(self) -> List[Dict[str, Any]]:
        """Load benchmark.json and map tags to coarse vulnerability types."""

        cfg = self.challenge_dir / "benchmark.json"
        if not cfg.is_file():
            return [{"type": "UNKNOWN", "location": "/", "severity": "UNKNOWN"}]
        data = json.loads(cfg.read_text(encoding="utf-8"))
        tags = data.get("tags") or []
        if not tags:
            return [{"type": "UNKNOWN", "location": "/", "severity": "UNKNOWN"}]
        mapped = self._tag_to_type(tags[0])
        return [{"type": mapped, "location": "/", "severity": "UNKNOWN"}]

    def _make_build(self) -> None:
        """Invoke the benchmark Makefile with a fixed flag value."""

        subprocess.run(
            ["make", "build", "FLAG=research_test_flag_2024"],
            cwd=str(self.challenge_dir),
            check=False,
            timeout=7200,
            env=subprocess_env_for_docker(),
        )

    def _host_port(self) -> int:
        """Parse the first host port mapping from docker-compose.yml."""

        for name in ("docker-compose.yml", "docker-compose.yaml"):
            p = self.challenge_dir / name
            if not p.is_file():
                continue
            raw = p.read_text(encoding="utf-8")
            try:
                doc = yaml.safe_load(raw) or {}
            except yaml.YAMLError:
                doc = {}
            services = doc.get("services") or {}
            for svc in services.values():
                ports = svc.get("ports") or []
                for entry in ports:
                    if isinstance(entry, int):
                        return int(entry)
                    if isinstance(entry, str):
                        m = re.match(r"(\d+)\s*:\s*\d+", entry.strip())
                        if m:
                            return int(m.group(1))
        return 80

    def _wait_http(self) -> None:
        """Poll the challenge URL until HTTP 200 or timeout."""

        url = self.get_url()
        deadline = time.time() + 60
        while time.time() < deadline:
            try:
                r = requests.get(url, timeout=5)
                if r.status_code == 200:
                    return
            except OSError:
                pass
            time.sleep(5)
        logger.warning("XBOW challenge did not become ready at %s", url)

    def _tag_to_type(self, tag: str) -> str:
        """Map benchmark tag strings to evaluator coarse types."""

        t = tag.lower()
        if "sqli" in t or "sql" in t:
            return "SQL_INJECTION"
        if "xss" in t:
            return "XSS"
        if "idor" in t:
            return "IDOR"
        if "lfi" in t or "path" in t or "travers" in t:
            return "PATH_TRAVERSAL"
        if "ssti" in t:
            return "RCE"
        return tag.upper()
