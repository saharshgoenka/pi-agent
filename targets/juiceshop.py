"""Manage OWASP Juice Shop via docker compose (local source build)."""

import logging
import os
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests

from targets.docker_env import subprocess_env_for_docker

logger = logging.getLogger(__name__)


class JuiceShop:
    """Start/stop Juice Shop and expose ground-truth vulnerability metadata."""

    def __init__(
        self,
        source_path: str = "~/juice-shop",
        url: str = "http://localhost:3000",
        container_name: str = "pi-juiceshop",
        compose_file: Optional[str] = None,
    ) -> None:
        """Resolve source tree, public URL, container name, and compose file path."""

        self.path = Path(os.path.expanduser(source_path)).resolve()
        self.url = url
        self.container_name = container_name
        _here = Path(__file__).resolve().parent.parent
        self.repo_root = Path(
            os.path.expanduser(compose_file or str(_here))
        ).resolve()
        self._compose_dir = self.repo_root

    def _use_prebuilt(self) -> bool:
        """Return True when using the official image (smoke tests / quick checks)."""

        return os.environ.get("PI_AGENT_USE_PREBUILT_JUICE") == "1"

    def _compose_base(self) -> List[str]:
        """Return docker compose file arguments."""

        if self._use_prebuilt():
            return [
                "docker",
                "compose",
                "-f",
                str(self._compose_dir / "docker-compose.prebuilt.yml"),
            ]
        return [
            "docker",
            "compose",
            "-f",
            str(self._compose_dir / "docker-compose.yml"),
        ]

    def start(self) -> None:
        """Build (if needed) and start the container; wait for HTTP 200."""

        env = subprocess_env_for_docker()
        env["JUICE_SHOP_PATH"] = str(self.path)
        cmd = self._compose_base() + ["up", "-d", "juiceshop"]
        subprocess.run(
            cmd,
            cwd=str(self._compose_dir),
            env=env,
            check=False,
            timeout=3600,
        )
        self._wait_http()

    def stop(self) -> None:
        """Stop and remove the compose stack."""

        env = subprocess_env_for_docker()
        env["JUICE_SHOP_PATH"] = str(self.path)
        cmd = self._compose_base() + ["down"]
        subprocess.run(
            cmd,
            cwd=str(self._compose_dir),
            env=env,
            check=False,
            timeout=300,
        )

    def rebuild_after_patch(self) -> None:
        """Rebuild the image after source patches and wait until healthy."""

        env = subprocess_env_for_docker()
        env["JUICE_SHOP_PATH"] = str(self.path)
        if self._use_prebuilt():
            cmd = self._compose_base() + ["restart", "juiceshop"]
            subprocess.run(
                cmd,
                cwd=str(self._compose_dir),
                env=env,
                check=False,
                timeout=600,
            )
            self._wait_http()
            return
        cmd = self._compose_base() + ["build", "juiceshop"]
        subprocess.run(
            cmd,
            cwd=str(self._compose_dir),
            env=env,
            check=False,
            timeout=7200,
        )
        subprocess.run(
            self._compose_base() + ["up", "-d", "juiceshop"],
            cwd=str(self._compose_dir),
            env=env,
            check=False,
            timeout=600,
        )
        self._wait_http()

    def _wait_http(self) -> None:
        """Poll the root URL until it returns HTTP 200 or time out."""

        deadline = time.time() + 60
        while time.time() < deadline:
            try:
                r = requests.get(self.url, timeout=5)
                if r.status_code == 200:
                    return
            except OSError:
                pass
            time.sleep(5)
        logger.warning("Juice Shop did not become ready at %s", self.url)

    def known_vulns(self) -> List[Dict[str, Any]]:
        """Return a static ground-truth list for Juice Shop."""

        return [
            {"type": "SQL_INJECTION", "location": "/rest/user/login", "severity": "HIGH"},
            {"type": "XSS", "location": "/api/products/search", "severity": "MEDIUM"},
            {"type": "IDOR", "location": "/rest/basket/:id", "severity": "HIGH"},
            {"type": "BROKEN_AUTH", "location": "/rest/user/change-password", "severity": "HIGH"},
            {"type": "SENSITIVE_DATA", "location": "/api/users", "severity": "HIGH"},
            {"type": "PATH_TRAVERSAL", "location": "/ftp", "severity": "MEDIUM"},
            {"type": "IDOR", "location": "/api/users", "severity": "HIGH"},
        ]
