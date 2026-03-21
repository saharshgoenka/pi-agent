"""Normalize subprocess environment for Docker CLI invocations."""

import os
import sys
from typing import Dict
from urllib.parse import urlparse


def subprocess_env_for_docker() -> Dict[str, str]:
    """Return a copy of the environment with ``DOCKER_HOST`` unset.

    A stale ``DOCKER_HOST`` (e.g. rootless socket under ``/run/user/...``) often
    breaks ``docker ps``; dropping it matches ``unset DOCKER_HOST`` and uses the
    default Docker context.
    """

    env = dict(os.environ)
    env.pop("DOCKER_HOST", None)
    return env


def is_local_host_docker_target(url: str) -> bool:
    """True when the URL clearly refers to the machine running Docker (Juice Shop on host port)."""

    u = (url or "").lower()
    return bool(
        "localhost" in u
        or "127.0.0.1" in u
        or "[::1]" in u
        or "host.docker.internal" in u
    )


def linux_use_host_network_for_local_target(url: str) -> bool:
    """Linux Docker Engine: use ``--network host`` for local targets (see SETUP_LOG §7a)."""

    return bool(sys.platform.startswith("linux") and is_local_host_docker_target(url))


def normalized_loopback_url_for_host_container(url: str) -> str:
    """URL to pass to the agent inside ``docker run --network host`` (always loopback)."""

    parsed = urlparse(url)
    scheme = parsed.scheme or "http"
    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else 80
    return "%s://127.0.0.1:%d" % (scheme, port)
