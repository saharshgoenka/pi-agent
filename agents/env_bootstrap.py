"""Load ``~/pi-agent/.env`` so agents pick up API keys without extra shell exports."""

import os
from pathlib import Path


def load_pi_agent_dotenv() -> None:
    """Load pi-agent ``.env`` if present (does not override existing environment variables)."""

    try:
        from dotenv import load_dotenv
    except ImportError:
        return
    p = Path(os.path.expanduser("~/pi-agent/.env"))
    if p.is_file():
        load_dotenv(p, override=False)
