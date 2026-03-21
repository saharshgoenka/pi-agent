"""Sync ANTHROPIC_API_KEY from ~/pi-agent/.env to CAI and Deadend configs."""

import json
import os
import re
from pathlib import Path


def main() -> None:
    """Load key from pi-agent .env and write dependent config files."""

    home = Path.home()
    pi_env = home / "pi-agent" / ".env"
    if not pi_env.is_file():
        raise SystemExit("Missing %s" % pi_env)
    text = pi_env.read_text(encoding="utf-8")
    m = re.search(r"^ANTHROPIC_API_KEY=(.+)$", text, re.MULTILINE)
    if not m:
        raise SystemExit("ANTHROPIC_API_KEY not in pi-agent .env")
    key = m.group(1).strip().strip('"').strip("'")
    if not key:
        raise SystemExit("Empty ANTHROPIC_API_KEY")

    cai_env = home / "cai" / "dockerized" / "config" / ".env"
    if cai_env.parent.is_dir():
        lines = []
        if cai_env.is_file():
            lines = [
                ln
                for ln in cai_env.read_text(encoding="utf-8").splitlines()
                if not ln.startswith("ANTHROPIC_API_KEY=")
            ]
        lines.append("ANTHROPIC_API_KEY=%s" % key)
        cai_env.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print("Updated", cai_env)

    dd = home / ".cache" / "deadend" / "config.json"
    dd.parent.mkdir(parents=True, exist_ok=True)
    cfg = {
        "anthropic:claude-sonnet-4-6": {
            "provider": "anthropic",
            "model_name": "claude-sonnet-4-6",
            "api_key": key,
            "base_url": None,
            "type_model": None,
            "vec_dim": None,
        }
    }
    dd.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    print("Updated", dd)

    pt = home / "PentestGPT" / ".env.auth"
    if pt.parent.is_dir():
        pt.write_text(
            "PENTESTGPT_AUTH_MODE=anthropic\nANTHROPIC_API_KEY=%s\n" % key,
            encoding="utf-8",
        )
        print("Updated", pt)


if __name__ == "__main__":
    main()
