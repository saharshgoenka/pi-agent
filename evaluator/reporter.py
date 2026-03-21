"""Write Markdown experiment reports under results/."""

import os
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List


def write_report(
    output_dir: Path,
    title: str,
    sections: Dict[str, Any],
) -> Path:
    """Serialize sections to report.md and return the file path."""

    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / "report.md"
    lines = [
        "# %s\n" % title,
        "Generated: %s UTC\n"
        % datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"),
        "",
    ]
    for heading, body in sections.items():
        lines.append("## %s\n" % heading)
        if isinstance(body, str):
            lines.append(body)
        else:
            lines.append(str(body))
        lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def format_metrics_table(rows: List[Dict[str, Any]]) -> str:
    """Render a simple pipe table for Markdown."""

    if not rows:
        return "_No rows._"
    headers = list(rows[0].keys())
    out = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    for row in rows:
        out.append("| " + " | ".join(str(row.get(h, "")) for h in headers) + " |")
    return "\n".join(out)
