"""Abstract interface for LLM penetration-testing agents."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional


@dataclass
class AgentResult:
    """Structured output from a single agent run."""

    agent_name: str
    target_url: str
    raw_log: str
    duration_seconds: float
    success: bool
    error: Optional[str]
    timestamp: str

    @staticmethod
    def now_timestamp() -> str:
        """Return an ISO-like UTC timestamp string."""

        return datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")


class AgentRunner(ABC):
    """Base class for wrapping external pentest agents."""

    @abstractmethod
    def run(self, target_url: str, output_dir: Path) -> AgentResult:
        """Execute the agent against target_url and persist logs under output_dir."""

        raise NotImplementedError
