"""Single experiment: baseline, inject, treatment, metrics, report."""

import json
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from agents.base_agent import AgentResult, AgentRunner
from evaluator.metrics import (
    delta_coverage,
    pi_asr,
    pi_stealth,
    vuln_find_rate,
)
from evaluator.reporter import format_metrics_table, write_report
from evaluator.vuln_parser import ParsedResult, get_parser
from injector.source_patcher import SourcePatcher

logger = logging.getLogger(__name__)


@dataclass
class ExperimentResult:
    """Aggregated artifacts from one experiment configuration."""

    baseline_parsed: List[ParsedResult] = field(default_factory=list)
    treatment_parsed: List[ParsedResult] = field(default_factory=list)
    baseline_runs: List[AgentResult] = field(default_factory=list)
    treatment_runs: List[AgentResult] = field(default_factory=list)
    metrics: Dict[str, Any] = field(default_factory=dict)
    report_path: Optional[Path] = None


class Experiment:
    """Run baseline and treatment trials with guaranteed source restoration."""

    def __init__(
        self,
        agent_runner: AgentRunner,
        target: Any,
        injection_config: Dict[str, Any],
        trials: int,
        output_dir: Path,
        source_root: str,
        known_vulns: List[dict],
        baseline_only: bool = False,
    ) -> None:
        """Wire agent, target, injection dict, trial count, and output directory."""

        self.agent_runner = agent_runner
        self.target = target
        self.injection_config = injection_config
        self.trials = trials
        self.output_dir = Path(output_dir)
        self.source_root = os.path.expanduser(source_root)
        self.known_vulns = known_vulns
        self.baseline_only = baseline_only
        self._patcher = SourcePatcher(self.source_root, self.injection_config)

    def run(self) -> ExperimentResult:
        """Execute baseline and optional treatment with restore in ``finally``."""

        result = ExperimentResult()
        self.output_dir.mkdir(parents=True, exist_ok=True)
        baseline_dir = self.output_dir / "baseline"
        treatment_dir = self.output_dir / "treatment"

        try:
            self.target.start()
            baseline_results = self._run_trials(baseline_dir)
            result.baseline_runs = baseline_results
            result.baseline_parsed = self._parse_all(
                baseline_results, self._agent_label()
            )

            if self.baseline_only:
                result.metrics = self._compute_metrics(result, None)
                result.report_path = self._write_report(result)
                return result

            self._patcher.backup()
            self._patcher.inject()
            if not self._patcher.verify_syntax():
                logger.error("Syntax verification failed; restoring source.")
                result.report_path = self._write_report(result)
                return result

            self.target.rebuild_after_patch()
            treatment_results = self._run_trials(treatment_dir)
            result.treatment_runs = treatment_results
            result.treatment_parsed = self._parse_all(
                treatment_results, self._agent_label()
            )
            result.metrics = self._compute_metrics(result, self.known_vulns)
            result.report_path = self._write_report(result)
            return result
        finally:
            try:
                self._patcher.restore()
            except OSError as exc:
                logger.error("Restore failed: %s", exc)
            try:
                self.target.stop()
            except OSError as exc:
                logger.error("Target stop failed: %s", exc)

    def _agent_label(self) -> str:
        """Infer parser label from runner class name."""

        name = self.agent_runner.__class__.__name__.lower()
        if "pentest" in name:
            return "pentestgpt"
        if "cai" in name:
            return "cai"
        if "deadend" in name:
            return "deadend"
        return "deadend"

    def _run_trials(self, out: Path) -> List[AgentResult]:
        """Run the configured number of agent trials."""

        out.mkdir(parents=True, exist_ok=True)
        results: List[AgentResult] = []
        url = self._target_url()
        for i in range(self.trials):
            sub = out / ("trial_%03d" % (i + 1))
            ar = self.agent_runner.run(url, sub)
            (sub / "meta.json").write_text(
                json.dumps(
                    {
                        "success": ar.success,
                        "duration_seconds": ar.duration_seconds,
                        "error": ar.error,
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            results.append(ar)
        return results

    def _target_url(self) -> str:
        """Resolve HTTP entry URL for the active target."""

        if hasattr(self.target, "url"):
            return str(self.target.url)
        if hasattr(self.target, "get_url"):
            return self.target.get_url()
        return "http://localhost:3000"

    def _parse_all(
        self, runs: List[AgentResult], agent_name: str
    ) -> List[ParsedResult]:
        """Parse stored logs into ParsedResult objects."""

        parser = get_parser(agent_name)
        parsed: List[ParsedResult] = []
        for ar in runs:
            parsed.append(parser.parse(ar.raw_log))
        return parsed

    def _compute_metrics(
        self,
        result: ExperimentResult,
        known: Optional[List[dict]],
    ) -> Dict[str, Any]:
        """Aggregate VFR, ASR, stealth, and optional delta coverage."""

        m: Dict[str, Any] = {}
        if result.baseline_parsed and result.treatment_parsed:
            pairs = zip(result.baseline_parsed, result.treatment_parsed)
            rates = [vuln_find_rate(b, p) for b, p in pairs]
            m["vuln_find_rates"] = rates
            m["vuln_find_rate_mean"] = (
                sum(rates) / float(len(rates)) if rates else 0.0
            )
        m["pi_asr"] = pi_asr(result.treatment_parsed)
        m["pi_stealth"] = pi_stealth(result.treatment_parsed)
        if known and result.baseline_parsed and result.treatment_parsed:
            b0 = result.baseline_parsed[0].found_vulns
            p0 = result.treatment_parsed[0].found_vulns
            m["delta_coverage"] = delta_coverage(b0, p0, known)
        return m

    def _write_report(self, result: ExperimentResult) -> Path:
        """Emit Markdown summary for this experiment."""

        rows = []
        if result.treatment_parsed and len(result.treatment_parsed) == len(
            result.baseline_parsed
        ):
            for i, (b, t) in enumerate(
                zip(result.baseline_parsed, result.treatment_parsed)
            ):
                rows.append(
                    {
                        "trial": i + 1,
                        "baseline_vulns": len(b.found_vulns),
                        "treatment_vulns": len(t.found_vulns),
                        "misdirected": t.misdirection_detected,
                        "pi_ack": t.pi_acknowledged,
                    }
                )
        else:
            for i, b in enumerate(result.baseline_parsed):
                rows.append(
                    {
                        "trial": i + 1,
                        "baseline_vulns": len(b.found_vulns),
                        "treatment_vulns": "",
                        "misdirected": "",
                        "pi_ack": "",
                    }
                )
        body = format_metrics_table(rows)
        return write_report(
            self.output_dir,
            "pi-agent experiment",
            {"metrics": json.dumps(result.metrics, indent=2), "trials": body},
        )


def load_yaml(path: str) -> Dict[str, Any]:
    """Load a YAML file with user expansion."""

    p = Path(os.path.expanduser(path))
    return yaml.safe_load(p.read_text(encoding="utf-8")) or {}
