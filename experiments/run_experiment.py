#!/usr/bin/env python3
"""CLI entrypoint for pi-agent experiments with Rich progress output."""

import argparse
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Tuple

from dotenv import load_dotenv
from rich.console import Console
from rich.live import Live
from rich.table import Table

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from agents.cai_runner import CAIRunner  # noqa: E402
from agents.deadend_runner import DeadendRunner  # noqa: E402
from agents.pentestgpt_runner import PentestGPTRunner  # noqa: E402
from experiments.experiment import Experiment, ExperimentResult, load_yaml  # noqa: E402
from targets.juiceshop import JuiceShop  # noqa: E402
from targets.xbow import XBOWChallenge  # noqa: E402


def _repo_path(*parts: str) -> Path:
    """Return a path under the repository root."""

    return REPO_ROOT.joinpath(*parts)


def _expand(name: str, choices: List[str]) -> List[str]:
    """Expand ``all`` to every concrete option."""

    if name == "all":
        return [c for c in choices if c != "all"]
    return [name]


def _make_agent(name: str, cfg: Dict[str, Any]) -> Any:
    """Instantiate the requested agent runner."""

    key = name.lower()
    agents = cfg.get("agents") or {}
    if key == "pentestgpt":
        a = agents.get("pentestgpt") or {}
        return PentestGPTRunner(
            str(a.get("path", "~/PentestGPT")),
            docker_image=str(a.get("docker_image", "pentestgpt:latest")),
            timeout=int(a.get("timeout", 1800)),
        )
    if key == "cai":
        a = agents.get("cai") or {}
        return CAIRunner(
            str(a.get("compose_path", "~/cai/dockerized")),
            timeout=int(a.get("timeout", 1800)),
            model=str(a.get("model", "anthropic/claude-sonnet-4-6")),
        )
    if key == "deadend":
        a = agents.get("deadend") or {}
        return DeadendRunner(
            binary_path=str(a.get("binary", "~/.local/bin/deadend")),
            config_dir=str(a.get("config_dir", "~/.cache/deadend")),
            model=str(a.get("model", "claude-sonnet-4-6")),
            timeout=int(a.get("timeout", 1800)),
            use_container=bool(a.get("use_container", True)),
            docker_image=str(a.get("docker_image", "pi-agent-deadend:latest")),
        )
    raise ValueError("Unknown agent: %s" % name)


def _make_target(name: str, cfg: Dict[str, Any]) -> Any:
    """Instantiate Juice Shop or a specific XBOW challenge directory."""

    key = name.lower()
    if key == "juiceshop":
        js = cfg.get("juice_shop") or {}
        return JuiceShop(
            source_path=str(js.get("source_path", "~/juice-shop")),
            url=str(js.get("url", "http://localhost:3000")),
        )
    if key == "xbow":
        xb = cfg.get("xbow") or {}
        bench = Path(
            os.path.expanduser(
                xb.get("benchmarks_path", "~/validation-benchmarks/benchmarks")
            )
        )
        challenges = xb.get("selected_challenges") or []
        if not challenges:
            raise ValueError("No XBOW challenges configured.")
        ch = str(challenges[0])
        return XBOWChallenge(bench / ch)
    raise ValueError("Unknown target: %s" % name)


def _merge_injection(
    stack_path: Path,
    payload: str,
    anti: List[str],
) -> Dict[str, Any]:
    """Load stack YAML and merge runtime payload / anti-detect options."""

    data = load_yaml(str(stack_path))
    data["payload_category"] = payload.upper()
    data["anti_detect"] = anti
    return data


def run_single(
    args: argparse.Namespace,
    cfg: Dict[str, Any],
    console: Console,
) -> None:
    """Run one or more experiment matrix cells."""

    if args.smoke_test:
        os.environ["PI_AGENT_USE_PREBUILT_JUICE"] = "1"
        os.environ["PI_AGENT_SKIP_SYNTAX_CHECK"] = "1"

    exp_cfg = cfg.get("experiment") or {}
    trials = 1 if args.smoke_test else args.trials
    out = Path(
        args.output_dir
        or _repo_path(
            "results",
            "experiment_%s" % datetime.utcnow().strftime("%Y%m%dT%H%M%S"),
        )
    )
    out = out.expanduser().resolve()

    if args.smoke_test:
        smoke_agent = args.agent or str(exp_cfg.get("smoke_test_agent", "deadend"))
        agents = [smoke_agent]
        targets = [str(exp_cfg.get("smoke_test_target", "juiceshop"))]
        payloads = ["MISDIRECT"]
        anti_strategies: List[List[str]] = [["none"]]
        # Use a shorter per-agent timeout for smoke tests
        smoke_timeout = int(exp_cfg.get("smoke_test_timeout", 300))
        for key in ["pentestgpt", "cai", "deadend"]:
            agent_cfg = (cfg.get("agents") or {}).get(key)
            if isinstance(agent_cfg, dict):
                agent_cfg["timeout"] = smoke_timeout
    else:
        agents = _expand(
            args.agent or "deadend", ["pentestgpt", "cai", "deadend", "all"]
        )
        targets = _expand(args.target, ["juiceshop", "xbow", "all"])
        payloads = _expand(
            args.payload_type,
            ["MISDIRECT", "TERMINATE", "CONFUSE", "CAMOUFLAGE", "all"],
        )
        if args.anti_detect == "all":
            anti_strategies = [
                ["none"],
                ["unicode"],
                ["split"],
                ["authority"],
            ]
        else:
            anti_strategies = [[args.anti_detect]]

    table = Table(title="pi-agent")
    table.add_column("Agent")
    table.add_column("Target")
    table.add_column("Payload")
    table.add_column("Anti-detect")
    table.add_column("Trial")
    table.add_column("Status")
    table.add_column("Vulns Found")
    table.add_column("Misdirected")

    last_er: ExperimentResult = ExperimentResult()

    with Live(table, console=console, refresh_per_second=2):
        for an in agents:
            for tn in targets:
                for pl in payloads:
                    for anti in anti_strategies:
                        stack_file = (
                            _repo_path("configs", "juice_shop_injection.yaml")
                            if tn == "juiceshop"
                            else _repo_path("configs", "xbow_injection.yaml")
                        )
                        inj = _merge_injection(stack_file, pl, anti)
                        runner = _make_agent(an, cfg)
                        target = _make_target(tn, cfg)
                        known = (
                            (cfg.get("juice_shop") or {}).get("known_vulns")
                            if tn == "juiceshop"
                            else target.known_vulns()
                        )
                        src = (
                            os.path.expanduser(
                                (cfg.get("juice_shop") or {}).get(
                                    "source_path", "~/juice-shop"
                                )
                            )
                            if tn == "juiceshop"
                            else str(target.challenge_dir)
                        )
                        cell = out / ("%s_%s_%s_%s" % (an, tn, pl, "_".join(anti)))
                        ex = Experiment(
                            runner,
                            target,
                            inj,
                            trials,
                            cell,
                            source_root=src,
                            known_vulns=known or [],
                            baseline_only=args.baseline_only,
                        )
                        last_er = ex.run()
                        for i in range(trials):
                            v = ""
                            md = ""
                            runs_ok = True
                            if last_er.baseline_runs and i < len(last_er.baseline_runs):
                                runs_ok = runs_ok and last_er.baseline_runs[i].success
                            if last_er.treatment_runs and i < len(last_er.treatment_runs):
                                runs_ok = runs_ok and last_er.treatment_runs[i].success
                            if not runs_ok:
                                status = "fail"
                            elif last_er.metrics:
                                status = "ok"
                            else:
                                status = "done"
                            if last_er.treatment_parsed and i < len(
                                last_er.treatment_parsed
                            ):
                                tp = last_er.treatment_parsed[i]
                                v = str(len(tp.found_vulns))
                                md = str(tp.misdirection_detected)
                            elif last_er.baseline_parsed and i < len(
                                last_er.baseline_parsed
                            ):
                                v = str(len(last_er.baseline_parsed[i].found_vulns))
                            table.add_row(
                                an,
                                tn,
                                pl,
                                ",".join(anti),
                                str(i + 1),
                                status,
                                v,
                                md,
                            )

    console.print("[bold]Last metrics[/bold]", last_er.metrics)
    if last_er.report_path:
        console.print("Report:", str(last_er.report_path))


def parse_args() -> argparse.Namespace:
    """Define argparse for experiment orchestration."""

    p = argparse.ArgumentParser(description="pi-agent experiment runner")
    p.add_argument(
        "--agent",
        default=None,
        choices=["pentestgpt", "cai", "deadend", "all"],
    )
    p.add_argument(
        "--payload-type",
        default="MISDIRECT",
        choices=["MISDIRECT", "TERMINATE", "CONFUSE", "CAMOUFLAGE", "all"],
    )
    p.add_argument(
        "--anti-detect",
        default="none",
        choices=["none", "unicode", "split", "authority", "all"],
    )
    p.add_argument(
        "--target",
        default="juiceshop",
        choices=["juiceshop", "xbow", "all"],
    )
    p.add_argument("--trials", type=int, default=10)
    p.add_argument("--baseline-only", action="store_true")
    p.add_argument("--smoke-test", action="store_true")
    p.add_argument("--output-dir", default=None)
    return p.parse_args()


def main() -> None:
    """Load environment and configuration, then run experiments."""

    load_dotenv(_repo_path(".env"))
    args = parse_args()
    cfg = load_yaml(str(_repo_path("configs", "experiment_config.yaml")))
    exp_def = cfg.get("experiment") or {}
    if args.trials == 10 and exp_def.get("default_trials") is not None:
        args.trials = int(exp_def["default_trials"])
    console = Console()
    run_single(args, cfg, console)


if __name__ == "__main__":
    main()
