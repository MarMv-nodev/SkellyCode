#!/usr/bin/env python3
"""Reproducible A/B evaluation harness for SkellyCode (Control vs Treatment).

Uses Python 3 stdlib only. Supports:
- Deterministic offline `--dry-run` mock execution (zero API keys, zero network).
- Pluggable external agent adapters (`claude`, `codex`, `antigravity`, or custom shell command)
  with strict `SKELLYCODE_OFFLINE=1` / `HF_HUB_OFFLINE=1` and isolated temp cache/data dirs.
- Paired `(control, treatment)` execution with fixed seed, structured `traces.jsonl`,
  and comparative `report.json` + `report.md` output.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import shlex
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol


DEFAULT_INPUT_PRICE_PER_MTOK = 3.00
DEFAULT_OUTPUT_PRICE_PER_MTOK = 15.00


@dataclass(frozen=True)
class BenchmarkTask:
    task_id: str
    repo: str
    language: str
    approx_files: int
    prompt: str
    category: str = "general"
    expected_symbols: tuple[str, ...] = ()


@dataclass(frozen=True)
class TrialResult:
    task_id: str
    arm: str  # "control" | "treatment"
    seed: int
    resolved: bool
    input_tokens: int
    output_tokens: int
    estimated_cost_usd: float
    agent_turns: int
    latency_s: float
    adapter: str
    error: str | None = None


class ArmExecutor(Protocol):
    name: str

    def run_trial(self, task: BenchmarkTask, arm: str, seed: int) -> TrialResult: ...


def estimate_cost_usd(
    input_tokens: int,
    output_tokens: int,
    input_price_per_mtok: float = DEFAULT_INPUT_PRICE_PER_MTOK,
    output_price_per_mtok: float = DEFAULT_OUTPUT_PRICE_PER_MTOK,
) -> float:
    cost = (input_tokens / 1_000_000.0) * input_price_per_mtok + (
        output_tokens / 1_000_000.0
    ) * output_price_per_mtok
    return round(cost, 6)


class DeterministicMockExecutor:
    """Offline reproducible simulator for smoke-testing metrics and report pipelines."""

    name = "mock-offline"

    def __init__(
        self,
        input_price_per_mtok: float = DEFAULT_INPUT_PRICE_PER_MTOK,
        output_price_per_mtok: float = DEFAULT_OUTPUT_PRICE_PER_MTOK,
    ) -> None:
        self.input_price_per_mtok = input_price_per_mtok
        self.output_price_per_mtok = output_price_per_mtok

    def run_trial(self, task: BenchmarkTask, arm: str, seed: int) -> TrialResult:
        digest = hashlib.sha256(f"{seed}:{task.task_id}:{arm}".encode("utf-8")).digest()
        rng = random.Random(int.from_bytes(digest[:8], "big"))

        scale_factor = max(1.0, min(6.0, task.approx_files / 4000.0))
        if arm == "control":
            resolved = rng.random() < 0.65
            input_tokens = int(rng.randint(18_000, 42_000) * scale_factor)
            output_tokens = rng.randint(1_200, 3_500)
            turns = rng.randint(9, 20)
            latency_s = round(rng.uniform(14.0, 36.0) * (0.7 + 0.3 * scale_factor), 3)
        elif arm == "treatment":
            resolved = rng.random() < 0.85
            input_tokens = int(rng.randint(6_500, 15_000) * (0.6 + 0.4 * scale_factor))
            output_tokens = rng.randint(1_000, 2_800)
            turns = rng.randint(4, 10)
            latency_s = round(rng.uniform(7.0, 18.0) * (0.7 + 0.2 * scale_factor), 3)
        else:
            raise ValueError(f"Unsupported arm: {arm}")

        cost = estimate_cost_usd(
            input_tokens,
            output_tokens,
            self.input_price_per_mtok,
            self.output_price_per_mtok,
        )
        return TrialResult(
            task_id=task.task_id,
            arm=arm,
            seed=seed,
            resolved=resolved,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            estimated_cost_usd=cost,
            agent_turns=turns,
            latency_s=latency_s,
            adapter=self.name,
        )


class ExternalCommandExecutor:
    """Pluggable CLI/MCP adapter running an external agent command in an isolated offline env.

    The configured command receives the task JSON on stdin and must emit a JSON object
    on stdout containing: `resolved` (bool), `input_tokens` (int), `output_tokens` (int),
    `agent_turns` (int), and optionally `latency_s` (float) and `estimated_cost_usd` (float).
    """

    def __init__(
        self,
        adapter_name: str,
        control_cmd: str,
        treatment_cmd: str,
        timeout_s: float = 300.0,
        input_price_per_mtok: float = DEFAULT_INPUT_PRICE_PER_MTOK,
        output_price_per_mtok: float = DEFAULT_OUTPUT_PRICE_PER_MTOK,
    ) -> None:
        self.name = adapter_name
        self.control_cmd = control_cmd
        self.treatment_cmd = treatment_cmd
        self.timeout_s = timeout_s
        self.input_price_per_mtok = input_price_per_mtok
        self.output_price_per_mtok = output_price_per_mtok

    def build_isolated_env(self, temp_root: Path, arm: str, seed: int) -> dict[str, str]:
        allow = (
            "PATH",
            "HOME",
            "USERPROFILE",
            "SYSTEMROOT",
            "COMSPEC",
            "PATHEXT",
            "TEMP",
            "TMP",
            "LANG",
            "LC_ALL",
            "TERM",
            "PYTHONPATH",
            "VIRTUAL_ENV",
        )
        env = {k: os.environ[k] for k in allow if k in os.environ}
        env["SKELLYCODE_OFFLINE"] = "1"
        env["HF_HUB_OFFLINE"] = "1"
        env["SKELLYCODE_CACHE_DIR"] = str(temp_root / "cache")
        env["SKELLYCODE_DATA_DIR"] = str(temp_root / "data")
        env["SKELLYCODE_BENCH_ARM"] = arm
        env["SKELLYCODE_BENCH_SEED"] = str(seed)
        return env

    def run_trial(self, task: BenchmarkTask, arm: str, seed: int) -> TrialResult:
        cmd_str = self.control_cmd if arm == "control" else self.treatment_cmd
        argv = shlex.split(cmd_str, posix=(os.name != "nt"))
        if not argv:
            raise ValueError(f"Empty command configured for arm '{arm}'")

        payload = json.dumps(
            {
                "task_id": task.task_id,
                "repo": task.repo,
                "language": task.language,
                "approx_files": task.approx_files,
                "category": task.category,
                "prompt": task.prompt,
                "arm": arm,
                "seed": seed,
            }
        )

        t0 = time.monotonic()
        with tempfile.TemporaryDirectory(prefix=f"skellycode-bench-{arm}-") as tmpdir:
            env = self.build_isolated_env(Path(tmpdir), arm, seed)
            try:
                proc = subprocess.run(
                    argv,
                    input=payload,
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=self.timeout_s,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                return TrialResult(
                    task_id=task.task_id,
                    arm=arm,
                    seed=seed,
                    resolved=False,
                    input_tokens=0,
                    output_tokens=0,
                    estimated_cost_usd=0.0,
                    agent_turns=0,
                    latency_s=round(time.monotonic() - t0, 3),
                    adapter=self.name,
                    error=f"timeout after {self.timeout_s}s",
                )

        elapsed = round(time.monotonic() - t0, 3)
        if proc.returncode != 0:
            return TrialResult(
                task_id=task.task_id,
                arm=arm,
                seed=seed,
                resolved=False,
                input_tokens=0,
                output_tokens=0,
                estimated_cost_usd=0.0,
                agent_turns=0,
                latency_s=elapsed,
                adapter=self.name,
                error=f"exit {proc.returncode}: {proc.stderr.strip()[:240]}",
            )

        try:
            data = json.loads(proc.stdout)
            if not isinstance(data, dict):
                raise ValueError("adapter stdout JSON must be an object")
        except (json.JSONDecodeError, ValueError) as exc:
            return TrialResult(
                task_id=task.task_id,
                arm=arm,
                seed=seed,
                resolved=False,
                input_tokens=0,
                output_tokens=0,
                estimated_cost_usd=0.0,
                agent_turns=0,
                latency_s=elapsed,
                adapter=self.name,
                error=f"invalid adapter JSON: {exc}",
            )

        in_tok = int(data.get("input_tokens", 0))
        out_tok = int(data.get("output_tokens", 0))
        cost = float(
            data.get(
                "estimated_cost_usd",
                estimate_cost_usd(
                    in_tok, out_tok, self.input_price_per_mtok, self.output_price_per_mtok
                ),
            )
        )
        return TrialResult(
            task_id=task.task_id,
            arm=arm,
            seed=seed,
            resolved=bool(data.get("resolved", False)),
            input_tokens=in_tok,
            output_tokens=out_tok,
            estimated_cost_usd=round(cost, 6),
            agent_turns=int(data.get("agent_turns", 0)),
            latency_s=round(float(data.get("latency_s", elapsed)), 3),
            adapter=self.name,
        )


def load_suite(suite_path: Path) -> tuple[dict[str, Any], list[BenchmarkTask]]:
    raw = json.loads(suite_path.read_text(encoding="utf-8"))
    if "suite_id" not in raw or "tasks" not in raw or not isinstance(raw["tasks"], list):
        raise ValueError(f"Invalid suite schema in {suite_path}")
    tasks: list[BenchmarkTask] = []
    for item in raw["tasks"]:
        tasks.append(
            BenchmarkTask(
                task_id=str(item["task_id"]),
                repo=str(item["repo"]),
                language=str(item["language"]),
                approx_files=int(item["approx_files"]),
                prompt=str(item["prompt"]),
                category=str(item.get("category", "general")),
                expected_symbols=tuple(item.get("expected_symbols", [])),
            )
        )
    meta = {
        "suite_id": str(raw["suite_id"]),
        "description": str(raw.get("description", "")),
        "task_count": len(tasks),
    }
    return meta, tasks


def aggregate_arm_metrics(trials: list[TrialResult]) -> dict[str, Any]:
    n = len(trials)
    if n == 0:
        return {
            "tasks": 0,
            "resolved_tasks": 0,
            "pass_at_1": 0.0,
            "input_tokens_per_resolved_task": {"mean": None, "median": None},
            "total_input_tokens": 0,
            "total_output_tokens": 0,
            "estimated_cost_usd": 0.0,
            "agent_turns": {"mean": 0.0, "median": 0.0},
            "total_latency_s": 0.0,
            "mean_latency_s": 0.0,
            "errors": 0,
        }

    resolved = [t for t in trials if t.resolved]
    resolved_in_tokens = [t.input_tokens for t in resolved]
    turns = [t.agent_turns for t in trials]
    total_latency = round(sum(t.latency_s for t in trials), 3)
    total_cost = round(sum(t.estimated_cost_usd for t in trials), 6)

    return {
        "tasks": n,
        "resolved_tasks": len(resolved),
        "pass_at_1": round(len(resolved) / n, 4),
        "input_tokens_per_resolved_task": {
            "mean": round(statistics.mean(resolved_in_tokens), 2) if resolved_in_tokens else None,
            "median": round(statistics.median(resolved_in_tokens), 2) if resolved_in_tokens else None,
        },
        "total_input_tokens": sum(t.input_tokens for t in trials),
        "total_output_tokens": sum(t.output_tokens for t in trials),
        "estimated_cost_usd": total_cost,
        "agent_turns": {
            "mean": round(statistics.mean(turns), 2),
            "median": round(statistics.median(turns), 2),
        },
        "total_latency_s": total_latency,
        "mean_latency_s": round(total_latency / n, 3),
        "errors": sum(1 for t in trials if t.error is not None),
    }


def _pct_delta(treatment: float | None, control: float | None) -> float | None:
    if treatment is None or control is None or control == 0:
        return None
    return round(((treatment - control) / control) * 100.0, 2)


def build_comparative_report(
    suite_meta: dict[str, Any],
    seed: int,
    adapter: str,
    dry_run: bool,
    trials: list[TrialResult],
) -> dict[str, Any]:
    control_trials = [t for t in trials if t.arm == "control"]
    treatment_trials = [t for t in trials if t.arm == "treatment"]

    ctrl = aggregate_arm_metrics(control_trials)
    treat = aggregate_arm_metrics(treatment_trials)

    deltas_pct = {
        "pass_at_1_pct": _pct_delta(treat["pass_at_1"], ctrl["pass_at_1"]),
        "input_tokens_per_resolved_task_mean_pct": _pct_delta(
            treat["input_tokens_per_resolved_task"]["mean"],
            ctrl["input_tokens_per_resolved_task"]["mean"],
        ),
        "input_tokens_per_resolved_task_median_pct": _pct_delta(
            treat["input_tokens_per_resolved_task"]["median"],
            ctrl["input_tokens_per_resolved_task"]["median"],
        ),
        "estimated_cost_usd_pct": _pct_delta(
            treat["estimated_cost_usd"], ctrl["estimated_cost_usd"]
        ),
        "agent_turns_mean_pct": _pct_delta(
            treat["agent_turns"]["mean"], ctrl["agent_turns"]["mean"]
        ),
        "total_latency_s_pct": _pct_delta(
            treat["total_latency_s"], ctrl["total_latency_s"]
        ),
    }

    return {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "suite": suite_meta,
        "seed": seed,
        "adapter": adapter,
        "dry_run": dry_run,
        "control": ctrl,
        "treatment": treat,
        "deltas_pct": deltas_pct,
    }


def _fmt_num(val: float | int | None, suffix: str = "") -> str:
    if val is None:
        return "n/a"
    if isinstance(val, float):
        return f"{val:.2f}{suffix}"
    return f"{val}{suffix}"


def _fmt_delta(val: float | None) -> str:
    if val is None:
        return "n/a"
    sign = "+" if val > 0 else ""
    return f"{sign}{val:.2f}%"


def render_markdown_report(report: dict[str, Any]) -> str:
    c = report["control"]
    t = report["treatment"]
    d = report["deltas_pct"]
    suite = report["suite"]
    mode = "dry-run (offline mock)" if report["dry_run"] else "live"

    lines = [
        f"# SkellyCode A/B Benchmark Report — `{suite['suite_id']}`",
        "",
        f"- **Mode:** {mode} | **Adapter:** `{report['adapter']}` | **Seed:** `{report['seed']}` | **Tasks:** {suite['task_count']}",
        f"- **Description:** {suite['description']}",
        "",
        "| Metric | Control (grep/glob/read) | Treatment (+SkellyCode) | Delta (Treatment vs Control) |",
        "| :--- | ---: | ---: | ---: |",
        f"| `pass_at_1` | {c['pass_at_1'] * 100:.1f}% ({c['resolved_tasks']}/{c['tasks']}) | {t['pass_at_1'] * 100:.1f}% ({t['resolved_tasks']}/{t['tasks']}) | {_fmt_delta(d['pass_at_1_pct'])} |",
        f"| `input_tokens_per_resolved_task` (mean) | {_fmt_num(c['input_tokens_per_resolved_task']['mean'])} | {_fmt_num(t['input_tokens_per_resolved_task']['mean'])} | {_fmt_delta(d['input_tokens_per_resolved_task_mean_pct'])} |",
        f"| `input_tokens_per_resolved_task` (median) | {_fmt_num(c['input_tokens_per_resolved_task']['median'])} | {_fmt_num(t['input_tokens_per_resolved_task']['median'])} | {_fmt_delta(d['input_tokens_per_resolved_task_median_pct'])} |",
        f"| `estimated_cost_usd` | ${c['estimated_cost_usd']:.4f} | ${t['estimated_cost_usd']:.4f} | {_fmt_delta(d['estimated_cost_usd_pct'])} |",
        f"| `agent_turns` (mean / median) | {c['agent_turns']['mean']:.2f} / {c['agent_turns']['median']:.2f} | {t['agent_turns']['mean']:.2f} / {t['agent_turns']['median']:.2f} | {_fmt_delta(d['agent_turns_mean_pct'])} |",
        f"| `total_latency_s` | {c['total_latency_s']:.2f} s | {t['total_latency_s']:.2f} s | {_fmt_delta(d['total_latency_s_pct'])} |",
        "",
    ]
    return "\n".join(lines)


def run_benchmark(
    suite_path: Path,
    out_dir: Path,
    executor: ArmExecutor,
    seed: int = 42,
    dry_run: bool = False,
) -> dict[str, Any]:
    suite_meta, tasks = load_suite(suite_path)
    out_dir.mkdir(parents=True, exist_ok=True)
    traces_path = out_dir / "traces.jsonl"

    trials: list[TrialResult] = []
    with traces_path.open("w", encoding="utf-8") as trace_fp:
        for task in tasks:
            for arm in ("control", "treatment"):
                res = executor.run_trial(task, arm=arm, seed=seed)
                trials.append(res)
                trace_fp.write(json.dumps(asdict(res), sort_keys=True) + "\n")

    report = build_comparative_report(
        suite_meta=suite_meta,
        seed=seed,
        adapter=executor.name,
        dry_run=dry_run,
        trials=trials,
    )
    (out_dir / "report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (out_dir / "report.md").write_text(
        render_markdown_report(report), encoding="utf-8"
    )
    return report


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Reproducible A/B evaluation harness for SkellyCode (Control vs Treatment)."
    )
    parser.add_argument("--suite", type=Path, required=True, help="Path to benchmark suite JSON.")
    parser.add_argument(
        "--out",
        type=Path,
        required=True,
        help="Explicit output directory for traces.jsonl, report.json, and report.md.",
    )
    parser.add_argument("--seed", type=int, default=42, help="Fixed RNG seed for reproducibility.")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run with the deterministic offline mock executor (no API keys or network).",
    )
    parser.add_argument(
        "--adapter",
        choices=["mock", "claude", "codex", "antigravity", "custom"],
        default="mock",
        help="Agent adapter label (use --dry-run for offline mock).",
    )
    parser.add_argument(
        "--control-cmd",
        type=str,
        default=None,
        help="External command for the Control arm (required when not using --dry-run).",
    )
    parser.add_argument(
        "--treatment-cmd",
        type=str,
        default=None,
        help="External command for the Treatment (+SkellyCode) arm (required when not using --dry-run).",
    )
    parser.add_argument(
        "--timeout-s",
        type=float,
        default=300.0,
        help="Per-trial timeout in seconds for external adapters.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.dry_run or args.adapter == "mock":
        executor: ArmExecutor = DeterministicMockExecutor()
        dry_run = True
    else:
        if not args.control_cmd or not args.treatment_cmd:
            print(
                "Error: --control-cmd and --treatment-cmd are required when running without --dry-run.",
                file=sys.stderr,
            )
            return 2
        executor = ExternalCommandExecutor(
            adapter_name=args.adapter,
            control_cmd=args.control_cmd,
            treatment_cmd=args.treatment_cmd,
            timeout_s=args.timeout_s,
        )
        dry_run = False

    report = run_benchmark(
        suite_path=args.suite,
        out_dir=args.out,
        executor=executor,
        seed=args.seed,
        dry_run=dry_run,
    )
    print(
        f"Benchmark complete ({report['suite']['suite_id']}): "
        f"pass@1 control={report['control']['pass_at_1']:.2%} vs "
        f"treatment={report['treatment']['pass_at_1']:.2%} -> {args.out}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
