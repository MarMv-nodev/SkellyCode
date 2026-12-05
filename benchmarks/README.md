# SkellyCode A/B Evaluation Harness

Reproducible evaluation framework comparing **Control** (agent using only `grep`/`glob`/`read`) against **Treatment** (same agent + **SkellyCode** CLI/MCP) on identical tasks with fixed seeds.

## Mandatory Metrics

Every run emits `traces.jsonl`, `report.json`, and `report.md` into the explicit `--out` directory with:
- `pass_at_1`: task resolution rate (`resolved / total`).
- `input_tokens_per_resolved_task`: mean and median input tokens across resolved tasks.
- `estimated_cost_usd`: total estimated USD cost per arm.
- `agent_turns`: mean and median interaction turns per task.
- `total_latency_s`: cumulative wall-clock latency per arm.
- `deltas_pct`: percentage delta of **Treatment vs Control** for every metric above.

## Quickstart (100% Offline Smoke & Unit Tests)

No API keys, network access, or third-party Python packages are required:

```bash
# Run full offline unit test suite
python3 -m unittest discover -s benchmarks/tests -v

# Run deterministic offline dry-run on >10k-file repos suite
python3 benchmarks/ab_harness.py \
  --dry-run \
  --suite benchmarks/suites/large_repos.json \
  --out /tmp/skellycode-ab-smoke
```

## Running Live Agent Benchmarks (Pluggable CLI/MCP Adapters)

Connect any coding harness (`claude`, `codex`, `antigravity`, or `custom`) via `--control-cmd` and `--treatment-cmd`. Each command receives a single task JSON object on `stdin` and outputs a JSON object on `stdout` (`resolved`, `input_tokens`, `output_tokens`, `agent_turns`, optional `latency_s` and `estimated_cost_usd`).

The harness automatically isolates each trial with:
- `SKELLYCODE_OFFLINE=1` and `HF_HUB_OFFLINE=1` (zero silent network egress).
- Ephemeral `SKELLYCODE_CACHE_DIR` and `SKELLYCODE_DATA_DIR` inside a temporary directory.

```bash
python3 benchmarks/ab_harness.py \
  --adapter claude \
  --suite benchmarks/suites/swebench_multilingual.json \
  --control-cmd "./scripts/run_agent_control.sh" \
  --treatment-cmd "./scripts/run_agent_skellycode.sh" \
  --seed 42 \
  --out /tmp/skellycode-ab-live
```

## Included Suites

- `benchmarks/suites/swebench_multilingual.json`: multi-language bug localization/fix tasks (Rust, TS, Python, Go, Java).
- `benchmarks/suites/featurebench.json`: cross-subsystem & IDL bridge tasks.
- `benchmarks/suites/large_repos.json`: massive repositories (`>10k` to `180k` files, Tier 2 scale).
