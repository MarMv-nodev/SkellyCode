import json
import sys
import tempfile
import unittest
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent.parent
if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

import ab_harness  # noqa: E402


class TestAbHarness(unittest.TestCase):
    def test_all_declarative_suites_load_cleanly(self) -> None:
        suites_dir = BENCH_DIR / "suites"
        for name in ("swebench_multilingual.json", "featurebench.json", "large_repos.json"):
            meta, tasks = ab_harness.load_suite(suites_dir / name)
            self.assertGreaterEqual(meta["task_count"], 4, f"suite {name} too small")
            self.assertEqual(len(tasks), meta["task_count"])
            if name == "large_repos.json":
                self.assertTrue(
                    all(t.approx_files > 10_000 for t in tasks),
                    "large_repos suite must only contain >10k-file repos",
                )

    def test_dry_run_is_reproducible_and_emits_all_mandatory_metrics(self) -> None:
        suite_path = BENCH_DIR / "suites" / "large_repos.json"
        with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2:
            out1, out2 = Path(tmp1) / "run1", Path(tmp2) / "run2"
            rc1 = ab_harness.main(["--dry-run", "--suite", str(suite_path), "--seed", "123", "--out", str(out1)])
            rc2 = ab_harness.main(["--dry-run", "--suite", str(suite_path), "--seed", "123", "--out", str(out2)])
            self.assertEqual(rc1, 0)
            self.assertEqual(rc2, 0)

            rep1 = json.loads((out1 / "report.json").read_text(encoding="utf-8"))
            rep2 = json.loads((out2 / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep1["control"], rep2["control"])
            self.assertEqual(rep1["treatment"], rep2["treatment"])
            self.assertEqual(rep1["deltas_pct"], rep2["deltas_pct"])

            for arm in ("control", "treatment"):
                arm_data = rep1[arm]
                self.assertIn("pass_at_1", arm_data)
                self.assertIn("mean", arm_data["input_tokens_per_resolved_task"])
                self.assertIn("median", arm_data["input_tokens_per_resolved_task"])
                self.assertIn("estimated_cost_usd", arm_data)
                self.assertIn("agent_turns", arm_data)
                self.assertIn("total_latency_s", arm_data)

            traces = (out1 / "traces.jsonl").read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(traces), rep1["suite"]["task_count"] * 2)

            md = (out1 / "report.md").read_text(encoding="utf-8")
            self.assertIn("pass_at_1", md)
            self.assertIn("input_tokens_per_resolved_task", md)
            self.assertIn("estimated_cost_usd", md)
            self.assertIn("agent_turns", md)
            self.assertIn("total_latency_s", md)

    def test_external_command_executor_enforces_offline_and_temp_isolation(self) -> None:
        suite_path = BENCH_DIR / "suites" / "featurebench.json"
        probe_py = (
            "import json, os, sys; "
            "task = json.loads(sys.stdin.read()); "
            "assert os.environ.get('SKELLYCODE_OFFLINE') == '1'; "
            "assert os.environ.get('HF_HUB_OFFLINE') == '1'; "
            "assert os.environ.get('SKELLYCODE_CACHE_DIR'); "
            "is_treat = task['arm'] == 'treatment'; "
            "print(json.dumps({"
            "'resolved': True, "
            "'input_tokens': 5000 if is_treat else 20000, "
            "'output_tokens': 1000, "
            "'agent_turns': 4 if is_treat else 12, "
            "'latency_s': 3.5 if is_treat else 12.0"
            "}))"
        )
        cmd = f"{sys.executable} -c {json.dumps(probe_py)}"
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "ext_out"
            rc = ab_harness.main(
                [
                    "--adapter",
                    "custom",
                    "--suite",
                    str(suite_path),
                    "--control-cmd",
                    cmd,
                    "--treatment-cmd",
                    cmd,
                    "--out",
                    str(out_dir),
                ]
            )
            self.assertEqual(rc, 0)
            rep = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["control"]["pass_at_1"], 1.0)
            self.assertEqual(rep["treatment"]["pass_at_1"], 1.0)
            self.assertEqual(rep["deltas_pct"]["input_tokens_per_resolved_task_mean_pct"], -75.0)
            self.assertEqual(rep["deltas_pct"]["agent_turns_mean_pct"], -66.67)
            self.assertEqual(rep["control"]["errors"], 0)
            self.assertEqual(rep["treatment"]["errors"], 0)

    def test_live_adapter_requires_explicit_commands(self) -> None:
        suite_path = BENCH_DIR / "suites" / "large_repos.json"
        with tempfile.TemporaryDirectory() as tmp:
            rc = ab_harness.main(
                ["--adapter", "claude", "--suite", str(suite_path), "--out", str(Path(tmp) / "o")]
            )
            self.assertEqual(rc, 2)

    def test_external_adapter_records_nonzero_exit_and_invalid_json_without_crashing(self) -> None:
        suite_path = BENCH_DIR / "suites" / "featurebench.json"
        bad_exit = f"{sys.executable} -c 'import sys; sys.exit(1)'"
        bad_json = f"{sys.executable} -c 'print(\"not-json\")'"
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "err_out"
            rc = ab_harness.main(
                [
                    "--adapter",
                    "custom",
                    "--suite",
                    str(suite_path),
                    "--control-cmd",
                    bad_exit,
                    "--treatment-cmd",
                    bad_json,
                    "--out",
                    str(out_dir),
                ]
            )
            self.assertEqual(rc, 0)
            rep = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["control"]["errors"], rep["suite"]["task_count"])
            self.assertEqual(rep["treatment"]["errors"], rep["suite"]["task_count"])
            self.assertEqual(rep["control"]["pass_at_1"], 0.0)
            self.assertEqual(rep["treatment"]["pass_at_1"], 0.0)


if __name__ == "__main__":
    unittest.main()
