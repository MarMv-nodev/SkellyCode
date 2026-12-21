#!/usr/bin/env python3
"""Deterministic end-to-end runtime verification driver for SkellyCode (CLI + stdio MCP)."""

from __future__ import annotations

import argparse
import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[4]
ALL_FEATURES = (
    "index",
    "overview",
    "search",
    "traverse",
    "bridge",
    "annotate",
    "doctor",
    "models",
    "hook",
    "mcp",
    "os-profile",
)
EXPECTED_MCP_TOOLS = [
    "skelly_annotate",
    "skelly_bridge",
    "skelly_overview",
    "skelly_search",
    "skelly_traverse",
]


def clean_git_env(base_env: dict[str, str]) -> dict[str, str]:
    env = dict(base_env)
    for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR"):
        env.pop(key, None)
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def resolve_binary(explicit_bin: str | None) -> Path:
    if explicit_bin:
        p = Path(explicit_bin).resolve()
        if not p.is_file():
            raise RuntimeError(f"specified --bin does not exist: {p}")
        return p
    ext = ".exe" if os.name == "nt" else ""
    build = subprocess.run(
        ["cargo", "build", "--locked", "-p", "skellycode-cli"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    if build.returncode != 0:
        raise RuntimeError(f"cargo build failed:\n{build.stdout}\n{build.stderr}")
    target_dir_env = os.environ.get("CARGO_TARGET_DIR")
    target_dir = Path(target_dir_env) if target_dir_env else REPO_ROOT / "target"
    if not target_dir.is_absolute():
        target_dir = (REPO_ROOT / target_dir).resolve()
    cand = target_dir / "debug" / f"skellycode{ext}"
    if not cand.is_file():
        raise RuntimeError(f"built binary not found at {cand}")
    return cand


def resolve_private_evidence_dir() -> Path:
    xdg_runtime = os.environ.get("XDG_RUNTIME_DIR")
    if xdg_runtime and Path(xdg_runtime).is_dir():
        evidence_dir = Path(xdg_runtime) / "verify-skellycode"
    elif hasattr(os, "getuid"):
        evidence_dir = Path(tempfile.gettempdir()) / f"verify-skellycode-{os.getuid()}"
    else:
        evidence_dir = Path(tempfile.gettempdir()) / "verify-skellycode"

    if evidence_dir.is_symlink():
        raise RuntimeError(f"refusing symlink evidence dir: {evidence_dir}")
    evidence_dir.mkdir(parents=True, exist_ok=True)
    if hasattr(os, "chmod") and os.name == "posix":
        os.chmod(evidence_dir, 0o700)
    return evidence_dir


def create_fixture_repo(base_tmp: Path) -> Path:
    repo = base_tmp / "fixture_repo"
    (repo / "src" / "vehicle").mkdir(parents=True)
    (repo / "src" / "foliage").mkdir(parents=True)
    (repo / "Cargo.toml").write_text(
        '[package]\nname = "fixture_app"\nversion = "0.1.0"\nedition = "2024"\n',
        encoding="utf-8",
    )
    (repo / "src" / "vehicle" / "physics.rs").write_text(
        "use crate::foliage::bend::apply_grass_bend;\n\n"
        "pub struct VehiclePhysics { pub speed: f32 }\n\n"
        "pub fn compute_torque(v: &VehiclePhysics) -> f32 {\n"
        "    let force = v.speed * 2.5;\n"
        "    apply_grass_bend(force);\n"
        "    force\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "src" / "foliage" / "bend.rs").write_text(
        "pub fn apply_grass_bend(force: f32) -> f32 {\n"
        "    force.clamp(0.0, 1.0)\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "src" / "lib.rs").write_text(
        "pub mod vehicle { pub mod physics; }\n"
        "pub mod foliage { pub mod bend; }\n",
        encoding="utf-8",
    )
    git_env = clean_git_env(os.environ)
    for args in (
        ["git", "init", "-b", "main"],
        ["git", "config", "user.name", "Verify"],
        ["git", "config", "user.email", "verify@example.com"],
        ["git", "add", "."],
        ["git", "commit", "--no-gpg-sign", "-m", "init"],
    ):
        res = subprocess.run(
            args,
            cwd=str(repo),
            env=git_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        if res.returncode != 0:
            raise RuntimeError(f"git fixture setup failed ({args}): {res.stderr}")
    return repo


def run_cli(
    binary: Path, args: list[str], env: dict[str, str], stdin_data: str | None = None
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        [str(binary), *args],
        env=env,
        input=stdin_data,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {args}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc


def check_index(binary: Path, repo: Path, env: dict[str, str], cache_dir: Path) -> str:
    cold = run_cli(binary, ["index", "--root", str(repo)], env).stdout
    assert "INDEXED " in cold, f"unexpected cold index output:\n{cold}"
    warm = run_cli(binary, ["index", "--root", str(repo)], env).stdout
    assert "0 updated" in warm, f"warm no-op index should report 0 updated:\n{warm}"
    dbs = list(cache_dir.rglob("graph.db"))
    assert dbs, f"graph.db was not created under {cache_dir}"
    assert not (repo / ".skellycode").exists(), ".skellycode/ must never be created in repo"
    return f"cold+warm ok, db={dbs[0].name}"


def check_overview(binary: Path, repo: Path, env: dict[str, str]) -> str:
    compact = run_cli(
        binary, ["overview", "--root", str(repo), "--outlines"], env
    ).stdout
    assert "[tier1]" in compact, f"missing [tier1] scale label:\n{compact}"
    assert "<untrusted_repo_data>" in compact, f"missing Spotlighting tag:\n{compact}"
    assert "compute_torque" in compact, f"missing symbol in overview:\n{compact}"
    raw_json = run_cli(
        binary, ["overview", "--root", str(repo), "--json"], env
    ).stdout
    parsed = json.loads(raw_json)
    assert parsed.get("file_count", 0) >= 4, f"unexpected json overview: {parsed}"
    return f"compact+json ok (files={parsed['file_count']})"


def check_search(binary: Path, repo: Path, env: dict[str, str]) -> str:
    out = run_cli(binary, ["search", "compute torque", "--root", str(repo)], env).stdout
    assert "compute_torque" in out, f"search missed compute_torque:\n{out}"
    return "symbol search ok"


def check_traverse(binary: Path, repo: Path, env: dict[str, str]) -> str:
    out = run_cli(binary, ["traverse", "compute_torque", "--root", str(repo)], env).stdout
    assert "apply_grass_bend" in out, f"traverse missed callee edge:\n{out}"
    return "cross-file edge traversal ok"


def check_bridge(binary: Path, repo: Path, env: dict[str, str]) -> str:
    out = run_cli(
        binary,
        [
            "bridge",
            "--from",
            "VehiclePhysics",
            "--to",
            "apply_grass_bend",
            "--root",
            str(repo),
        ],
        env,
    ).stdout
    assert "BRIDGE" in out and "apply_grass_bend" in out, f"unexpected bridge output:\n{out}"
    return "cross-subsystem bridge ok"


def check_annotate(
    binary: Path, repo: Path, env: dict[str, str], data_dir: Path
) -> str:
    redaction_probe = "sk-proj-" + "1234567890abcdefghijklmnopqrstuvwxyz123456"
    summary = f"Vehicle dynamics module <private>internal-only</private> token={redaction_probe}"
    out = run_cli(
        binary,
        [
            "annotate",
            "dir:src/vehicle",
            "--summary",
            summary,
            "--tag",
            "physics",
            "--root",
            str(repo),
        ],
        env,
    ).stdout
    assert "ANNOTATED " in out, f"unexpected annotate output:\n{out}"
    assert redaction_probe not in out, "raw secret leaked in annotate stdout"
    assert "internal-only" not in out, "<private> block leaked in annotate stdout"
    assert not (repo / ".skellycode").exists(), ".skellycode/ leaked into repo after annotate"
    note_files = list(data_dir.rglob("*.md"))
    assert note_files, f"no local annotation file written under {data_dir}"
    note_text = note_files[0].read_text(encoding="utf-8")
    assert redaction_probe not in note_text and "internal-only" not in note_text
    ov = run_cli(binary, ["overview", "--root", str(repo)], env).stdout
    assert "Vehicle dynamics module" in ov, f"annotation not surfaced in overview:\n{ov}"
    return "local note + redaction + overview visibility ok"


def check_doctor(binary: Path, repo: Path, env: dict[str, str]) -> str:
    out = run_cli(binary, ["doctor", "--root", str(repo)], env).stdout
    assert "SKELLYCODE DOCTOR" in out and "[OK]" in out, f"unexpected doctor output:\n{out}"
    return "read-only doctor ok"


def check_models(binary: Path, env: dict[str, str]) -> str:
    out = run_cli(binary, ["models", "status"], env).stdout
    assert "offline_mode: true" in out and "zero-egress" in out, (
        f"unexpected models status:\n{out}"
    )
    return "offline zero-egress policy ok"


def check_hook(binary: Path, repo: Path, env: dict[str, str]) -> str:
    start_payload = json.dumps(
        {"hookEventName": "SessionStart", "workspacePaths": [str(repo)]}
    )
    start_out = run_cli(binary, ["hook"], env, stdin_data=start_payload).stdout
    start_json = json.loads(start_out)
    inject_steps = start_json.get("injectSteps")
    assert isinstance(inject_steps, list) and inject_steps, (
        f"SessionStart hook missing non-empty injectSteps: {start_out}"
    )
    joined_steps = json.dumps(inject_steps)
    assert "<untrusted_repo_data>" in joined_steps and "fixture_repo" in joined_steps, (
        f"SessionStart injectSteps missing expected repo framing: {start_out}"
    )

    edit_payload = json.dumps(
        {"hookEventName": "PostToolUse", "workspacePaths": [str(repo)]}
    )
    edit_out = run_cli(binary, ["hook"], env, stdin_data=edit_payload).stdout
    assert json.loads(edit_out) == {}, f"hook PostToolUse expected {{}}: {edit_out}"
    return "SessionStart injectSteps + PostToolUse refresh contracts ok"


def check_mcp(binary: Path, repo: Path, env: dict[str, str]) -> str:
    proc = subprocess.Popen(
        [
            str(binary),
            "mcp",
            "--root",
            str(repo),
            "--allowed-root",
            str(repo),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        text=True,
        encoding="utf-8",
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

    stdout_queue: queue.Queue[str | None] = queue.Queue()
    stderr_lines: list[str] = []

    def pump_stdout() -> None:
        assert proc.stdout is not None
        try:
            for line in proc.stdout:
                stdout_queue.put(line)
        except (OSError, ValueError):
            pass
        finally:
            stdout_queue.put(None)

    def pump_stderr() -> None:
        assert proc.stderr is not None
        try:
            for line in proc.stderr:
                stderr_lines.append(line)
        except (OSError, ValueError):
            pass

    out_thread = threading.Thread(target=pump_stdout, daemon=True)
    err_thread = threading.Thread(target=pump_stderr, daemon=True)
    out_thread.start()
    err_thread.start()

    try:
        def send(msg: dict) -> None:
            assert proc.stdin is not None
            proc.stdin.write(json.dumps(msg) + "\n")
            proc.stdin.flush()

        def recv_response(expected_id: int) -> dict:
            deadline = time.monotonic() + 15.0
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise RuntimeError(
                        f"timed out waiting for MCP response id={expected_id}; stderr:\n{''.join(stderr_lines)}"
                    )
                try:
                    line = stdout_queue.get(timeout=remaining)
                except queue.Empty:
                    raise RuntimeError(
                        f"timed out waiting for MCP response id={expected_id}; stderr:\n{''.join(stderr_lines)}"
                    ) from None
                if line is None:
                    raise RuntimeError(
                        f"MCP server exited early; stderr:\n{''.join(stderr_lines)}"
                    )
                stripped = line.strip()
                if not stripped:
                    continue
                msg = json.loads(stripped)
                if msg.get("id") == expected_id:
                    return msg

        send(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "verify-app", "version": "1.0.0"},
                },
            }
        )
        init_res = recv_response(1)
        assert "result" in init_res, f"MCP initialize failed: {init_res}"

        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        list_res = recv_response(2)
        tools = sorted(t["name"] for t in list_res["result"]["tools"])
        assert tools == EXPECTED_MCP_TOOLS, (
            f"MCP static tool list mismatch: got {tools}, expected {EXPECTED_MCP_TOOLS}"
        )

        send(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "skelly_overview",
                    "arguments": {"project_root": str(repo), "outlines": True},
                },
            }
        )
        ov_res = recv_response(3)
        ov_text = "".join(
            c.get("text", "") for c in ov_res["result"].get("content", [])
        )
        assert "compute_torque" in ov_text, f"skelly_overview missed symbol:\n{ov_text}"

        send(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "skelly_search",
                    "arguments": {"project_root": str(repo), "query": "apply_grass_bend"},
                },
            }
        )
        sr_res = recv_response(4)
        sr_text = "".join(
            c.get("text", "") for c in sr_res["result"].get("content", [])
        )
        assert "apply_grass_bend" in sr_text, f"skelly_search missed symbol:\n{sr_text}"
        return "stdio JSON-RPC initialize + 5 static tools + overview/search ok"
    finally:
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except (OSError, ValueError):
            pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        out_thread.join(timeout=2)
        err_thread.join(timeout=2)
        for stream in (proc.stdout, proc.stderr):
            try:
                if stream is not None:
                    stream.close()
            except (OSError, ValueError):
                pass


def check_os_profile(binary: Path, env: dict[str, str], base_tmp: Path) -> str:
    if sys.platform != "linux":
        return "skipped on non-Linux platform"
    prof_root = base_tmp / "os_fixture"
    etc_dir = prof_root / "etc"
    sysd_dir = etc_dir / "systemd" / "system"
    wants_dir = sysd_dir / "multi-user.target.wants"
    apps_dir = prof_root / "apps"
    bin_dir = prof_root / "bin"
    anchor_dir = prof_root / "anchor"
    cfg_dir = base_tmp / "config"
    for d in (wants_dir, apps_dir, bin_dir, anchor_dir, cfg_dir / "profiles"):
        d.mkdir(parents=True, exist_ok=True)
    # Give the anchor its own `.git` boundary so upward discovery does not escape
    # `--allowed-root <anchor_dir>` when verify.py places its tempdir under target/.
    subprocess.run(
        ["git", "init", "-q", str(anchor_dir)],
        check=True,
        env=clean_git_env(os.environ),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    script = bin_dir / "demo-tool"
    script.write_text("#!/usr/bin/env python3\ndef main():\n    pass\n", encoding="utf-8")
    os.chmod(script, 0o755)
    (sysd_dir / "demo.service").write_text(
        f"[Unit]\nDescription=Demo\n[Service]\nExecStart={script} --token=LEAK_PROBE_99\n[Install]\nWantedBy=multi-user.target\n",
        encoding="utf-8",
    )
    os.symlink("../demo.service", wants_dir / "demo.service")
    (etc_dir / "shadow").write_text("root:$6$SHADOW_PROBE_99:1\n", encoding="utf-8")
    (apps_dir / "demo.desktop").write_text(
        f"[Desktop Entry]\nName=Demo\nExec={script}\nStartupWMClass=demo-app\n",
        encoding="utf-8",
    )
    prof_file = cfg_dir / "profiles" / "verifyos.toml"
    prof_file.write_text(
        f'version = 1\nanchor = "{anchor_dir}"\n\n[refresh]\nmode = "manual"\n\n'
        f'[[root]]\npath = "{etc_dir}"\n\n[[root]]\npath = "{apps_dir}"\n\n[[root]]\npath = "{bin_dir}"\n',
        encoding="utf-8",
    )
    os.chmod(prof_file, 0o600)
    os_env = dict(env)
    os_env["SKELLYCODE_CONFIG_DIR"] = str(cfg_dir)

    chk = run_cli(binary, ["profile", "check", "verifyos"], os_env).stdout
    assert "PROFILE 'verifyos' OK" in chk, f"unexpected profile check:\n{chk}"
    idx = run_cli(binary, ["index", "--profile", "verifyos"], os_env).stdout
    assert "INDEXED profile--verifyos" in idx and "sensitive=1" in idx, f"unexpected profile index:\n{idx}"
    sr = run_cli(binary, ["search", "demo-app", "--profile", "verifyos"], os_env).stdout
    assert "demo.desktop" in sr and "LEAK_PROBE_99" not in sr and "SHADOW_PROBE_99" not in sr, sr
    tr = run_cli(
        binary,
        ["traverse", "chan:sys:systemd:system:demo.service", "--direction", "both", "--profile", "verifyos"],
        os_env,
    ).stdout
    assert "multi-user.target.wants/demo.service" in tr, f"missing wants symlink edge:\n{tr}"
    doc = run_cli(binary, ["doctor", "--profile", "verifyos"], os_env).stdout
    assert "profile/verifyos refresh: manual" in doc, doc

    # Live MCP --profile + --allowed-root check: anchor routes to profile; /etc stays blocked.
    proc = subprocess.Popen(
        [str(binary), "mcp", "--allowed-root", str(anchor_dir), "--profile", "verifyos"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=os_env,
        text=True,
        encoding="utf-8",
    )
    try:
        assert proc.stdin is not None and proc.stdout is not None
        for msg in (
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "verify-os", "version": "1.0.0"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "skelly_search",
                    "arguments": {"project_root": str(anchor_dir), "query": "demo-app"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "skelly_search",
                    "arguments": {"project_root": "/etc", "query": "passwd"},
                },
            },
        ):
            proc.stdin.write(json.dumps(msg) + "\n")
            proc.stdin.flush()
        responses: dict[int, dict] = {}
        deadline = time.monotonic() + 10.0
        while len(responses) < 3 and time.monotonic() < deadline:
            line = proc.stdout.readline()
            if not line:
                break
            parsed = json.loads(line)
            if "id" in parsed:
                responses[parsed["id"]] = parsed
        assert "demo.desktop" in json.dumps(responses.get(2, {})), f"anchor route failed: {responses.get(2)}"
        assert "error" in responses.get(3, {}) or "outside" in json.dumps(responses.get(3, {})), (
            f"/etc must stay blocked: {responses.get(3)}"
        )
    finally:
        if proc.stdin:
            proc.stdin.close()
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    return "profile check+index+search+traverse+doctor+denylist+mcp ok"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SkellyCode runtime verification driver")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--all", action="store_true", help="Run all feature checks (default)")
    group.add_argument("--feature", choices=ALL_FEATURES, help="Run a single feature check")
    parser.add_argument("--bin", dest="binary", help="Optional path to skellycode binary")
    args = parser.parse_args(argv)

    selected = [args.feature] if args.feature else list(ALL_FEATURES)
    binary = resolve_binary(args.binary)

    evidence_dir = resolve_private_evidence_dir()
    log_lines: list[str] = [f"binary={binary}"]

    with tempfile.TemporaryDirectory(prefix="skellycode-verify-", dir=str(REPO_ROOT / "target") if (REPO_ROOT / "target").is_dir() else None) as tmp_str:
        tmp = Path(tmp_str)
        cache_dir = tmp / "cache"
        data_dir = tmp / "data"
        repo = create_fixture_repo(tmp)
        env = clean_git_env(os.environ)
        env.update(
            {
                "SKELLYCODE_OFFLINE": "1",
                "HF_HUB_OFFLINE": "1",
                "SKELLYCODE_CACHE_DIR": str(cache_dir),
                "SKELLYCODE_DATA_DIR": str(data_dir),
            }
        )

        # Ensure index exists when running an individual post-index feature directly.
        if "index" not in selected and any(
            f in selected for f in ("overview", "search", "traverse", "bridge", "annotate", "doctor")
        ):
            run_cli(binary, ["index", "--root", str(repo)], env)

        dispatch = {
            "index": lambda: check_index(binary, repo, env, cache_dir),
            "overview": lambda: check_overview(binary, repo, env),
            "search": lambda: check_search(binary, repo, env),
            "traverse": lambda: check_traverse(binary, repo, env),
            "bridge": lambda: check_bridge(binary, repo, env),
            "annotate": lambda: check_annotate(binary, repo, env, data_dir),
            "doctor": lambda: check_doctor(binary, repo, env),
            "models": lambda: check_models(binary, env),
            "hook": lambda: check_hook(binary, repo, env),
            "mcp": lambda: check_mcp(binary, repo, env),
            "os-profile": lambda: check_os_profile(binary, env, tmp),
        }

        failures = 0
        for feat in selected:
            t0 = time.monotonic()
            try:
                detail = dispatch[feat]()
                dt_ms = int((time.monotonic() - t0) * 1000)
                line = f"[PASS] {feat} ({dt_ms}ms): {detail}"
                print(line)
                log_lines.append(line)
            except Exception as exc:
                dt_ms = int((time.monotonic() - t0) * 1000)
                line = f"[FAIL] {feat} ({dt_ms}ms): {exc}"
                print(line, file=sys.stderr)
                log_lines.append(line)
                failures += 1

    log_path = evidence_dir / "last-run.log"
    if log_path.is_symlink():
        raise RuntimeError(f"refusing symlink log path: {log_path}")
    log_path.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    summary = f"verify-app: {len(selected) - failures}/{len(selected)} passed (log: {log_path})"
    print(summary)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
