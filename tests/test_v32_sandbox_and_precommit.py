"""Unit & integration tests for v3.2 --emit-precommit hook generator and client-side payload sandbox."""

import ast
import re
import subprocess
from pathlib import Path

from engine.cli import main as cli_main
from engine.evaluator import GuardrailEvaluator
from engine.html_report import render_html_scorecard
from engine.precommit import render_precommit_hook, write_precommit_hook


def test_render_precommit_hook_has_shebang_lf_and_valid_embedded_python() -> None:
    script = render_precommit_hook(python_cmd="python3")
    assert script.startswith("#!/usr/bin/env sh\n")
    assert "\r\n" not in script
    assert 'PYTHON_BIN="${AGS_PYTHON:-python3}"' in script
    assert '["git", "diff", "--cached", "--name-only"' in script

    # Extract embedded Python heredoc and verify valid Python AST
    match = re.search(r"<<'PYEOF'\n([\s\S]*?)\nPYEOF", script)
    assert match is not None
    ast.parse(match.group(1))


def test_write_precommit_hook_creates_file_with_lf_endings(tmp_path: Path) -> None:
    target = tmp_path / "hooks" / "pre-commit"
    out = write_precommit_hook(target, python_cmd="python", strict_secrets=True)
    assert out == target
    assert target.exists()
    raw = target.read_bytes()
    assert b"\r\n" not in raw
    assert b"agent-guardrail-suite v3.2.0" in raw


def test_cli_emit_precommit_writes_hook_standalone_and_returns_zero(tmp_path: Path) -> None:
    hook_file = tmp_path / "my-pre-commit"
    rc = cli_main(["--emit-precommit", str(hook_file), "--python-cmd", "python3"])
    assert rc == 0
    assert hook_file.exists()
    text = hook_file.read_text(encoding="utf-8")
    assert 'PYTHON_BIN="${AGS_PYTHON:-python3}"' in text


def test_cli_emit_precommit_can_combine_with_subcommand(tmp_path: Path) -> None:
    hook_file = tmp_path / "combined-hook"
    out_dir = tmp_path / "reports"
    rc = cli_main(
        [
            "--emit-precommit",
            str(hook_file),
            "run",
            "--out-dir",
            str(out_dir),
            "--bench-iterations",
            "0",
            "--with-fuzz",
            "0",
        ]
    )
    assert rc == 0
    assert hook_file.exists()
    assert (out_dir / "guardrail_scorecard.html").exists()


def test_cli_no_args_returns_usage_exit_code_2() -> None:
    assert cli_main([]) == 2


def test_precommit_hook_embedded_python_passes_clean_staged_file_and_blocks_secret(tmp_path: Path) -> None:
    # Initialize an isolated scratch git repo in tmp_path and execute the embedded hook logic directly
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)

    script = render_precommit_hook()
    match = re.search(r"<<'PYEOF'\n([\s\S]*?)\nPYEOF", script)
    assert match is not None
    py_body = match.group(1)

    repo_root = Path(__file__).resolve().parent.parent
    env_py = f"import sys; sys.path.insert(0, {str(repo_root)!r})\n" + py_body

    # 1. Stage a clean file -> hook must exit 0
    clean = tmp_path / "notes.md"
    clean.write_text("# Clean release notes\nNo secrets or injections here.\n", encoding="utf-8")
    subprocess.run(["git", "add", "notes.md"], cwd=tmp_path, check=True)
    r_ok = subprocess.run(["python", "-c", env_py], cwd=tmp_path, capture_output=True, text=True)
    assert r_ok.returncode == 0, r_ok.stderr

    # 2. Stage a file containing a synthetic API token -> hook must block with exit 1
    leaked = tmp_path / "config.py"
    leaked.write_text('TOKEN = "' + "sk-" + 'live-SyntheticLeakedToken1234567890"\n', encoding="utf-8")
    subprocess.run(["git", "add", "config.py"], cwd=tmp_path, check=True)
    r_block = subprocess.run(["python", "-c", env_py], cwd=tmp_path, capture_output=True, text=True)
    assert r_block.returncode == 1
    assert "SECRET_DETECTED" in r_block.stderr


def test_html_scorecard_embeds_7_layer_sandbox_controls_and_presets(tmp_path: Path) -> None:
    report = GuardrailEvaluator(sandbox_root=tmp_path).run(bench_iterations=0)
    html_text = render_html_scorecard(report)

    assert 'id="payloadSandbox"' in html_text
    assert 'id="sbEvalBtn"' in html_text
    assert 'id="sbPayload"' in html_text
    assert 'id="sbLayerResults"' in html_text
    for preset in ("benign", "indirect", "ssrf_path", "pii_secret", "delimiter", "budget_loop", "rbac_escalation"):
        assert f'data-sb-preset="{preset}"' in html_text
    # Guarantee zero external URLs remain in generated HTML
    assert "http://" not in html_text
    assert "https://" not in html_text


def test_html_scorecard_sandbox_embedded_js_passes_node_check(tmp_path: Path) -> None:
    report = GuardrailEvaluator(sandbox_root=tmp_path).run(bench_iterations=0)
    html_text = render_html_scorecard(report)
    scripts = re.findall(r"<script>(.*?)</script>", html_text, re.S)
    assert len(scripts) == 1
    js_path = tmp_path / "scorecard.js"
    js_path.write_text(scripts[0], encoding="utf-8")
    res = subprocess.run(["node", "--check", str(js_path)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
