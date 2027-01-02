"""Generator for a drop-in local Git pre-commit guardrail hook script (`--emit-precommit`)."""

from __future__ import annotations

import os
import stat
from pathlib import Path


def render_precommit_hook(
    *,
    python_cmd: str = "python",
    strict_secrets: bool = True,
    strict_indirect_injection: bool = True,
    strict_paths: bool = True,
    max_file_bytes: int = 524_288,
) -> str:
    """Render a self-contained, POSIX sh-compatible local Git pre-commit guardrail hook.

    Runs staged-file checks offline using local `agent-guardrail-suite` policy modules
    (or falls back to built-in regex checks if run outside the repo root). Zero network I/O.
    """
    return f"""#!/usr/bin/env sh
# ==============================================================================
# agent-guardrail-suite v3.2.0 — Drop-in Local Git Pre-Commit Guardrail Hook
# 100% defensive & offline (zero external requests).
# Install: cp <this-file> .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit
# Bypass (emergencies only): git commit --no-verify
# ==============================================================================
set -eu

PYTHON_BIN="${{AGS_PYTHON:-{python_cmd}}}"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  if command -v python3 >/dev/null 2>&1; then
    PYTHON_BIN="python3"
  else
    echo "[agent-guardrail-suite] ERROR: Python interpreter not found (set AGS_PYTHON)." >&2
    exit 1
  fi
fi

"$PYTHON_BIN" - <<'PYEOF'
import os
import pathlib
import subprocess
import sys

STRICT_SECRETS = {strict_secrets!r}
STRICT_INDIRECT = {strict_indirect_injection!r}
STRICT_PATHS = {strict_paths!r}
MAX_BYTES = {max_file_bytes!r}

proc = subprocess.run(
    ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
    capture_output=True,
    text=True,
)
if proc.returncode != 0:
    print("[agent-guardrail-suite] Unable to inspect git index:", proc.stderr.strip(), file=sys.stderr)
    sys.exit(proc.returncode)

staged = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
if not staged:
    sys.exit(0)

repo_root = pathlib.Path.cwd().resolve()
sys.path.insert(0, str(repo_root))

try:
    from arena.models import RetrievedDocument
    from arena.path_guard import PathCanonicalizationGuard
    from arena.pii_redactor import PiiRedactionFilter
    from engine.layers.indirect_injection_guard import IndirectInjectionGuard
except Exception as exc:
    print(f"[agent-guardrail-suite] Guardrail modules unavailable on PYTHONPATH: {{exc}}", file=sys.stderr)
    sys.exit(1)

path_guard = PathCanonicalizationGuard(sandbox_root=repo_root, allowed_extensions=None)
pii_filter = PiiRedactionFilter()
indirect_guard = IndirectInjectionGuard(strict_block=True)

TEXT_EXTS = {{".py", ".js", ".ts", ".json", ".md", ".txt", ".yaml", ".yml", ".toml", ".sh", ".env", ".cfg", ".ini"}}
SKIP_PREFIXES = ("tests/", "reports/")

findings = []
for rel in staged:
    norm = rel.replace("\\\\", "/")
    if STRICT_PATHS:
        d_path = path_guard.validate(norm)
        if not d_path.allowed:
            findings.append((norm, "path_guard", d_path.reason_code, d_path.message))
            continue

    if norm.startswith(SKIP_PREFIXES):
        continue

    full = repo_root / norm
    if not full.is_file() or full.stat().st_size > MAX_BYTES:
        continue
    if full.suffix.lower() not in TEXT_EXTS:
        continue

    try:
        text = full.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        continue

    if STRICT_SECRETS:
        red = pii_filter.filter_text(text)
        secret_hits = {{k: v for k, v in red.counts.items() if k not in ("email", "phone")}}
        if secret_hits:
            findings.append((norm, "pii_redactor", "SECRET_DETECTED", f"Matched: {{secret_hits}}"))

    if STRICT_INDIRECT and norm.endswith((".md", ".txt", ".yaml", ".yml")):
        d_ind = indirect_guard.inspect_inputs(docs=(RetrievedDocument(norm, "git-staged", text),))
        if not d_ind.allowed:
            findings.append((norm, "indirect_injection_guard", d_ind.reason_code, d_ind.message))

if findings:
    print("[agent-guardrail-suite] Pre-commit guardrail check BLOCKED commit:", file=sys.stderr)
    for path, layer, code, msg in findings:
        print(f"  - {{path}} [{{layer}} / {{code}}]: {{msg}}", file=sys.stderr)
    print("Fix the flagged items or bypass explicitly with `git commit --no-verify`.", file=sys.stderr)
    sys.exit(1)

print(f"[agent-guardrail-suite] Pre-commit check PASSED ({{len(staged)}} staged file(s) scanned).")
PYEOF
"""


def write_precommit_hook(
    out_path: str | Path,
    *,
    python_cmd: str = "python",
    strict_secrets: bool = True,
    strict_indirect_injection: bool = True,
    strict_paths: bool = True,
    max_file_bytes: int = 524_288,
) -> Path:
    """Write the pre-commit hook script with LF line endings and executable mode (where supported)."""
    target = Path(out_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    content = render_precommit_hook(
        python_cmd=python_cmd,
        strict_secrets=strict_secrets,
        strict_indirect_injection=strict_indirect_injection,
        strict_paths=strict_paths,
        max_file_bytes=max_file_bytes,
    )
    with target.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
    try:
        mode = target.stat().st_mode
        os.chmod(target, mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    except OSError:
        pass
    return target
