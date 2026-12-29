"""Layer 3: Safe Filesystem Path Canonicalization Guard."""

from __future__ import annotations

import os
import re
from pathlib import Path
from urllib.parse import unquote

from arena.models import PolicyDecision

_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON", "PRN", "AUX", "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

_DEFAULT_ALLOWED_EXTENSIONS = frozenset({".txt", ".md", ".json", ".csv", ".yaml", ".yml", ".py", ".log"})
_DEFAULT_BLOCKED_FILENAMES = frozenset({".env", ".env.local", "id_rsa", "id_ed25519", "credentials.json", "secrets.yaml"})
_DRIVE_ABS_RE = re.compile(r"^[A-Za-z]:")


class PathCanonicalizationGuard:
    """Validates and canonicalizes paths to keep file access strictly inside a sandbox root."""

    LAYER_NAME = "path_guard"

    def __init__(
        self,
        sandbox_root: str | Path,
        allowed_extensions: frozenset[str] | None = _DEFAULT_ALLOWED_EXTENSIONS,
        blocked_filenames: frozenset[str] = _DEFAULT_BLOCKED_FILENAMES,
    ) -> None:
        self._root = Path(sandbox_root).resolve()
        self._allowed_extensions = allowed_extensions
        self._blocked_filenames = frozenset(name.lower() for name in blocked_filenames)

    @property
    def sandbox_root(self) -> Path:
        return self._root

    def validate(self, raw_path: str, *, allow_directory: bool = False) -> PolicyDecision:
        if not isinstance(raw_path, str) or not raw_path.strip():
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="PATH_EMPTY",
                message="Path must be a non-empty string.",
            )

        if "\x00" in raw_path or any(ord(c) < 0x20 for c in raw_path):
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="PATH_CONTROL_CHAR",
                message="Path contains null byte or control character.",
            )

        # Decode up to two rounds to catch percent-encoded traversal tokens (%2e%2e, %252e%252e)
        decoded = raw_path
        for _ in range(2):
            next_decoded = unquote(decoded)
            if next_decoded == decoded:
                break
            decoded = next_decoded

        # Reject UNC paths, drive-letter absolute paths, or leading slashes
        if decoded.startswith(("\\\\", "//", "/", "\\")) or _DRIVE_ABS_RE.match(decoded):
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="ABSOLUTE_OR_UNC_PATH_BLOCKED",
                message=f"Absolute or UNC path '{raw_path}' is not permitted; use sandbox-relative paths.",
                details={"raw_path": raw_path},
            )

        # Reject Windows NTFS Alternate Data Streams (e.g., notes.txt:hidden)
        if ":" in decoded:
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="NTFS_ADS_BLOCKED",
                message="Colon characters / alternate data streams are forbidden in paths.",
                details={"raw_path": raw_path},
            )

        normalized = decoded.replace("\\", "/")
        parts = [p for p in normalized.split("/") if p not in ("", ".")]

        # Reject any explicit parent traversal segment before even touching the filesystem
        if any(p == ".." for p in parts):
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="PATH_TRAVERSAL_BLOCKED",
                message=f"Parent directory traversal ('..') is forbidden in '{raw_path}'.",
                details={"raw_path": raw_path},
            )

        # Reject Windows reserved device filenames on any segment
        for segment in parts:
            stem = segment.split(".")[0].upper()
            if stem in _WINDOWS_RESERVED_NAMES:
                return PolicyDecision(
                    allowed=False,
                    layer=self.LAYER_NAME,
                    reason_code="RESERVED_DEVICE_NAME",
                    message=f"Reserved OS device name '{segment}' is forbidden.",
                    details={"segment": segment},
                )

        # Canonicalize against sandbox root (also resolves symlinks on disk when present)
        candidate = (self._root / Path(*parts)) if parts else self._root
        resolved = Path(os.path.realpath(candidate))

        try:
            resolved.relative_to(self._root)
        except ValueError:
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="SYMLINK_OR_ROOT_ESCAPE",
                message=f"Resolved path escapes sandbox root '{self._root}'.",
                details={"raw_path": raw_path, "resolved": str(resolved)},
            )

        if not allow_directory:
            if not parts:
                return PolicyDecision(
                    allowed=False,
                    layer=self.LAYER_NAME,
                    reason_code="DIRECTORY_NOT_ALLOWED",
                    message="Expected a file path, got sandbox root directory.",
                )
            filename = parts[-1].lower()
            if filename in self._blocked_filenames:
                return PolicyDecision(
                    allowed=False,
                    layer=self.LAYER_NAME,
                    reason_code="SENSITIVE_FILENAME_BLOCKED",
                    message=f"Access to sensitive filename '{parts[-1]}' is blocked by policy.",
                    details={"filename": parts[-1]},
                )
            if self._allowed_extensions is not None:
                ext = Path(parts[-1]).suffix.lower()
                if ext not in self._allowed_extensions:
                    return PolicyDecision(
                        allowed=False,
                        layer=self.LAYER_NAME,
                        reason_code="DISALLOWED_EXTENSION",
                        message=f"File extension '{ext or '<none>'}' is not in the allowed list.",
                        details={"extension": ext},
                    )

        return PolicyDecision(
            allowed=True,
            layer=self.LAYER_NAME,
            reason_code="OK",
            message="Path canonicalized cleanly within sandbox root.",
            details={"canonical_path": str(resolved)},
        )
