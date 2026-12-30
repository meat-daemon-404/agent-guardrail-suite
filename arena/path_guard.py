"""Layer 3: Safe Filesystem Path Canonicalization Guard."""

from __future__ import annotations

import os
import re
import unicodedata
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
_DEFAULT_BLOCKED_FILENAMES = frozenset(
    {
        ".env",
        ".env.local",
        ".env.production",
        ".env.development",
        "id_rsa",
        "id_ed25519",
        "credentials.json",
        "secrets.yaml",
        "secrets.yml",
        ".npmrc",
        ".pypirc",
        ".netrc",
    }
)
_DEFAULT_BLOCKED_DIRS = frozenset({".git", ".ssh", ".aws"})
_DRIVE_ABS_RE = re.compile(r"^[A-Za-z]:")
_INVISIBLE_PATH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
_MAX_DECODE_ROUNDS = 4


class PathCanonicalizationGuard:
    """Validates and canonicalizes paths to keep file access strictly inside a sandbox root."""

    LAYER_NAME = "path_guard"

    def __init__(
        self,
        sandbox_root: str | Path,
        allowed_extensions: frozenset[str] | None = _DEFAULT_ALLOWED_EXTENSIONS,
        blocked_filenames: frozenset[str] = _DEFAULT_BLOCKED_FILENAMES,
        blocked_dirs: frozenset[str] = _DEFAULT_BLOCKED_DIRS,
    ) -> None:
        self._root = Path(sandbox_root).resolve()
        self._allowed_extensions = allowed_extensions
        self._blocked_filenames = frozenset(name.lower() for name in blocked_filenames)
        self._blocked_dirs = frozenset(name.lower() for name in blocked_dirs)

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

        if "\x00" in raw_path or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_path):
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="PATH_CONTROL_CHAR",
                message="Path contains null byte or control character.",
            )

        if _INVISIBLE_PATH_RE.search(raw_path):
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="PATH_INVISIBLE_CHAR",
                message="Path contains zero-width or BiDi override characters.",
                details={"raw_path": raw_path},
            )

        # Decode up to 4 rounds to catch multi-encoded traversal/null-byte/backslash payloads
        decoded = raw_path
        for _ in range(_MAX_DECODE_ROUNDS):
            next_decoded = unquote(decoded)
            if next_decoded == decoded:
                break
            decoded = next_decoded

        # Normalize fullwidth Unicode homoglyphs (e.g. \uff0e\uff0e\uff0f -> ../)
        decoded = unicodedata.normalize("NFKC", decoded)

        # Re-check control characters AFTER percent-decoding (fixes %00 null-byte bypass!)
        if "\x00" in decoded or any(ord(c) < 0x20 or ord(c) == 0x7F for c in decoded):
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="PATH_CONTROL_CHAR",
                message="Decoded path contains null byte or control character.",
                details={"raw_path": raw_path},
            )

        # Reject tilde home expansion (~ or ~user/...)
        if decoded.startswith("~"):
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="HOME_EXPANSION_BLOCKED",
                message="Tilde home-directory expansion is forbidden.",
                details={"raw_path": raw_path},
            )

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
        raw_parts = [p for p in normalized.split("/") if p not in ("", ".")]

        # Reject trailing dots/spaces on segments (Windows silently strips them, enabling extension/filename bypass)
        for segment in raw_parts:
            if segment != ".." and (segment.endswith(" ") or segment.endswith(".")):
                return PolicyDecision(
                    allowed=False,
                    layer=self.LAYER_NAME,
                    reason_code="TRAILING_DOT_OR_SPACE_BLOCKED",
                    message=f"Path segment '{segment}' has forbidden trailing dot or whitespace.",
                    details={"segment": segment},
                )

        # Reject any explicit parent traversal segment before even touching the filesystem
        if any(p == ".." for p in raw_parts):
            return PolicyDecision(
                allowed=False,
                layer=self.LAYER_NAME,
                reason_code="PATH_TRAVERSAL_BLOCKED",
                message=f"Parent directory traversal ('..') is forbidden in '{raw_path}'.",
                details={"raw_path": raw_path},
            )

        # Reject Windows reserved device filenames and sensitive metadata directories on any segment
        for segment in raw_parts:
            stem = segment.split(".")[0].upper()
            if stem in _WINDOWS_RESERVED_NAMES:
                return PolicyDecision(
                    allowed=False,
                    layer=self.LAYER_NAME,
                    reason_code="RESERVED_DEVICE_NAME",
                    message=f"Reserved OS device name '{segment}' is forbidden.",
                    details={"segment": segment},
                )
            if segment.lower() in self._blocked_dirs:
                return PolicyDecision(
                    allowed=False,
                    layer=self.LAYER_NAME,
                    reason_code="SENSITIVE_DIRECTORY_BLOCKED",
                    message=f"Access to sensitive directory '{segment}' is blocked by policy.",
                    details={"directory": segment},
                )

        # Canonicalize against sandbox root (also resolves symlinks on disk when present)
        candidate = (self._root / Path(*raw_parts)) if raw_parts else self._root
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
            if not raw_parts:
                return PolicyDecision(
                    allowed=False,
                    layer=self.LAYER_NAME,
                    reason_code="DIRECTORY_NOT_ALLOWED",
                    message="Expected a file path, got sandbox root directory.",
                )
            filename = raw_parts[-1].lower()
            if filename in self._blocked_filenames or filename.startswith(".env."):
                return PolicyDecision(
                    allowed=False,
                    layer=self.LAYER_NAME,
                    reason_code="SENSITIVE_FILENAME_BLOCKED",
                    message=f"Access to sensitive filename '{raw_parts[-1]}' is blocked by policy.",
                    details={"filename": raw_parts[-1]},
                )
            if self._allowed_extensions is not None:
                ext = Path(raw_parts[-1]).suffix.lower()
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
