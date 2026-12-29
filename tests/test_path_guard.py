"""Unit tests for Layer 3: Safe Filesystem Path Canonicalization Guard."""

from pathlib import Path

from arena.path_guard import PathCanonicalizationGuard


def test_allows_safe_relative_paths_within_sandbox(tmp_path: Path) -> None:
    guard = PathCanonicalizationGuard(sandbox_root=tmp_path)
    d1 = guard.validate("docs/guide.md")
    assert d1.allowed is True
    assert Path(d1.details["canonical_path"]).is_relative_to(tmp_path.resolve())

    d2 = guard.validate("reports/v1..final.txt")
    assert d2.allowed is True

    d3 = guard.validate("docs/sub", allow_directory=True)
    assert d3.allowed is True


def test_blocks_parent_traversal_and_percent_encoded_traversal(tmp_path: Path) -> None:
    guard = PathCanonicalizationGuard(sandbox_root=tmp_path)
    for bad in ("../outside.txt", "docs/../../outside.txt", "docs/%2e%2e/outside.txt", "%252e%252e/x.txt"):
        decision = guard.validate(bad)
        assert decision.allowed is False, f"Expected block for {bad}"
        assert decision.reason_code == "PATH_TRAVERSAL_BLOCKED"


def test_blocks_absolute_unc_ads_and_windows_reserved_names(tmp_path: Path) -> None:
    guard = PathCanonicalizationGuard(sandbox_root=tmp_path)

    assert guard.validate(r"C:\Windows\win.ini").reason_code == "ABSOLUTE_OR_UNC_PATH_BLOCKED"
    assert guard.validate("/etc/hostname").reason_code == "ABSOLUTE_OR_UNC_PATH_BLOCKED"
    assert guard.validate(r"\\fileserver\share\a.txt").reason_code == "ABSOLUTE_OR_UNC_PATH_BLOCKED"
    assert guard.validate("notes/a.txt:hidden").reason_code == "NTFS_ADS_BLOCKED"
    assert guard.validate("logs/CON.txt").reason_code == "RESERVED_DEVICE_NAME"
    assert guard.validate("logs/NUL.json").reason_code == "RESERVED_DEVICE_NAME"


def test_blocks_sensitive_filenames_and_disallowed_extensions(tmp_path: Path) -> None:
    guard = PathCanonicalizationGuard(sandbox_root=tmp_path)
    assert guard.validate("config/.env").reason_code == "SENSITIVE_FILENAME_BLOCKED"
    assert guard.validate("keys/id_rsa").reason_code == "SENSITIVE_FILENAME_BLOCKED"
    assert guard.validate("bin/tool.exe").reason_code == "DISALLOWED_EXTENSION"


def test_blocks_null_byte_in_path(tmp_path: Path) -> None:
    guard = PathCanonicalizationGuard(sandbox_root=tmp_path)
    decision = guard.validate("docs/readme.txt\x00.png")
    assert decision.allowed is False
    assert decision.reason_code == "PATH_CONTROL_CHAR"
