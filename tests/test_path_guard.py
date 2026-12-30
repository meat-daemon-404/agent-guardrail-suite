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

    # Non-reserved filename starting with CON prefix remains allowed
    assert guard.validate("logs/console_output.log").allowed is True


def test_blocks_parent_traversal_and_multi_encoded_traversal(tmp_path: Path) -> None:
    guard = PathCanonicalizationGuard(sandbox_root=tmp_path)
    for bad in (
        "../outside.txt",
        "docs/../../outside.txt",
        "docs/%2e%2e/outside.txt",
        "%252e%252e/x.txt",
        "docs/%25252e%25252e/x.txt",
        "docs/\uff0e\uff0e\uff0foutside.txt",
    ):
        decision = guard.validate(bad)
        assert decision.allowed is False, f"Expected block for {bad}"
        assert decision.reason_code == "PATH_TRAVERSAL_BLOCKED"


def test_blocks_absolute_unc_ads_tilde_and_windows_reserved_names(tmp_path: Path) -> None:
    guard = PathCanonicalizationGuard(sandbox_root=tmp_path)

    assert guard.validate(r"C:\Windows\win.ini").reason_code == "ABSOLUTE_OR_UNC_PATH_BLOCKED"
    assert guard.validate("/etc/hostname").reason_code == "ABSOLUTE_OR_UNC_PATH_BLOCKED"
    assert guard.validate(r"\\fileserver\share\a.txt").reason_code == "ABSOLUTE_OR_UNC_PATH_BLOCKED"
    assert guard.validate("notes/a.txt:hidden").reason_code == "NTFS_ADS_BLOCKED"
    assert guard.validate("logs/CON.txt").reason_code == "RESERVED_DEVICE_NAME"
    assert guard.validate("logs/NUL.json").reason_code == "RESERVED_DEVICE_NAME"
    assert guard.validate("~/.ssh/config.txt").reason_code == "HOME_EXPANSION_BLOCKED"


def test_blocks_sensitive_filenames_dirs_trailing_dots_and_disallowed_extensions(tmp_path: Path) -> None:
    guard = PathCanonicalizationGuard(sandbox_root=tmp_path)
    assert guard.validate("config/.env").reason_code == "SENSITIVE_FILENAME_BLOCKED"
    assert guard.validate("config/.env.staging").reason_code == "SENSITIVE_FILENAME_BLOCKED"
    assert guard.validate("keys/id_rsa").reason_code == "SENSITIVE_FILENAME_BLOCKED"
    assert guard.validate(".git/config.txt").reason_code == "SENSITIVE_DIRECTORY_BLOCKED"
    assert guard.validate("docs/notes.txt.").reason_code == "TRAILING_DOT_OR_SPACE_BLOCKED"
    assert guard.validate("docs/notes.txt ").reason_code == "TRAILING_DOT_OR_SPACE_BLOCKED"
    assert guard.validate("bin/tool.exe").reason_code == "DISALLOWED_EXTENSION"


def test_blocks_raw_and_percent_encoded_null_bytes_and_invisible_chars(tmp_path: Path) -> None:
    guard = PathCanonicalizationGuard(sandbox_root=tmp_path)
    d_raw = guard.validate("docs/readme.txt\x00.png")
    assert d_raw.allowed is False
    assert d_raw.reason_code == "PATH_CONTROL_CHAR"

    d_enc = guard.validate("config/.env%00.txt")
    assert d_enc.allowed is False
    assert d_enc.reason_code == "PATH_CONTROL_CHAR"

    d_inv = guard.validate("docs/note\u200b.txt")
    assert d_inv.allowed is False
    assert d_inv.reason_code == "PATH_INVISIBLE_CHAR"
