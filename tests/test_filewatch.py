import hashlib
import json
from pathlib import Path

import pytest

from filewatch import (
    compare_snapshots,
    hash_file,
    load_baseline,
    save_baseline,
    scan_folder,
)


def test_hash_file_returns_sha256(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_text("hello FileWatch", encoding="utf-8")

    expected = hashlib.sha256(b"hello FileWatch").hexdigest()

    assert hash_file(sample) == expected


def test_one_character_change_changes_hash(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_text("FileWatch", encoding="utf-8")
    original_hash = hash_file(sample)

    sample.write_text("fileWatch", encoding="utf-8")

    assert hash_file(sample) != original_hash


def test_missing_file_returns_none(tmp_path):
    assert hash_file(tmp_path / "missing.txt") is None


def test_scan_includes_nested_files_and_relative_paths(tmp_path):
    nested = tmp_path / "subfolder" / "deeper"
    nested.mkdir(parents=True)
    sample = nested / "nested.txt"
    sample.write_text("nested content", encoding="utf-8")

    snapshot = scan_folder(tmp_path)

    assert "subfolder/deeper/nested.txt" in snapshot
    assert snapshot["subfolder/deeper/nested.txt"] == hashlib.sha256(
        b"nested content"
    ).hexdigest()


def test_compare_detects_added_modified_and_deleted():
    previous = {
        "same.txt": "same-hash",
        "changed.txt": "old-hash",
        "deleted.txt": "gone-hash",
    }
    current = {
        "same.txt": "same-hash",
        "changed.txt": "new-hash",
        "added.txt": "new-file-hash",
    }

    changes = compare_snapshots(previous, current)

    assert changes == {
        "added": ["added.txt"],
        "modified": ["changed.txt"],
        "deleted": ["deleted.txt"],
    }


def test_unchanged_folder_has_no_changes(tmp_path):
    (tmp_path / "one.txt").write_text("unchanged", encoding="utf-8")
    previous = scan_folder(tmp_path)
    current = scan_folder(tmp_path)

    assert compare_snapshots(previous, current) == {
        "added": [],
        "modified": [],
        "deleted": [],
    }


def test_baseline_saves_and_loads_json(tmp_path):
    baseline_path = tmp_path / "baseline.json"
    snapshot = {"folder/file.txt": "a" * 64}

    save_baseline(snapshot, baseline_path)

    document = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert document["algorithm"] == "SHA-256"
    assert document["files"] == snapshot
    assert load_baseline(baseline_path) == snapshot


def test_ignore_patterns_skip_files_and_directories(tmp_path):
    (tmp_path / "keep.txt").write_text("keep", encoding="utf-8")
    (tmp_path / "skip.tmp").write_text("skip", encoding="utf-8")
    hidden = tmp_path / ".git"
    hidden.mkdir()
    (hidden / "config").write_text("ignore", encoding="utf-8")

    snapshot = scan_folder(tmp_path, ["*.tmp", ".git"])

    assert list(snapshot) == ["keep.txt"]


def test_scan_missing_folder_raises_value_error(tmp_path):
    with pytest.raises(ValueError, match="Folder does not exist"):
        scan_folder(tmp_path / "does-not-exist")
