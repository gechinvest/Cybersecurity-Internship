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


def test_log_event_writes_timestamped_json(tmp_path):
    from datetime import datetime

    from filewatch import log_event, read_events

    log_path = tmp_path / "filewatch.log"
    log_event(log_path, "modified", path="file1.txt", message="Content changed")

    events = read_events(log_path)
    assert len(events) == 1
    assert events[0]["event"] == "modified"
    assert events[0]["path"] == "file1.txt"
    assert events[0]["message"] == "Content changed"
    datetime.fromisoformat(events[0]["timestamp"])


def test_unreadable_known_file_keeps_previous_hash_and_logs_error(tmp_path, monkeypatch):
    import filewatch

    sample = tmp_path / "locked.txt"
    sample.write_text("test content", encoding="utf-8")
    log_path = tmp_path / "filewatch.log"
    old_hash = "a" * 64

    monkeypatch.setattr(filewatch, "hash_file", lambda _path: None)
    snapshot = filewatch.scan_folder(
        tmp_path,
        log_path=log_path,
        known_snapshot={"locked.txt": old_hash},
    )

    assert snapshot == {"locked.txt": old_hash}
    events = filewatch.read_events(log_path)
    assert any(event.get("event") == "error" and event.get("path") == "locked.txt" for event in events)


def test_watch_logs_change_and_stops_cleanly_on_ctrl_c(tmp_path, monkeypatch, capsys):
    import argparse
    import filewatch

    folder = tmp_path / "test_folder"
    folder.mkdir()
    (folder / "original.txt").write_text("original", encoding="utf-8")
    baseline_path = tmp_path / "baseline.json"
    log_path = tmp_path / "filewatch.log"
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps({"ignore_patterns": ["*.tmp", ".git"]}), encoding="utf-8")

    save_baseline(scan_folder(folder), baseline_path)
    (folder / "added.txt").write_text("new file", encoding="utf-8")

    def stop_after_one_scan(_seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(filewatch.time, "sleep", stop_after_one_scan)
    args = argparse.Namespace(
        folder=str(folder), baseline=str(baseline_path), config=str(config_path),
        log=str(log_path), interval=1.0,
    )

    result = filewatch.command_watch(args)
    output = capsys.readouterr().out
    events = filewatch.read_events(log_path)

    assert result == 0
    assert "ADDED (1)" in output
    assert "added.txt" in output
    assert "Monitoring stopped safely" in output
    assert "Traceback" not in output
    assert any(event.get("event") == "added" and event.get("path") == "added.txt" for event in events)
    assert any(event.get("event") == "watch_stopped" for event in events)


def test_ignored_tmp_file_does_not_appear_in_snapshot(tmp_path):
    keep = tmp_path / "keep.txt"
    ignored = tmp_path / "debug.tmp"
    keep.write_text("keep", encoding="utf-8")
    ignored.write_text("ignore", encoding="utf-8")

    snapshot = scan_folder(tmp_path, ["*.tmp"])

    assert "keep.txt" in snapshot
    assert "debug.tmp" not in snapshot


def test_terminal_alert_is_colored_when_stdout_is_interactive(monkeypatch):
    import filewatch

    class InteractiveOutput:
        @staticmethod
        def isatty():
            return True

    monkeypatch.setattr(filewatch.sys, "stdout", InteractiveOutput())
    colored = filewatch.terminal_color("[ALERT] changed.txt", "red")

    assert colored.startswith("\033[91m")
    assert colored.endswith("\033[0m")


def test_new_ignore_rule_does_not_create_deleted_alert():
    import filewatch

    old_snapshot = {
        "keep.txt": "same-hash",
        "debug.tmp": "temporary-hash",
        ".git/config": "git-hash",
    }
    current_snapshot = {"keep.txt": "same-hash"}

    filtered_previous = filewatch.filter_ignored_snapshot(
        old_snapshot, ["*.tmp", ".git"]
    )

    assert filewatch.compare_snapshots(filtered_previous, current_snapshot) == {
        "added": [], "modified": [], "deleted": []
    }


def test_unreadable_directory_keeps_known_files_and_logs_error(tmp_path, monkeypatch):
    import filewatch

    blocked_directory = tmp_path / "blocked"
    blocked_directory.mkdir()
    log_path = tmp_path / "filewatch.log"
    previous = {"blocked/important.txt": "b" * 64}

    def fake_walk(_root, topdown=True, onerror=None, followlinks=False):
        assert onerror is not None
        onerror(PermissionError(13, "Permission denied", str(blocked_directory)))
        yield str(tmp_path), [], []

    monkeypatch.setattr(filewatch.os, "walk", fake_walk)
    snapshot = filewatch.scan_folder(
        tmp_path,
        log_path=log_path,
        known_snapshot=previous,
    )

    assert snapshot == previous
    assert any(event.get("event") == "error" for event in filewatch.read_events(log_path))


def test_watch_retries_after_transient_folder_scan_error(tmp_path, monkeypatch, capsys):
    import argparse
    import filewatch

    folder = tmp_path / "test_folder"
    folder.mkdir()
    (folder / "original.txt").write_text("original", encoding="utf-8")
    baseline_path = tmp_path / "baseline.json"
    log_path = tmp_path / "filewatch.log"
    config_path = tmp_path / "config.json"
    config_path.write_text('{"ignore_patterns": []}', encoding="utf-8")
    save_baseline(scan_folder(folder), baseline_path)
    (folder / "new.txt").write_text("new", encoding="utf-8")

    real_scan = filewatch.scan_folder
    calls = {"count": 0}

    def scan_with_one_temporary_error(*args, **kwargs):
        calls["count"] += 1
        if calls["count"] == 1:
            raise PermissionError("temporary scan permission issue")
        return real_scan(*args, **kwargs)

    sleeps = {"count": 0}

    def stop_after_retry(seconds):
        sleeps["count"] += 1
        if sleeps["count"] >= 2:
            raise KeyboardInterrupt

    monkeypatch.setattr(filewatch, "scan_folder", scan_with_one_temporary_error)
    monkeypatch.setattr(filewatch.time, "sleep", stop_after_retry)
    args = argparse.Namespace(
        folder=str(folder), baseline=str(baseline_path), config=str(config_path),
        log=str(log_path), interval=1.0,
    )

    result = filewatch.command_watch(args)
    output = capsys.readouterr().out
    events = filewatch.read_events(log_path)

    assert result == 0
    assert "monitoring will retry" in output
    assert "ADDED (1)" in output
    assert any(event.get("event") == "error" for event in events)
    assert any(event.get("event") == "added" and event.get("path") == "new.txt" for event in events)
    assert "Traceback" not in output
