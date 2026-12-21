#!/usr/bin/env python3
"""FileWatch: a local SHA-256 file-integrity monitor."""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import logging
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_FOLDER = BASE_DIR / "test_folder"
DEFAULT_BASELINE = BASE_DIR / "baseline.json"
DEFAULT_CONFIG = BASE_DIR / "config.json"
DEFAULT_LOG = BASE_DIR / "filewatch.log"
CHUNK_SIZE = 4096

ANSI = {
    "green": "\033[92m",
    "yellow": "\033[93m",
    "red": "\033[91m",
    "reset": "\033[0m",
}


def timestamp() -> str:
    """Return a local timezone-aware timestamp for log records."""
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def get_logger(log_path: Path | str) -> logging.Logger:
    """Get a logger that writes one JSON object per line."""
    path = Path(log_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger(f"filewatch.{path.resolve()}")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    if not any(isinstance(handler, logging.FileHandler) for handler in logger.handlers):
        handler = logging.FileHandler(path, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
    return logger


def log_event(
    log_path: Path | str,
    event: str,
    path: str | None = None,
    message: str | None = None,
    **details: Any,
) -> None:
    """Append a timestamped structured JSON event using logging."""
    record: dict[str, Any] = {"timestamp": timestamp(), "event": event}
    if path is not None:
        record["path"] = path
    if message is not None:
        record["message"] = message
    if details:
        record["details"] = details
    get_logger(log_path).info(json.dumps(record, sort_keys=True))


def read_events(log_path: Path | str = DEFAULT_LOG) -> list[dict[str, Any]]:
    """Read valid JSON event records from a JSON-lines log file."""
    path = Path(log_path)
    if not path.exists():
        return []
    events: list[dict[str, Any]] = []
    try:
        with path.open("r", encoding="utf-8") as handle:
            for line in handle:
                try:
                    item = json.loads(line)
                    if isinstance(item, dict):
                        events.append(item)
                except json.JSONDecodeError:
                    continue
    except OSError as error:
        print(f"[ERROR] Cannot read log {path}: {error}")
    return events


def hash_file(path: Path | str) -> str | None:
    """Calculate a file's SHA-256 digest in 4096-byte chunks."""
    file_path = Path(path)
    digest = hashlib.sha256()
    try:
        with file_path.open("rb") as handle:
            while True:
                chunk = handle.read(CHUNK_SIZE)
                if not chunk:
                    break
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        # Files may be locked, permission-restricted, or removed during a scan.
        return None


def load_config(config_path: Path | str = DEFAULT_CONFIG) -> dict[str, Any]:
    """Load ignore patterns. A missing config means no extra ignore rules."""
    path = Path(config_path)
    if not path.exists():
        return {"ignore_patterns": []}
    try:
        with path.open("r", encoding="utf-8") as handle:
            config = json.load(handle)
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"Cannot load configuration {path}: {error}") from error
    if not isinstance(config, dict):
        raise ValueError("Configuration must be a JSON object.")
    patterns = config.get("ignore_patterns", [])
    if not isinstance(patterns, list) or not all(isinstance(item, str) for item in patterns):
        raise ValueError("'ignore_patterns' must be a list of strings.")
    return {"ignore_patterns": patterns}


def is_ignored(relative_path: str, patterns: list[str]) -> bool:
    """Match ignore patterns against a path and each path component."""
    posix_path = PurePosixPath(relative_path)
    return any(
        fnmatch.fnmatchcase(relative_path, pattern)
        or any(fnmatch.fnmatchcase(part, pattern) for part in posix_path.parts)
        for pattern in patterns
    )


def scan_folder(
    folder: Path | str,
    ignore_patterns: list[str] | None = None,
    log_path: Path | str | None = None,
    known_snapshot: dict[str, str] | None = None,
) -> dict[str, str]:
    """Return relative POSIX paths mapped to SHA-256 hashes.

    If a known file cannot be read in a monitoring scan, retain its previous
    digest for this scan. This avoids falsely reporting a temporary read error
    as a deletion. A genuinely missing file is detected on the next scan.
    """
    root = Path(folder).expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"Folder does not exist or is not a directory: {root}")

    patterns = ignore_patterns or []
    snapshot: dict[str, str] = {}

    def report_scan_error(error: OSError, relative_name: str) -> None:
        print(f"[WARNING] Cannot scan {relative_name}: {error}")
        if log_path is not None:
            log_event(log_path, "error", path=relative_name, message=str(error))

    def on_walk_error(error: OSError) -> None:
        failed_path = Path(getattr(error, "filename", None) or root)
        try:
            relative_name = failed_path.resolve().relative_to(root).as_posix()
        except (OSError, ValueError):
            relative_name = "."
        report_scan_error(error, relative_name)
        # If an entire directory could not be entered, retain previously known
        # entries below it so a temporary permission error does not look deleted.
        if known_snapshot:
            prefix = relative_name.rstrip("/")
            for old_path, old_hash in known_snapshot.items():
                if prefix == "." or old_path == prefix or old_path.startswith(prefix + "/"):
                    snapshot.setdefault(old_path, old_hash)

    for current_root, directory_names, file_names in os.walk(
        root, topdown=True, onerror=on_walk_error, followlinks=False
    ):
        current = Path(current_root)
        relative_directory = current.relative_to(root)
        directory_names[:] = [
            name for name in directory_names
            if not is_ignored((relative_directory / name).as_posix(), patterns)
        ]

        for file_name in file_names:
            file_path = current / file_name
            relative_name = file_path.relative_to(root).as_posix()
            if is_ignored(relative_name, patterns) or file_path.is_symlink():
                continue
            file_hash = hash_file(file_path)
            if file_hash is None:
                report_scan_error(
                    OSError("File could not be read; it may be locked, missing, or permission-restricted."),
                    relative_name,
                )
                if known_snapshot and relative_name in known_snapshot:
                    snapshot[relative_name] = known_snapshot[relative_name]
                continue
            snapshot[relative_name] = file_hash

    return dict(sorted(snapshot.items()))


def filter_ignored_snapshot(snapshot: dict[str, str], patterns: list[str]) -> dict[str, str]:
    """Remove paths that are now ignored so ignore rules never raise alerts."""
    return {path: digest for path, digest in snapshot.items() if not is_ignored(path, patterns)}


def compare_snapshots(previous: dict[str, str], current: dict[str, str]) -> dict[str, list[str]]:
    """Classify relative paths as added, modified, or deleted."""
    old_paths = set(previous)
    new_paths = set(current)
    return {
        "added": sorted(new_paths - old_paths),
        "modified": sorted(path for path in old_paths & new_paths if previous[path] != current[path]),
        "deleted": sorted(old_paths - new_paths),
    }


def save_baseline(snapshot: dict[str, str], baseline_path: Path | str = DEFAULT_BASELINE) -> None:
    """Save a portable baseline using relative paths and SHA-256 hashes."""
    destination = Path(baseline_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    document = {
        "schema_version": 1,
        "algorithm": "SHA-256",
        "created_at": timestamp(),
        "files": snapshot,
    }
    temporary = destination.with_name(destination.name + ".tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2, sort_keys=True)
        handle.write("\n")
    temporary.replace(destination)


def load_baseline(baseline_path: Path | str = DEFAULT_BASELINE) -> dict[str, str]:
    """Load and validate a saved baseline."""
    path = Path(baseline_path)
    try:
        with path.open("r", encoding="utf-8") as handle:
            document = json.load(handle)
    except FileNotFoundError as error:
        raise FileNotFoundError(
            f"Baseline not found: {path}. Create it first with: python filewatch.py baseline"
        ) from error
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"Cannot read baseline {path}: {error}") from error

    files = document.get("files") if isinstance(document, dict) else None
    if not isinstance(files, dict) or not all(
        isinstance(name, str) and isinstance(digest, str) for name, digest in files.items()
    ):
        raise ValueError("Baseline format is invalid: expected a 'files' object of path/hash pairs.")
    return files


def terminal_color(text: str, color: str) -> str:
    """Color alert text only when stdout is an interactive terminal."""
    if not sys.stdout.isatty():
        return text
    return f"{ANSI[color]}{text}{ANSI['reset']}"


def print_changes(changes: dict[str, list[str]], log_path: Path | str) -> int:
    """Print and log changes. Return the number of changed paths."""
    total = sum(len(paths) for paths in changes.values())
    if total == 0:
        print("[OK] No changes detected. Files match the saved baseline.")
        log_event(log_path, "check", message="No changes detected.")
        return 0

    labels = (
        ("added", "ADDED", "green"),
        ("modified", "MODIFIED", "yellow"),
        ("deleted", "DELETED", "red"),
    )
    print("\n========== FILEWATCH CHANGE REPORT ==========")
    for key, label, color in labels:
        print(f"\n{label} ({len(changes[key])})")
        if not changes[key]:
            print("  None")
        for relative_path in changes[key]:
            alert = terminal_color(f"  [ALERT] {relative_path}", color)
            print(alert)
            log_event(log_path, key, path=relative_path)
    print("\n=============================================")
    return total


def command_hash(args: argparse.Namespace) -> int:
    try:
        config = load_config(args.config)
        snapshot = scan_folder(args.folder, config["ignore_patterns"], args.log)
    except (ValueError, OSError) as error:
        print(f"[ERROR] {error}")
        return 1
    if not snapshot:
        print("[INFO] No readable files found in the selected folder.")
        return 0
    print("\nFileWatch — SHA-256 file hashes\n")
    for relative_path, digest in snapshot.items():
        print(f"File:   {relative_path}")
        print(f"SHA256: {digest}\n")
    return 0


def command_baseline(args: argparse.Namespace) -> int:
    try:
        config = load_config(args.config)
        snapshot = scan_folder(args.folder, config["ignore_patterns"], args.log)
        save_baseline(snapshot, args.baseline)
    except (ValueError, OSError) as error:
        print(f"[ERROR] {error}")
        return 1
    log_event(args.log, "baseline_created", message="Baseline saved.", file_count=len(snapshot))
    print(f"[OK] Baseline saved to {args.baseline} ({len(snapshot)} files).")
    return 0


def command_check(args: argparse.Namespace) -> int:
    try:
        previous = load_baseline(args.baseline)
        config = load_config(args.config)
        previous = filter_ignored_snapshot(previous, config["ignore_patterns"])
        current = scan_folder(args.folder, config["ignore_patterns"], args.log, previous)
    except (ValueError, FileNotFoundError, OSError) as error:
        print(f"[ERROR] {error}")
        return 1
    print_changes(compare_snapshots(previous, current), args.log)
    return 0


def command_watch(args: argparse.Namespace) -> int:
    try:
        previous = load_baseline(args.baseline)
        config = load_config(args.config)
        previous = filter_ignored_snapshot(previous, config["ignore_patterns"])
    except (ValueError, FileNotFoundError, OSError) as error:
        print(f"[ERROR] {error}")
        return 1

    print("[INFO] FileWatch continuous monitoring started.")
    print(f"[INFO] Folder: {Path(args.folder).resolve()}")
    print(f"[INFO] Check interval: {args.interval:g} seconds")
    print("[INFO] Press Ctrl+C to stop. Monitor only folders you own or are authorized to monitor.\n")
    log_event(args.log, "watch_started", message="Continuous monitoring started.", interval_seconds=args.interval)

    try:
        while True:
            try:
                current = scan_folder(
                    args.folder,
                    config["ignore_patterns"],
                    args.log,
                    known_snapshot=previous,
                )
            except (ValueError, OSError) as error:
                # A transient folder-level error is logged and retried on the
                # next interval instead of terminating the monitoring loop.
                print(f"[WARNING] Scan error; monitoring will retry: {error}")
                log_event(args.log, "error", message=f"Scan error; will retry: {error}")
                time.sleep(args.interval)
                continue

            changes = compare_snapshots(previous, current)
            if sum(len(paths) for paths in changes.values()):
                print_changes(changes, args.log)
            previous = current
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\n[OK] Monitoring stopped safely by the user.")
        log_event(args.log, "watch_stopped", message="Monitoring stopped with Ctrl+C.")
        return 0



def command_report(args: argparse.Namespace) -> int:
    events = read_events(args.log)
    counts = {name: sum(1 for item in events if item.get("event") == name)
              for name in ("added", "modified", "deleted", "error")}
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# FileWatch Integrity Report", "", f"Generated: {timestamp()}",
        f"Source log: `{Path(args.log)}`", "", "## Event summary", "",
        "| Event | Count |", "|---|---:|",
        *(f"| {name.title()} | {count} |" for name, count in counts.items()),
        "", "## Recent events", "", "| Timestamp | Event | File / message |", "|---|---|---|",
    ]
    for item in events[-100:]:
        detail = item.get("path") or item.get("message") or "—"
        detail = str(detail).replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {item.get('timestamp', '—')} | {item.get('event', '—')} | {detail} |")
    if not events:
        lines.append("| — | No events | Run `check` or `watch` to create log entries. |")
    lines.extend([
        "", "## Interpretation and limitations", "",
        "- SHA-256 detects content changes but does not identify who changed a file.",
        "- Keep a protected copy of the baseline for stronger assurance.",
        "- Polling can miss a file created and deleted between scans; use an interval suited to your needs.",
        "- Files unreadable during a scan are logged as errors; known files are retained for that scan to avoid false deletion alerts.",
        "", "Only monitor files and folders you own or are authorized to monitor.", "",
    ])
    output.write_text("\n".join(lines), encoding="utf-8")
    print(f"[OK] Integrity report generated: {output}")
    print("Event counts: " + ", ".join(f"{key}={value}" for key, value in counts.items()))
    return 0


def add_common_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--folder", default=str(DEFAULT_FOLDER), help="Folder to monitor (default: test_folder).")
    parser.add_argument("--baseline", default=str(DEFAULT_BASELINE), help="Baseline JSON path.")
    parser.add_argument("--config", default=str(DEFAULT_CONFIG), help="Configuration JSON path.")
    parser.add_argument("--log", default=str(DEFAULT_LOG), help="JSON-lines event log path.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="FileWatch: SHA-256 file integrity monitor for authorized local folders."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    hash_parser = subparsers.add_parser("hash", help="Print SHA-256 hashes for files.")
    add_common_options(hash_parser)
    hash_parser.set_defaults(func=command_hash)

    baseline_parser = subparsers.add_parser("baseline", help="Create or refresh the baseline.")
    add_common_options(baseline_parser)
    baseline_parser.set_defaults(func=command_baseline)

    check_parser = subparsers.add_parser("check", help="Compare the folder with the saved baseline.")
    add_common_options(check_parser)
    check_parser.set_defaults(func=command_check)

    watch_parser = subparsers.add_parser("watch", help="Continuously monitor for changes.")
    add_common_options(watch_parser)
    watch_parser.add_argument("--interval", type=float, default=5.0,
                              help="Seconds between scans (default: 5).")
    watch_parser.set_defaults(func=command_watch)

    report_parser = subparsers.add_parser("report", help="Generate a Markdown integrity report.")
    report_parser.add_argument("--log", default=str(DEFAULT_LOG), help="JSON-lines event log path.")
    report_parser.add_argument("--output", default=str(BASE_DIR / "reports" / "integrity_report.md"),
                               help="Output Markdown report path.")
    report_parser.set_defaults(func=command_report)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if hasattr(args, "interval") and args.interval <= 0:
        parser.error("--interval must be greater than zero")
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
