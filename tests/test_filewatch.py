import hashlib
import tempfile
import unittest
from pathlib import Path

from filewatch import (
    compare_snapshots,
    hash_file,
    load_baseline,
    save_baseline,
    scan_folder,
)


class FileWatchTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_sha256_matches_standard_library(self):
        file_path = self.root / "sample.txt"
        file_path.write_text("hello filewatch", encoding="utf-8")
        expected = hashlib.sha256(b"hello filewatch").hexdigest()
        self.assertEqual(hash_file(file_path), expected)

    def test_same_content_has_same_hash(self):
        file_path = self.root / "same.txt"
        file_path.write_text("unchanged", encoding="utf-8")
        self.assertEqual(hash_file(file_path), hash_file(file_path))

    def test_one_character_change_changes_hash(self):
        file_path = self.root / "change.txt"
        file_path.write_text("FileWatch", encoding="utf-8")
        original = hash_file(file_path)
        file_path.write_text("fileWatch", encoding="utf-8")
        self.assertNotEqual(original, hash_file(file_path))

    def test_missing_file_returns_none_without_crashing(self):
        self.assertIsNone(hash_file(self.root / "does-not-exist.txt"))

    def test_scan_finds_files_using_relative_paths(self):
        (self.root / "sub").mkdir()
        (self.root / "sub" / "nested.txt").write_text("nested", encoding="utf-8")
        snapshot = scan_folder(self.root)
        self.assertIn("sub/nested.txt", snapshot)

    def test_ignore_patterns_skip_matching_files_and_directories(self):
        (self.root / "keep.txt").write_text("keep", encoding="utf-8")
        (self.root / "skip.tmp").write_text("skip", encoding="utf-8")
        (self.root / ".git").mkdir()
        (self.root / ".git" / "config").write_text("skip", encoding="utf-8")
        snapshot = scan_folder(self.root, ["*.tmp", ".git"])
        self.assertEqual(list(snapshot), ["keep.txt"])

    def test_compare_detects_added_modified_and_deleted(self):
        previous = {"same.txt": "a", "changed.txt": "old", "gone.txt": "x"}
        current = {"same.txt": "a", "changed.txt": "new", "new.txt": "y"}
        changes = compare_snapshots(previous, current)
        self.assertEqual(changes["added"], ["new.txt"])
        self.assertEqual(changes["modified"], ["changed.txt"])
        self.assertEqual(changes["deleted"], ["gone.txt"])

    def test_unchanged_snapshot_has_no_changes(self):
        snapshot = {"a.txt": "abc"}
        self.assertEqual(compare_snapshots(snapshot, snapshot),
                         {"added": [], "modified": [], "deleted": []})

    def test_baseline_can_be_saved_and_loaded(self):
        baseline_path = self.root / "baseline.json"
        sample = {"one.txt": "a" * 64}
        save_baseline(sample, baseline_path)
        self.assertEqual(load_baseline(baseline_path), sample)


if __name__ == "__main__":
    unittest.main(verbosity=2)
