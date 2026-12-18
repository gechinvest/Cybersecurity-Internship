# FileWatch - Week 1

A simple Python project that calculates SHA-256 hashes for files in the `test_folder` directory.

## Purpose

Week 1 introduces file integrity basics. SHA-256 creates a unique hash for a file's contents. If the file changes, its hash should change.

## Requirements

- Python 3
- Kali Linux or another Linux distribution

## Run

```bash
cd Cybersecurity-Internship-Week-1-project
python3 filewatch.py hash
```

Compare a file hash with the system `sha256sum` command:

```bash
sha256sum test_folder/file1.txt
```

## Test a Change

Make a small change to the sample file:

```bash
echo "changed" >> test_folder/file1.txt
python3 filewatch.py hash
```

Restore the sample file if needed:

```bash
git restore test_folder/file1.txt
```

## Ethical Use

Only monitor files and folders that you own or are authorized to use.
