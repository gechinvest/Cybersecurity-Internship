# FileWatch – File Integrity Monitor

**SkillMe Cybersecurity Internship | Weeks 1–3**

FileWatch is a Python project that uses SHA-256 hashes to check files and report changes in a folder you own or are authorized to monitor.

## Features

### Week 1 – Hashing files
- Calculate SHA-256 hashes for files.
- Read files in binary mode in 4096-byte chunks.
- Handle files that are missing or cannot be read.

### Week 2 – Baseline and change detection
- Scan a folder, including subfolders.
- Save relative file paths and hashes in `baseline.json`.
- Detect added, modified, and deleted files.
- Compare snapshots using Python sets and dictionaries.

### Week 3 – Continuous monitoring and alerts
- Run repeated checks with the `watch` command.
- Write timestamped JSON log events to `filewatch.log` using Python's `logging` module.
- Ignore configured file and folder patterns in `config.json`.
- Show colored terminal alerts when changes are found in an interactive terminal.
- Log unreadable, locked, or disappearing files and continue monitoring.
- Avoid reporting a known file as deleted during a temporary read error.
- Stop cleanly with `Ctrl+C`.

## Project structure

```text
FileWatch/
├── filewatch.py
├── README.md
├── config.json
├── baseline.json
├── requirements.txt
├── requirements-dev.txt
├── .gitignore
├── evidence/
├── test_folder/
│   ├── file1.txt
│   ├── file2.txt
│   ├── file3.txt
│   ├── file4.txt
│   ├── file5.txt
│   └── file6.txt
└── tests/
    └── test_filewatch.py
```

## Installation on Kali Linux / Debian-based Linux

Install Python and Git:

```bash
sudo apt update
sudo apt install -y git python3 python3-venv
```

Clone the repository:

```bash
git clone https://github.com/gechinvest/Cybersecurity-Internship-Week-1-project.git
cd Cybersecurity-Internship-Week-1-project
```

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install development dependencies:

```bash
python -m pip install -r requirements-dev.txt
```

## Windows installation

Install Python 3.12 or 3.13 and Git. In PowerShell, clone the repository and enter its folder:

```powershell
git clone https://github.com/gechinvest/Cybersecurity-Internship-Week-1-project.git
cd Cybersecurity-Internship-Week-1-project
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
```

## Usage

Print file hashes:

```bash
python filewatch.py hash
```

Create or refresh a baseline:

```bash
python filewatch.py baseline
```

Compare the current folder to the baseline:

```bash
python filewatch.py check
```

Start continuous monitoring with a five-second interval:

```bash
python filewatch.py watch --interval 5
```

Stop monitoring safely with `Ctrl+C`.

Generate a Markdown report from the event log:

```bash
python filewatch.py report
```

The default output is `reports/integrity_report.md`.

## Ignore rules

Edit `config.json` to configure ignored file and directory patterns. Example:

```json
{
  "ignore_patterns": [
    "*.tmp",
    ".git",
    "__pycache__",
    ".venv",
    "*.swp",
    "*~"
  ]
}
```

Ignored paths are excluded from both scanning and change reports.

## Logs and error handling

Each log entry is a JSON object on its own line and includes a timestamp and event name. Logs are written to `filewatch.log` by default.

If a file cannot be read because it is locked, permission-restricted, or disappears during a scan, FileWatch records an error and continues. During monitoring, a previously known file is retained for that scan after a temporary read error, preventing a false deletion alert. A later scan can detect a genuine deletion.

## Automated tests

Install pytest and run:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -v
```

The test suite uses pytest's `tmp_path` fixture and checks hashing, one-character changes, missing files, nested folders, added/modified/deleted detection, JSON baselines, ignore rules, timestamped logs, unreadable files and directories, continuous monitoring, retry behaviour, colored alerts, and clean `Ctrl+C` shutdown.

## Ethical use

Only monitor files and folders that you own or have explicit permission to monitor. This project is intended for a local test folder and authorized learning environments.

## Internship

**Program:** SkillMe Cybersecurity Internship  
**Project:** FileWatch – File Integrity Monitor  
**Project scope:** Week 1 – Hashing Files in Python; Week 2 – Baseline and Change Detection; Week 3 – Continuous Monitoring and Alerts.
