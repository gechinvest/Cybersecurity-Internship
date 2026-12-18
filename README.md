# FileWatch: File Integrity Monitor

A small Python cybersecurity learning project that monitors a folder you own or are explicitly authorized to monitor. It uses SHA-256 hashes to identify added, modified, and deleted files.

## Ethical and legal use

Only monitor files and folders that you own or have written permission to use. Scanning or attacking systems you do not own or have written permission to test may be illegal. This project is configured to use the sample `test_folder`; do not point it at another person's files or a system directory.

## Project structure

```text
FileWatch/
├── app.py                 # Local Flask dashboard (Week 4)
├── filewatch.py           # Hashing, baseline, check, watch, and report commands
├── config.json            # Ignore patterns
├── requirements.txt       # Flask dependency for the dashboard
├── tests/
│   └── test_filewatch.py  # Automated tests
├── test_folder/           # Safe sample files to monitor
└── reports/               # Generated Markdown reports
```

## Setup on Kali Linux

Python's standard library is enough for hashing, baselines, monitoring, logs, and tests. Flask is needed only for the Week 4 web dashboard.

```bash
sudo apt update
sudo apt install -y python3 python3-venv
cd FileWatch
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

If you are only doing Weeks 1–3, you can skip installing Flask and run the project with `python3` from the system Python.

## Week 1 — Hashing files in Python

```bash
python3 filewatch.py hash
sha256sum test_folder/file1.txt
```

`hash` reads each file in binary mode and computes SHA-256 in 4096-byte chunks. A one-character content change should produce a different digest; unchanged content should produce the same digest.

## Week 2 — Baseline and change detection

Create a baseline snapshot:

```bash
python3 filewatch.py baseline
```

Compare the current folder with the saved baseline:

```bash
python3 filewatch.py check
```

Try the change categories using sample files:

```bash
echo 'new sample' > test_folder/new.txt
python3 filewatch.py check
printf '\nchanged line\n' >> test_folder/file1.txt
python3 filewatch.py check
rm test_folder/new.txt
python3 filewatch.py check
```

The baseline is intentionally not updated by `check`. To accept a new known-good state, inspect the folder and explicitly run `python3 filewatch.py baseline` again.

## Week 3 — Continuous monitoring and alerts

Create or refresh the known-good baseline before starting:

```bash
python3 filewatch.py baseline
python3 filewatch.py watch --interval 5
```

In a second terminal, change a file inside `test_folder`. The monitor prints an `[ALERT]`, records the event in `filewatch.log`, and continues until you press `Ctrl+C`.

The watcher keeps its most recent snapshot in memory during that run, so one unchanged event is not repeatedly reported every scan. It uses polling; a very short-lived change between scans may be missed. The `config.json` file contains patterns such as `*.tmp`, `.git`, `__pycache__`, and `.venv` that are ignored.

## Week 4 — Report and dashboard

Generate a Markdown report from the event log:

```bash
python3 filewatch.py report
```

Start the local dashboard (activate `.venv` first):

```bash
source .venv/bin/activate
python app.py
```

Open `http://127.0.0.1:5000` in the browser on the same computer. Stop the dashboard with `Ctrl+C`. It binds to localhost only.

## Automated tests

Run all tests from the project root:

```bash
python3 -m unittest discover -s tests -v
```

The test suite checks SHA-256 correctness, repeatability, one-character changes, missing files, nested paths, ignore rules, added/modified/deleted detection, and baseline save/load.

## Limitations

1. SHA-256 detects content differences but does not identify the person or process that changed a file.
2. A baseline stored beside the monitored data could also be changed by someone who can write to that location. Keep a protected baseline copy elsewhere for stronger assurance.
3. Polling can miss a file that is created and deleted between scans. A shorter interval reduces, but does not eliminate, this possibility.
4. Files the current user cannot read are logged as errors and are not included in that scan; run with appropriate least-privilege access rather than automatically using `sudo`.
5. This learning tool is not a replacement for a managed endpoint detection or enterprise file-integrity monitoring system.

## Internship deliverables checklist

- [ ] `filewatch.py` with the hashing function
- [ ] `README.md` with ethical-use note
- [ ] Screenshots showing hashes before and after a one-character change
- [ ] `baseline.json` example created by the baseline command
- [ ] `test_filewatch.py` with at least five tests
- [ ] `filewatch.log` example from monitoring
- [ ] `config.json` with ignore rules
- [ ] Markdown integrity report and dashboard screenshot
- [ ] GitHub repository and LinkedIn demo post URL submitted through the SkillMe dashboard
