# FileWatch: File Integrity Monitor

A small Python cybersecurity learning project that monitors a folder you own or are explicitly authorized to monitor. It uses SHA-256 hashes to identify added, modified, and deleted files.

## Ethical and legal use

Only monitor files and folders that you own or have written permission to use. Scanning or attacking systems you do not own or have written permission to test may be illegal. This project is configured to use the sample `test_folder`; do not point it at another person's files or a system directory.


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

tHub repository and LinkedIn demo post URL submitted through the SkillMe dashboard
