# FileWatch – File Integrity Monitor

**SkillMe Cybersecurity Internship | Week 1 and Week 2**

## 1. Project overview

FileWatch is a Python tool that checks the integrity of files using SHA-256 hashes.

- **Week 1:** Calculate SHA-256 hashes and demonstrate that changing one character changes a file's hash.
- **Week 2:** Save a baseline in `baseline.json` and detect files that are added, modified, or deleted.

## 2. Features

- Calculate SHA-256 hashes using Python's `hashlib`.
- Read files in 4096-byte chunks.
- Scan the test folder and its subfolders.
- Save and load a JSON baseline.
- Detect added, modified, and deleted files.
- Use relative paths in the baseline.
- Run automated tests with `pytest`.

## 3. Technologies

- Python 3
- `hashlib`
- `pathlib` and `os.walk`
- JSON
- `pytest`
- Windows 10/11 or Kali Linux

## 4. Project structure

```text
FileWatch/
├── filewatch.py
├── README.md
├── baseline.json
├── config.json
├── requirements-dev.txt
├── requirements.txt
├── app.py
├── .gitignore
├── evidence/
│   └── Week1_cybersecurity_internship_evidence.pdf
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

The evidence PDF is kept outside `test_folder` so it is not included in the monitored sample files.

## 5. Setup on Windows 10/11

1. Install Python 3 from <https://www.python.org/downloads/windows/>. During setup, enable **Add Python to PATH**.
2. Open PowerShell in the `FileWatch` folder.
3. Check that Python is available:

```powershell
py --version
```

4. Create a virtual environment:

```powershell
py -3 -m venv .venv
```

5. Install the test dependency:

```powershell
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
```

You do not need to activate the virtual environment; the commands above call its Python directly.

## 6. Week 1 – Calculate file hashes

In PowerShell, from the project folder, run:

```powershell
py filewatch.py hash
```

The program prints the SHA-256 hash of each readable file in `test_folder`.

You can independently check one file on Windows with:

```powershell
Get-FileHash .\test_folder\file1.txt -Algorithm SHA256
```

## 7. Week 2 – Create a baseline

Create or refresh the baseline:

```powershell
py filewatch.py baseline
```

This saves relative file paths and SHA-256 hashes in `baseline.json`.

View the baseline:

```powershell
Get-Content .\baseline.json
```

## 8. Check for changes

Compare the current folder with the saved baseline:

```powershell
py filewatch.py check
```

The report separates changes into:

- **ADDED:** files present now but not in the baseline.
- **MODIFIED:** files whose SHA-256 hash changed.
- **DELETED:** files in the baseline that are no longer present.

The `check` command does not replace the baseline. Run `baseline` again only when you intentionally want to create a new reference snapshot.

## 9. Test added, modified, and deleted files (PowerShell)

First, create a baseline and back up the files used for the demonstration:

```powershell
py filewatch.py baseline
Copy-Item .\test_folder\file1.txt .\file1-backup.txt
Copy-Item .\test_folder\file2.txt .\file2-backup.txt
```

Add a new file:

```powershell
Set-Content .\test_folder\new.txt "New test file"
```

Modify an existing file:

```powershell
Add-Content .\test_folder\file1.txt "Modified content for Week 2"
```

Delete an existing file:

```powershell
Remove-Item .\test_folder\file2.txt
```

Run the check:

```powershell
py filewatch.py check
```

You should see one entry under ADDED, one under MODIFIED, and one under DELETED.

Restore the sample files after the demonstration:

```powershell
Remove-Item .\test_folder\new.txt
Copy-Item .\file1-backup.txt .\test_folder\file1.txt -Force
Copy-Item .\file2-backup.txt .\test_folder\file2.txt -Force
Remove-Item .\file1-backup.txt, .\file2-backup.txt
py filewatch.py baseline
py filewatch.py check
```

The final check should report no changes.

## 10. Test subfolders

Create a nested sample file:

```powershell
New-Item -ItemType Directory -Force .\test_folder\subfolder | Out-Null
Set-Content .\test_folder\subfolder\nested.txt "Nested file test"
py filewatch.py baseline
py filewatch.py check
```

To confirm the relative path is in the baseline:

```powershell
Select-String -Path .\baseline.json -Pattern "subfolder/nested.txt"
```

Clean up and refresh the baseline:

```powershell
Remove-Item .\test_folder\subfolder -Recurse -Force
py filewatch.py baseline
```

## 11. Run automated pytest tests

Run:

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

The tests use pytest's `tmp_path` fixture to create separate temporary folders. They cover hashing, missing files, nested folders, baseline JSON, unchanged folders, ignore patterns, and added/modified/deleted comparisons.

## 12. Optional commands

Continuous monitoring:

```powershell
py filewatch.py watch --interval 5
```

Stop monitoring with `Ctrl+C`.

Generate a Markdown report from recorded events:

```powershell
py filewatch.py report
```

The optional local dashboard is in `app.py`. To run it, install Flask using:

```powershell
py -m pip install -r requirements.txt
py app.py
```

Open `http://127.0.0.1:5000` in your browser.

## 13. Ethical and legal notice

Only monitor files and folders that you own or have explicit permission to use. Do not scan or test systems without authorization. This project is configured to monitor its own local `test_folder`.

## 14. Internship information

**Program:** SkillMe Cybersecurity Internship  
**Project:** FileWatch – File Integrity Monitor  
**Completed topics:** Week 1 – Hashing Files in Python; Week 2 – Baseline and Change Detection  
**Author:** Geta Goadie
