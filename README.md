 FileWatch – File Integrity Monitor

SkillMe Cybersecurity Internship | Week 1

 1. Project Overview

FileWatch is a simple Python tool that calculates SHA-256 hashes to check the integrity of files.

It demonstrates how changing even one character in a file produces a different hash.

 2. Project Objectives

- Calculate SHA-256 hashes of files.
- Detect file changes by comparing hashes.
- Understand cryptographic hashing.
- Learn Python file handling.
- Practice basic file integrity monitoring.

 3. Technologies Used

- Python 3
- hashlib
- pathlib
- Kali Linux

 4. Project Structure

```text
FileWatch/
├── filewatch.py
├── README.md
├── before.txt
├── after.txt
├── run1.txt
├── run2.txt
└── test_folder/
    ├── file1.txt
    ├── file2.txt
    ├── file3.txt
    ├── file4.txt
    ├── file5.txt
    └── file6.txt
```

 5. How to Run

Open your terminal and enter the project directory:

```bash
cd ~/FileWatch
```

Run the program:

```bash
python3 filewatch.py
```

The program calculates and displays the SHA-256 hash of every file in `test_folder`.

 6. Testing

The project was tested by:

1. Calculating hashes for six sample files.
2. Saving the original results.
3. Changing one character in a sample file.
4. Calculating the hashes again.
5. Comparing the results before and after the change.
6. Running the program twice to verify consistent results.

 7. Expected Results

- Every sample file produces a SHA-256 hash.
- Changing one character produces a different hash.
- Unchanged files produce identical hashes across repeated runs.

 8. Ethical and Legal Notice

This tool is designed to monitor files in your own test folder.

Only monitor files and systems that you own or have written permission to use. Unauthorized scanning or testing may be illegal.

 9. Author

Geta Goadie

SkillMe Cybersecurity Internship – Week 1

