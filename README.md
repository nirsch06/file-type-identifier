# File Type Identifier and Malicious Files

## Background

Hi, I'm Nir, a software engineering student ;) // (I need some sun light)

I started with a simple program that only identified file types.
Then I learned some new concepts: *algorithms*, *magic numbers* and *code optimization*,
and I wanted to use them in a real project.

With all the resources we have today, the sky is the limit.
I used the internet, videos and AI tools to learn new things, for example YARA rules ;)

## BORING INFORMATION

A Python program that checks two things about every file:

1. Is it really what its extension says?
2. Is it malicious?

For example, if someone takes an `exe` file and renames it to `photo.jpg`, it looks like a picture.
My program looks inside the file and finds out that it is not a JPG.

## How it works

Most file types start with a few bytes called a "signature".
For example, a PNG file always starts with `89 50 4E 47`.
It's easy to change the extension, but the signature stays.

For every file, the program:

1. Reads the bytes of the file.
2. Checks if they match one of about 5,000 YARA rules.
   A YARA rule describes bytes and text that are found in known malware.
3. Checks if the file has the signature that its extension should have.
4. If not, looks for another signature that matches and shows what the file really is.

After every scan, the MALICIOUS, MISMATCH and ERROR files are saved in `report.txt`.

## How to run

You need Python 3.

1. Install the YARA library: `pip install -r requirements.txt`
2. Download `yara-forge-rules-core.zip` from [YARA Forge](https://github.com/YARAHQ/yara-forge/releases/latest),
   take `yara-rules-core.yar` out of it and put it in the `DATA` folder.
3. Run `python main.py`, choose a file or folder, and press Scan.

## What is not perfect yet

- The database does not have every file type, so sometimes a normal file shows up as a MISMATCH.
- A ZIP file renamed to `docx` is not caught, because both start with the same signature.
- The program checks only the first 20 MB of every file. You can change it in `MAX_BYTES`, but then the scan takes longer.
- It is not a replacement for an antivirus. It only finds malware that has a rule.

## Where the data comes from

- File signatures: Gary Kessler's [File Signatures Table](https://garykessler.net/library/file_sigs_GCK_latest.html)
- Malware rules: [YARA Forge](https://github.com/YARAHQ/yara-forge), which collects rules from many security researchers. The rules are not included here because each source has its own license.
