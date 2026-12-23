# File Type Identifier
# Checks if files are really what their extension says, by looking at the bytes inside them.
# Also checks if they are malicious, with a database of YARA rules.

# Part 1: FileChecker  - checks one file
# Part 2: Scan         - finds the files and saves the report
# Part 3: Window       - what the user sees

from pathlib import Path
import json
import os
import sys
import time

# Python 3.13.0 has a bug: tkinter doesn't work inside .venv without these lines
if sys.version_info[:3] == (3, 13, 0):
    os.environ["TCL_LIBRARY"] = sys.base_prefix + "/tcl/tcl8.6"
    os.environ["TK_LIBRARY"] = sys.base_prefix + "/tcl/tk8.6"

import tkinter as tk
from tkinter import filedialog
import yara

SIGNATURES_PATH = Path(__file__).parent / "DATA" / "file_sigs.json"
MALWARE_PATH = Path(__file__).parent / "DATA" / "yara-rules-core.yar"
REPORT_PATH = Path(__file__).parent / "report.txt"

RESULTS = ["MALICIOUS", "MISMATCH", "MATCH", "UNKNOWN", "EMPTY", "ERROR"]  # all the possible results
ALERTS = ["MALICIOUS", "MISMATCH"]                                         # results that are shown in the window
IN_REPORT = ["MALICIOUS", "MISMATCH", "ERROR"]                             # results that are saved in report.txt

# shortcut: only the first 20 MB of a file are checked, make it bigger to check huge files fully
MAX_BYTES = 20 * 1024 * 1024

# Real Windows programs with extensions that are not in the signature database
PROGRAM_EXTENSIONS = [".mui", ".pyd", ".efi", ".node", ".tsp", ".ime", ".winmd", ".tlb", ".rll"]


# ==================== Part 1: FileChecker ====================

# Holds all the signatures and the malware rules, and checks files with them.
# Every signature is saved as a rule: (header, offset, description)
class FileChecker:

    # Loads all the signatures and the malware rules.
    def __init__(self):
        self.signature_map = {}  # extension -> list of its rules
        self.all_rules = []      # all the rules together

        with open(SIGNATURES_PATH, "r", encoding="utf-8") as file:
            signatures = json.load(file)

        for entry in signatures["filesigs"]:
            self.add_signature(entry)

        # Longest first, so in find_real_type the first match is the most exact one
        self.all_rules.sort(key=lambda rule: len(rule[0]), reverse=True)

        self.malware_rules = yara.compile(source=MALWARE_PATH.read_text(encoding="utf-8"))

    # Saves one signature. If we can't read it, the rule is None.
    def add_signature(self, entry):
        extensions = entry["File extension"].lower().split("|")
        description = entry["File description"]

        try:
            header = bytes.fromhex(entry["Header (hex)"])
            offset = int(entry["Header offset"])

            if not header or offset < 0:
                rule = None
            else:
                rule = (header, offset, description)
                self.all_rules.append(rule)

        except (ValueError, TypeError):
            rule = None

        for extension in extensions:
            extension = "." + extension.strip().lstrip(".")

            if extension not in self.signature_map:
                self.signature_map[extension] = []

            self.signature_map[extension].append(rule)

    # Checks one file. Returns the result and an explanation.
    def check_file(self, file_path):
        extension = Path(file_path).suffix.lower()

        try:
            with open(file_path, "rb") as file:
                data = file.read(MAX_BYTES)

            malware = self.find_malware(data)

        except (OSError, yara.Error) as error:
            return "ERROR", str(error)

        if not data:
            return "EMPTY", ""

        if malware:
            return "MALICIOUS", malware

        rules = self.signature_map.get(extension, [])

        if self.has_signature(data, rules):
            return "MATCH", ""

        # A program with another extension is always suspicious, even if we don't know the extension
        if extension and extension not in PROGRAM_EXTENSIONS and self.is_program(data):
            return "MISMATCH", "really: Windows program"

        if not rules or None in rules:
            return "UNKNOWN", ""

        return "MISMATCH", "really: " + self.find_real_type(data)

    # Looks for bytes of known malware. Returns the name of the malware, or None.
    def find_malware(self, data):
        matches = self.malware_rules.match(data=data)

        if matches:
            return matches[0].rule

        return None

    # Checks if the data has one of the signatures in the rules.
    def has_signature(self, data, rules):
        for rule in rules:
            if rule is not None:
                header, offset, description = rule

                if data.startswith(header, offset):
                    return True

        return False

    # Checks if the data is a Windows program: "MZ" at the start, and "PE" where byte 60 points to.
    def is_program(self, data):
        pe_position = int.from_bytes(data[60:64], "little")

        return data.startswith(b"MZ") and data.startswith(b"PE\0\0", pe_position)

    # Finds what the file really is.
    def find_real_type(self, data):
        for header, offset, description in self.all_rules:
            if data.startswith(header, offset):
                return description

        return "unknown"


# ==================== Part 2: Scan ====================

# Gives all the files in the path, one by one. The path can be a file or a folder.
def find_files(path):
    if os.path.isfile(path):
        yield path

    for root, dirs, files in os.walk(path):
        for file in files:
            yield os.path.join(root, file)


# Saves the files that had a problem to report.txt.
def save_report(problems):
    with open(REPORT_PATH, "w", encoding="utf-8", errors="replace") as report:
        for name in IN_REPORT:
            report.write(f"=== {name} ===\n")

            for line in problems[name]:
                report.write(line)


# ==================== Part 3: Window ====================

# Runs when you press "Choose file".
def choose_file():
    show_path(filedialog.askopenfilename())


# Runs when you press "Choose folder".
def choose_folder():
    show_path(filedialog.askdirectory())


# Writes the chosen path in the path box.
def show_path(path):
    if path:
        path_box.delete(0, "end")
        path_box.insert(0, path)


# Runs when you press "Scan".
def start_scan():
    global scanning
    path = path_box.get().strip(' "')

    if not os.path.exists(path):
        status.config(text="This path doesn't exist")
        return

    scanning = True
    scan_button.config(state="disabled")
    stop_button.config(state="normal")
    output.delete("1.0", "end")

    try:
        scan_files(path)

        if scanning:
            output.insert("end", "\nDone. The full list is in report.txt\n")
        else:
            output.insert("end", "\nStopped. The files checked so far are in report.txt\n")

    except OSError as error:
        status.config(text=f"Couldn't save the report: {error}")

    finally:
        scanning = False
        scan_button.config(state="normal")
        stop_button.config(state="disabled")


# Runs when you press "Stop". The scan stops before the next file.
def stop_scan():
    global scanning
    scanning = False


# Checks all the files in the path, shows the alerts and saves the report.
def scan_files(path):
    counts = {name: 0 for name in RESULTS}
    problems = {name: [] for name in IN_REPORT}
    last_update = 0

    for file_path in find_files(path):
        if not scanning:
            break

        result, details = checker.check_file(file_path)
        line = f"{file_path}  -->  {details}\n"
        counts[result] += 1

        if result in IN_REPORT:
            problems[result].append(line)

        if result in ALERTS:
            output.insert("end", f"{result}: {line}", result)

        # Updating the window is slow, so do it only 10 times a second
        if time.time() - last_update > 0.1:
            show_counts(counts)
            last_update = time.time()

    show_counts(counts)
    save_report(problems)


# Shows how many files we have from every result.
def show_counts(counts):
    text = ""

    for name in counts:
        text += f"{name}: {counts[name]}   "

    status.config(text=text)
    window.update()


# ==================== Start the program ====================

if __name__ == "__main__":
    checker = FileChecker()
    scanning = False  # True while a scan is running

    window = tk.Tk()
    window.title("File Type Identifier")
    window.protocol("WM_DELETE_WINDOW", lambda: os._exit(0))  # closing also stops a running scan

    path_box = tk.Entry(window, width=100)
    path_box.bind("<Return>", lambda event: scan_button.invoke())  # Enter works like Scan
    path_box.pack(padx=10, pady=10)

    file_button = tk.Button(window, text="Choose file", command=choose_file)
    file_button.pack()

    folder_button = tk.Button(window, text="Choose folder", command=choose_folder)
    folder_button.pack()

    scan_button = tk.Button(window, text="Scan", command=start_scan)
    scan_button.pack()

    stop_button = tk.Button(window, text="Stop", command=stop_scan, state="disabled")
    stop_button.pack()

    status = tk.Label(window, text="Write a path or choose one, then press Scan")
    status.pack(pady=10)

    output = tk.Text(window)
    output.tag_config("MALICIOUS", foreground="red")
    output.pack(fill="both", expand=True)

    window.mainloop()
