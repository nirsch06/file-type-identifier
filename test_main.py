# Checks that the FileChecker gives the right results. Run: python test_main.py

import tempfile
from pathlib import Path

from main import FileChecker

PROGRAM = b"MZ" + bytes(58) + (64).to_bytes(4, "little") + b"PE\0\0" + bytes(100)
JPG = bytes.fromhex("FF D8 FF E0 00 10 4A 46 49 46 00") + bytes(50)

checker = FileChecker()

with tempfile.TemporaryDirectory() as folder:
    def check(name, data):
        path = Path(folder) / name
        path.write_bytes(data)
        return checker.check_file(path)

    assert check("photo.jpg", JPG) == ("MATCH", "")
    assert check("program.exe", PROGRAM) == ("MATCH", "")
    assert check("photo.jpg", PROGRAM) == ("MISMATCH", "really: Windows program")
    assert check("notes.txt", PROGRAM) == ("MISMATCH", "really: Windows program")
    assert check("module.pyd", PROGRAM) == ("UNKNOWN", "")
    assert check("notes.txt", b"MZ is how this normal text starts") == ("UNKNOWN", "")
    assert check("empty.txt", b"") == ("EMPTY", "")

print("All tests passed")
