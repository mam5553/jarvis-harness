from pathlib import Path
import sys
import json
import hashlib
from isolated_test_copy import ROOT, PROTECTED, PATCHES


def snapshot():
    result = {}
    for name in PROTECTED - {"phone.key", "auth.json"}:
        p = (ROOT if name == "start_jarvis.ps1" else ROOT / "dev") / name
        try:
            st = p.lstat()
        except FileNotFoundError:
            result[name] = None
        else:
            result[name] = [st.st_size, st.st_mtime_ns, st.st_ino]
    for name in PATCHES:
        result[name] = hashlib.sha256((ROOT / "dev" / name).read_bytes()).hexdigest()
    return result


if __name__ == "__main__":
    mode, filename = sys.argv[1:]
    if mode == "before":
        with Path(filename).open("x") as f:
            json.dump(snapshot(), f)
    elif mode != "after" or json.loads(Path(filename).read_text()) != snapshot():
        raise RuntimeError("protected path changed or invalid command")
    print("runtime metadata", mode, "OK")
