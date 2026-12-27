from pathlib import Path
from scripts.isolated_test_copy import permitted, PROTECTED


def test_protected():
    for name in (*PROTECTED, "../jarvis_demo/test.py", "jarvis_demo/../outside.py"):
        assert not permitted(Path(name))
