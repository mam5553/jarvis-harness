import json
from pathlib import Path


def inputs():
    cases = json.loads(
        (Path(__file__).parent / "fixtures/synthetic_inputs.json").read_text()
    )
    if not cases or not all(type(c) is str and c.strip() for c in cases):
        raise ValueError("empty or invalid cases")
    return cases
