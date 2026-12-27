import ast
import re
from types import SimpleNamespace
from scripts.isolated_test_copy import build, patch, PATCHES


def test_candidate():
    dest = build()
    patch(dest)
    registry, conversation, council = [
        ast.parse((dest / p).read_text(encoding="utf-8-sig")) for p in PATCHES
    ]

    def assignment(tree, name):
        return next(
            n
            for n in ast.walk(tree)
            if isinstance(n, ast.Assign) and ast.unparse(n.targets[0]) == name
        )

    pattern = re.compile(assignment(conversation, "_COUNCIL_ASK").value.args[0].value)
    predicate = compile(
        ast.Expression(assignment(conversation, "council_requested").value),
        "<predicate>",
        "eval",
    )
    filter_node = next(
        n
        for n in ast.walk(registry)
        if isinstance(n, ast.If)
        and ast.unparse(n.test) == "not council_requested"
        and "entry.name" in ast.unparse(n)
    )
    for text, typed, expected in [
        ("help", True, False),
        ("ask the council for advice", True, True),
        ("ask the council", False, False),
    ]:
        env = dict(
            whole=True,
            use_chat_tools=True,
            typed=typed,
            understood={"council": True},
            text=text,
            _COUNCIL_ASK=pattern,
            tools=[SimpleNamespace(name=n) for n in ("council_ask", "clock")],
        )
        env["council_requested"] = eval(predicate, env)
        exec(compile(ast.Module([filter_node], []), "<filter>", "exec"), env)
        assert [t.name for t in env["tools"]] == (
            ["council_ask", "clock"] if expected else ["clock"]
        )
    ask = next(
        n for n in council.body if isinstance(n, ast.FunctionDef) and n.name == "ask"
    )
    switch = SimpleNamespace(exists=lambda: False)
    env = {
        "KILL_SWITCH": switch,
        "cloud_ask": SimpleNamespace(KILL_SWITCH=switch, FORCE_OFF=False),
    }
    exec(compile(ast.Module([ask], []), "<ask>", "exec"), env)
    assert env["ask"]("   ", 10) == ""
