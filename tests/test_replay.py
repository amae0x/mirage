import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location("replay", Path(__file__).parent.parent / "tools" / "replay.py")
replay = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(replay)


def test_attacker_cannot_control_our_terminal(capsys):
    replay.transcript([
        {"event": "login", "username": "root", "password": "\x1b]0;owned\x07"},
        {"event": "command", "input": "echo \x1b[2J"},
        {"event": "output", "output": "a\tb\n\x1b[31mred\n", "source": "builtin"},
    ])
    printed = capsys.readouterr().out
    assert "\x1b" not in printed and "\x07" not in printed
    assert "\\x1b[2J" in printed and "a\tb\n" in printed
