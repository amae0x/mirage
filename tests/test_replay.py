import json

import replay


def test_attacker_cannot_control_our_terminal(capsys):
    replay.transcript([
        {"event": "login", "username": "root", "password": "\x1b]0;owned\x07"},
        {"event": "command", "input": "echo \x1b[2J"},
        {"event": "output", "output": "a\tb\n\x1b[31mred\n", "source": "builtin"},
    ])
    printed = capsys.readouterr().out
    assert "\x1b" not in printed and "\x07" not in printed
    assert "\\x1b[2J" in printed and "a\tb\n" in printed


def test_attacker_cannot_break_the_log_with_unusual_line_ends(tmp_path):
    """Python's splitlines() also cuts at U+2028 and U+0085, and json.dumps leaves them as they are."""
    typed = "echo a b c\x85d"
    record = {"session": "s1", "event": "command", "input": typed}
    (tmp_path / "day.jsonl").write_text(json.dumps(record, ensure_ascii=False) + "\n", encoding="utf-8")
    assert replay.load(tmp_path)["s1"][0]["input"] == typed


def test_half_written_last_line_is_skipped(tmp_path, capsys):
    """logs.sh may copy the file in the middle of a write, even in the middle of a letter."""
    good = '{"session": "s1", "event": "disconnect"}\n'
    (tmp_path / "day.jsonl").write_bytes(good.encode() + '{"session": "s1", "input": "п'.encode()[:-1])
    assert len(replay.load(tmp_path)["s1"]) == 1
    assert "1 broken line" in capsys.readouterr().err
