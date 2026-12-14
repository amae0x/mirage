"""Read the logs back.

    python tools/replay.py              -> list of sessions
    python tools/replay.py <session>    -> full transcript of one session (first 8 chars are enough)
"""

import json
import os
import sys
from collections import defaultdict
from pathlib import Path

LOG_DIR = Path(os.getenv("MIRAGE_DATA_DIR", "data")) / "logs"


def safe(text: str) -> str:
    """Everything in the log was written by an attacker. Printed as it is, it could contain
    escape codes that clear our screen or change the window title, so we show them as \\x1b."""
    return "".join(ch if ch.isprintable() or ch in "\n\t" else ch.encode("unicode_escape").decode() for ch in text)


def load(log_dir: Path = LOG_DIR) -> dict[str, list[dict]]:
    sessions: dict[str, list[dict]] = defaultdict(list)
    broken = 0
    for path in sorted(log_dir.glob("*.jsonl")):
        # Not splitlines(): it also cuts at U+2028, and an attacker can type that character
        for line in path.read_text(encoding="utf-8", errors="replace").split("\n"):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:  # the log was copied in the middle of a write
                broken += 1
                continue
            sessions[rec["session"]].append(rec)
    if broken:
        print(f"[skipped {broken} broken line{'s' if broken > 1 else ''}]", file=sys.stderr)
    return sessions


def summary(sessions: dict[str, list[dict]]) -> None:
    for sid, events in sessions.items():
        ip = next((e["src_ip"] for e in events if e["event"] == "connect"), "?")
        logins = [f'{e["username"]}:{e["password"]}' for e in events if e["event"] == "login"]
        cmds = sum(e["event"] == "command" for e in events)
        print(safe(f'{sid[:8]}  {events[0]["ts"][:19]}  {ip:<15}  {cmds:>3} cmds  {", ".join(logins)}'))


def transcript(events: list[dict]) -> None:
    for e in events:
        if e["event"] == "login":
            print(safe(f'# login  {e["username"]} / {e["password"]}'))
        elif e["event"] == "client":
            print(safe(f'# client {e["version"]}'))
        elif e["event"] == "download":
            print(safe(f'# wanted to download {e["url"]}'))
        elif e["event"] == "command":
            print(safe(f'$ {e["input"]}'))
        elif e["event"] == "output":
            if e["output"]:
                print(safe(e["output"].rstrip("\n")))
            print(f'    ^ answered by: {e["source"]}')


if __name__ == "__main__":
    data = load()
    if len(sys.argv) > 1:
        match = [s for s in data if s.startswith(sys.argv[1])]
        if not match:
            sys.exit("session not found")
        transcript(data[match[0]])
    else:
        summary(data)
