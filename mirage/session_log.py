"""Writes every event as one JSON line (JSONL). Easy to read, grep and later load into a dashboard."""

import json
import threading
from datetime import datetime, timezone
from pathlib import Path


class EventLog:
    def __init__(self, log_dir: Path, max_bytes: int = 200_000_000):
        self.log_dir = log_dir
        self.max_bytes = max_bytes
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.log_dir.parent.chmod(0o700)  # the logs hold passwords, only we may read them
        self._lock = threading.Lock()

    def write(self, session_id: str, event: str, **fields) -> None:
        now = datetime.now(timezone.utc)
        record = {"ts": now.isoformat(timespec="milliseconds"), "session": session_id, "event": event, **fields}
        path = self.log_dir / f"{now:%Y-%m-%d}.jsonl"
        line = json.dumps(record, ensure_ascii=False)
        with self._lock, path.open("a", encoding="utf-8", errors="backslashreplace") as f:
            if f.tell() >= self.max_bytes:
                print("[log is full for today, event skipped]")
                return
            f.write(line + "\n")
        print(f"[{event}] {session_id[:8]} " + " ".join(f"{k}={v!r:.80}" for k, v in fields.items()))
