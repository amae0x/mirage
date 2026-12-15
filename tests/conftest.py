"""Shared helpers. Every test gets its own temporary folder, the real data/ is never touched."""

import asyncio
import json
from datetime import datetime, timezone

import pytest

from mirage.config import Config
from mirage.session_log import EventLog
from mirage.shell import FakeShell

NOW = datetime(2026, 12, 13, 22, 41, 46, tzinfo=timezone.utc)


class Session:
    """A fake attacker that types lines into FakeShell without any network."""

    def __init__(self, cfg: Config, user: str = "root", interactive: bool = True):
        self.cfg = cfg
        self.shell = FakeShell(cfg, EventLog(cfg.log_dir), "test-session", user, "203.0.113.9", interactive, lambda: NOW)

    def type(self, *lines: str) -> str:
        """Returns the answer to the last line."""

        async def run_all() -> str:
            screen = ""
            for line in lines:
                screen = await self.shell.run(line)
            return screen

        return asyncio.run(run_all())

    def events(self, name: str) -> list[dict]:
        records = [json.loads(line) for path in sorted(self.cfg.log_dir.glob("*.jsonl"))
                   for line in path.read_text().splitlines()]
        return [record for record in records if record["event"] == name]


@pytest.fixture
def cfg(tmp_path) -> Config:
    return Config(host="127.0.0.1", port=0, data_dir=tmp_path / "data", llm_enabled=False, login_fails=(0, 0))


@pytest.fixture
def root(cfg) -> Session:
    return Session(cfg)


@pytest.fixture
def admin(cfg) -> Session:
    return Session(cfg, "admin")


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    """wget and ping pretend to be slow. In tests we do not wait."""
    real_sleep = asyncio.sleep
    monkeypatch.setattr("mirage.shell.asyncio.sleep", lambda seconds: real_sleep(0))
