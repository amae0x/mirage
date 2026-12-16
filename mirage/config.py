"""All settings in one place. Every value can be overridden with an environment variable."""

import os
import re
from dataclasses import dataclass, field
from pathlib import Path


def _env(name: str, default: str) -> str:
    return os.getenv(name, default)


def _range(name: str, default: str) -> tuple[int, int]:
    """"2-5" -> (2, 5)"""
    text = _env(name, default)
    m = re.fullmatch(r"(\d{1,3})-(\d{1,3})", text)
    if m is None or int(m[1]) > int(m[2]):
        raise ValueError(f"{name} must look like 2-5, not {text!r}")
    return int(m[1]), int(m[2])


@dataclass(frozen=True)
class Config:
    # Where the fake SSH server listens. 127.0.0.1 = only your own machine can connect (safe default).
    host: str = field(default_factory=lambda: _env("MIRAGE_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: int(_env("MIRAGE_PORT", "2222")))

    # The "legend" of the fake server
    hostname: str = field(default_factory=lambda: _env("MIRAGE_HOSTNAME", "prod-db-01"))
    ssh_banner: str = field(default_factory=lambda: _env("MIRAGE_BANNER", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"))
    # From every address this many tries fail first (a random number in the range), then one works
    # and stays the only one that works. A server that takes any password gives itself away.
    login_fails: tuple[int, int] = field(default_factory=lambda: _range("MIRAGE_LOGIN_FAILS", "2-5"))

    # The LLM is optional. It answers only for commands that our own code does not know.
    # Backend: any OpenAI-compatible /chat/completions endpoint (Ollama by default)
    llm_enabled: bool = field(default_factory=lambda: _env("MIRAGE_LLM", "0") == "1")
    llm_url: str = field(default_factory=lambda: _env("MIRAGE_LLM_URL", "http://localhost:11434/v1/chat/completions"))
    llm_model: str = field(default_factory=lambda: _env("MIRAGE_LLM_MODEL", "qwen2.5:7b"))
    llm_api_key: str = field(default_factory=lambda: _env("MIRAGE_LLM_API_KEY", ""))
    llm_timeout: float = field(default_factory=lambda: float(_env("MIRAGE_LLM_TIMEOUT", "30")))
    llm_history: int = 12  # how many previous commands the model sees (keeps answers consistent)
    llm_context_chars: int = 1000  # how much of each previous answer it sees
    max_llm_calls_per_session: int = 50

    # Limits, so one attacker can't burn all our resources
    max_sessions: int = 50
    max_commands_per_session: int = 200
    idle_timeout: float = field(default_factory=lambda: float(_env("MIRAGE_IDLE_TIMEOUT", "300")))
    max_command_length: int = 65_536  # bots send whole scripts in one line: 4096 cut a real one in half
    max_output_chars: int = 20_000
    max_logged_chars: int = 4000  # of each answer
    max_log_bytes: int = 200_000_000  # per day, so that nobody can fill our real disk

    # Files
    data_dir: Path = field(default_factory=lambda: Path(_env("MIRAGE_DATA_DIR", "data")))

    @property
    def log_dir(self) -> Path:
        return self.data_dir / "logs"

    @property
    def host_key_path(self) -> Path:
        return self.data_dir / "ssh_host_ed25519_key"
