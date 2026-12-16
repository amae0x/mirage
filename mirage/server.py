"""The SSH part: lets a login in after a few tries (auth.py), then hands the session to FakeShell."""

import asyncio
import uuid

import asyncssh

from .auth import LoginPolicy
from .config import Config
from .persona import motd
from .session_log import EventLog
from .shell import FakeShell

# connection -> session id, so the shell knows which session it belongs to
_sessions: dict[asyncssh.SSHServerConnection, str] = {}


class HoneypotSSHServer(asyncssh.SSHServer):
    def __init__(self, cfg: Config, log: EventLog, policy: LoginPolicy):
        self.cfg = cfg
        self.log = log
        self.policy = policy
        self.session_id = uuid.uuid4().hex
        self._client_is_logged = False

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self._conn = conn
        ip, port = conn.get_extra_info("peername")[:2]
        self.log.write(self.session_id, "connect", src_ip=ip, src_port=port)
        if len(_sessions) >= self.cfg.max_sessions:
            self.log.write(self.session_id, "refused", reason="too many sessions")
            conn.abort()
            return
        _sessions[conn] = self.session_id

    def connection_lost(self, exc: Exception | None) -> None:
        _sessions.pop(self._conn, None)
        self.log.write(self.session_id, "disconnect")

    # --- authentication: everyone gets in after a few tries, and we record what they tried ---
    def begin_auth(self, username: str) -> bool:
        if not self._client_is_logged:  # in connection_made() the client has not introduced itself yet
            self._client_is_logged = True
            self.log.write(self.session_id, "client", version=self._conn.get_extra_info("client_version"))
        return True  # True = "a password is required"

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        accepted = self.policy.check(self._conn.get_extra_info("peername")[0], username, password)
        self.log.write(self.session_id, "login", username=username, password=password, accepted=accepted)
        return accepted


async def _talk(process: asyncssh.SSHServerProcess, shell: FakeShell, cfg: Config) -> None:
    """Reads lines until the attacker leaves, gets bored or uses up the limit."""
    if shell.interactive:
        process.stdout.write(motd(shell.state.now) + "\n")
    while not shell.finished:
        process.stdout.write(shell.prompt() if shell.interactive else "")
        try:
            line = await asyncio.wait_for(process.stdin.readline(), cfg.idle_timeout)
        except (asyncssh.TerminalSizeChanged, asyncssh.BreakReceived, asyncssh.SignalReceived) as exc:
            if not isinstance(exc, asyncssh.TerminalSizeChanged):
                shell.cancel()
            process.stdout.write("\n")
            continue
        except TimeoutError:
            process.stdout.write("\x07timed out waiting for input: auto-logout\n" if shell.interactive else "")
            return
        if not line:  # Ctrl+D or the connection is closed
            return
        if line.strip():
            process.stdout.write(await shell.run(line.strip()))
    process.stdout.write("logout\n" if shell.interactive else "")


async def handle_process(process: asyncssh.SSHServerProcess, cfg: Config, log: EventLog) -> None:
    connection = process.channel.get_connection()
    session_id = _sessions.get(connection, "unknown")
    shell = FakeShell(cfg, log, session_id, process.get_extra_info("username"),
                      client_ip=connection.get_extra_info("peername")[0],
                      interactive=process.command is None and process.term_type is not None)
    try:
        if process.subsystem:  # sftp and others: we have nothing to answer with
            log.write(session_id, "subsystem", name=process.subsystem)
        elif process.command:  # "ssh host 'command'": run one line and quit, bots do this a lot
            process.stdout.write(await shell.run(process.command, last=True))
        else:
            await _talk(process, shell, cfg)
    except (asyncssh.Error, ConnectionError, asyncio.IncompleteReadError):
        pass  # the attacker has left, there is nobody to answer
    finally:
        process.exit(shell.last_code)


def load_host_key(cfg: Config) -> asyncssh.SSHKey:
    """The server's identity key. Created once and reused, like a real server."""
    path = cfg.host_key_path
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        key = asyncssh.generate_private_key("ssh-ed25519")
        key.write_private_key(str(path))
        path.chmod(0o600)
    return asyncssh.read_private_key(str(path))


async def listen(cfg: Config) -> asyncssh.SSHAcceptor:
    """Port forwarding, sftp and scp stay off (asyncssh refuses them by default),
    so nobody can use the honeypot to attack others."""
    log = EventLog(cfg.log_dir, cfg.max_log_bytes)
    policy = LoginPolicy(cfg.login_fails)  # one for the whole server: it counts tries across connections
    return await asyncssh.create_server(
        lambda: HoneypotSSHServer(cfg, log, policy),
        cfg.host,
        cfg.port,
        server_host_keys=[load_host_key(cfg)],
        server_version=cfg.ssh_banner,
        process_factory=lambda p: handle_process(p, cfg, log),
        encoding="utf-8",
        errors="backslashreplace",
        agent_forwarding=False,
        login_timeout=60,
        max_line_length=cfg.max_command_length,  # asyncssh cuts at 1024: bots send longer scripts
        keepalive_interval=30,
    )


async def start(cfg: Config) -> None:
    await listen(cfg)
    print(f"Mirage listening on {cfg.host}:{cfg.port}  (LLM: {cfg.llm_model if cfg.llm_enabled else 'off'})")
    low, high = cfg.login_fails
    print(f"Try it:  ssh root@localhost -p {cfg.port}   (the first {low}-{high} passwords fail on purpose)")
    await asyncio.Future()  # run forever
