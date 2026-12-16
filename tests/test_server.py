"""Real SSH connections to a real Mirage server on a free local port."""

import asyncio
import json
from dataclasses import replace

import asyncssh
import pytest

from mirage.server import listen


def attack(cfg, scenario):
    """Starts the server, runs the scenario with a function that connects to it, returns the log."""

    async def run():
        server = await listen(cfg)

        def connect(password="123456", username="root"):
            return asyncssh.connect("127.0.0.1", server.get_port(), username=username, password=password,
                                    known_hosts=None, client_keys=None, config=None, client_version="EvilBot_1.0")

        try:
            return await asyncio.wait_for(scenario(connect), 20)
        finally:
            server.close()
            await server.wait_closed()
            await asyncio.sleep(0.05)

    result = asyncio.run(run())
    lines = [line for path in cfg.log_dir.glob("*.jsonl") for line in path.read_text().splitlines()]
    return result, [json.loads(line) for line in lines]


def test_logs_who_came_and_with_what_password(cfg):
    async def scenario(connect):
        async with connect("hunter2", "oracle") as conn:
            return (await conn.run("whoami; nosuch")).stdout

    output, log = attack(cfg, scenario)
    events = {event["event"]: event for event in log}
    assert output == "oracle\nbash: line 1: nosuch: command not found\n"
    assert (events["login"]["username"], events["login"]["password"]) == ("oracle", "hunter2")
    assert events["client"]["version"] == "SSH-2.0-EvilBot_1.0"
    assert events["connect"]["src_ip"] == "127.0.0.1"
    assert events["command"]["input"] == "whoami; nosuch"


def test_exit_code_reaches_the_client(cfg):
    async def scenario(connect):
        async with connect() as conn:
            return [(await conn.run(line)).exit_status for line in ("true", "false", "nosuch")]

    assert attack(cfg, scenario)[0] == [0, 1, 127]


def test_interactive_session(cfg):
    async def scenario(connect):
        async with connect() as conn:
            return (await conn.run(input="cd /tmp\npwd\nexit\n", term_type="xterm")).stdout

    screen = attack(cfg, scenario)[0].replace("\r\n", "\n")
    assert "Welcome to Ubuntu 22.04.4 LTS" in screen
    assert "root@prod-db-01:/tmp# " in screen and screen.rstrip().endswith("logout")


def test_long_lines_reach_the_shell_whole(cfg):
    """Bots type scripts of 1-2 KB into the terminal. asyncssh used to cut every line at 1024 characters."""
    async def scenario(connect):
        async with connect() as conn:
            line = "echo " + "x" * 2500 + "_end"
            return (await conn.run(input=line + "\nexit\n", term_type="xterm")).stdout

    screen = attack(cfg, scenario)[0]
    assert "\n" + "x" * 2500 + "_end\r\n" in screen


def test_no_prompt_without_a_terminal(cfg):
    async def scenario(connect):
        async with connect() as conn:
            return (await conn.run(input="id -u\npwd\n")).stdout

    assert attack(cfg, scenario)[0] == "0\n/root\n"


def test_cannot_be_used_as_a_proxy(cfg):
    async def scenario(connect):
        async with connect() as conn:
            with pytest.raises(asyncssh.ChannelOpenError):
                await conn.open_connection("127.0.0.1", 80)
            with pytest.raises(asyncssh.ChannelListenError):
                await conn.start_server(lambda *a: None, "127.0.0.1", 0)

    attack(cfg, scenario)


def test_sftp_is_refused(cfg):
    async def scenario(connect):
        async with connect() as conn:
            with pytest.raises(asyncssh.Error):
                await conn.start_sftp_client()

    attack(cfg, scenario)


def test_idle_session_is_closed(cfg):
    async def scenario(connect):
        async with connect() as conn:
            process = await conn.create_process(term_type="xterm")
            return await process.stdout.read()

    assert "auto-logout" in attack(replace(cfg, idle_timeout=0.2), scenario)[0]


def test_too_many_sessions_are_refused(cfg):
    async def scenario(connect):
        async with connect(), connect():
            with pytest.raises((asyncssh.Error, ConnectionError)):
                async with connect():
                    pass
        async with connect() as conn:  # there is a place again
            return (await conn.run("id -u")).stdout

    output, log = attack(replace(cfg, max_sessions=2), scenario)
    assert output == "0\n"
    assert any(event["event"] == "refused" for event in log)


def test_bad_bytes_and_endless_lines_do_not_stop_the_server(cfg):
    async def scenario(connect):
        async with connect() as conn:
            process = await conn.create_process(encoding=None)
            process.stdin.write(b"echo \xff\xfe\n" + b"A" * 3_000_000)
            process.stdin.write_eof()
            await asyncio.wait_for(process.wait(), 10)
        async with connect() as conn:
            return (await conn.run("id -u")).stdout

    assert attack(cfg, scenario)[0] == "0\n"


def test_host_key_is_kept_and_private(cfg):
    async def scenario(connect):
        async with connect() as conn:
            return conn.get_server_host_key().get_fingerprint()

    assert attack(cfg, scenario)[0] == attack(cfg, scenario)[0]
    assert cfg.host_key_path.stat().st_mode & 0o077 == 0
    assert cfg.data_dir.stat().st_mode & 0o077 == 0


def test_says_no_a_few_times_like_a_real_server(cfg):
    cfg = replace(cfg, login_fails=(1, 1))

    async def scenario(connect):
        try:
            async with connect("first"):
                return "let in at once"
        except asyncssh.PermissionDenied:
            pass
        async with connect("second") as conn:
            return (await conn.run("whoami")).stdout

    output, log = attack(cfg, scenario)
    assert output == "root\n"
    assert [(e["password"], e["accepted"]) for e in log if e["event"] == "login"] == [("first", False), ("second", True)]
