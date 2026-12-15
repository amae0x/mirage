"""The attacker controls every character. Nothing they type may hang, crash or fill the honeypot."""

import random
import time

import pytest

from mirage.commands import COMMANDS
from mirage.session_log import EventLog
from mirage.shell import MAX_STEPS
from mirage.vfs import MAX_DISK_CHARS, MAX_FILES

MAX_SECONDS = 1.5


@pytest.mark.parametrize("lines", [
    ["echo './a.sh; ./a.sh; ./a.sh' > a.sh; chmod +x a.sh", "./a.sh"],  # a script that starts itself
    ["echo '. a; . a; . a' > a", ". a"],
    [":(){ :|:& };:"],
    ["sudo " * 800],
    ["$(" * 2000],
    ["(" * 2000 + ")" * 2000],
    ["`" * 4001],
    ["echo " + "* " * 2000],
    ["echo " + "a" * 60 + " | grep -E '(a+)+$'"],  # ReDoS
    ["cat /etc/passwd | grep '" + ".*" * 120 + "z'"],
    ["export A=aaaaaaaaaaaaaaaa"] + ["export A=$A$A$A$A"] * 20 + ["echo " + "$A" * 2000],
    ["mkdir -p " + "/a" * 2000],
    ["touch " + " ".join(f"f{n}" for n in range(700))] * 3 + ["cp -r /root /tmp/a; cp -r /tmp /root/b"] * 20,
    ["sort /etc/passwd;" * 200],
    ["date +%999999999d", "head -n 99999999999999999999 /etc/passwd", "sleep 999999", "ping -c 9999 a"],
    ["wget http://[::1", "curl http://a:99999999/", "wget http://" + "a" * 4000],
    ["\n" * 4000 + "id"],
    ["printf '" + "\\n" * 1900 + "' > a", "cat a a a > s", ". s;" * 200],  # ReDoS in our own parser, 200 times
    ["printf '" + ";" * 3900 + "' > a", ". a;" * 200],
    ["base64 -w 1 /etc/passwd | base64 -w 1 | base64 -w 1 | base64 -w 1"],
    # functions and $((...)), added after a bot checked them on 2026-12-14
    ["; f()" * 800, ";" + " " * 4000 + "f", "f" * 4000 + "() { x; }"],
    ["f() { f; f; }; f", "g() { g | g; }; g"],
    [f"f{n}() {{ echo {n}; }}" for n in range(300)] + ["f299"],
    ["echo $((" + "(" * 2000 + "1" + ")" * 2000 + "))", "echo $((" + "-" * 4000 + "1))", "echo $((" * 1300],
    ["echo $((" + "2**" * 1300 + "2))", "echo $((" + "1+" * 2000 + "1))", "A=A; echo $((A))", "echo $((9" + "9" * 4080 + "))"],
    ["set -- " + "a " * 2000, "echo $@ $@ $@ $@", "shift 99999999999"],
    # every name doubles the work: 2**40 steps without a budget
    ["export " + " ".join(f"V{n}=V{n + 1}+V{n + 1}" for n in range(40)) + " V40=1", "echo $((V0))"],
    ["export A=" + "1+" * 2000 + "1", "echo $((" + "$A+" * 900 + "0))"],
])
def test_one_line_cannot_hang_the_server(root, lines):
    start = time.monotonic()
    root.type(*lines)
    assert time.monotonic() - start < MAX_SECONDS
    assert not root.events("bug")
    assert root.type("id -u") == "0\n"


def test_self_copying_script_stops_after_the_step_limit(root):
    root.type("printf '" + "echo x;. a;" * 150 + "' > a")  # 150 copies on every one of 6 levels
    assert 0 < root.type(". a").count("x") <= MAX_STEPS


def test_files_cannot_fill_our_memory(root):
    root.type("cat /etc/passwd /etc/passwd > a", *["cat a a a a > b; cat b b b b > a"] * 10)
    assert "No space left" in root.type(*[f"cp a c{n}" for n in range(40)])
    nodes = root.shell.state.fs._nodes
    assert sum(len(node.text) for node in nodes.values()) <= MAX_DISK_CHARS
    root.type(*["touch " + " ".join(f"x{n}_{k}" for k in range(400)) for n in range(5)])
    assert len(root.shell.state.fs._nodes) <= MAX_FILES


def test_screen_is_limited(root):
    assert len(root.type("cat /etc/passwd > a" + "; cat a a a a a a a a" * 150)) <= root.cfg.max_output_chars


def test_log_stops_growing(tmp_path, capsys):
    log = EventLog(tmp_path / "data" / "logs", max_bytes=2000)
    for _ in range(100):
        log.write("s", "command", input="x" * 100)
    size = sum(path.stat().st_size for path in log.log_dir.iterdir())
    assert 2000 <= size < 2400


def test_session_ends_after_the_command_limit(root):
    root.type(*["id"] * root.cfg.max_commands_per_session)
    assert root.shell.finished


@pytest.mark.parametrize("name", ["../../etc", "a b", "", "x\ny", "\x1b[2J", "{cwd}", "a" * 500])
def test_strange_user_names_become_root(cfg, name):
    from conftest import Session
    assert Session(cfg, name).shell.prompt() == "root@prod-db-01:~# "


def test_random_lines_never_break_a_command(root):
    """Fuzzing: mixes real commands with rubbish. A crash in any command is logged as "bug"."""
    rng = random.Random(20261213)
    words = [*COMMANDS, "sudo", "su", "bash", "busybox", "nohup"]
    rubbish = ["-", "--", "-n", "-c", "-l", "-la", "-d", "-f", "-r", "-R", "-e", "-x", "-u", "/", ".", "..", "~", "*",
               "/etc/passwd", "/usr", "/no", "a", "a/b", "''", '"', "'", "\\", "$", "$?", "${", "$(", "$(id)", "`id`",
               ")", "(", "|", "||", "&", "&&", ";", ">", ">>", "<", "2>&1", ">&2", "\n", "-1", "999", "+x", "755", "²",
               "é", "\x00", "\x1b", "\udcff", "http://a/b", "http://[", "=", "A=1", "{print $1}", "1,3-", "%s", "%d"]
    for _ in range(3000):
        line = " ".join(rng.choice(words if rng.random() < 0.35 else rubbish) for _ in range(rng.randint(1, 9)))
        root.shell.state = root.shell.state.__class__(**{**root.shell.state.__dict__, "exited": False})
        root.type(line)
    assert root.events("bug") == []
