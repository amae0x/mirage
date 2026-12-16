"""The attacker controls every character. Nothing they type may hang, crash or fill the honeypot."""

import random
import sys
import time

import pytest

from mirage.commands import COMMANDS
from mirage.session_log import EventLog
from mirage.shell import MAX_STEPS
from mirage.vfs import MAX_DISK_CHARS, MAX_FILES

MAX_SECONDS = 1.5  # one line on the real server


def _seconds_allowed() -> float:
    """Coverage watches every Python line and makes our code 3-4 times slower (Python 3.11 in CI);
    the server never runs under it. A hang takes seconds or hours, so it is caught either way."""
    monitoring = getattr(sys, "monitoring", None)
    is_measured = sys.gettrace() is not None or bool(monitoring and monitoring.get_tool(monitoring.COVERAGE_ID))
    return MAX_SECONDS * (4 if is_measured else 1)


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
    # a regex engine with backtracking needs years for this; grep must stay linear
    ["printf '" + "a" * 4000 + "\\n' > /tmp/a", "grep -cE '" + "a*" * 40 + "b' /tmp/a /tmp/a /tmp/a"],
    # found by review on 2026-12-16: the same tree many times, and one big file read two thousand times
    ["find " + "/ " * 1500 + "-xdev | wc -l", "grep -r zzz " + "/ " * 1000, "ls -l /usr/share/doc/* /*/*/* | wc -l"],
    ["printf '%064000d' 0 > a", "cat a a a a a a a a > b", "grep -cE 'ro+t' " + "b " * 1900,
     "for i in 1 2 3 4 5 6 7 8 9 10; do cat " + "b " * 300 + "; done | wc -c"],
    # every level of { if while f() is one Python call deeper: a pile of them must not reach Python's limit
    ["{ " * 200 + "id" + "; }" * 200, "if :; then " * 200 + "id" + "; fi" * 200, "f(){ " * 300 + "id",
     "[ " + "! " * 1400 + "a ]", "[[ " + "! " * 1300 + "a ]]"],
    # bash would print a billion zeros, and the format once for every argument
    ["printf '%0999999999d' 1", "printf '%10000s' " + "a " * 1900, "printf '%.999999f' 1", "x=$(printf '%9999s' a)",
     "printf '%d' " + "9" * 5000],
    # found by the second review: one sed ran 3.6 s and took 2 GB, because the shell checks its time only
    # between commands; now every sed has a budget of its own
    ["printf '%010000d' 0 | sed 's/0/a\\n/g' > b", "sed -n '" + "p;" * 5400 + "' b | wc -c",
     "sed -n '" + "=;" * 5000 + "' b | wc -c", "sed -n '" + "/[a-z]*[a-z]*y$/p;" * 800 + "' b | wc -c",
     "sed '" + "y/a/b/;y/b/a/;" * 1000 + "' b | wc -c"],
    ["printf '%064000d' 0 > a", "sed 's/0/" + "&" * 28 + "/g; s/0/" + "&" * 28 + "/g; s/0/" + "&" * 28 + "/g' a | wc -c",
     "sed 's/0/" + "&" * 7000 + "/g' a | wc -c", "sed '" + "s/b*c*/z/g;" * 5 + "' a | wc -c",
     "for i in 1 2 3 4 5 6 7 8 9 10; do sed -i 's/0/&&&&&&&&&&/g; s/0/&&&&&&&&&&/g' a; done"],
])
def test_one_line_cannot_hang_the_server(root, lines):
    start = time.monotonic()
    root.type(*lines)
    assert time.monotonic() - start < _seconds_allowed()
    assert not root.events("bug")
    root.shell.cancel()  # Ctrl+C, if bash is still waiting for the end of an open $( or `
    assert root.type("id -u") == "0\n"


def test_self_copying_script_stops_after_the_step_limit(root):
    root.type("printf '" + "echo x;. a;" * 150 + "' > a")  # 150 copies on every one of 6 levels
    assert 0 < root.type(". a").count("x") <= MAX_STEPS


def test_files_cannot_fill_our_memory(root):
    start = root.shell.state.fs.nodes()  # the disk a session gets is big; the limit is on what it adds

    def chars(nodes):
        return sum(len(node.text) for node in nodes.values())

    root.type("cat /etc/passwd /etc/passwd > a", *["cat a a a a > b; cat b b b b > a"] * 10)
    assert "No space left" in root.type(*[f"cp a c{n}" for n in range(40)])
    assert chars(root.shell.state.fs.nodes()) - chars(start) <= MAX_DISK_CHARS
    root.type(*["touch " + " ".join(f"x{n}_{k}" for k in range(400)) for n in range(5)])
    assert len(root.shell.state.fs.nodes()) - len(start) <= MAX_FILES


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
