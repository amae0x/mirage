"""Commands that describe the machine: uname, ps, free, df, w..."""

import re
from collections.abc import Mapping
from dataclasses import replace
from datetime import datetime, timedelta

from .. import machine
from ..disk import last_admin_login
from .base import Call, Command, Result, State, failed, human_size, join_lines, lines_of, options

MAX_VALUE = 16_000  # one variable: x=$(cat /proc/cpuinfo) must keep the whole answer
MAX_ENV_CHARS = 200_000  # all variables of a session together
MAX_VARIABLES = 2000  # names; a loop that makes V1 ... V99999 stops here
_UIDS = {"root": 0, "www-data": 33, "mysql": 113, "admin": 1000, "deploy": 1001}
NEW_USER_UID = 1002


# ---------- who am I ----------
def whoami(state: State, call: Call) -> Result:
    return Result(f"{state.user}\n")


def user_id(state: State, call: Call) -> Result:
    flags, names = options(call.args)
    name = names[0] if names else state.user
    if name != state.user and name not in _UIDS:
        return failed(f"id: ‘{name}’: no such user")
    uid = _UIDS.get(name, NEW_USER_UID)
    if "u" in flags:
        return Result(f"{name if 'n' in flags else uid}\n")
    extra = ",27(sudo)" if uid >= 1000 else ""
    return Result(f"uid={uid}({name}) gid={uid}({name}) groups={uid}({name}){extra}\n")


def hostname(state: State, call: Call) -> Result:
    return Result(f"{machine.IP if '-I' in call.args else state.hostname}\n")


def uname(state: State, call: Call) -> Result:
    flags, _ = options(call.args)
    values = {"s": "Linux", "n": state.hostname, "r": machine.KERNEL, "v": machine.KERNEL_BUILD,
              "m": "x86_64", "p": "x86_64", "i": "x86_64", "o": "GNU/Linux"}
    chosen = values if "a" in flags or "all" in flags else [letter for letter in values if letter in flags] or ["s"]
    return Result(" ".join(values[letter] for letter in chosen) + "\n")


# ---------- time and users ----------
def _uptime_line(state: State) -> str:
    up = state.now - state.booted
    hours, minutes = divmod(up.seconds // 60, 60)
    return (f" {state.now:%H:%M:%S} up {up.days} days, {hours:>2}:{minutes:02},  1 user,  "
            f"load average: {machine.LOAD}\n")


def uptime(state: State, call: Call) -> Result:
    if "-p" in call.args:
        up = state.now - state.booted
        return Result(f"up {up.days // 7} weeks, {up.days % 7} days, {up.seconds // 3600} hours\n")
    return Result(_uptime_line(state))


def w(state: State, call: Call) -> Result:
    return Result(_uptime_line(state)
                  + "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
                  + f"{state.user[:8]:<8} pts/0    {state.client_ip[:16]:<16} {state.now:%H:%M}    0.00s  0.03s  0.00s w\n")


def who(state: State, call: Call) -> Result:
    return Result(f"{state.user:<8} pts/0        {state.now:%Y-%m-%d %H:%M} ({state.client_ip})\n")


def last(state: State, call: Call) -> Result:
    def stamp(when: datetime) -> str:
        return f"{when:%a %b} {when.day:>2} {when:%H:%M}"

    admin = last_admin_login(state.now)
    return Result(join_lines([
        f"{state.user[:8]:<8} pts/0        {state.client_ip:<16} {stamp(state.now)}   still logged in",
        f"admin    pts/0        {machine.GATEWAY:<16} {stamp(admin)} - {admin + timedelta(minutes=3):%H:%M}  (00:02)",
        f"reboot   system boot  {machine.KERNEL[:16]:<16} {stamp(state.booted)}   still running",
        "", f"wtmp begins {state.booted:%a %b} {state.booted.day:>2} {state.booted:%H:%M:%S %Y}",
    ]))


def date(state: State, call: Call) -> Result:
    form = next((arg[1:] for arg in call.args if arg.startswith("+")), None)
    if form is None:
        return Result(f"{state.now:%a %b} {state.now.day:>2} {state.now:%H:%M:%S} UTC {state.now:%Y}\n")
    # only single letters: a width such as %999999999d would eat our memory
    return Result(re.sub(r"%([YmdHMSFTyjaAbBpZzu])", lambda m: state.now.strftime(m[0]), form)
                  .replace("%s", str(int(state.now.timestamp()))) + "\n")


# ---------- resources ----------
def ps(state: State, call: Call) -> Result:
    flags = "".join(call.args).replace("-", "")
    processes = machine.processes(state.user, state.shells[0][0])
    own = [*state.shells, (state.last_pid, "ps")]
    if not set(flags) & set("aexA"):
        return Result("    PID TTY          TIME CMD\n" + join_lines([f"{pid:>7} pts/0    00:00:00 {name}"
                                                                         for pid, name in own]))
    me = machine.Process(state.user, state.last_pid, f"ps {' '.join(call.args)}", 1592, 7480, "R+", "pts/0",
                         started_now=True)
    boot_day = f"{state.booted:%b%d}"
    lines = []
    for p in (*processes, me):
        start = f"{state.now:%H:%M}" if p.started_now else boot_day
        if "e" in flags and "u" not in flags:
            parent = 2 if p.command.startswith("[") and p.pid != 2 else 0 if p.pid in (1, 2) else 1
            lines.append(f"{p.user:<8} {p.pid:>7} {parent:>7}  0 {start} {p.tty:<8} {p.time:>8} {p.command}")
        else:
            lines.append(f"{p.user:<8} {p.pid:>7}  0.0 {p.mem_percent:>4.1f} {p.vsz:>6} {p.rss:>5} {p.tty:<8} "
                         f"{p.stat:<4} {start} {p.time:>6} {p.command}")
    title = ("UID          PID    PPID  C STIME TTY          TIME CMD" if "e" in flags and "u" not in flags
             else "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND")
    return Result(join_lines([title, *lines]))


def free(state: State, call: Call) -> Result:
    flags, _ = options(call.args)

    def size(kb: int) -> str:
        if "h" in flags:
            return human_size(kb * 1024) + ("i" if kb else "B")
        return str(kb // (1024 * 1024 if "g" in flags else 1024 if "m" in flags else 1))

    memory = (machine.MEM_TOTAL, machine.MEM_USED, machine.MEM_FREE, machine.MEM_SHARED,
              machine.MEM_BUFFERS + machine.MEM_CACHED, machine.MEM_AVAILABLE)
    titles = ("total", "used", "free", "shared", "buff/cache", "available")
    return Result(join_lines([
        " " * 7 + "".join(f"{title:>12}" if n else f"{title:>13}" for n, title in enumerate(titles)),
        "Mem:    " + "".join(f"{size(kb):>12}" for kb in memory),
        "Swap:   " + "".join(f"{size(kb):>12}" for kb in (machine.SWAP_TOTAL, 0, machine.SWAP_TOTAL)),
    ]))


def df(state: State, call: Call) -> Result:
    flags, _ = options(call.args)
    ram = machine.MEM_TOTAL // 10
    disks = [("tmpfs", ram, 1136, "/run"), ("/dev/vda1", machine.DISK_TOTAL, machine.DISK_USED, "/"),
             ("tmpfs", machine.MEM_TOTAL // 2, 0, "/dev/shm"), ("tmpfs", 5120, 0, "/run/lock")]
    is_human = "h" in flags

    def size(kb: int) -> str:
        return human_size(kb * 1024) if is_human else str(kb)

    titles = ("Size", "Used", "Avail") if is_human else ("1K-blocks", "Used", "Available")
    width = 5 if is_human else 9
    lines = ["Filesystem     " + " ".join(f"{title:>{width}}" for title in titles) + " Use% Mounted on"]
    lines += [f"{name:<14} " + " ".join(f"{size(kb):>{width}}" for kb in (total, used, total - used))
              + f" {-(-100 * used // total):>3}% {place}" for name, total, used, place in disks]
    return Result(join_lines(lines))


def nproc(state: State, call: Call) -> Result:
    return Result(f"{machine.CPU_COUNT}\n")


def lscpu(state: State, call: Call) -> Result:
    rows = (("Architecture", "x86_64"), ("CPU op-mode(s)", "32-bit, 64-bit"), ("Byte Order", "Little Endian"),
            ("CPU(s)", machine.CPU_COUNT), ("On-line CPU(s) list", f"0-{machine.CPU_COUNT - 1}"),
            ("Vendor ID", "GenuineIntel"), ("Model name", machine.CPU_MODEL), ("CPU family", 6), ("Model", 85),
            ("Thread(s) per core", 1), ("Core(s) per socket", machine.CPU_COUNT), ("Socket(s)", 1), ("Stepping", 4),
            ("BogoMIPS", "4589.21"), ("Hypervisor vendor", "KVM"), ("Virtualization type", "full"))
    return Result(join_lines([f"{name + ':':<32} {value}" for name, value in rows]))


# ---------- the shell itself ----------
def clear(state: State, call: Call) -> Result:
    return Result("\x1b[H\x1b[2J\x1b[3J")


def history(state: State, call: Call) -> Result:
    if "-c" in call.args:
        return Result(state=replace(state, history=()))
    return Result(join_lines([f"{n:>5}  {line}" for n, line in enumerate(state.history, 1)]))


def environment(state: State) -> dict[str, str]:
    return {"SHELL": "/bin/bash", "PWD": state.cwd, "LOGNAME": state.user, "HOME": state.home, "LANG": "C.UTF-8",
            "TERM": "xterm-256color", "USER": state.user,
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOSTNAME": state.hostname,
            **state.env}


def env(state: State, call: Call) -> Result:
    return Result(join_lines([f"{name}={value}" for name, value in environment(state).items()]))


def assign(env: Mapping[str, str], values: Mapping[str, str | None]) -> dict[str, str]:
    """The variables after A=1 B=2. None removes one. Every value and all of them together stay small,
    so an attacker cannot fill our memory with variables."""
    room = MAX_ENV_CHARS - sum(len(value) for name, value in env.items() if name not in values)
    kept = {name: value for name, value in env.items() if values.get(name, "") is not None}
    for name, value in values.items():
        if value is None or (name not in kept and len(kept) >= MAX_VARIABLES):
            continue
        kept[name] = value[:max(0, min(MAX_VALUE, room))]
        room -= len(kept[name])
    return kept


def export(state: State, call: Call) -> Result:
    if not call.args or call.args == ("-p",):
        return Result(join_lines([f'declare -x {name}="{value}"' for name, value in sorted(environment(state).items())]))
    found = (re.fullmatch(r"(\w{1,64})=(.*)", arg, re.DOTALL) for arg in call.args)
    return Result(state=replace(state, env=assign(state.env, {m[1]: m[2] for m in found if m})))


def unset(state: State, call: Call) -> Result:
    return Result(state=replace(state, env={name: v for name, v in state.env.items() if name not in call.args}))


def leave(state: State, call: Call) -> Result:
    return Result(code=int(call.args[0]) % 256 if call.args and re.fullmatch(r"[0-9]{1,9}", call.args[0]) else 0,
                  state=replace(state, exited=True))


def sleep(state: State, call: Call) -> Result:
    text = call.args[0] if call.args else ""
    return Result(delay=float(text)) if re.fullmatch(r"[0-9]{1,6}(\.[0-9]{1,3})?", text) else Result()


def which(state: State, call: Call) -> Result:
    names = [arg for arg in call.args if not arg.startswith("-")]
    found = [f"/usr/bin/{name}" for name in names if "/" not in name and state.fs.get(f"/usr/bin/{name}")]
    return Result(join_lines(found), code=0 if names and len(found) == len(names) else 1)


def kill_by_name(state: State, call: Call) -> Result:
    """The fake processes cannot be stopped, so pkill says "nothing matched"."""
    return Result(code=1)


def passwd(state: State, call: Call) -> Result:
    """We do not know how to ask questions, but bots send the new password through a pipe."""
    if not lines_of(call.stdin):
        return failed("passwd: Authentication token manipulation error\npasswd: password unchanged", 10)
    return Result(err="New password: Retype new password: passwd: password updated successfully\n")


def mysql(state: State, call: Call) -> Result:
    flags, _ = options(call.args, "uhPD")
    with_password = "YES" if "p" in flags or "password" in flags else "NO"
    name = flags.get("u") or state.user
    return failed(f"ERROR 1045 (28000): Access denied for user '{name}'@'localhost' (using password: {with_password})")


def _silent(state: State, call: Call) -> Result:
    return Result()


def _false(state: State, call: Call) -> Result:
    return Result(code=1)


def set_options(state: State, call: Call) -> Result:
    """set -- a b  gives $1 and $2. Options like -e or -o pipefail are accepted and change nothing."""
    args, n = call.args, 0
    while n < len(args) and args[n][:1] in ("-", "+") and args[n] != "--":
        n += 2 if args[n] in ("-o", "+o") else 1
    if n < len(args) and args[n] == "--":
        n += 1
    elif n >= len(args):
        return Result()
    return Result(state=replace(state, args=args[n:]))


def shift(state: State, call: Call) -> Result:
    count = int(call.args[0]) if call.args and re.fullmatch(r"[0-9]{1,9}", call.args[0]) else 1
    if count > len(state.args):
        return Result(code=1)
    return Result(state=replace(state, args=state.args[count:]))


# part of bash itself, so they have no file in /usr/bin
BUILTINS: dict[str, Command] = {
    "export": export, "unset": unset, "history": history, "exit": leave, "logout": leave, "set": set_options,
    "shift": shift, "getopts": _false,  # getopts: "no options left", so while getopts ... ends at once
    **{name: _silent for name in ("alias", "unalias", "ulimit", "umask", "disown", "wait", "shopt", ":", "trap",
                                  "hash")},
}

COMMANDS: dict[str, Command] = {
    "whoami": whoami, "id": user_id, "hostname": hostname, "uname": uname, "uptime": uptime, "w": w, "who": who,
    "last": last, "date": date, "ps": ps, "free": free, "df": df, "nproc": nproc, "lscpu": lscpu, "clear": clear,
    "env": env, "printenv": env, "sleep": sleep, "which": which, "pkill": kill_by_name, "passwd": passwd,
    "mysql": mysql, "true": _silent, "false": _false,
    **{name: _silent for name in ("kill", "chattr", "chown", "chgrp", "sync", "chpasswd", "useradd", "usermod",
                                  "userdel", "iptables", "ufw", "systemctl", "service", "sysctl")},
}
