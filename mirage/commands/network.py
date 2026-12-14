"""Commands that pretend to use the network. Nothing is ever sent or downloaded:
the URL goes to our log, and the attacker gets a file that only looks downloaded."""

import ipaddress
import posixpath
import re
import zlib
from dataclasses import dataclass, replace
from urllib.parse import urlsplit

from .. import machine
from .base import Call, Command, FileError, Result, State, failed, human_size, join_lines, options

MAX_PINGS = 10
_LONG_TO_SHORT = {"--output": "-o", "--remote-name": "-O", "--silent": "-s", "--connect-timeout": "-m",
                  "--max-time": "-m", "--retry": "-m", "--user-agent": "-A", "--header": "-H", "--data": "-d",
                  "--request": "-X", "--output-document": "-O", "--timeout": "-T", "--tries": "-t", "--quiet": "-q"}


@dataclass(frozen=True)
class Target:
    url: str
    host: str
    port: int
    file_name: str

    @property
    def is_ip(self) -> bool:
        return is_ip(self.host)

    @property
    def size(self) -> int:
        """Invented from the URL, so the same URL always gives the same size."""
        return 9_000 + zlib.crc32(self.url.encode(errors="replace")) % 190_000


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def fake_ip(host: str) -> str:
    """We never ask a real DNS server, that would tell the attacker's domain about us."""
    if is_ip(host):
        return host
    number = zlib.crc32(host.encode(errors="replace"))
    return f"{45 + number % 140}.{(number >> 8) % 256}.{(number >> 16) % 256}.{1 + (number >> 24) % 254}"


def _parse(url: str) -> Target | None:
    full = url if "://" in url else f"http://{url}"
    try:
        parts = urlsplit(full)
        port = parts.port or {"https": 443, "ftp": 21}.get(parts.scheme, 80)
    except ValueError:
        return None
    if not parts.hostname:
        return None
    return Target(full if parts.path else f"{full}/", parts.hostname, port, posixpath.basename(parts.path) or "index.html")


def _short_args(args: tuple[str, ...]) -> tuple[str, ...]:
    """--output=x  ->  -o x, so that options() has only one form to understand."""
    out: list[str] = []
    for arg in args:
        name, has_value, value = arg.partition("=")
        out += [_LONG_TO_SHORT[name], *([value] if has_value else [])] if name in _LONG_TO_SHORT else [arg]
    return tuple(out)


# ---------- wget and curl ----------
def _wget_one(state: State, target: Target, file_name: str) -> tuple[State, str, str]:
    """Returns the new state, the text for the screen and the error."""
    stamp = f"{state.now:%Y-%m-%d %H:%M:%S}"
    ip = fake_ip(target.host)
    place = f"{target.host}:{target.port}" if target.is_ip else f"{target.host} ({target.host})|{ip}|:{target.port}"
    text = f"--{stamp}--  {target.url}\n"
    if not target.is_ip:
        text += f"Resolving {target.host} ({target.host})... {ip}\n"
    size, size_text = target.size, human_size(target.size)
    text += (f"Connecting to {place}... connected.\nHTTP request sent, awaiting response... 200 OK\n"
             f"Length: {size} ({size_text}) [application/octet-stream]\n")
    if file_name == "-":
        return state, text + "Saving to: ‘STDOUT’\n\n", ""
    try:
        state = state.write(file_name, "", fake_size=size)
    except FileError as exc:
        return state, text + f"{file_name}: {exc}\n\nCannot write to ‘{file_name}’ ({exc}).\n", str(exc)
    bar = f"{file_name[:19]:<20}100%[===================>] {size / 1024:>7.2f}K  --.-KB/s    in 0.1s"
    return state, text + (f"Saving to: ‘{file_name}’\n\n{bar}\n\n"
                          f"{stamp} ({size / 1024 / 0.1:.0f} KB/s) - ‘{file_name}’ saved [{size}/{size}]\n\n"), ""


def wget(state: State, call: Call) -> Result:
    flags, urls = options(_short_args(call.args), "OPTtUoe")
    if not urls:
        return failed("wget: missing URL\nUsage: wget [OPTION]... [URL]...\n\nTry `wget --help' for more options.")
    screen, code, seen = "", 0, []
    for url in urls:
        target = _parse(url)
        if target is None:
            screen += f"{url}: Invalid host name.\n"
            code = 1
            continue
        seen.append(target.url)
        file_name = flags.get("O") or posixpath.join(flags.get("P", ""), target.file_name)
        state, text, error = _wget_one(state, target, file_name)
        screen += text
        code = 3 if error else code
    return Result(err="" if "q" in flags else screen, code=code, state=state, urls=tuple(seen), delay=1.0)


def curl(state: State, call: Call) -> Result:
    flags, words = options(_short_args(call.args), "oXdHAuTmeFxb")
    targets = [target for word in words if (target := _parse(word))]
    if not targets:
        return failed("curl: try 'curl --help' or 'curl --manual' for more information", 2)
    screen, code = "", 0
    for target in targets:
        file_name = flags.get("o") or (target.file_name if "O" in flags else "")
        if not file_name or file_name == "-":
            continue  # the page would go to the screen, and we have no page
        try:
            state = state.write(file_name, "", fake_size=target.size)
        except FileError:
            screen += f"curl: (23) Failure writing output to destination\n"
            code = 23
            continue
        size = human_size(target.size)
        screen += "" if "s" in flags else (
            "  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n"
            "                                 Dload  Upload   Total   Spent    Left  Speed\n"
            f"100 {size:>5}  100 {size:>5}    0     0  {target.size * 4 // 1024:>4}k      0 --:--:-- --:--:-- --:--:-- "
            f"{target.size * 4 // 1024:>4}k\n")
    return Result(err=screen, code=code, state=state, urls=tuple(target.url for target in targets), delay=0.6)


# ---------- ping, ip, ss, apt ----------
def ping(state: State, call: Call) -> Result:
    flags, hosts = options(call.args, "ciwWs")
    if not hosts:
        return failed("ping: usage error: Destination address required")
    host = hosts[-1]
    ip = fake_ip(host)
    wanted = int(flags["c"]) if re.fullmatch(r"[0-9]{1,4}", flags.get("c", "")) else 4
    count = max(1, min(wanted, MAX_PINGS))
    base = 8 + zlib.crc32(ip.encode()) % 60
    times = [base + (n * 37 % 9) / 10 for n in range(count)]
    name = ip if host == ip else f"{host} ({ip})"
    lines = [f"64 bytes from {ip}: icmp_seq={n} ttl=52 time={time:.1f} ms" for n, time in enumerate(times, 1)]
    return Result(join_lines([
        f"PING {host} ({ip}) 56(84) bytes of data.", *(line.replace(ip, name, 1) for line in lines), "",
        f"--- {host} ping statistics ---",
        f"{count} packets transmitted, {count} received, 0% packet loss, time {(count - 1) * 1001}ms",
        f"rtt min/avg/max/mdev = {min(times):.3f}/{sum(times) / count:.3f}/{max(times):.3f}/0.241 ms",
    ]), delay=float(count))


_IP_ADDR = f"""1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
    inet 127.0.0.1/8 scope host lo
       valid_lft forever preferred_lft forever
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000
    link/ether {machine.MAC} brd ff:ff:ff:ff:ff:ff
    inet {machine.IP}/24 brd 10.0.4.255 scope global eth0
       valid_lft forever preferred_lft forever
"""
_IP_ROUTE = f"""default via {machine.GATEWAY} dev eth0 proto static
10.0.4.0/24 dev eth0 proto kernel scope link src {machine.IP}
"""


def ip(state: State, call: Call) -> Result | None:
    words = [arg for arg in call.args if not arg.startswith("-")]
    topic = words[0] if words else ""
    if topic and "address".startswith(topic):
        return Result(_IP_ADDR)
    return Result(_IP_ROUTE) if topic and "route".startswith(topic) else None


def ss(state: State, call: Call) -> Result:
    flags, _ = options(call.args)
    rows = [("LISTEN", "0", "151", "127.0.0.1:3306", "0.0.0.0:*", "mysqld", 934),
            ("LISTEN", "0", "511", "0.0.0.0:80", "0.0.0.0:*", "nginx", 802),
            ("LISTEN", "0", "128", "0.0.0.0:22", "0.0.0.0:*", "sshd", 761)]
    if "l" not in flags:
        own = ("ESTAB", "0", "0", f"{machine.IP}:22", f"{state.client_ip}:51844", "sshd", 48190)
        rows = [*rows, own] if "a" in flags else [own]
    show_process = "p" in flags and state.is_root
    lines = ["State   Recv-Q  Send-Q     Local Address:Port      Peer Address:Port  " + ("Process" if "p" in flags else "")]
    lines += [f"{kind:<8}{recv:<8}{send:<8}{local:>21} {peer:>21}  "
              + (f'users:(("{name}",pid={pid},fd=3))' if show_process else "")
              for kind, recv, send, local, peer, name, pid in rows]
    return Result(join_lines([line.rstrip() for line in lines]))


def apt(state: State, call: Call) -> Result:
    words = [arg for arg in call.args if not arg.startswith("-")]
    if not words:
        return Result("apt 2.4.12 (amd64)\nUsage: apt [options] command\n")
    if not state.is_root:
        return failed("E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\n"
                      "E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?", 100)
    if words[0] == "update":
        hosts = ("http://archive.ubuntu.com/ubuntu jammy", "http://archive.ubuntu.com/ubuntu jammy-updates",
                 "http://security.ubuntu.com/ubuntu jammy-security")
        return Result(join_lines([*(f"Hit:{n} {host} InRelease" for n, host in enumerate(hosts, 1)),
                                  "Reading package lists... Done"]), delay=1.5)
    reading = "Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\n"
    if words[0] in ("install", "reinstall") and len(words) > 1:
        errors = join_lines([f"E: Unable to locate package {name}" for name in words[1:]])
        return Result(reading, errors, 100, delay=1.0)
    return Result(reading + "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n", delay=0.5)


COMMANDS: dict[str, Command] = {
    "wget": wget, "curl": curl, "ping": ping, "ip": ip, "ss": ss, "apt": apt, "apt-get": apt,
}
