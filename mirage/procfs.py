"""The fake /proc and /dev. A bot that finds /proc without processes or /dev without shm knows the machine is fake.

All numbers come from machine.py, so that ps, ss, uptime and these files agree. Example:
    /proc/934/cmdline  ->  "/usr/sbin/mysqld\\0"        /proc/net/tcp  ->  the ports ss shows"""

import ipaddress
import posixpath
import random
from datetime import datetime

from . import machine
from .vfs import Node

# file systems of their own: find -xdev does not go inside them
MOUNT_POINTS = ("/proc", "/sys", "/dev", "/run", "/boot/efi")

_KERNEL_FILES = (
    "buddyinfo", "cgroups", "cmdline", "consoles", "crypto", "devices", "diskstats", "dma", "execdomains", "fb",
    "filesystems", "interrupts", "iomem", "ioports", "kallsyms", "kcore", "key-users", "keys", "kmsg", "kpagecgroup",
    "kpagecount", "kpageflags", "locks", "mdstat", "misc", "modules", "mtrr", "pagetypeinfo", "partitions",
    "schedstat", "slabinfo", "softirqs", "stat", "swaps", "sysrq-trigger", "timer_list", "version_signature",
    "vmallocinfo", "vmstat", "zoneinfo",
)
_KERNEL_FOLDERS = ("acpi", "bus", "driver", "fs", "irq", "net", "pressure", "scsi", "sys", "sysvipc", "tty")
_MOUNTS = """sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
udev /dev devtmpfs rw,nosuid,relatime,size=4046108k,nr_inodes=1011527,mode=755,inode64 0 0
devpts /dev/pts devpts rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000 0 0
tmpfs /run tmpfs rw,nosuid,nodev,noexec,relatime,size=813180k,mode=755,inode64 0 0
/dev/vda1 / ext4 rw,relatime,discard,errors=remount-ro 0 0
tmpfs /dev/shm tmpfs rw,nosuid,nodev,inode64 0 0
tmpfs /run/lock tmpfs rw,nosuid,nodev,noexec,relatime,size=5120k,inode64 0 0
/dev/vda15 /boot/efi vfat rw,relatime,fmask=0077,dmask=0077,codepage=437,iocharset=iso8859-1,errors=remount-ro 0 0
"""
_STATES = {"S": "S (sleeping)", "I": "I (idle)", "R": "R (running)", "D": "D (disk sleep)"}
_PARENTS = {"nginx: worker process": 802, "php-fpm: pool www": 821}  # workers belong to their master
_TCP_HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
_NET_DEV_HEADER = ("Inter-|   Receive                                                |  Transmit\n"
                   " face |bytes    packets errs drop fifo frame compressed multicast"
                   "|bytes    packets errs drop fifo colls carrier compressed\n")
# bytes and packets per second of uptime: received, sent
_TRAFFIC = {"lo": (61, 0.7, 61, 0.7), "eth0": (2040, 2.3, 790, 1.25)}

_DEVICES = {  # name: mode
    **dict.fromkeys(("null", "zero", "full", "random", "urandom", "tty", "ptmx", "fuse", "net/tun"), "rw-rw-rw-"),
    **dict.fromkeys(("vda", "vda1", "vda14", "vda15", "loop0", "loop1", "loop2"), "rw-rw----"),
    **dict.fromkeys(("console", "tty0", "tty1", "ttyS0", "vsock", "cpu_dma_latency", "hpet", "rtc0"), "rw-------"),
    "kmsg": "rw-r--r--", "mem": "rw-r-----", "port": "rw-r-----",
}
_DEVICE_FOLDERS = {"pts": "rwxr-xr-x", "shm": "rwxrwxrwt", "mqueue": "rwxrwxrwt", "hugepages": "rwxr-xr-x",
                   "net": "rwxr-xr-x", "disk": "rwxr-xr-x", "block": "rwxr-xr-x", "char": "rwxr-xr-x",
                   "input": "rwxr-xr-x", "cpu": "rwxr-xr-x"}
DEVICE_READ_CHARS = 4096  # /dev/zero and /dev/urandom never end; one read gives this much


def device_text(path: str) -> str | None:
    """What reading a device gives, or None if the path is an ordinary file."""
    if path == "/dev/zero":
        return "\0" * DEVICE_READ_CHARS
    if path in ("/dev/urandom", "/dev/random"):
        return random.randbytes(DEVICE_READ_CHARS).decode("latin-1")
    return None


def _comm(process: machine.Process) -> str:
    """The short name the kernel keeps: [kthreadd] -> kthreadd, /usr/sbin/mysqld -> mysqld, -bash -> bash."""
    if process.pid == 1:
        return "systemd"  # /sbin/init is a link to systemd
    if process.command.startswith("["):
        return process.command[1:-1][:15]
    return posixpath.basename(process.command.split()[0].lstrip("@-").rstrip(":"))[:15]


def _cmdline(process: machine.Process) -> str:
    if process.command.startswith("["):
        return ""  # kernel threads have none
    if ": " in process.command:  # sshd, nginx and php-fpm write their own title over it
        return process.command + "\0"
    return "\0".join(process.command.split(" ")) + "\0"


def _parent(process: machine.Process, shell_pid: int) -> int:
    if process.pid in (1, 2):
        return 0
    if process.command.startswith("["):
        return 2  # kthreadd
    if process.started_now:
        return shell_pid - machine.SSHD_BEFORE_SHELL if process.pid == shell_pid else 761  # sshd listener
    return _PARENTS.get(process.command, 1)


def _threads(process: machine.Process) -> int:
    return 38 if process.command == "/usr/sbin/mysqld" else 4 if "l" in process.stat else 1


def _ids(owner: str, process: machine.Process, users: dict[str, tuple[int, int]]) -> tuple[int, int]:
    """ps cuts long names (systemd-network -> systemd+), so a cut name is found again by its prefix."""
    if owner in users:
        return users[owner]
    names = [name for name in users if owner.endswith("+") and name.startswith(owner[:-1])]
    chosen = next((name for name in names if name.rsplit("-", 1)[-1] in process.command), names[0] if names else "")
    return users.get(chosen, (0, 0))


def _status(process: machine.Process, shell_pid: int, users: dict[str, tuple[int, int]]) -> str:
    uid, gid = _ids(process.user, process, users)
    lines = [f"Name:\t{_comm(process)}", "Umask:\t0022", f"State:\t{_STATES.get(process.stat[0], 'S (sleeping)')}",
             f"Tgid:\t{process.pid}", "Ngid:\t0", f"Pid:\t{process.pid}", f"PPid:\t{_parent(process, shell_pid)}",
             "TracerPid:\t0", f"Uid:\t{uid}\t{uid}\t{uid}\t{uid}", f"Gid:\t{gid}\t{gid}\t{gid}\t{gid}"]
    if process.rss:
        lines += [f"VmSize:\t{process.vsz:>8} kB", f"VmRSS:\t{process.rss:>8} kB"]
    return "\n".join([*lines, f"Threads:\t{_threads(process)}"]) + "\n"


def _users(passwd: str) -> dict[str, tuple[int, int]]:
    rows = [line.split(":") for line in passwd.splitlines() if line.count(":") == 6]
    return {row[0]: (int(row[2]), int(row[3])) for row in rows}


def _address(ip: str, port: int) -> str:
    """Linux writes an IPv4 address as one number in the machine's byte order:  127.0.0.1:3306 -> 0100007F:0CEA"""
    return f"{ipaddress.IPv4Address(ip).packed[::-1].hex().upper()}:{port:04X}"


def _tcp(client_ip: str) -> str:
    rows = [(_address(s.ip, s.port), _address("0.0.0.0", 0), "0A", s.uid, s.inode) for s in machine.LISTENERS]
    try:
        rows.append((_address(machine.IP, 22), _address(client_ip, machine.CLIENT_PORT), "01", 0, 2041733))
    except ValueError:
        pass  # an IPv6 visitor is in /proc/net/tcp6
    return _TCP_HEADER + "\n" + "".join(
        f"{n:>4}: {local} {remote} {state} 00000000:00000000 00:00000000 00000000 {uid:>5} {0:>8} {inode} 1 "
        "0000000000000000 100 0 0 10 0\n" for n, (local, remote, state, uid, inode) in enumerate(rows))


def _net_dev(up: float) -> str:
    rows = []
    for name, (rx_bytes, rx_packets, tx_bytes, tx_packets) in _TRAFFIC.items():
        received = f"{int(up * rx_bytes):>8} {int(up * rx_packets):>7}"
        sent = f"{int(up * tx_bytes):>8} {int(up * tx_packets):>7}"
        rows.append(f"{name:>6}: {received}    0    0    0     0          0         0 {sent}    0    0    0     0"
                    "       0          0\n")
    return _NET_DEV_HEADER + "".join(rows)


def _net_files(up: float, client_ip: str) -> dict[str, str]:
    gateway = ipaddress.IPv4Address(machine.GATEWAY).packed[::-1].hex().upper()
    network = ipaddress.IPv4Address(machine.IP.rsplit(".", 1)[0] + ".0").packed[::-1].hex().upper()
    return {
        "tcp": _tcp(client_ip),
        "dev": _net_dev(up),
        "route": "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
                 f"eth0\t00000000\t{gateway}\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
                 f"eth0\t{network}\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n",
        "arp": "IP address       HW type     Flags       HW address            Mask     Device\n"
               f"{machine.GATEWAY:<17}0x1         0x2         52:54:00:12:35:02     *        eth0\n",
        "tcp6": "", "udp": "", "udp6": "", "unix": "",
    }


def proc_and_dev(user: str, now: datetime, booted: datetime, shell_pid: int, client_ip: str,
                 passwd: str) -> dict[str, Node]:
    """Every file of /proc and /dev for one session. cpuinfo, meminfo and version are in disk.py."""
    processes = machine.processes(user, shell_pid)
    users = _users(passwd)
    up = (now - booted).total_seconds()
    threads = sum(_threads(process) for process in processes)

    def read_only(text: str, mtime: datetime = now) -> Node:
        return Node(text=text, mode="r--r--r--", mtime=mtime)

    def folder(mode: str = "r-xr-xr-x", owner: str = "root", mtime: datetime = booted) -> Node:
        return Node(is_dir=True, mode=mode, owner=owner, mtime=mtime)

    nodes = {f"/proc/{name}": read_only("") for name in _KERNEL_FILES}
    nodes.update({f"/proc/{name}": folder() for name in _KERNEL_FOLDERS})
    nodes["/proc/mounts"] = read_only(_MOUNTS)
    nodes["/proc/uptime"] = read_only(f"{up:.2f} {up * machine.CPU_COUNT * 0.97:.2f}\n")
    nodes["/proc/loadavg"] = read_only(f"{machine.LOAD.replace(',', '')} 1/{threads} {shell_pid}\n")
    nodes.update({f"/proc/net/{name}": read_only(text) for name, text in _net_files(up, client_ip).items()})
    for process in processes:
        base, owner = f"/proc/{process.pid}", process.user if process.user in users else "root"
        started = now if process.started_now else booted
        nodes[base] = folder(owner=owner, mtime=started)
        nodes[f"{base}/comm"] = Node(text=_comm(process) + "\n", owner=owner, mtime=started)
        nodes[f"{base}/cmdline"] = read_only(_cmdline(process), started)
        nodes[f"{base}/status"] = read_only(_status(process, shell_pid, users), started)
    for name, mode in _DEVICES.items():
        nodes[f"/dev/{name}"] = Node(mode=mode, mtime=booted)
    nodes.update({f"/dev/{name}": folder(mode) for name, mode in _DEVICE_FOLDERS.items()})
    nodes["/dev/pts/0"] = Node(mode="rw--w----", owner=user, mtime=now)
    return nodes
