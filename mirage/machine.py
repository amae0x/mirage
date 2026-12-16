"""Facts about the fake server, all in one place.

Every command takes its numbers from here. If `free` and the welcome text disagreed,
an attacker would notice that the machine is not real."""

from dataclasses import dataclass
from datetime import timedelta

KERNEL = "5.15.0-105-generic"
KERNEL_BUILD = "#115-Ubuntu SMP Mon Apr 15 09:52:04 UTC 2024"
UPTIME_AT_START = timedelta(days=47, hours=6, minutes=12)
LOAD = "0.08, 0.05, 0.01"
SHELL_PID = 48213  # around here the pids of new SSH sessions were when the honeypot started
SSHD_BEFORE_SHELL = 23  # the "sshd: root@pts/0" of a session is this much older than its shell

CPU_MODEL = "Intel(R) Xeon(R) Gold 6140 CPU @ 2.30GHz"
CPU_COUNT = 4

IP = "10.0.4.17"
GATEWAY = "10.0.4.2"
MAC = "52:54:00:8e:31:c7"
CLIENT_PORT = 51844  # the attacker's side of their own SSH connection, as ss and /proc/net/tcp show it


@dataclass(frozen=True)
class Listener:
    """A TCP port a service waits on. ss and /proc/net/tcp both read this list."""

    ip: str
    port: int
    name: str
    pid: int
    uid: int
    backlog: int
    inode: int


LISTENERS = (
    Listener("127.0.0.1", 3306, "mysqld", 934, 114, 151, 23561),
    Listener("0.0.0.0", 80, "nginx", 802, 0, 511, 21873),
    Listener("0.0.0.0", 22, "sshd", 761, 0, 128, 20412),
)

# everything below is in kB
MEM_TOTAL = 8131764
MEM_FREE = 2406112
MEM_AVAILABLE = 5967284
MEM_SHARED = 1840
MEM_BUFFERS = 214620
MEM_CACHED = 3402236
MEM_USED = MEM_TOTAL - MEM_FREE - MEM_BUFFERS - MEM_CACHED
SWAP_TOTAL = 2097148

DISK_TOTAL = 81106868
DISK_USED = 33821564
DISK_FREE = DISK_TOTAL - DISK_USED


@dataclass(frozen=True)
class Process:
    user: str
    pid: int
    command: str
    rss: int = 0  # memory in kB, 0 for kernel threads
    vsz: int = 0
    stat: str = "S"
    tty: str = "?"
    time: str = "0:00"
    started_now: bool = False  # belongs to the attacker's own session

    @property
    def mem_percent(self) -> float:
        return 100 * self.rss / MEM_TOTAL


_PER_CPU = ("cpuhp", "idle_inject", "migration", "ksoftirqd")
_KERNEL_THREADS = (
    "kthreadd", "rcu_gp", "rcu_par_gp", "netns", "mm_percpu_wq", "rcu_tasks_rude_", "rcu_tasks_trace",
    "rcu_sched", *(f"{name}/{cpu}" for cpu in range(CPU_COUNT) for name in _PER_CPU),
    "kdevtmpfs", "inet_frag_wq", "kauditd", "khungtaskd", "oom_reaper", "writeback", "kcompactd0", "ksmd",
    "khugepaged", "kintegrityd", "kblockd", "blkcg_punt_bio", "tpm_dev_wq", "ata_sff", "md", "edac-poller",
    "devfreq_wq", "watchdogd", "kswapd0", "ecryptfs-kthrea", "kthrotld", "acpi_thermal_pm", "scsi_eh_0",
    "scsi_tmf_0", "scsi_eh_1", "scsi_tmf_1", "vfio-irqfd-clea", "mld", "ipv6_addrconf", "kstrp",
    "zswap-shrink", "charger_manager", "jbd2/vda1-8", "ext4-rsv-conver", "kaluad", "kmpath_rdacd", "kmpathd",
    "kmpath_handlerd",
)

_SERVICES = (
    Process("root", 1, "/sbin/init", 13108, 167724, "Ss", time="1:52"),
    Process("root", 412, "/lib/systemd/systemd-journald", 41220, 64328, "S<s", time="0:48"),
    Process("root", 451, "/lib/systemd/systemd-udevd", 6312, 26264, "Ss", time="0:03"),
    Process("systemd+", 668, "/lib/systemd/systemd-networkd", 8124, 16248, "Ss", time="0:11"),
    Process("systemd+", 671, "/lib/systemd/systemd-resolved", 13420, 25536, "Ss", time="0:14"),
    Process("root", 702, "/usr/sbin/cron -f -P", 2988, 6896, "Ss", time="0:06"),
    Process("message+", 704, "@dbus-daemon --system --address=systemd: --nofork --nopidfile", 5012, 8780, "Ss",
            time="0:09"),
    Process("syslog", 715, "/usr/sbin/rsyslogd -n -iNONE", 5644, 222404, "Ssl", time="0:22"),
    Process("root", 719, "/lib/systemd/systemd-logind", 7488, 15540, "Ss", time="0:05"),
    Process("root", 748, "/sbin/agetty -o -p -- \\u --noclear tty1 linux", 1108, 6176, "Ss+", "tty1"),
    Process("root", 761, "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", 9184, 15436, "Ss", time="0:31"),
    Process("root", 802, "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;", 1712, 55212, "Ss"),
    *(Process("www-data", 803 + n, "nginx: worker process", 6120, 55876, "S", time="0:40") for n in range(CPU_COUNT)),
    Process("root", 821, "php-fpm: master process (/etc/php/8.1/fpm/php-fpm.conf)", 20344, 204516, "Ss", time="2:17"),
    Process("www-data", 846, "php-fpm: pool www", 11208, 204948, "S", time="0:19"),
    Process("www-data", 847, "php-fpm: pool www", 11236, 204948, "S", time="0:18"),
    Process("mysql", 934, "/usr/sbin/mysqld", 1284660, 2348112, "Ssl", time="214:37"),
)


def processes(user: str, shell_pid: int = SHELL_PID) -> tuple[Process, ...]:
    """The whole list, the attacker's own session is at the end. Every session has its own shell_pid."""
    kernel = tuple(Process("root", 2 + n, f"[{name}]", stat="I<" if "wq" in name else "S")
                   for n, name in enumerate(_KERNEL_THREADS))
    session = (
        Process("root", shell_pid - SSHD_BEFORE_SHELL, f"sshd: {user}@pts/0", 10896, 17172, "Ss", started_now=True),
        Process(user, shell_pid, "-bash", 5204, 8736, "Ss", "pts/0", started_now=True),
    )
    return (_SERVICES[0], *kernel, *_SERVICES[1:], *session)
