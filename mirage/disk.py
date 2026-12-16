"""What is on the fake disk: system files and the files of an invented logistics company.

All passwords and addresses below are made up. They are bait for the attacker."""

import hashlib
import posixpath
from datetime import datetime, timedelta, timezone
from functools import lru_cache

from . import machine
from .packages import PACKAGES
from .ubuntu_files import FILES
from .procfs import proc_and_dev
from .vfs import FakeFS, Node

INSTALLED = datetime(2026, 3, 18, 8, 22, tzinfo=timezone.utc)
UPDATED = datetime(2026, 11, 2, 6, 14, tzinfo=timezone.utc)

_PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin
proxy:x:13:13:proxy:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin
irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin
gnats:x:41:41:Gnats Bug-Reporting System (admin):/var/lib/gnats:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
_apt:x:100:65534::/nonexistent:/usr/sbin/nologin
systemd-network:x:101:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin
systemd-resolve:x:102:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin
messagebus:x:103:104::/nonexistent:/usr/sbin/nologin
systemd-timesync:x:104:105:systemd Time Synchronization,,,:/run/systemd:/usr/sbin/nologin
pollinate:x:105:1::/var/cache/pollinate:/bin/false
sshd:x:106:65534::/run/sshd:/usr/sbin/nologin
syslog:x:107:113::/home/syslog:/usr/sbin/nologin
uuidd:x:108:114::/run/uuidd:/usr/sbin/nologin
tcpdump:x:109:115::/nonexistent:/usr/sbin/nologin
tss:x:110:116:TPM software stack,,,:/var/lib/tpm:/bin/false
landscape:x:111:117::/var/lib/landscape:/usr/sbin/nologin
fwupd-refresh:x:112:118:fwupd-refresh user,,,:/run/systemd:/usr/sbin/nologin
usbmux:x:113:46:usbmux daemon,,,:/var/lib/usbmux:/usr/sbin/nologin
mysql:x:114:120:MySQL Server,,,:/nonexistent:/bin/false
lxd:x:999:100::/var/snap/lxd/common/lxd:/bin/false
admin:x:1000:1000:Admin,,,:/home/admin:/bin/bash
deploy:x:1001:1001::/home/deploy:/bin/bash
"""

# random letters in the right format, there is no real password behind them
_PASSWORD_HASHES = {
    "root": "$6$Qm7vXw2k$uN0fLr8sYcBzT5hKpE1aJdGx9oWqRi3ZtV6yMnC4bHlS2eDkFgPjUw7XvA0QsTrLm8NzYcBhKf1dEo5GiJp9/",
    "admin": "$6$c9TzLp4e$Wk3RbVn7XsYq1MfHdJu8GtAo5EiZl0PxCvB6NmKr2SgDwTy9UhFjQe4LaIc7OpXz1VsRkMb8WnGd3YqHtJf5/",
}
_LOCKED = ("mysql", "lxd", "deploy")  # "!": no password at all; system users have "*"
_SHADOW = "".join(f"{name}:{_PASSWORD_HASHES.get(name, '!' if name in _LOCKED else '*')}:20530:0:99999:7:::\n"
                  for name in (line.split(":")[0] for line in _PASSWD.splitlines()))

_OS_RELEASE = """PRETTY_NAME="Ubuntu 22.04.4 LTS"
NAME="Ubuntu"
VERSION_ID="22.04"
VERSION="22.04.4 LTS (Jammy Jellyfish)"
VERSION_CODENAME=jammy
ID=ubuntu
ID_LIKE=debian
HOME_URL="https://www.ubuntu.com/"
UBUNTU_CODENAME=jammy
"""

_CPU = """processor\t: {n}
vendor_id\t: GenuineIntel
cpu family\t: 6
model\t\t: 85
model name\t: {model}
stepping\t: 4
cpu MHz\t\t: 2294.608
cache size\t: 25344 KB
cpu cores\t: {count}
bogomips\t: 4589.21
"""

_MEMINFO = f"""MemTotal:       {machine.MEM_TOTAL:>8} kB
MemFree:        {machine.MEM_FREE:>8} kB
MemAvailable:   {machine.MEM_AVAILABLE:>8} kB
Buffers:        {machine.MEM_BUFFERS:>8} kB
Cached:         {machine.MEM_CACHED:>8} kB
SwapTotal:      {machine.SWAP_TOTAL:>8} kB
SwapFree:       {machine.SWAP_TOTAL:>8} kB
"""

_APP_CONFIG = """<?php
// Logistics tracker, production
define('DB_HOST', '127.0.0.1');
define('DB_NAME', 'logistics');
define('DB_USER', 'app');
define('DB_PASS', 'Tr4ck-Parcel-88');
define('DEBUG', false);
"""

_APP_INDEX = """<?php
require __DIR__ . '/config.php';
require __DIR__ . '/lib/db.php';

$tracking = $_GET['tracking'] ?? '';
echo render_parcel(find_parcel($tracking));
"""

_APP_DB = """<?php
function db(): PDO {
    static $pdo = null;
    return $pdo ??= new PDO('mysql:host=' . DB_HOST . ';dbname=' . DB_NAME, DB_USER, DB_PASS);
}

function find_parcel(string $tracking): ?array {
    $q = db()->prepare('SELECT * FROM parcels WHERE tracking = ?');
    $q->execute([$tracking]);
    return $q->fetch() ?: null;
}
"""

_BACKUP_SH = """#!/bin/bash
# nightly dump, keeps the last 3
mysqldump --single-transaction logistics | gzip > /home/admin/backups/logistics_$(date +%F).sql.gz
ls -1t /home/admin/backups/*.sql.gz | tail -n +4 | xargs -r rm
"""

_BASHRC = """# ~/.bashrc: executed by bash(1) for non-login shells.
export PS1='\\u@\\h:\\w\\$ '
alias ll='ls -alF'
"""

# what the admin typed as root: it agrees with notes.txt, backup.sh and the services in machine.py
_ROOT_HISTORY = """apt update && apt upgrade -y
systemctl status nginx
nginx -t
systemctl reload nginx
tail -n 50 /var/log/nginx/error.log
cd /var/www/app
git pull
systemctl restart php8.1-fpm
mysql -u root -p logistics
df -h
du -sh /home/admin/backups/*
crontab -l
vim /usr/local/bin/backup.sh
/usr/local/bin/backup.sh
ls -la /home/admin/backups
free -m
journalctl -u mysql --since today
ufw status
vim notes.txt
history | tail
exit
"""

_COPYRIGHT = """Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: {name}
Source: https://launchpad.net/ubuntu/+source/{name}

Files: *
Copyright: the {name} authors
License: GPL-2+

Files: debian/*
Copyright: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>
License: GPL-2+
"""

_CRONTAB = """SHELL=/bin/sh

17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly
0 3\t* * *\troot\t/usr/local/bin/backup.sh
"""

_ROOT_FOLDERS = ("boot", "dev", "etc", "home", "media", "mnt", "opt", "proc", "run", "srv", "sys", "usr", "var")
_LINKS = ("bin", "lib", "sbin")


def last_admin_login(now: datetime) -> datetime:
    """The welcome text, `last` and auth.log all mention the same login."""
    return (now - timedelta(days=2)).replace(hour=9, minute=14, second=52, microsecond=0)


def _folder(owner: str = "root", mode: str = "rwxr-xr-x", mtime: datetime = INSTALLED) -> Node:
    return Node(is_dir=True, owner=owner, mode=mode, mtime=mtime)


def _file(text: str, mtime: datetime = INSTALLED, owner: str = "root", mode: str = "rw-r--r--") -> Node:
    return Node(text=text, mtime=mtime, owner=owner, mode=mode)


def _stamp(when: datetime) -> str:
    return f"{when:%b} {when.day:>2} {when:%H:%M:%S}"


def _cron_lines(hostname: str, now: datetime, hours: int) -> list[tuple[datetime, str]]:
    hour = now.replace(minute=17, second=1, microsecond=0)
    runs = (hour - timedelta(hours=n) for n in range(hours, 0, -1))
    return [(run, f"{hostname} CRON[{47000 + n * 7}]: (root) CMD (cd / && run-parts --report /etc/cron.hourly)")
            for n, run in enumerate(runs)]


def _logs(hostname: str, now: datetime) -> dict[str, Node]:
    login = last_admin_login(now)
    admin = [
        (login, f"{hostname} sshd[46102]: Accepted password for admin from {machine.GATEWAY} port 51844 ssh2"),
        (login, f"{hostname} sshd[46102]: pam_unix(sshd:session): session opened for user admin(uid=1000) by (uid=0)"),
        (login + timedelta(minutes=2, seconds=40),
         f"{hostname} sshd[46102]: pam_unix(sshd:session): session closed for user admin"),
    ]
    auth = [(when, text.replace("(root) CMD (cd / && run-parts --report /etc/cron.hourly)",
                                "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"))
            for when, text in _cron_lines(hostname, now, 60)]
    files = {"/var/log/auth.log": sorted(auth + admin), "/var/log/syslog": _cron_lines(hostname, now, 24)}
    return {path: _file("".join(f"{_stamp(when)} {text}\n" for when, text in lines), lines[-1][0], mode="rw-r-----")
            for path, lines in files.items()}


def _system_files(hostname: str, now: datetime) -> dict[str, Node]:
    cpus = "\n".join(_CPU.format(n=n, model=machine.CPU_MODEL, count=machine.CPU_COUNT)
                     for n in range(machine.CPU_COUNT))
    return {
        "/": _folder(),
        **{f"/{name}": _folder() for name in _ROOT_FOLDERS},
        **{f"/{name}": Node(link=f"usr/{name}", mode="rwxrwxrwx", mtime=INSTALLED) for name in _LINKS},
        **{f"/usr/{name}": _folder(mtime=UPDATED) for name in (*_LINKS, "local", "share")},
        "/tmp": _folder(mode="rwxrwxrwt", mtime=last_admin_login(now)),
        "/root": _folder(mode="rwx------", mtime=UPDATED),
        "/etc/passwd": _file(_PASSWD, UPDATED),
        "/etc/shadow": _file(_SHADOW, UPDATED, mode="rw-r-----"),
        "/etc/hostname": _file(f"{hostname}\n"),
        "/etc/hosts": _file(f"127.0.0.1 localhost\n127.0.1.1 {hostname}\n{machine.GATEWAY} gateway\n"),
        "/etc/resolv.conf": _file("nameserver 127.0.0.53\noptions edns0 trust-ad\n"),
        "/etc/os-release": _file(_OS_RELEASE),
        "/etc/issue": _file("Ubuntu 22.04.4 LTS \\n \\l\n\n"),
        "/etc/crontab": _file(_CRONTAB),
        "/etc/mysql": _folder(),
        "/etc/mysql/my.cnf": _file("[mysqld]\nbind-address = 127.0.0.1\nmax_connections = 200\n"),
        "/etc/nginx": _folder(),
        "/etc/nginx/nginx.conf": _file("user www-data;\nworker_processes auto;\n"),
        "/etc/ssh": _folder(),
        "/etc/ssh/sshd_config": _file("Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\n"),
        "/proc/cpuinfo": _file(cpus, now, mode="r--r--r--"),
        "/proc/meminfo": _file(_MEMINFO, now, mode="r--r--r--"),
        "/proc/version": _file(f"Linux version {machine.KERNEL} (buildd@lcy02-amd64-007) (gcc 11.4.0) "
                               f"{machine.KERNEL_BUILD}\n", now, mode="r--r--r--"),
        "/usr/local/bin": _folder(),
        "/usr/local/bin/backup.sh": _file(_BACKUP_SH, INSTALLED + timedelta(days=15), mode="rwxr-xr-x"),
        **{f"/var/{name}": _folder(mtime=UPDATED) for name in ("lib", "run", "spool", "www")},
        "/var/lib/mysql": _folder("mysql", "rwx------", UPDATED),
        "/var/spool/cron": _folder(mode="rwx------"),
        "/var/tmp": _folder(mode="rwxrwxrwt"),
        "/var/log": _folder(mtime=now.replace(hour=0, minute=0, second=0, microsecond=0)),
        **_logs(hostname, now),
    }


def _company_files(now: datetime) -> dict[str, Node]:
    last_night = now.replace(hour=3, minute=0, second=4, microsecond=0)
    last_night -= timedelta(days=1) if last_night > now else timedelta()
    nights = [(last_night - timedelta(days=ago), size) for ago, size in enumerate((48419035, 48306912, 48211764))]
    return {
        "/home/admin": _folder("admin", "rwxr-x---", UPDATED),
        "/home/admin/.bashrc": _file(_BASHRC, owner="admin"),
        "/home/admin/backups": _folder("admin", mtime=last_night),
        **{f"/home/admin/backups/logistics_{night:%F}.sql.gz":
           Node(fake_size=size, mode="rw-------", mtime=night) for night, size in nights},
        "/home/deploy": _folder("deploy", "rwxr-x---", UPDATED),
        "/home/deploy/.bashrc": _file(_BASHRC, owner="deploy"),
        "/var/www/app": _folder("deploy", mtime=UPDATED),
        "/var/www/app/config.php": _file(_APP_CONFIG, UPDATED, "deploy"),
        "/var/www/app/index.php": _file(_APP_INDEX, UPDATED, "deploy"),
        "/var/www/app/lib": _folder("deploy", mtime=UPDATED),
        "/var/www/app/lib/db.php": _file(_APP_DB, UPDATED, "deploy"),
        "/root/.bashrc": _file(_BASHRC),
        "/root/.bash_history": _file(_ROOT_HISTORY, UPDATED - timedelta(days=12), mode="rw-------"),
        "/root/.ssh": _folder(mode="rwx------"),
        "/root/.ssh/authorized_keys": _file("", mode="rw-------"),
        "/root/notes.txt": _file("- move backups off this box!!\n- rotate app db password (ask deploy)\n",
                                 UPDATED - timedelta(days=12)),
    }


def _programs(names: tuple[str, ...]) -> dict[str, Node]:
    """So that `ls /usr/bin` and `which wget` agree with what the shell can really answer."""
    return {f"/usr/bin/{name}": Node(fake_size=14000 + sum(name.encode()) * 97, mode="rwxr-xr-x", mtime=INSTALLED)
            for name in names}


@lru_cache(maxsize=1)
def _package_files() -> dict[str, Node]:
    """Thousands of small files, the same in every session, so they are built only once.
    The .list and .md5sums of a package name its files, as dpkg keeps them."""
    nodes = {path: _folder(mtime=UPDATED) for path in ("/usr/share/doc", "/var/lib/dpkg", "/var/lib/dpkg/info")}
    for file in FILES:
        path = "/" + file
        folder = posixpath.dirname(path)
        while folder not in nodes and folder != "/":
            nodes[folder] = _folder()
            folder = posixpath.dirname(folder)
        nodes[path] = Node(fake_size=300 + sum(file.encode()) * 31 % 90000, mtime=INSTALLED)
    for name in PACKAGES:
        doc, info = f"/usr/share/doc/{name}", f"/var/lib/dpkg/info/{name}"
        text = _COPYRIGHT.format(name=name)
        changelog_size = 1200 + sum(name.encode()) * 7 % 40000
        nodes[doc] = _folder()
        nodes[f"{doc}/copyright"] = _file(text)
        nodes[f"{doc}/changelog.Debian.gz"] = Node(fake_size=changelog_size, mtime=INSTALLED)
        listed = ("/.", "/usr", "/usr/share", "/usr/share/doc", doc, f"{doc}/changelog.Debian.gz", f"{doc}/copyright")
        nodes[f"{info}.list"] = _file("\n".join(listed) + "\n")
        sums = {"changelog.Debian.gz": hashlib.md5(f"{name}{changelog_size}".encode()).hexdigest(),
                "copyright": hashlib.md5(text.encode()).hexdigest()}
        nodes[f"{info}.md5sums"] = _file("".join(f"{digest}  usr/share/doc/{name}/{file}\n"
                                                 for file, digest in sums.items()))
    return nodes


def build_disk(hostname: str, user: str, home: str, now: datetime, programs: tuple[str, ...] = (),
               booted: datetime | None = None, shell_pid: int = machine.SHELL_PID,
               client_ip: str = machine.GATEWAY) -> FakeFS:
    """A fresh disk for a new session. booted, shell_pid and client_ip go into /proc."""
    booted = booted or now - machine.UPTIME_AT_START
    nodes = {**_package_files(), **_system_files(hostname, now), **_company_files(now), **_programs(programs),
             **proc_and_dev(user, now, booted, shell_pid, client_ip, _PASSWD)}
    if home not in nodes:
        nodes = {**nodes, home: _folder(user, "rwxr-x---"), f"{home}/.bashrc": _file(_BASHRC, owner=user)}
    return FakeFS(nodes)
