"""Bots that look for honeypots ask /proc, /dev and the disk, then compare the answers with ps, ss and uptime.
On a real server they all agree. The questions are the ones a bot asked on 2026-12-15 (see the logs)."""

import hashlib
import re


def lines(text: str) -> list[str]:
    return text.splitlines()


def test_proc_has_a_folder_for_every_process_ps_shows(root):
    pids = lines(root.type("ls /proc 2>/dev/null | grep -E '^[0-9]+$'"))
    processes = int(root.type("ps aux | wc -l")) - 1  # ps counts itself, ls and grep are not listed
    assert processes - 1 == len(pids) > 50
    assert int(root.type("ls /proc | wc -l")) > len(pids) + 40  # cpuinfo, net, sys, uptime...


def test_files_of_a_process(root):
    shell_pid = root.type("echo $$").strip()
    assert root.type("cat /proc/1/comm") == "systemd\n"
    assert root.type(f"cat /proc/{shell_pid}/comm") == "bash\n"
    assert root.type("cat /proc/934/cmdline") == "/usr/sbin/mysqld\0"
    status = root.type(f"cat /proc/{shell_pid}/status")
    assert f"Pid:\t{shell_pid}\n" in status and "Uid:\t0\t0\t0\t0\n" in status
    sshd = re.search(r"PPid:\t(\d+)", status).group(1)
    assert root.type(f"cat /proc/{sshd}/comm") == "sshd\n"
    assert root.type("cat /proc/2/cmdline") == ""  # kernel threads have none


def test_uptime_and_load_agree_with_the_uptime_command(root):
    up, idle = map(float, root.type("cat /proc/uptime 2>/dev/null").split())
    assert f"up {int(up // 86400)} days" in root.type("uptime")
    assert up < idle < up * 4  # four mostly idle CPUs
    load = root.type("cat /proc/loadavg").split()
    assert ", ".join(load[:3]) in root.type("uptime")
    running, threads = map(int, load[3].split("/"))  # threads: mysqld alone has dozens
    assert running == 1 and threads > int(root.type("ls /proc | grep -cE '^[0-9]+$'")) + 30


def _ports(table: str, state: str) -> set[int]:
    return {int(row.split()[1].split(":")[1], 16) for row in lines(table)[1:] if row.split()[3] == state}


def test_tcp_table_agrees_with_ss(root):
    table = root.type("cat /proc/net/tcp")
    assert lines(table)[0].split()[:3] == ["sl", "local_address", "rem_address"]
    listening = {int(re.search(r":(\d+)\s", row).group(1)) for row in lines(root.type("ss -tln"))[1:]}
    assert _ports(table, "0A") == listening == {22, 80, 3306}
    assert _ports(table, "01") == {22}  # our own SSH connection
    assert root.type("wc -l /proc/net/tcp 2>/dev/null | awk '{print $1}'") == "5\n"
    assert "0100007F:0CEA" in table  # 127.0.0.1:3306, written backwards as Linux does


def test_network_interfaces(root):
    assert root.type("awk 'NR>2 {c++} END {print c+0}' /proc/net/dev 2>/dev/null") == "2\n"
    assert "eth0:" in root.type("cat /proc/net/dev")


def test_shared_memory_folder_is_writable(root):
    assert root.type('for d in /tmp /var/tmp /dev/shm; do echo ok > "$d/.cache_1" 2>/dev/null; done') == ""
    assert root.type("cat /dev/shm/.cache_1") == "ok\n"
    assert {"null", "zero", "urandom", "shm", "pts", "vda1"} <= set(root.type("ls /dev").split())


def test_disk_has_thousands_of_files_like_a_real_one(root):
    count = int(root.type("if command -v find >/dev/null 2>&1; then find / -maxdepth 4 -xdev -type f "
                          "2>/dev/null | wc -l; else echo FIND_MISSING; fi"))
    assert count > 2000
    assert root.type("find / -maxdepth 3 -xdev -type f | grep -c ^/proc") == "0\n"  # another file system


def test_package_files_agree_with_each_other(root):
    copyright_text = root.type("cat /usr/share/doc/nginx/copyright")
    assert "nginx" in copyright_text
    assert "/usr/share/doc/nginx/copyright" in lines(root.type("cat /var/lib/dpkg/info/nginx.list"))
    digest = hashlib.md5(copyright_text.encode()).hexdigest()
    assert f"{digest}  usr/share/doc/nginx/copyright" in root.type("cat /var/lib/dpkg/info/nginx.md5sums")


def test_every_user_in_ps_is_in_passwd_and_shadow(root):
    users = lines(root.type("cut -d: -f1 /etc/passwd"))
    assert lines(root.type("cut -d: -f1 /etc/shadow")) == users
    assert len(users) > 30
    for owner in set(root.type("ps aux | awk 'NR>1 {print $1}'").split()):
        # ps cuts long names:  systemd-network  ->  systemd+
        assert any(user == owner or (owner.endswith("+") and user.startswith(owner[:-1])) for user in users), owner


def test_root_has_a_history(root):
    assert int(root.type("cat ~/.bash_history ~/.ash_history ~/.sh_history 2>/dev/null | wc -l")) > 15


def test_the_bigger_disk_still_takes_new_files(root):
    assert root.type("echo hi > /tmp/x; cat /tmp/x") == "hi\n"
