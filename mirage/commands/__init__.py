"""All fake commands. To add one, write a function and put it into COMMANDS of its module."""

from . import editors, files, formatting, network, system, text
from .base import Call, Command, FileError, Result, State

COMMANDS: dict[str, Command] = {
    **files.COMMANDS, **text.COMMANDS, **formatting.COMMANDS, **editors.COMMANDS, **network.COMMANDS, **system.COMMANDS, **system.BUILTINS,
}

# a normal Ubuntu server has these, but we cannot answer for them. Without the LLM they print nothing.
_SILENT_PROGRAMS = (
    "bash", "sh", "dash", "sudo", "su", "nohup", "time", "python3", "perl", "vim", "vi", "nano", "less", "more",
    "xargs", "tar", "gzip", "gunzip", "zcat", "unzip", "openssl", "ssh", "scp", "sftp", "ssh-keygen", "git",
    "top", "htop", "lsof", "du", "stat", "file", "diff", "ln", "dd", "mount", "umount", "lsblk", "dmesg", "journalctl",
    "mysqldump", "nginx", "screen", "tmux", "rsync", "strings", "md5sum", "sha256sum", "touch", "lspci", "busybox",
)

_WITHOUT_FILE = {*system.BUILTINS, "cd"}
PROGRAMS: tuple[str, ...] = tuple(sorted(({*COMMANDS, *_SILENT_PROGRAMS}) - _WITHOUT_FILE))

__all__ = ["COMMANDS", "PROGRAMS", "Call", "FileError", "Result", "State"]
