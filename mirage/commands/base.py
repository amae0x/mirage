"""What every fake command gets and returns.

A command is a plain function:  command(state, call) -> Result
It never changes the state. If it has to (cd, rm, export...), it returns a new one in Result.state.
It returns None when it does not understand the arguments, then the shell decides what to show."""

import math
import posixpath
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime

from .. import machine
from ..procfs import device_text
from ..vfs import DiskFull, FakeFS, Node


class FileError(Exception):
    """The text is the reason bash would print, e.g. "Permission denied"."""


@dataclass(frozen=True)
class State:
    """Everything the fake session remembers between two commands."""

    user: str
    home: str
    hostname: str
    cwd: str
    fs: FakeFS
    now: datetime
    booted: datetime
    client_ip: str = machine.GATEWAY
    old_cwd: str = ""
    env: Mapping[str, str] = field(default_factory=dict)
    history: tuple[str, ...] = ()
    exited: bool = False
    arg0: str = "-bash"  # $0
    args: tuple[str, ...] = ()  # $1 $2 ..., set by `set --`, `sh -c '...' a b` and function calls
    functions: Mapping[str, str] = field(default_factory=dict)  # name -> body
    # (pid, name) of our login shell and of every shell started inside it; $$ is the pid of the last one
    shells: tuple[tuple[int, str], ...] = ((machine.SHELL_PID, "bash"),)
    last_pid: int = machine.SHELL_PID  # the newest process: ps shows it as its own

    @property
    def pid(self) -> int:
        return self.shells[-1][0]

    @property
    def is_root(self) -> bool:
        return self.user == "root"

    # ---------- rights ----------
    def allows(self, node: Node, right: str) -> bool:
        """right is "r", "w" or "x". Simplified: groups never matter."""
        mine = node.mode[:3] if node.owner == self.user else node.mode[6:]
        return self.is_root or right in mine.replace("t", "x")

    def is_hidden(self, path: str) -> bool:
        """True if some folder above the path is closed for this user."""
        while path != "/":
            path = posixpath.dirname(path)
            folder = self.fs.get(path)
            if folder is not None and not self.allows(folder, "x"):
                return True
        return False

    # ---------- files ----------
    def path(self, text: str) -> str:
        return self.fs.resolve(self.cwd, text)

    def find(self, text: str) -> Node:
        path = self.path(text)
        if self.is_hidden(path):
            raise FileError("Permission denied")
        node = self.fs.get(path)
        if node is None:
            raise FileError("No such file or directory")
        return node

    def read(self, text: str) -> str:
        if self.path(text) == "/dev/null":
            return ""
        device = device_text(self.path(text))
        if device is not None:
            return device
        node = self.find(text)
        if node.is_dir:
            raise FileError("Is a directory")
        if not self.allows(node, "r"):
            raise FileError("Permission denied")
        if node.fake_size is not None:  # there is nothing inside, so the "disk" fails to read it
            raise FileError("Input/output error")
        return node.text

    def check_write(self, text: str) -> None:
        path = self.path(text)
        if path == "/dev/null":
            return
        node, folder = self.fs.get(path), self.fs.get(posixpath.dirname(path))
        if folder is None:
            raise FileError("No such file or directory")
        if not folder.is_dir:
            raise FileError("Not a directory")
        if node is not None and node.is_dir:
            raise FileError("Is a directory")
        if self.is_hidden(path) or not self.allows(node or folder, "w"):
            raise FileError("Permission denied")

    def write(self, text: str, content: str, append: bool = False, fake_size: int | None = None) -> "State":
        self.check_write(text)
        path = self.path(text)
        if path == "/dev/null":
            return self
        old = self.fs.get(path) or Node(owner=self.user)
        new_text = (old.text if append else "") + content
        return self.with_node(path, replace(old, text=new_text, fake_size=fake_size, mtime=self.now))

    def with_node(self, path: str, node: Node) -> "State":
        return self._changed(lambda: self.fs.put(path, node))

    def with_folders(self, paths: list[str], node: Node) -> "State":
        return self._changed(lambda: self.fs.put_folders(paths, node))

    def with_copy(self, source: str, target: str) -> "State":
        return self._changed(lambda: self.fs.copy(source, target))

    def _changed(self, change: Callable[[], FakeFS]) -> "State":
        try:
            return replace(self, fs=change())
        except DiskFull:
            raise FileError("No space left on device") from None


@dataclass(frozen=True)
class Call:
    name: str
    args: tuple[str, ...] = ()
    stdin: str = ""
    to_screen: bool = True  # False when the output goes into a pipe or a file


@dataclass(frozen=True)
class Result:
    out: str = ""
    err: str = ""
    code: int = 0
    state: State | None = None
    urls: tuple[str, ...] = ()  # what the attacker wanted to download, goes to the log
    delay: float = 0.0  # seconds, so that "network" commands do not answer at once


Command = Callable[[State, Call], Result | None]


def failed(text: str, code: int = 1) -> Result:
    return Result(err=f"{text}\n", code=code)


def lines_of(text: str) -> list[str]:
    """Unlike str.splitlines() it splits only on \\n, as Linux tools do."""
    return text.removesuffix("\n").split("\n") if text else []


MAX_INPUT_CHARS = 400_000  # what one command reads, and what goes through one pipe


def join_lines(lines: list[str]) -> str:
    return "".join(f"{line}\n" for line in lines)


def read_inputs(state: State, call: Call, paths: list[str]) -> tuple[list[tuple[str, str]], str]:
    """For cat, head, grep...: reads the files, or stdin if none are named.

    Returns [(name, text), ...] and the error messages. All texts together stay under MAX_INPUT_CHARS:
    "cat a a a ..." with a big file two thousand times would otherwise mean minutes of work for grep or cut."""
    texts, errors = [], []
    left = MAX_INPUT_CHARS
    for path in paths or ["-"]:
        try:
            text = (call.stdin if path == "-" else state.read(path))[:max(left, 0)]
        except FileError as exc:
            errors.append(f"{call.name}: {path}: {exc}")
            continue
        texts.append((path, text))
        left -= len(text)
    return texts, join_lines(errors)


def options(args: tuple[str, ...], with_value: str = "") -> tuple[dict[str, str], list[str]]:
    """Example: -n 3 -rf file --all  ->  {"n": "3", "r": "", "f": "", "all": ""}, ["file"]

    with_value lists the letters that take the next word, here "n"."""
    found: dict[str, str] = {}
    rest: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        i += 1
        if arg == "--":
            return found, [*rest, *args[i:]]
        if arg.startswith("--"):
            name, _, value = arg[2:].partition("=")
            found[name] = value
        elif arg.startswith("-") and len(arg) > 1:
            letters = arg[1:]
            cut = next((n for n, letter in enumerate(letters) if letter in with_value), None)
            found |= {letter: "" for letter in (letters if cut is None else letters[:cut])}
            if cut is not None:
                value = letters[cut + 1:]
                if not value and i < len(args):
                    value = args[i]
                    i += 1
                found[letters[cut]] = value
        else:
            rest.append(arg)
    return found, rest


def human_size(size: float) -> str:
    """Example: 48419035  ->  47M. Linux tools always round up."""
    if size < 1024:
        return str(int(size))
    for unit in "KMGT":
        size /= 1024
        if size < 1024:
            break
    tenths = math.ceil(size * 10) / 10
    return f"{tenths:.1f}{unit}" if tenths < 10 else f"{math.ceil(size)}{unit}"
