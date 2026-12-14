"""The fake disk. It lives only in memory and every session gets its own fresh copy.
Nothing here ever touches the real files of this computer. The contents are in disk.py."""

import fnmatch
import posixpath
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime, timezone

DIR_SIZE = 4096

# an attacker must not be able to fill our memory
MAX_FILES = 1000
MAX_FILE_CHARS = 64_000
MAX_DISK_CHARS = 1_000_000


class DiskFull(Exception):
    pass


@dataclass(frozen=True)
class Node:
    """One file, folder or link."""

    is_dir: bool = False
    text: str = ""
    fake_size: int | None = None  # for files that we only pretend to have
    mode: str = "rw-r--r--"
    owner: str = "root"
    mtime: datetime = datetime(2026, 1, 1, tzinfo=timezone.utc)
    link: str = ""  # only for top level links such as /bin -> usr/bin

    @property
    def size(self) -> int:
        if self.is_dir:
            return DIR_SIZE
        if self.link:
            return len(self.link)
        return self.fake_size if self.fake_size is not None else len(self.text.encode(errors="replace"))


def _path_matches(names: list[str], patterns: list[str]) -> bool:
    return len(names) == len(patterns) and all(
        fnmatch.fnmatchcase(name, pattern) and (pattern.startswith(".") or not name.startswith("."))
        for name, pattern in zip(names, patterns)
    )


class FakeFS:
    """put(), copy() and remove() do not change this disk, they return a new one."""

    def __init__(self, nodes: Mapping[str, Node]):
        self._nodes = dict(nodes)

    def resolve(self, cwd: str, path: str) -> str:
        """Example: resolve("/root", "../bin/ls")  ->  "/usr/bin/ls" (because /bin is a link)"""
        full = "/" + posixpath.normpath(posixpath.join(cwd, path)).lstrip("/")
        top, _, rest = full[1:].partition("/")
        node = self._nodes.get(f"/{top}")
        if node is None or not node.link:
            return full
        return f"/{node.link}/{rest}".rstrip("/")

    def get(self, path: str) -> Node | None:
        return self._nodes.get(path)

    def children(self, path: str) -> dict[str, Node]:
        return {posixpath.basename(p): n for p, n in sorted(self._nodes.items())
                if p != "/" and posixpath.dirname(p) == path}

    def walk(self, path: str) -> list[str]:
        """The path itself and everything inside it."""
        inside = path.rstrip("/") + "/"
        return sorted(p for p in self._nodes if p == path or p.startswith(inside))

    def glob(self, cwd: str, pattern: str) -> list[str]:
        """Example: glob("/tmp", "*.sh")  ->  ["a.sh", "b.sh"]"""
        patterns = self.resolve(cwd, pattern).split("/")
        found = sorted(p for p in self._nodes if _path_matches(p.split("/"), patterns))
        return found if pattern.startswith("/") else [posixpath.relpath(p, cwd) for p in found]

    def put(self, path: str, node: Node) -> "FakeFS":
        return self._with({path: replace(node, text=node.text[:MAX_FILE_CHARS])})

    def put_folders(self, paths: list[str], node: Node) -> "FakeFS":
        """All at once: one copy of the disk for every folder of a deep path would freeze the server."""
        return self._with(dict.fromkeys(paths, node))

    def copy(self, source: str, target: str) -> "FakeFS":
        return self._with({target + path[len(source):]: self._nodes[path] for path in self.walk(source)})

    def remove(self, path: str) -> "FakeFS":
        gone = set(self.walk(path))
        return FakeFS({p: n for p, n in self._nodes.items() if p not in gone})

    def _with(self, new: Mapping[str, Node]) -> "FakeFS":
        nodes = {**self._nodes, **new}
        if len(nodes) > MAX_FILES or sum(len(n.text) for n in nodes.values()) > MAX_DISK_CHARS:
            raise DiskFull
        return FakeFS(nodes)
