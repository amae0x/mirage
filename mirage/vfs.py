"""The fake disk. It lives only in memory and every session gets its own fresh copy.
Nothing here ever touches the real files of this computer. The contents are in disk.py."""

import fnmatch
import posixpath
import re
from collections.abc import Mapping, Set
from dataclasses import dataclass, replace
from datetime import datetime, timezone

DIR_SIZE = 4096

# an attacker must not be able to fill our memory: this much on top of the disk a session starts with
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


def _name_matches(name: str, pattern: str) -> bool:
    """* does not open hidden files: .bashrc only for patterns that start with a dot."""
    return fnmatch.fnmatchcase(name, pattern) and (pattern.startswith(".") or not name.startswith("."))


class _Base:
    """The disk a session starts with: one big dictionary that is never changed, so every later disk of the
    session can share it. Its folder index is made once, the first time something is listed."""

    def __init__(self, nodes: dict[str, Node]):
        self.nodes = nodes
        self._index: dict[str, list[str]] | None = None

    def index(self) -> dict[str, list[str]]:
        if self._index is None:
            index: dict[str, list[str]] = {}
            for path in sorted(self.nodes):
                if path != "/":
                    index.setdefault(posixpath.dirname(path), []).append(path)
            self._index = index
        return self._index


MAX_OWN = 2000  # changes kept on top of the shared start disk; past this they are merged into a new one


class FakeFS:
    """put(), copy() and remove() do not change this disk, they return a new one.

    Two layers: the start disk (thousands of files, shared) and what this session changed (small).
    A write copies only the small layer: before, every write copied all 6000 entries, and
    `touch f f f ...` with thousands of names froze the server for a second."""

    def __init__(self, nodes: Mapping[str, Node]):
        self._base = _Base(dict(nodes))
        self._own: dict[str, Node | None] = {}  # changed paths; None: removed
        self._own_index: dict[str, list[str]] = {}  # folders whose list of children changed
        self._count = len(self._base.nodes)
        self._chars = sum(len(node.text) for node in self._base.nodes.values())
        # (files, characters) the disk may hold: room for MAX_FILES and MAX_DISK_CHARS more than it starts with
        self._limits = (self._count + MAX_FILES, self._chars + MAX_DISK_CHARS)

    def _next(self, own: dict[str, Node | None], own_index: dict[str, list[str]], count: int,
              chars: int) -> "FakeFS":
        disk = object.__new__(FakeFS)
        disk._base, disk._own, disk._own_index = self._base, own, own_index
        disk._count, disk._chars, disk._limits = count, chars, self._limits
        if len(own) > MAX_OWN:  # rm -rf / leaves thousands of removed paths: start a new shared disk
            disk._base, disk._own, disk._own_index = _Base(disk.nodes()), {}, {}
        return disk

    def _list(self, folder: str) -> list[str]:
        """The paths directly inside a folder, sorted."""
        if folder in self._own_index:
            return self._own_index[folder]
        return self._base.index().get(folder, [])

    def nodes(self) -> dict[str, Node]:
        """The whole disk as one dictionary. Slow: for tests and for merging the layers."""
        merged = {path: node for path, node in self._base.nodes.items() if path not in self._own}
        return {**merged, **{path: node for path, node in self._own.items() if node is not None}}

    def resolve(self, cwd: str, path: str) -> str:
        """Example: resolve("/root", "../bin/ls")  ->  "/usr/bin/ls" (because /bin is a link)"""
        full = "/" + posixpath.normpath(posixpath.join(cwd, path)).lstrip("/")
        top, _, rest = full[1:].partition("/")
        node = self.get(f"/{top}")
        if node is None or not node.link:
            return full
        return f"/{node.link}/{rest}".rstrip("/")

    def get(self, path: str) -> Node | None:
        if path in self._own:
            return self._own[path]
        return self._base.nodes.get(path)

    def children(self, path: str) -> dict[str, Node]:
        return {posixpath.basename(p): node for p in self._list(path) if (node := self.get(p)) is not None}

    def walk(self, path: str) -> list[str]:
        """The path itself and everything inside it."""
        found, todo = [], [path]
        while todo:
            current = todo.pop()
            if self.get(current) is not None:
                found.append(current)
            todo.extend(self._list(current))
        return sorted(found)

    def glob(self, cwd: str, pattern: str) -> list[str]:
        """Example: glob("/tmp", "*.sh")  ->  ["a.sh", "b.sh"]"""
        found = ["/"]
        for part in self.resolve(cwd, pattern).split("/")[1:]:  # folder by folder, not the whole disk at once
            if not re.search(r"[*?\[]", part):
                found = [path for folder in found if self.get(path := posixpath.join(folder, part)) is not None]
            else:
                found = [child for folder in found for child in self._list(folder)
                         if _name_matches(posixpath.basename(child), part)]
        found = sorted(path for path in found if path != "/")
        return found if pattern.startswith("/") else [posixpath.relpath(p, cwd) for p in found]

    def put(self, path: str, node: Node) -> "FakeFS":
        return self._with({path: replace(node, text=node.text[:MAX_FILE_CHARS])})

    def put_folders(self, paths: list[str], node: Node) -> "FakeFS":
        """All at once: one copy of the disk for every folder of a deep path would freeze the server."""
        return self._with(dict.fromkeys(paths, node))

    def copy(self, source: str, target: str) -> "FakeFS":
        return self._with({target + path[len(source):]: self.get(path) for path in self.walk(source)})

    def remove(self, path: str) -> "FakeFS":
        gone = set(self.walk(path))
        chars = self._chars - sum(len(node.text) for p in gone if (node := self.get(p)) is not None)
        own_index = {**self._own_index, **dict.fromkeys(gone & self._folders_with_children(gone), [])}
        for parent in {posixpath.dirname(p) for p in gone} - gone:
            own_index[parent] = [p for p in self._list(parent) if p not in gone]
        return self._next({**self._own, **dict.fromkeys(gone)}, own_index, self._count - len(gone), chars)

    def _folders_with_children(self, paths: Set[str]) -> set[str]:
        return {path for path in paths if self._list(path)}

    def _with(self, new: Mapping[str, Node]) -> "FakeFS":
        olds = {path: self.get(path) for path in new}
        chars = self._chars + sum(len(node.text) - len(old.text if old else "") for (path, node), old
                                  in zip(new.items(), olds.values()))
        added = [path for path, old in olds.items() if old is None and path != "/"]
        max_files, max_chars = self._limits
        if self._count + len(added) > max_files or chars > max_chars:
            raise DiskFull
        new_by_folder: dict[str, list[str]] = {}
        for path in added:
            new_by_folder.setdefault(posixpath.dirname(path), []).append(path)
        own_index = dict(self._own_index)
        for parent, paths in new_by_folder.items():  # one sort per folder: cp -r puts thousands in one
            own_index[parent] = sorted([*self._list(parent), *paths])
        return self._next({**self._own, **new}, own_index, self._count + len(added), chars)
