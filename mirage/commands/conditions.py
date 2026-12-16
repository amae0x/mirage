"""test, [ ] and [[ ]]: the checks in almost every bot script.

    [ -d /tmp ]    [ "$a" = b -o -z "$c" ]    [ $n -gt 2 ]    [[ $x == h* && $y =~ ^[0-9]+$ ]]

run_test() answers (exit code, error text). The code is 0 for true, 1 for false, 2 for a mistake, as in bash."""

import fnmatch
import posixpath
import re
from collections.abc import Callable

from ..arithmetic import ArithmeticFailure, evaluate
from .base import FileError, State
from .text import regex_test

_INTEGER = re.compile(r"\s*[-+]?[0-9]{1,18}\s*")
_NUMBERS: dict[str, Callable[[int, int], bool]] = {
    "-eq": int.__eq__, "-ne": int.__ne__, "-lt": int.__lt__, "-le": int.__le__, "-gt": int.__gt__, "-ge": int.__ge__}
_FILE_TESTS = frozenset("-e -a -f -d -s -r -w -x -L -h -p -S -b -c -g -u -k -O -G -N -t".split())


class _Mistake(Exception):
    """What bash prints after "[: "."""


class _Test:
    def __init__(self, state: State, double: bool):
        self.state = state
        self.double = double  # [[ ]]: && || instead of -a -o, patterns after == and !=, =~, numbers as arithmetic

    def any_of(self, args: list[str]) -> bool:
        return any(self.all_of(part) for part in _split(args, "||" if self.double else "-o"))

    def all_of(self, args: list[str]) -> bool:
        return all(self.one(part) for part in _split(args, "&&" if self.double else "-a"))

    def one(self, args: list[str]) -> bool:
        negated = False
        while len(args) >= 2 and args[0] == "!" and (len(args) != 3 or args[1] not in self._binary()):
            negated, args = not negated, args[1:]  # a loop, not recursion: [ ! ! ! ... ] may be very long
        return self.plain(args) != negated

    def plain(self, args: list[str]) -> bool:
        if len(args) == 3 and args[0] == "(" and args[2] == ")":
            return args[1] != ""
        if len(args) == 3 and args[1] in self._binary():
            return self.binary(*args)
        if len(args) == 3:
            raise _Mistake(f"{args[1]}: binary operator expected")
        if len(args) == 2:
            return self.unary(*args)
        if len(args) > 3:
            raise _Mistake("too many arguments")
        return bool(args) and args[0] != ""

    def _binary(self) -> set[str]:
        return {"=", "==", "!=", "<", ">", "-nt", "-ot", "-ef", *_NUMBERS, *(("=~",) if self.double else ())}

    def unary(self, op: str, word: str) -> bool:
        if op == "-z":
            return word == ""
        if op == "-n":
            return word != ""
        if op in _FILE_TESTS:
            return self.file(op, word)
        raise _Mistake(f"{op}: unary operator expected")

    def binary(self, left: str, op: str, right: str) -> bool:
        if op in ("=", "=="):
            return fnmatch.fnmatchcase(left, right) if self.double else left == right
        if op == "!=":
            return not fnmatch.fnmatchcase(left, right) if self.double else left != right
        if op in ("<", ">"):
            return left < right if op == "<" else left > right
        if op == "=~":
            return regex_test(right)(left)
        if op in _NUMBERS:
            return _NUMBERS[op](self.number(left), self.number(right))
        return False  # -nt -ot -ef: our files have no inode numbers to compare

    def number(self, word: str) -> int:
        if _INTEGER.fullmatch(word):
            return int(word)
        if not self.double:
            raise _Mistake(f"{word}: integer expression expected")
        try:  # [[ a -gt 1 ]] reads a as a variable name, as $((a)) does
            return evaluate(word, self.state.env)
        except ArithmeticFailure as exc:
            raise _Mistake(f"{word}: {exc}") from exc

    def file(self, op: str, path: str) -> bool:
        if path == "":
            return False  # [ -d "$UNSET" ]: not the current folder
        if op in ("-L", "-h"):  # the link itself, not where it leads
            node = self.state.fs.get(posixpath.normpath(posixpath.join(self.state.cwd, path)))
            return node is not None and bool(node.link)
        try:
            node = self.state.find(path)
        except FileError:
            return False
        checks = {"-e": True, "-a": True, "-f": not node.is_dir, "-d": node.is_dir, "-s": node.size > 0,
                  "-r": self.state.allows(node, "r"), "-w": self.state.allows(node, "w"),
                  "-x": self.state.allows(node, "x"), "-O": node.owner == self.state.user}
        return checks.get(op, False)  # pipes, sockets, devices: there are none of those here


def _split(args: list[str], joiner: str) -> list[list[str]]:
    parts: list[list[str]] = [[]]
    for arg in args:
        if arg == joiner:
            parts.append([])
        else:
            parts[-1].append(arg)
    return parts


def run_test(state: State, name: str, args: list[str]) -> tuple[int, str]:
    """name is "test", "[" or "[[". Example: run_test(state, "[", ["-d", "/tmp", "]"])  ->  (0, "")"""
    closing = {"[": "]", "[[": "]]"}.get(name)
    if closing and (not args or args[-1] != closing):
        return 2, f"missing `{closing}'"
    try:
        return (0 if _Test(state, name == "[[").any_of(args[:-1] if closing else args) else 1), ""
    except _Mistake as exc:
        return 2, str(exc)
