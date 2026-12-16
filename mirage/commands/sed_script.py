"""The inside of sed: reading a script (s/a/b/g; /x/d; 2,5p; 1~2p; y/ab/AB/) and running it over lines.

The attacker writes the script and the text, so one sed has a budget of its own: lines stop growing at MAX_LINE,
output stops at MAX_INPUT_CHARS, all patterns share one step budget, and the whole run stops after
MAX_SED_SECONDS. The shell checks its time only between commands, so a sed must stop itself.
Before these limits, 1000 times "p" over a big file took 3.6 s and 2 GB."""

import re
import string
import time
from dataclasses import dataclass, field

from .base import MAX_INPUT_CHARS, join_lines, lines_of
from .text import MAX_MATCH_STEPS, Search, UnsupportedPattern, regex_search

MAX_LINE = 65_536  # characters; s/a/&&&&/g makes a line longer, and three of them would make it huge
MAX_SED_SECONDS = 0.25


class BadScript(Exception):
    """What sed prints after "-e expression #1, ": char 3: unknown command: `x'"""


class Unsupported(Exception):
    """A real sed command that we do not imitate (hold space, a, i, c, \\1...): the shell logs it as unknown."""


class Limits:
    """The budget of one sed: steps for the patterns and a time to stop."""

    def __init__(self) -> None:
        self.steps = [MAX_MATCH_STEPS]
        self.deadline = time.monotonic() + MAX_SED_SECONDS

    @property
    def is_over(self) -> bool:
        return self.steps[0] <= 0 or time.monotonic() > self.deadline


@dataclass(frozen=True)
class _Address:
    line: int = -1  # -1: not a line number
    step: int = 0  # 1~2: every second line from line 1
    plus: int = -1  # ,+3: the 3 lines after the first one (only as the end of a range); -1: none
    is_last: bool = False  # $
    find: Search | None = None  # /pattern/

    def fits(self, n: int, line: str, is_last: bool) -> bool:
        if self.find is not None:
            return self.find(line, 0) is not None
        if self.is_last:
            return is_last
        if self.step:
            return n >= self.line and (n - self.line) % self.step == 0
        return n == self.line


@dataclass(frozen=True)
class Edit:
    first: _Address | None
    last: _Address | None
    negate: bool
    name: str  # s y d p q =
    find: Search | None = None
    replacement: str = ""
    is_global: bool = False
    occurrence: int = 1
    print_after: bool = False
    table: dict[int, str] = field(default_factory=dict)  # y/abc/xyz/


def _pattern_escapes(pattern: str) -> str:
    """\\t and \\n in a sed pattern are a tab and a new line (GNU); other \\x stay for the matcher."""
    return re.sub(r"\\(.)", lambda m: {"t": "\t", "n": "\n"}.get(m[1], m[0]), pattern, flags=re.DOTALL)


class Script:
    """Reads a sed script: commands split by ; or new lines, each with up to two addresses."""

    def __init__(self, text: str, extended: bool, limits: Limits):
        self.text, self.extended, self.limits, self.i = text, extended, limits, 0

    def mistake(self, what: str) -> BadScript:
        return BadScript(f"char {max(self.i, 1)}: {what}")

    def peek(self) -> str:
        return self.text[self.i:self.i + 1]

    def skip(self, chars: str) -> None:
        while self.i < len(self.text) and self.text[self.i] in chars:
            self.i += 1

    def number(self) -> int:
        start = self.i
        self.skip(string.digits)
        return int(self.text[start:self.i][:9])

    def edits(self) -> list[Edit]:
        edits = []
        while True:
            self.skip(" \t\n;")
            if self.i >= len(self.text):
                return edits
            edits.append(self.edit())

    def edit(self) -> Edit:
        first, last = self.address(), None
        if first is not None and self.peek() == ",":
            self.i += 1
            last = self.range_end()
        self.skip(" \t")
        negate = self.peek() == "!"
        self.i += negate
        self.skip(" \t")
        name = self.peek()
        self.i += 1
        if first is not None and first.line == 0 and not first.step and (last is None or last.find is None):
            raise self.mistake("invalid usage of line address 0")
        if not name or name in ";\n":
            raise self.mistake("missing command")
        if name == "s":
            edit = self.substitute(first, last, negate)
        elif name == "y":
            edit = self.transliterate(first, last, negate)
        elif name in "dpq=":
            self.skip(" \t0123456789" if name == "q" else "")  # q 5: the exit code
            edit = Edit(first, last, negate, name)
        elif name in "aicNnDPhHgGxbt:{}lwreFzTvWM#":
            raise Unsupported
        else:
            raise self.mistake(f"unknown command: `{name}'")
        self.skip(" \t")
        if self.peek() not in ("", ";", "\n", "}"):
            raise self.mistake("extra characters after command")
        return edit

    def address(self) -> _Address | None:
        if self.peek().isdigit():
            line = self.number()
            if self.peek() == "~":
                self.i += 1
                return _Address(line=line, step=self.number() if self.peek().isdigit() else 0)
            return _Address(line=line)
        if self.peek() == "$":
            self.i += 1
            return _Address(is_last=True)
        if self.peek() in ("/", "\\"):
            if self.peek() == "\\":
                self.i += 1
            delimiter = self.peek()
            self.i += 1
            pattern = self.part(delimiter)
            if pattern is None:
                raise self.mistake("unterminated address regex")
            ignore_case = self.peek() == "I"
            self.i += ignore_case
            return _Address(find=self.search(pattern, ignore_case))
        return None

    def range_end(self) -> _Address:
        """The end of a range: 5, $, /re/, +3 (three more lines) or ~4 (up to a multiple of 4)."""
        if self.peek() in ("+", "~") and self.text[self.i + 1:self.i + 2].isdigit():
            kind = self.peek()
            self.i += 1
            count = self.number()
            return _Address(plus=count) if kind == "+" else _Address(step=count)
        end = self.address()
        if end is None:
            raise self.mistake("unexpected `,'")
        return end

    def part(self, delimiter: str) -> str | None:
        """Up to the next delimiter that has no \\ before it. \\/ becomes /."""
        out = []
        while self.i < len(self.text):
            ch = self.text[self.i]
            if ch == delimiter:
                self.i += 1
                return "".join(out)
            if ch == "\\" and self.i + 1 < len(self.text):
                following = self.text[self.i + 1]
                out.append(following if following == delimiter else ch + following)
                self.i += 2
            else:
                out.append(ch)
                self.i += 1
        return None

    def search(self, pattern: str, ignore_case: bool) -> Search:
        if pattern == "":
            raise self.mistake("no previous regular expression")
        try:
            return regex_search(_pattern_escapes(pattern), self.extended, ignore_case, self.limits.steps)
        except UnsupportedPattern:
            raise Unsupported from None

    def substitute(self, first: _Address | None, last: _Address | None, negate: bool) -> Edit:
        delimiter = self.peek()
        if delimiter in ("", "\n", "\\"):
            raise self.mistake("unterminated `s' command")
        self.i += 1
        pattern = self.part(delimiter)
        replacement = self.part(delimiter) if pattern is not None else None
        if pattern is None or replacement is None:
            raise self.mistake("unterminated `s' command")
        find = self.search(pattern, False)
        reference = re.search(r"\\([1-9])", replacement)
        if reference and re.search(r"\(" if self.extended else r"\\\(", pattern):
            raise Unsupported  # \1 is right here, but our matcher does not remember where a group was
        if reference:
            raise self.mistake(f"invalid reference \\{reference[1]} on `s' command's RHS")
        is_global, print_after, ignore_case, occurrence = False, False, False, 1
        while self.peek() and self.peek() in "gpIi0123456789":
            ch = self.peek()
            is_global |= ch == "g"
            print_after |= ch == "p"
            ignore_case |= ch in "Ii"
            if ch.isdigit():
                occurrence = max(self.number(), 1)
                continue
            self.i += 1
        if self.peek() and self.peek() in "wemM":
            raise Unsupported
        if self.peek() not in ("", ";", "\n", "}", " ", "\t"):
            raise self.mistake("unknown option to `s'")
        find = self.search(pattern, True) if ignore_case else find
        return Edit(first, last, negate, "s", find, replacement, is_global, occurrence, print_after)

    def transliterate(self, first: _Address | None, last: _Address | None, negate: bool) -> Edit:
        """y/abc/xyz/: a becomes x, b becomes y..."""
        delimiter = self.peek()
        self.i += 1
        source = self.part(delimiter) if delimiter not in ("", "\n", "\\") else None
        target = self.part(delimiter) if source is not None else None
        if source is None or target is None:
            raise self.mistake("unterminated `y' command")
        source, target = _pattern_escapes(source), _pattern_escapes(target)
        source, target = source.replace("\\\\", "\\"), target.replace("\\\\", "\\")
        if len(source) != len(target):
            raise self.mistake("strings for `y' command are different lengths")
        return Edit(first, last, negate, "y", table={ord(a): b for a, b in zip(source, target)})


def _replace(template: str, matched: str, room: int) -> str:
    """& is what matched; \\n a new line; \\& a real &. Stops after room characters."""
    out, size, i = [], 0, 0
    while i < len(template) and size <= room:
        ch = template[i]
        if ch == "\\" and i + 1 < len(template):
            piece = {"n": "\n", "t": "\t"}.get(template[i + 1], template[i + 1])
            i += 2
        else:
            piece = matched if ch == "&" else ch
            i += 1
        out.append(piece)
        size += len(piece)
    return "".join(out)


def _substitute(edit: Edit, line: str, limits: Limits) -> tuple[str, bool]:
    """s/pattern/replacement/flags on one line. An empty match right after a match is skipped, as in sed:
    echo abc | sed 's/b*/x/g'  ->  xaxcx"""
    assert edit.find is not None
    out, size, position, count, previous_end, changed = [], 0, 0, 0, -1, False
    while position <= len(line) and not (changed and not edit.is_global) and size <= MAX_LINE:
        if count % 256 == 255 and limits.is_over:
            break
        found = edit.find(line, position)
        if found is None:
            break
        begin, end = found
        if begin == end == previous_end:
            out.append(line[end:end + 1])
            size += 1
            position = end + 1
            continue
        count += 1
        is_replaced = count >= edit.occurrence
        new = _replace(edit.replacement, line[begin:end], MAX_LINE - size) if is_replaced else line[begin:end]
        out.append(line[position:begin] + new)
        size += begin - position + len(new)
        changed |= is_replaced
        previous_end = end
        if begin == end:
            out.append(line[end:end + 1])
            end += 1
        position = end
    return ("".join(out) + line[position:])[:MAX_LINE] if changed else line, changed


def _range_ends(end: _Address, started: int, n: int, line: str, is_last: bool) -> bool:
    """Is line n the last one of a range that began on line started? As GNU sed: 5,3p takes only line 5,
    a /pattern/ end is looked for from the next line on, +2 takes two more lines, ~4 runs to a multiple of 4."""
    if end.find is not None:
        return n > started and end.find(line, 0) is not None
    if end.is_last:
        return is_last
    if end.plus >= 0:
        return n >= started + end.plus
    if end.step:
        return n % end.step == 0
    return n >= end.line


def _applies(edit: Edit, k: int, n: int, line: str, is_last: bool, inside: dict[int, int]) -> bool:
    """Does the edit number k take line n? inside: the ranges that began, with the line they began on."""
    if edit.first is None:
        return True
    if edit.last is None:
        return edit.first.fits(n, line, is_last)
    if k not in inside:
        if not edit.first.fits(n, line, is_last):
            return False
        inside[k] = n
    if _range_ends(edit.last, inside[k], n, line, is_last):
        del inside[k]
    return True


def _apply(edit: Edit, n: int, line: str, out: list[str], limits: Limits) -> tuple[str, str]:
    """Runs one edit on a line. Returns the line and what happens next: "", "delete" or "quit"."""
    if edit.name == "s":
        line, changed = _substitute(edit, line, limits)
        out += [line] if changed and edit.print_after else []
    elif edit.name == "y":
        line = line.translate(edit.table)
    elif edit.name == "p":
        out.append(line)
    elif edit.name == "=":
        out.append(str(n))
    else:
        return line, "delete" if edit.name == "d" else "quit"
    return line, ""


def run_edits(edits: list[Edit], text: str, quiet: bool, limits: Limits) -> str:
    lines = lines_of(text)
    out: list[str] = []
    size = 0
    inside = {k: 0 for k, edit in enumerate(edits) if edit.first is not None and edit.first.line == 0
              and not edit.first.step and edit.last is not None}  # 0,/re/: the range is open before line 1
    auto_last = -1  # where the last line went in out, printed by sed itself: it keeps a missing final \n missing
    for n, line in enumerate(lines, 1):
        if size > MAX_INPUT_CHARS or limits.is_over:
            break
        is_last, after = n == len(lines), ""
        printed_before = len(out)
        for k, edit in enumerate(edits):
            if _applies(edit, k, n, line, is_last, inside) != edit.negate:
                line, after = _apply(edit, n, line, out, limits)
                if after:
                    break
        if after != "delete" and not quiet:
            out.append(line)
            auto_last = len(out) - 1 if is_last else -1
        size += sum(len(text) + 1 for text in out[printed_before:])
        if after == "quit":
            break
    joined = join_lines(out)[:MAX_INPUT_CHARS]
    return joined[:-1] if text and not text.endswith("\n") and auto_last == len(out) - 1 else joined
