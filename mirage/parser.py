"""Splits a command line the way bash does:  cd /tmp && ls -la | head -3 > out.txt

Nothing is executed here. This file only cuts text into pieces."""

import re
import shlex
from collections.abc import Mapping
from dataclasses import dataclass

from .arithmetic import ArithmeticFailure, Budget, evaluate

OPERATORS = ("&&", "||", ";", "|", "&", "\n")

_REDIRECT = re.compile(r"(?:(?<!\S)(\d)|(&))?(>>|>)\s*(&\d|[^\s;|&<>]+)")
_INPUT = re.compile(r"(?<!<)<\s*([^\s;|&<>(]+)")
# $HOME ${HOME} $1 $# $? $$ $@ $*   ($12 is $1 and then "2", as in bash)
_VARIABLE = re.compile(r"\$(?:\{(\w+|[#?$@*])\}|([A-Za-z_]\w*|\d|[?$#@*]))")
# a piece never runs past the next separator: otherwise 4000 empty lines take 16 million steps (ReDoS)
_SCRIPT = re.compile(r"(?:^|[;&|\n])[^\S\n]*(?:(?:for|while|until|if|case|function)\s|\{|[^\s;&|]*__\s*\{)")
# name() {   name () {   function name {   function name() {   only where a command may start
_FUNCTION = re.compile(r"(?:^|(?<=[;&|\n]))[^\S\n]*(?:function[^\S\n]+(?P<keyword>[A-Za-z_][\w.-]*)"
                       r"(?:[^\S\n]*\([^\S\n]*\))?|(?P<name>[A-Za-z_][\w.-]*)[^\S\n]*\([^\S\n]*\))\s*\{(?=\s)")


class BashSyntaxError(Exception):
    """The text is what bash would print after "bash: "."""


@dataclass(frozen=True)
class Step:
    """One pipeline, e.g. "ls -la | head -3", and how it is joined to the previous one."""

    joined_by: str  # "", ";", "&&" or "||"
    commands: tuple[str, ...]


@dataclass(frozen=True)
class Redirect:
    stream: str  # "out", "err" or "both"
    append: bool
    target: str  # a path, or "&1" / "&2"


def _closing(text: str, i: int) -> int:
    """Index of the ")" that closes the "(" at i, or -1."""
    depth = 0
    for n in range(i, len(text)):
        depth += {"(": 1, ")": -1}.get(text[n], 0)
        if depth == 0:
            return n
    return -1


def _block_at(text: str, i: int, quote: str) -> tuple[str, int]:
    """If $((...)), $(...), `...` or (...) starts at i, returns its mark and its last index."""
    if text.startswith("$((", i):
        return "=", _closing(text, i + 1)
    if text.startswith("$(", i):
        return "[" if quote else "(", _closing(text, i + 1)
    if text[i] == "`":
        return "[" if quote else "(", text.find("`", i + 1)
    if text[i] == "(" and not quote and text[i - 1:i] != "$":
        return "{", _closing(text, i)
    return "", -1


def quote_map(text: str) -> str:
    """One mark per character, so that the code below knows what every character means:

    a space    not quoted                     \\   escaped
    ' or "     inside quotes                  ( )  $(...) not quoted
    { )        a group (...)                  [ )  $(...) inside double quotes
    = )        arithmetic $((...)), quoted or not"""
    marks: list[str] = []
    quote, i = "", 0
    may_have_blocks = True
    while i < len(text):
        ch = text[i]
        if ch == "\\" and quote != "'":
            marks.append("\\" * len(text[i:i + 2]))
            i += 2
            continue
        mark, end = _block_at(text, i, quote) if quote != "'" and may_have_blocks else ("", -1)
        if end > 0:
            marks.append(mark + ")" * (end - i))
            i = end + 1
            continue
        may_have_blocks = may_have_blocks and not mark  # one is never closed: do not search again and again
        if quote:
            marks.append(quote)
            quote = "" if ch == quote else quote
        elif ch in "'\"":
            marks.append(ch)
            quote = ch
        else:
            marks.append(" ")
        i += 1
    return "".join(marks)


def find_blocks(text: str, kinds: str) -> list[tuple[int, int, str]]:
    """Example: find_blocks("echo $(id)", "([")  ->  [(5, 10, "id")]"""
    found = [(m.start(), m.end()) for m in re.finditer(r"[(\[{]\)+", quote_map(text)) if m[0][0] in kinds]
    return [(a, b, text[a + (2 if text[a] == "$" else 1):b - 1]) for a, b in found]


def is_script(line: str) -> bool:
    """Loops, conditions and functions are real programming. We do not try to understand them."""
    plain = "".join(ch if mark == " " else "_" for ch, mark in zip(line, quote_map(line)))
    is_unclosed = any(mark in ' "' and (ch in "`(" if mark == " " else ch == "`")
                      for ch, mark in zip(line, quote_map(line)))
    return is_unclosed or _SCRIPT.search(plain) is not None


def _operator_at(line: str, i: int) -> str:
    op = next((o for o in OPERATORS if line.startswith(o, i)), "")
    is_part_of_redirect = op == "&" and (line[:i].endswith(">") or line.startswith(">", i + 1))
    return "" if is_part_of_redirect else op


def _without_comments(text: str) -> str:
    marks = quote_map(text)
    kept, start = "", 0
    for i, ch in enumerate(text):
        if i >= start and ch == "#" and marks[i] == " " and (i == 0 or text[i - 1].isspace()):
            kept += text[start:i]
            start = text.find("\n", i) if "\n" in text[i:] else len(text)
    return kept + text[start:]


def split_line(line: str) -> list[Step]:
    """Example: cd /tmp && ls | head  ->  Step("", ("cd /tmp",)), Step("&&", ("ls", "head"))"""
    line = _without_comments(line)
    marks = quote_map(line)
    steps: list[Step] = []
    pipeline: tuple[str, ...] = ()
    joined_by, start, i = "", 0, 0
    while i < len(line):
        op = _operator_at(line, i) if marks[i] == " " else ""
        if not op:
            i += 1
            continue
        text = line[start:i].strip()
        if not text and op != "\n":
            raise BashSyntaxError(f"syntax error near unexpected token `{op}'")
        pipeline += (text,) if text else ()
        if op != "|" and pipeline:
            steps.append(Step(joined_by, pipeline))
            joined_by, pipeline = (op if op in ("&&", "||") else ";"), ()
        i += len(op)
        start = i
    text = line[start:].strip()
    pipeline += (text,) if text else ()
    return [*steps, Step(joined_by, pipeline)] if pipeline else steps


def take_redirects(command: str) -> tuple[str, list[Redirect]]:
    """Example: echo hi > a.txt  ->  "echo hi", [Redirect("out", False, "a.txt")]"""
    marks = quote_map(command)
    redirects: list[Redirect] = []
    kept, last = "", 0
    for m in _REDIRECT.finditer(command):
        if marks[m.start(3)] != " ":
            continue  # the ">" is inside quotes, so it is plain text
        stream = "both" if m[2] else "err" if m[1] == "2" else "out"
        redirects.append(Redirect(stream, m[3] == ">>", m[4].strip("'\"")))
        kept += command[last:m.start()]
        last = m.end()
    return (kept + command[last:]).strip(), redirects


def take_input(command: str) -> tuple[str, str]:
    """Example: wc -l < a.txt  ->  ("wc -l", "a.txt")"""
    marks = quote_map(command)
    for m in _INPUT.finditer(command):
        if marks[m.start()] == " ":
            return (command[:m.start()] + command[m.end():]).strip(), m[1].strip("'\"")
    return command, ""


def expand_variables(command: str, env: Mapping[str, str]) -> str:
    """Example: echo $HOME  ->  echo /root"""
    marks = quote_map(command)

    def value(m: re.Match[str]) -> str:
        return env.get(m[1] or m[2], "") if marks[m.start()] in ' "' else m[0]

    return _VARIABLE.sub(value, command)


def expand_arithmetic(command: str, env: Mapping[str, str]) -> str:
    """Example: echo $((2+3))  ->  echo 5. A wrong sum raises BashSyntaxError with the words bash uses."""
    marks = quote_map(command)
    result, last = "", 0
    budget = Budget()  # one for the whole command, so a thousand sums cannot do a thousand times more work
    for m in re.finditer(r"=\)+", marks):
        expression = _VARIABLE.sub(lambda v: env.get(v[1] or v[2], ""), command[m.start() + 3:m.end() - 2])
        try:
            value = evaluate(expression, env, budget)
        except ArithmeticFailure as exc:
            token = expression[exc.position:]
            raise BashSyntaxError(f'{expression}: {exc.reason} (error token is "{token}")') from None
        result += command[last:m.start()] + str(value)
        last = m.end()
    return result + command[last:]


def _closing_brace(text: str, marks: str, start: int) -> int:
    """Index of the "}" that closes the "{" at start, or -1. Quoted braces do not count."""
    depth = 0
    for n in range(start, len(text)):
        if marks[n] == " ":
            depth += {"{": 1, "}": -1}.get(text[n], 0)
            if depth == 0:
                return n
    return -1


def take_functions(line: str) -> tuple[str, tuple[tuple[str, str], ...]]:
    """Example: f() { id; }; f  ->  (":; f", (("f", "id;"),))

    Every definition becomes ":", a command that does nothing, so the rest of the line stays valid.
    Simplified: bash learns a function when it reaches it, here the whole line learns it at once."""
    marks = quote_map(line)
    kept, found, last = "", (), 0
    for m in _FUNCTION.finditer(line):
        begin = m.start() + len(m[0]) - len(m[0].lstrip(" \t\r\f\v"))
        brace = m.end() - 1
        if begin < last or marks[begin] != " " or marks[brace] != " ":
            continue  # inside a body we already took, or inside quotes
        end = _closing_brace(line, marks, brace)
        if end < 0:
            continue  # never closed: is_script() treats the line as a program
        found += ((m["keyword"] or m["name"], line[brace + 1:end].strip()),)
        kept += line[last:begin] + ":"
        last = end + 1
    return kept + line[last:], found


def to_words(command: str) -> list[str]:
    """Example: grep 'a b' file  ->  ["grep", "a b", "file"]"""
    marks = quote_map(command)
    command = re.sub(r"\\([$`])", lambda m: m[1] if marks[m.start()] == "\\" else m[0], command)
    try:
        return shlex.split(command)
    except ValueError:
        raise BashSyntaxError("syntax error: unexpected end of file") from None
