"""Cuts one command into pieces the way bash does: quotes, $(...), $VARIABLES, redirects, words.

Whole programs (if, for, case...) are read by script.py. Nothing is executed here."""

import fnmatch
import re
import shlex
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from .arithmetic import ArithmeticFailure, Budget, evaluate

MAX_TRIMMED = 256  # ${A#pattern} with a real pattern is slow on long values: longer ones stay as they are

_REDIRECT = re.compile(r"(?:(?<!\S)(\d)|(&))?(>>|>)\s*(&\d|[^\s;|&<>]+)")
_INPUT = re.compile(r"(?<!<)<\s*([^\s;|&<>(]+)")
# $HOME ${HOME} $1 $# $? $$ $@ $*   ($12 is $1 and then "2", as in bash). Used in $((...)).
_VARIABLE = re.compile(r"\$(?:\{(\w+|[#?$@*])\}|([A-Za-z_]\w*|\d|[?$#@*]))")
# the same plus ${#A} ${A:-x} ${A:=x} ${A:+x} ${A#x} ${A##x} ${A%x} ${A%%x}
_PARAMETER = re.compile(r"\$\{(?P<length>#)?(?P<braced>\w+|[#?$@*])(?:(?P<op>:?[-=+?]|##?|%%?)(?P<word>[^}]*))?\}"
                        r"|\$(?P<plain>[A-Za-z_]\w*|\d|[?$#@*])")
_ALL_ARGUMENTS = re.compile(r'"\$(?:@|\{@\})"')
_ASSIGNMENT_WORD = re.compile(r"[A-Za-z_]\w*\+?=")
_DECLARING = frozenset({"export", "local", "declare", "typeset", "readonly"})


class BashSyntaxError(Exception):
    """The text is what bash would print after "bash: "."""


@dataclass(frozen=True)
class Redirect:
    stream: str  # "out", "err" or "both"
    append: bool
    target: str  # a path, or "&1" / "&2"


def _closing(text: str, i: int) -> int:
    """Index of the ")" that closes the "(" at i, or -1.

    A ")" inside quotes or at the end of a case pattern does not count:  $(case $a in x) id;; esac)"""
    depth, quote, cases, n = 0, "", [], i
    while n < len(text):
        ch = text[n]
        if ch == "\\" and quote != "'":
            n += 2
            continue
        if quote:
            quote = "" if ch == quote else quote
        elif ch in "'\"":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")" and not (cases and cases[-1] == depth):
            depth -= 1
            if depth == 0:
                return n
        elif ch in "ce" and text[n:n + 4] in ("case", "esac") and _is_word_at(text, n, 4):
            if text[n] == "c":
                cases.append(depth)
            elif cases:
                cases.pop()
        n += 1
    return -1


def _is_word_at(text: str, n: int, size: int) -> bool:
    edges = " \t\n;&|()"
    return (n == 0 or text[n - 1] in edges) and (n + size == len(text) or text[n + size] in edges)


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
    return scan(text)[0]


def scan(text: str) -> tuple[str, bool]:
    """quote_map() and whether a quote is still open at the end."""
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
    return "".join(marks), bool(quote)


def find_blocks(text: str, kinds: str) -> list[tuple[int, int, str]]:
    """Example: find_blocks("echo $(id)", "([")  ->  [(5, 10, "id")]"""
    found = [(m.start(), m.end()) for m in re.finditer(r"[(\[{]\)+", quote_map(text)) if m[0][0] in kinds]
    return [(a, b, text[a + (2 if text[a] == "$" else 1):b - 1]) for a, b in found]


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


def assignment_end(command: str, marks: str = "") -> int:
    """Where the A=... words at the start end. Inside them bash does not cut values into words:

    A=$(uname -a) B=$X ls   ->  the index after "B=$X".  Also after export, local, declare..."""
    marks = marks or quote_map(command)
    end, is_declaring, start = 0, False, None
    for n, (ch, mark) in enumerate(zip(f"{command} ", f"{marks} ")):
        is_edge = mark == " " and ch in " \t\n"
        if start is None:
            start = None if is_edge else n
            continue
        if not is_edge:
            continue
        word, start = command[start:n], None
        if _ASSIGNMENT_WORD.match(word):
            end = n
        elif word in _DECLARING and not is_declaring:
            is_declaring = True
        elif not (is_declaring and word.startswith("-")):
            break
    return end


def _trim(value: str, pattern: str, op: str) -> str:
    """${A#x} ${A##x} cut the shortest or longest start that matches x, ${A%x} ${A%%x} the end."""
    is_start, is_longest = op[0] == "#", len(op) == 2
    literal = pattern.strip("*")
    if not re.search(r"[*?\[\\]", literal):  # the usual forms: */  .*  *:  prefix
        if pattern == literal:
            return value.removeprefix(literal) if is_start else value.removesuffix(literal)
        if is_start and pattern == f"*{literal}" and literal in value:
            cut = value.rfind(literal) if is_longest else value.find(literal)
            return value[cut + len(literal):]
        if not is_start and pattern == f"{literal}*" and literal in value:
            return value[:value.find(literal) if is_longest else value.rfind(literal)]
    if len(value) > MAX_TRIMMED:
        return value
    sizes = range(len(value), -1, -1) if is_longest else range(len(value) + 1)
    for size in sizes:
        part = value[:size] if is_start else value[len(value) - size:]
        if fnmatch.fnmatchcase(part, pattern):
            return value[size:] if is_start else value[:len(value) - size]
    return value


def _parameter(m: re.Match[str], env: Mapping[str, str]) -> str:
    name = m["braced"] or m["plain"]
    value = env.get(name)
    if m["length"]:
        return str(len(value or ""))
    op = m["op"] or ""
    if not op:
        return value or ""
    word = _PARAMETER.sub(lambda inner: env.get(inner["braced"] or inner["plain"]) or "", m["word"])
    if any(ch in word for ch in "'\""):  # ${A:-"two words"}
        try:
            word = " ".join(to_words(word))
        except BashSyntaxError:
            pass
    is_missing = value is None or (op.startswith(":") and not value)
    kind = op.lstrip(":")
    if kind in ("-", "="):
        return word if is_missing else value or ""
    if kind == "+":
        return "" if is_missing else word
    if kind == "?":
        return value or ""
    return _trim(value or "", word, op)


def _in_double_quotes(text: str) -> str:
    return re.sub(r'([\\"$`])', r"\\\1", text)


def expand_variables(command: str, env: Mapping[str, str], args: Sequence[str] | None = None) -> str:
    """Example: echo $HOME  ->  echo /root

    Like bash: "$A" stays one word, $A is cut into words, A=$B is never cut, "$@" gives one word per argument."""
    if args is not None and "@" in command:
        marks = quote_map(command)
        command = _ALL_ARGUMENTS.sub(
            lambda m: " ".join(map(shlex.quote, args)) if _is_whole_word(m, marks) else m[0], command)
    marks = quote_map(command)
    assigning = assignment_end(command, marks)

    def value(m: re.Match[str]) -> str:
        mark = marks[m.start()]
        if mark not in ' "':
            return m[0]
        text = _parameter(m, env)
        if mark == '"':
            return _in_double_quotes(text)
        if m.start() < assigning:
            return shlex.quote(text) if text else ""
        return " ".join(map(shlex.quote, text.split()))

    return _PARAMETER.sub(value, command)


def _is_whole_word(m: re.Match[str], marks: str) -> bool:
    """ "$@" with nothing glued to it: the opening quote stands where a word may start."""
    before, after = marks[m.start() - 1:m.start()], marks[m.end():m.end() + 1]
    return marks[m.start()] == '"' and before in ("", " ") and after in ("", " ")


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


def to_words(command: str) -> list[str]:
    """Example: grep 'a b' file  ->  ["grep", "a b", "file"]"""
    marks = quote_map(command)
    command = re.sub(r"\\([$`])", lambda m: m[1] if marks[m.start()] == "\\" else m[0], command)
    try:
        return shlex.split(command)
    except ValueError:
        raise BashSyntaxError("syntax error: unexpected end of file") from None
