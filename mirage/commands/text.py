"""Commands that print and cut text: echo, grep, head, awk, base64..."""

import base64 as b64
import binascii
import re
from collections.abc import Callable

from ..vfs import MAX_FILE_CHARS
from .base import Call, Command, Result, State, failed, join_lines, lines_of, options, read_inputs

MAX_PATTERN = 256

_ESCAPE = re.compile(r"\\(x[0-9a-fA-F]{1,2}|0[0-7]{0,3}|[abefnrtv\\])")
_LETTERS = {"a": "\a", "b": "\b", "e": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v", "\\": "\\"}


def _number(text: str, default: int) -> int:
    return int(text) if re.fullmatch(r"[-+]?[0-9]{1,9}", text) else default


def _unescape(text: str) -> str:
    """Example: \\x6f\\x6b  ->  ok (bots use it to check that a real shell answers)"""

    def letter(m: re.Match[str]) -> str:
        code = m[1]
        if code[0] == "x":
            return chr(int(code[1:], 16))
        return chr(int(code, 8) % 256) if code[0] == "0" else _LETTERS[code]

    return _ESCAPE.sub(letter, text)


def echo(state: State, call: Call) -> Result:
    words = list(call.args)
    flags = ""
    while words and re.fullmatch(r"-[neE]+", words[0]):
        flags += words.pop(0)[1:]
    text = " ".join(words)
    return Result((_unescape(text) if "e" in flags else text) + ("" if "n" in flags else "\n"))


def printf(state: State, call: Call) -> Result:
    if not call.args:
        return failed("-bash: printf: usage: printf [-v var] format [arguments]", 2)
    values = iter(call.args[1:])
    return Result(re.sub(r"%[sd]", lambda _: next(values, ""), _unescape(call.args[0])).replace("%%", "%"))


# ---------- grep ----------
def _piece(text: str, ignore_case: bool) -> tuple[re.Pattern[str], int]:
    """Compiles a part of a pattern that has no "*". Returns it with its width in characters."""
    regex, width, i = "", 0, 0
    while i < len(text):
        end = text.find("]", i + 2) if text[i] == "[" else -1
        if text[i] == "\\" and i + 1 < len(text):
            regex += re.escape(text[i + 1])
            i += 2
        elif end > 0:
            inside = re.escape(text[i + 1:end]).replace(r"\-", "-").replace(r"\^", "^")
            regex += f"[{inside}]"
            i = end + 1
        else:
            regex += "." if text[i] == "." else re.escape(text[i])
            i += 1
        width += 1
    flags = re.IGNORECASE if ignore_case else 0
    try:
        return re.compile(regex, flags), width
    except re.error:
        return re.compile(re.escape(text), flags), len(text)


def _line_test(pattern: str, ignore_case: bool) -> Callable[[str], bool]:
    """Understands ^ $ . [abc] and .*  but nothing else.

    Why not give the pattern to Python's re? The attacker writes it, and a pattern like (a+)+$
    would freeze the whole server for hours (ReDoS). Here the time always stays small."""
    from_start = pattern.startswith("^")
    to_end = pattern.endswith("$") and not pattern.endswith("\\$")
    body = pattern[from_start:len(pattern) - to_end]
    pieces = [_piece(part, ignore_case) for part in re.split(r"(?<!\\)\.\*", body)]

    def test(line: str) -> bool:
        position = 0
        for n, (regex, width) in enumerate(pieces):
            is_fixed_start = n == 0 and from_start
            if to_end and n == len(pieces) - 1:
                start = len(line) - width
                fits = start == 0 if is_fixed_start else start >= position
                return fits and regex.match(line, start) is not None
            m = regex.match(line) if is_fixed_start else regex.search(line, position)
            if m is None:
                return False
            position = m.end()
        return True

    return test


def _grep_tests(pattern: str, flags: dict[str, str], name: str) -> list[Callable[[str], bool]]:
    ignore_case = "i" in flags
    if "F" in flags or name == "fgrep":
        return [_line_test(re.escape(pattern), ignore_case)]
    if "E" in flags or name == "egrep":
        return [_line_test(part, ignore_case) for part in pattern.removeprefix("(").removesuffix(")").split("|")]
    return [_line_test(part, ignore_case) for part in pattern.split("\\|")]


def grep(state: State, call: Call) -> Result | None:
    flags, words = options(call.args, "e")
    if not flags.keys() <= set("ivcnqEFeasrRhHlI") | {"color"}:
        return None
    pattern = flags["e"] if "e" in flags else words.pop(0) if words else None
    if pattern is None:
        return failed("Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.", 2)
    tests = _grep_tests(pattern[:MAX_PATTERN], flags, call.name)
    is_recursive = bool({"r", "R"} & flags.keys())
    if is_recursive:
        words = [f"{word.rstrip('/')}{path[len(state.path(word)):]}" for word in words or ["."]
                 for path in state.fs.walk(state.path(word)) if not state.fs.get(path).is_dir]
        if not words:
            return Result(code=1)
    texts, errors = read_inputs(state, call, words)
    if is_recursive or "s" in flags:
        errors = ""
    with_name = (len(texts) > 1 or is_recursive or "H" in flags) and "h" not in flags

    out: list[str] = []
    for name, text in texts:
        hits = [(n, line) for n, line in enumerate(lines_of(text), 1)
                if any(test(line) for test in tests) != ("v" in flags)]
        prefix = f"{name}:" if with_name else ""
        if "l" in flags:
            out += [name] if hits else []
        elif "c" in flags:
            out.append(f"{prefix}{len(hits)}")
        else:
            out += [prefix + (f"{n}:" if "n" in flags else "") + line for n, line in hits]
    found = any(line.removeprefix(f"{name}:") != "0" for line in out for name in ("", *words)[:1]) \
        if "c" in flags else bool(out)
    return Result("" if "q" in flags else join_lines(out), errors, 2 if errors else 0 if found else 1)


# ---------- head, tail, wc, sort, uniq, cut, awk ----------
def _cut_ends(state: State, call: Call) -> Result:
    args = tuple(f"-n{arg[1:]}" if re.fullmatch(r"-[0-9]+", arg) else arg for arg in call.args)
    flags, paths = options(args, "nc")
    texts, errors = read_inputs(state, call, paths)
    is_bytes = "c" in flags
    amount = flags.get("c" if is_bytes else "n", "10")
    count = _number(amount, 10)
    blocks = []
    for name, text in texts:
        items = text if is_bytes else lines_of(text)
        if call.name == "head":
            kept = items[:count]
        elif amount.startswith("+"):
            kept = items[max(count - 1, 0):]
        else:
            kept = items[max(len(items) - abs(count), 0):]
        title = f"==> {name} <==\n" if len(texts) > 1 else ""
        blocks.append(title + (kept if is_bytes else join_lines(kept)))
    return Result("\n".join(blocks) if len(blocks) > 1 else "".join(blocks), errors, 1 if errors else 0)


def wc(state: State, call: Call) -> Result:
    flags, paths = options(call.args)
    texts, errors = read_inputs(state, call, paths)
    rows = [((text.count("\n"), len(text.split()), len(text.encode(errors="replace"))), name) for name, text in texts]
    if len(rows) > 1:
        rows.append((tuple(map(sum, zip(*(counts for counts, _ in rows)))), "total"))
    chosen = [n for n, letter in enumerate("lwc") if letter in flags] or [0, 1, 2]
    width = 1 if len(chosen) == 1 and len(rows) == 1 else 7 if not paths else len(str(max((r[0][2] for r in rows), default=0)))
    return Result(join_lines([" ".join(f"{counts[n]:>{width}}" for n in chosen) + (f" {name}" if paths else "")
                              for counts, name in rows]), errors, 1 if errors else 0)


def _leading_number(line: str) -> float:
    m = re.match(r"\s*(-?[0-9]+(?:\.[0-9]+)?)", line)
    return float(m[1]) if m else 0.0


def sort(state: State, call: Call) -> Result | None:
    flags, paths = options(call.args)
    if not flags.keys() <= set("nruf"):
        return None
    texts, errors = read_inputs(state, call, paths)
    lines = [line for _, text in texts for line in lines_of(text)]
    lines = sorted(set(lines) if "u" in flags else lines, reverse="r" in flags)
    if "n" in flags:
        lines = sorted(lines, key=_leading_number, reverse="r" in flags)
    return Result(join_lines(lines), errors, 2 if errors else 0)


def uniq(state: State, call: Call) -> Result:
    flags, paths = options(call.args)
    texts, errors = read_inputs(state, call, paths[:1])
    groups: list[tuple[str, int]] = []
    for line in (line for _, text in texts for line in lines_of(text)):
        if groups and groups[-1][0] == line:
            groups[-1] = (line, groups[-1][1] + 1)
        else:
            groups.append((line, 1))
    lines = [f"{count:>7} {line}" if "c" in flags else line for line, count in groups if "d" not in flags or count > 1]
    return Result(join_lines(lines), errors, 1 if errors else 0)


def _ranges(text: str) -> list[tuple[int, int]] | None:
    """Example: 1,3-5,7-  ->  [(1, 1), (3, 5), (7, big)]"""
    found = [re.fullmatch(r"([0-9]{0,6})(-?)([0-9]{0,6})", part) for part in text.split(",")]
    if not all(m and (m[1] or m[3]) for m in found):
        return None
    return [(int(m[1] or 1), int(m[3] or 999_999) if m[2] else int(m[1])) for m in found]


def cut(state: State, call: Call) -> Result:
    flags, paths = options(call.args, "dfc")
    ranges = _ranges(flags.get("f", flags.get("c", "")))
    if ranges is None:
        return failed("cut: you must specify a list of bytes, characters, or fields\n"
                      "Try 'cut --help' for more information.")
    mark = "" if "c" in flags else flags.get("d") or "\t"

    def keep(line: str) -> str:
        items = line.split(mark) if mark else list(line)
        if mark and len(items) == 1:
            return line
        return mark.join(item for n, item in enumerate(items, 1) if any(a <= n <= b for a, b in ranges))

    texts, errors = read_inputs(state, call, paths)
    return Result(join_lines([keep(line) for _, text in texts for line in lines_of(text)]), errors, 1 if errors else 0)


_AWK = re.compile(r"(?:/([^/]*)/|F?NR==([0-9]{1,6}))?\{print(.*?);?\}")
_AWK_ITEM = re.compile(r'\$(NF|[0-9]{1,3})|"([^"]*)"|(,)|\s+')


def awk(state: State, call: Call) -> Result | None:
    """Only the form that bots really use:  awk '{print $1, $2}'  with /text/ or NR==2 in front."""
    flags, words = options(call.args, "Fv")
    program = words.pop(0).strip()[:MAX_PATTERN] if words else ""
    head, brace, tail = program.partition("{")
    m = _AWK.fullmatch(re.sub(r"\s*==\s*", "==", head).strip() + brace + tail.strip())
    if m is None or _AWK_ITEM.sub("", m[3]):
        return None
    items = list(_AWK_ITEM.finditer(m[3]))
    test = _line_test(m[1], False) if m[1] is not None else None
    mark = flags.get("F") or None

    def show(line: str) -> str:
        fields = line.split(mark)

        def value(item: re.Match[str]) -> str:
            if item[1] is None:
                return item[2] or (" " if item[3] else "")
            n = len(fields) if item[1] == "NF" else int(item[1])
            return line if n == 0 else fields[n - 1] if n <= len(fields) else ""

        return "".join(map(value, items)) if items else line

    texts, errors = read_inputs(state, call, words)
    lines = [line for _, text in texts for line in lines_of(text)]
    return Result(join_lines([show(line) for n, line in enumerate(lines, 1)
                              if (test is None or test(line)) and (m[2] is None or n == int(m[2]))]),
                  errors, 2 if errors else 0)


def base64(state: State, call: Call) -> Result:
    flags, paths = options(call.args, "w")
    texts, errors = read_inputs(state, call, paths[:1])
    if errors:
        return Result(err=errors, code=1)
    text = texts[0][1]
    if not {"d", "D", "decode"} & flags.keys():
        width = _number(flags.get("w", flags.get("wrap", "")), 76) or MAX_FILE_CHARS * 2
        coded = b64.b64encode(text.encode(errors="replace")).decode()
        return Result("\n".join(coded[i:i + width] for i in range(0, len(coded), width))
                      + ("\n" if width < MAX_FILE_CHARS else ""))
    try:
        return Result(b64.b64decode("".join(text.split()), validate=True).decode(errors="replace"))
    except (binascii.Error, ValueError):
        return failed("base64: invalid input")


COMMANDS: dict[str, Command] = {
    "echo": echo, "printf": printf, "grep": grep, "egrep": grep, "fgrep": grep, "head": _cut_ends, "tail": _cut_ends,
    "wc": wc, "sort": sort, "uniq": uniq, "cut": cut, "awk": awk, "base64": base64,
}
