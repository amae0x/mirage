"""Commands that print and cut text: echo, grep, head, awk, base64..."""

import base64 as b64
import binascii
import operator
import re
from collections.abc import Callable

from ..vfs import MAX_FILE_CHARS
from .base import Call, Command, Result, State, failed, join_lines, lines_of, options, read_inputs

MAX_PATTERN = 256
MAX_RECURSIVE_FILES = 10_000  # grep -r / / / ...: the same tree a thousand times is not read a thousand times

_ESCAPE = re.compile(r"\\(x[0-9a-fA-F]{1,2}|0[0-7]{0,3}|[abefnrtv\\])")
_LETTERS = {"a": "\a", "b": "\b", "e": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v", "\\": "\\"}


def _number(text: str, default: int) -> int:
    return int(text) if re.fullmatch(r"[-+]?[0-9]{1,9}", text) else default


def unescape(text: str) -> str:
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
    return Result((unescape(text) if "e" in flags else text) + ("" if "n" in flags else "\n"))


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


_POSIX_CLASSES = {"digit": "0-9", "alpha": "A-Za-z", "alnum": "A-Za-z0-9", "upper": "A-Z", "lower": "a-z",
                  "xdigit": "0-9A-Fa-f", "space": " \t\n\r\f\v", "blank": " \t"}
_ESCAPED_CLASSES: dict[str, Callable[[str], bool]] = {  # GNU: \s a space, \w a letter, digit or _
    "s": str.isspace, "S": lambda ch: not ch.isspace(),
    "w": lambda ch: ch.isalnum() or ch == "_", "W": lambda ch: not (ch.isalnum() or ch == "_")}
MAX_ALTERNATIVES = 64  # (a|b)(c|d)... becomes ac, ad, bc, bd: a pile of groups must not grow without end
# an atom of a pattern: (does this character fit, may it be missing, may it repeat)
_Atom = tuple[Callable[[str], bool], bool, bool]


def _class_end(pattern: str, i: int) -> int:
    """Index of the "]" that closes the "[" at i, or -1. []a] and [^]a] start with a real "]", [[:digit:]] has two."""
    j = i + 1 + (pattern[i + 1:i + 2] == "^")
    j += pattern[j:j + 1] == "]"
    while j < len(pattern):
        if pattern.startswith("[:", j) and (k := pattern.find(":]", j + 2)) > 0:
            j = k + 2
        elif pattern[j] == "]":
            return j
        else:
            j += 1
    return -1


def _class_test(inside: str) -> Callable[[str], bool]:
    """[a-z0-9_]  [^0-9]  [[:digit:]]"""
    negate = inside.startswith("^")
    inside = inside[negate:]
    for name, chars in _POSIX_CLASSES.items():
        inside = inside.replace(f"[:{name}:]", chars)
    ranges, i = [], 0
    while i < len(inside):
        is_range = i + 2 < len(inside) and inside[i + 1] == "-"
        ranges.append((inside[i], inside[i + 2]) if is_range else (inside[i], inside[i]))
        i += 3 if is_range else 1
    return lambda ch: any(low <= ch <= high for low, high in ranges) != negate


def _atoms(body: str, extended: bool, ignore_case: bool) -> list[_Atom]:
    """Example: "[0-9]+x?" -> [(digit, False, True), (x, True, False)].
    + and ? count in grep -E; plain grep writes them \\+ and \\?, and a bare + is just a plus."""
    atoms: list[_Atom] = []
    i = 0
    while i < len(body):
        end = _class_end(body, i) if body[i] == "[" else -1
        if end > 0:
            fits, i = _class_test(body[i + 1:end]), end + 1
        elif body[i] == "\\" and i + 1 < len(body):
            fits, i = _ESCAPED_CLASSES.get(body[i + 1], body[i + 1].__eq__), i + 2
        else:
            fits, i = (lambda ch: True) if body[i] == "." else body[i].__eq__, i + 1
        quantifier = ""
        if body.startswith("*", i) or (extended and body[i:i + 1] in ("+", "?")):
            quantifier, i = body[i], i + 1
        elif not extended and body[i:i + 2] in ("\\+", "\\?"):
            quantifier, i = body[i + 1], i + 2
        test = (lambda ch, f=fits: f(ch) or f(ch.swapcase())) if ignore_case else fits
        atoms.append((test, quantifier in ("*", "?"), quantifier in ("*", "+")))
    return atoms


MAX_MATCH_STEPS = 300_000  # per grep: new state sets worked out; the same ones again cost one dictionary lookup
MAX_STATE_SETS = 4096


def _automaton_test(atoms: list[_Atom], from_start: bool, to_end: bool) -> Callable[[str], bool]:
    """Follows every place in the pattern at once (Thompson's method), so time grows with line x pattern, never
    more; backtracking (Python's re) can need years. A step it has made before is remembered (a lazy DFA), so a
    long input costs one lookup per character. An attacker who forces new steps all the time runs out of budget."""
    last = len(atoms)
    budget = [MAX_MATCH_STEPS]
    known: dict[tuple[frozenset[int], str], frozenset[int]] = {}

    def closed(states: set[int]) -> set[int]:
        todo = list(states)
        while todo:
            n = todo.pop()
            if n < last and atoms[n][1] and n + 1 not in states:  # an atom that may be missing can be jumped over
                states.add(n + 1)
                todo.append(n + 1)
        return states

    start = frozenset(closed({0}))

    def step(current: frozenset[int], ch: str) -> frozenset[int]:
        budget[0] -= len(current) + 1
        following = set()
        for n in current:
            if n < last and atoms[n][0](ch):
                following.add(n + 1)
                if atoms[n][2]:
                    following.add(n)
        return frozenset(closed(following) | (set() if from_start else start))

    def test(line: str) -> bool:
        current = start
        for ch in line:
            if last in current and not to_end:
                return True
            following = known.get((current, ch))
            if following is None:
                if budget[0] <= 0:
                    return False
                following = step(current, ch)
                if len(known) < MAX_STATE_SETS:
                    known[(current, ch)] = following
            current = following
            if not current:
                return False
        return last in current

    return test


def _needs_automaton(body: str, extended: bool) -> bool:
    """Anything more than the .* that the fast pieces below understand: repeats, and [classes] such as [[:digit:]]."""
    plain = re.sub(r"\\.", "", body.replace(".*", ""))
    return "*" in plain or "[" in plain or bool(re.search(r"\\[sSwW]", body)) or (extended and bool(set("+?") & set(plain))) \
        or (not extended and bool(re.search(r"\\[+?]", body)))


Search = Callable[[str, int], "tuple[int, int] | None"]


def _add_thread(threads: dict[int, int], atoms: list[_Atom], n: int, start: int) -> None:
    """Puts place n of the pattern into threads, and the places after it that may be jumped over.
    A place reached from two starts keeps the earlier one: the rest of the way is the same for both."""
    while n not in threads or threads[n] > start:
        threads[n] = start
        if n == len(atoms) or not atoms[n][1]:
            return
        n += 1


def _automaton_search(atoms: list[_Atom], from_start: bool, to_end: bool, budget: list[int]) -> Search:
    """Where the match is: the leftmost one, and of those the longest, as POSIX sed takes it.
    The same walk as _automaton_test, but every place in the pattern remembers where its match began.
    Time: line x pattern at most, and every pattern of one sed takes its steps from the same budget."""
    last = len(atoms)

    def search(line: str, position: int) -> tuple[int, int] | None:
        best: tuple[int, int] | None = None
        threads: dict[int, int] = {}
        for i in range(position, len(line) + 1):
            if best is None and (i == 0 or not from_start):
                _add_thread(threads, atoms, 0, i)
            if last in threads and (i == len(line) or not to_end):
                begin = threads[last]
                if best is None or begin < best[0] or (begin == best[0] and i > best[1]):
                    best = (begin, i)
            if best is not None:
                threads = {n: start for n, start in threads.items() if start <= best[0]}
            budget[0] -= len(threads) + 1
            if i == len(line) or budget[0] <= 0 or (not threads and (best is not None or from_start)):
                break
            following: dict[int, int] = {}
            for n, start in threads.items():
                if n < last and atoms[n][0](line[i]):
                    _add_thread(following, atoms, n + 1, start)
                    if atoms[n][2]:
                        _add_thread(following, atoms, n, start)
            threads = following
        return best

    return search


def _literal_search(text: str, from_start: bool, to_end: bool) -> Search:
    """A pattern with no special character: str.find is enough, and fast on big input."""
    def search(line: str, position: int) -> tuple[int, int] | None:
        if to_end:
            begin = len(line) - len(text)
            fits = begin >= position and line.endswith(text) and (begin == 0 or not from_start)
            return (begin, len(line)) if fits else None
        if from_start:
            return (0, len(text)) if position == 0 and line.startswith(text) else None
        begin = line.find(text, position)
        return None if begin < 0 else (begin, begin + len(text))

    return search


class UnsupportedPattern(Exception):
    """A group with a repeat after it, a group inside a group, \\1, a{2}: the safe matcher does not know them."""


def _group_end(pattern: str, start: int, close: str) -> int:
    """Where the group that starts at start ends; a ) inside [...] does not count."""
    i = start
    while i < len(pattern):
        if pattern.startswith(close, i):
            return i
        end = _class_end(pattern, i) if pattern[i] == "[" else -1
        i = end + 1 if end > 0 else i + (2 if pattern[i] == "\\" else 1)
    return -1


def alternatives(pattern: str, extended: bool) -> list[str]:
    """(x86_64|amd64)$ -> ["x86_64$", "amd64$"]: the | and the groups without a repeat after them, opened.
    Raises UnsupportedPattern for anything more."""
    opening, closing, bar = ("(", ")", "|") if extended else ("\\(", "\\)", "\\|")
    repeats = ("*", "+", "?", "{") if extended else ("*", "\\+", "\\?", "\\{")
    branches: list[list[str]] = [[""]]
    i = 0
    while i < len(pattern):
        if pattern.startswith(bar, i):
            branches.append([""])
            i += len(bar)
            continue
        if pattern.startswith(opening, i):
            end = _group_end(pattern, i + len(opening), closing)
            inside = pattern[i + len(opening):end]
            after = end + len(closing)
            if end < 0 or opening in inside or pattern.startswith(repeats, after):
                raise UnsupportedPattern
            branches[-1] = [start + option for start in branches[-1] for option in inside.split(bar)]
            i = after
        else:
            end = _class_end(pattern, i) if pattern[i] == "[" else -1
            step = end + 1 - i if end > 0 else 2 if pattern[i] == "\\" else 1
            branches[-1] = [start + pattern[i:i + step] for start in branches[-1]]
            i += step
        if len(branches[-1]) > MAX_ALTERNATIVES:
            raise UnsupportedPattern
    found = [option for branch in branches for option in branch]
    if len(found) > MAX_ALTERNATIVES or any(re.search(r"\\[1-9]|\\\{" if not extended else r"\\[1-9]|\{", option)
                                            for option in found):
        raise UnsupportedPattern
    return found


def _either(searches: list[Search]) -> Search:
    """The leftmost match of any of them, and of those the longest."""
    def search(line: str, position: int) -> tuple[int, int] | None:
        best = None
        for find in searches:
            found = find(line, position)
            if found is not None and (best is None or found[0] < best[0] or (found[0] == best[0] and found[1] > best[1])):
                best = found
        return best

    return search


def regex_search(pattern: str, extended: bool = False, ignore_case: bool = False,
                 budget: list[int] | None = None) -> Search:
    """For sed: search(line, position) -> (begin, end) of the next match, or None. Never Python's re.
    budget: steps for the automaton, shared by every pattern of one command. Raises UnsupportedPattern."""
    budget = [MAX_MATCH_STEPS] if budget is None else budget
    options = alternatives(pattern[:MAX_PATTERN], extended)
    searches = [_one_search(option, extended, ignore_case, budget) for option in options]
    return searches[0] if len(searches) == 1 else _either(searches)


def _one_search(pattern: str, extended: bool, ignore_case: bool, budget: list[int]) -> Search:
    from_start = pattern.startswith("^")
    to_end = pattern.endswith("$") and not pattern.endswith("\\$") and len(pattern) > from_start
    body = pattern[from_start:len(pattern) - to_end]
    special = r"[\\.\[*+?(){}|]" if extended else r"[\\.\[*]"
    if not ignore_case and not re.search(special, body):
        return _literal_search(body, from_start, to_end)
    return _automaton_search(_atoms(body, extended, ignore_case), from_start, to_end, budget)


def _line_test(pattern: str, ignore_case: bool, extended: bool = False) -> Callable[[str], bool]:
    """Understands ^ $ . [abc] .* and the repeats * + ? after one character or [class].

    Why not give the pattern to Python's re? The attacker writes it, and a pattern like (a+)+$
    would freeze the whole server for hours (ReDoS). Here the time always stays small."""
    from_start = pattern.startswith("^")
    to_end = pattern.endswith("$") and not pattern.endswith("\\$")
    body = pattern[from_start:len(pattern) - to_end]
    if _needs_automaton(body, extended):
        return _automaton_test(_atoms(body, extended, ignore_case), from_start, to_end)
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


def regex_test(pattern: str) -> Callable[[str], bool]:
    """An extended regex as [[ x =~ re ]] and awk use it, read by the same safe matcher as grep -E."""
    return _any_of(pattern[:MAX_PATTERN], False, extended=True)


def _any_of(pattern: str, ignore_case: bool, extended: bool) -> Callable[[str], bool]:
    """A pattern with | and (a|b) groups: true if one of the options is."""
    try:
        options = alternatives(pattern, extended)
    except UnsupportedPattern:
        return _line_test(pattern, ignore_case, extended)  # read as far as we can
    tests = [_line_test(option, ignore_case, extended) for option in options]
    return tests[0] if len(tests) == 1 else lambda line: any(test(line) for test in tests)


def _grep_tests(pattern: str, flags: dict[str, str], name: str) -> list[Callable[[str], bool]]:
    ignore_case = "i" in flags
    if "F" in flags or name == "fgrep":  # a fixed string: no character has a special meaning
        needle = pattern.lower() if ignore_case else pattern
        return [lambda line: needle in (line.lower() if ignore_case else line)]
    return [_any_of(pattern, ignore_case, extended="E" in flags or name == "egrep")]


def _recursive_files(state: State, roots: list[str]) -> list[str]:
    """grep -r: the files under the roots. "/", "//" and "/." are one tree, read once; at most MAX_RECURSIVE_FILES."""
    found, walked = [], set()
    for root in roots:
        start = state.path(root)
        if start in walked or len(found) >= MAX_RECURSIVE_FILES:
            continue
        walked.add(start)
        found += [f"{root.rstrip('/')}{path[len(start):]}" for path in state.fs.walk(start)
                  if not state.fs.get(path).is_dir]
    return found[:MAX_RECURSIVE_FILES]


def grep(state: State, call: Call) -> Result | None:
    flags, words = options(call.args, "em")
    if not flags.keys() <= set("ivcnqEFeasrRhHlIm") | {"color"}:
        return None
    most = _number(flags.get("m", "-1"), -2)
    if most < -1:
        return failed("grep: invalid max count", 2)
    pattern = flags["e"] if "e" in flags else words.pop(0) if words else None
    if pattern is None:
        return failed("Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.", 2)
    tests = _grep_tests(pattern[:MAX_PATTERN], flags, call.name)
    is_recursive = bool({"r", "R"} & flags.keys())
    if is_recursive:
        words = _recursive_files(state, words or ["."])
        if not words:
            return Result(code=1)
    texts, errors = read_inputs(state, call, words)
    if is_recursive or "s" in flags:
        errors = ""
    with_name = (len(texts) > 1 or is_recursive or "H" in flags) and "h" not in flags

    out: list[str] = []
    for name, text in texts:
        hits = [(n, line) for n, line in enumerate(lines_of(text), 1)
                if any(test(line) for test in tests) != ("v" in flags)][:None if most < 0 else most]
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
# counting, as bots do it:  NR>2 {c++} END {print c+0}   and   END {print NR}
_AWK_COUNT = re.compile(r"(?:F?NR\s*(==|!=|>=|<=|>|<)\s*([0-9]{1,6})\s*)?\{\s*([A-Za-z_]\w*)\s*\+\+\s*;?\s*\}"
                        r"\s*END\s*\{\s*print\s+\3(\s*\+\s*0)?\s*;?\s*\}")
_AWK_LINES = re.compile(r"END\s*\{\s*print\s+F?NR\s*;?\s*\}")
_COMPARE = {"==": operator.eq, "!=": operator.ne, ">=": operator.ge, "<=": operator.le, ">": operator.gt,
            "<": operator.lt}


def _awk_count(count: re.Match[str] | None, lines: list[str]) -> str:
    if count is None:  # END {print NR}
        return f"{len(lines)}\n"
    hits = sum(1 for n in range(1, len(lines) + 1) if count[1] is None or _COMPARE[count[1]](n, int(count[2])))
    return f"{hits}\n" if hits or count[4] else "\n"  # an awk variable that was never set prints as nothing


def awk(state: State, call: Call) -> Result | None:
    """Only the form that bots really use:  awk '{print $1, $2}'  with /text/ or NR==2 in front."""
    flags, words = options(call.args, "Fv")
    program = words.pop(0).strip()[:MAX_PATTERN] if words else ""
    count = _AWK_COUNT.fullmatch(program)
    if count or _AWK_LINES.fullmatch(program):
        texts, errors = read_inputs(state, call, words)
        lines = [line for _, text in texts for line in lines_of(text)]
        return Result(_awk_count(count, lines), errors, 2 if errors else 0)
    head, brace, tail = program.partition("{")
    m = _AWK.fullmatch(re.sub(r"\s*==\s*", "==", head).strip() + brace + tail.strip())
    if m is None or _AWK_ITEM.sub("", m[3]):
        return None
    items = list(_AWK_ITEM.finditer(m[3]))
    test = _line_test(m[1], False, extended=True) if m[1] is not None else None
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
    "echo": echo, "grep": grep, "egrep": grep, "fgrep": grep, "head": _cut_ends, "tail": _cut_ends,
    "wc": wc, "sort": sort, "uniq": uniq, "cut": cut, "awk": awk, "base64": base64,
}
