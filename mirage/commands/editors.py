"""sed and tr: bots clean up what they read with them, and malware edits configs with sed -i.

    lscpu | sed 's/^[[:space:]]*//'      sed -i 's/^#PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
    cat /proc/version | tr -d '\\n'      echo ABC | tr '[:upper:]' '[:lower:]'

Patterns go through the same safe matcher as grep (text.regex_search), never through Python's re:
the attacker writes them. Before 2026-12-16 both commands printed nothing at all, and a bot noticed."""

import posixpath
import random
import re
import string
from dataclasses import dataclass

from .base import Call, Command, FileError, Result, State, failed, join_lines
from .sed_script import BadScript, Edit, Limits, Script, Unsupported, run_edits

_SED_USAGE = (  # sed with no script; Ubuntu 22.04 has sed 4.8, which still ends with the e-mail line
    'Usage: sed [OPTION]... {script-only-if-no-other-script} [input-file]...\n'
    '\n'
    '  -n, --quiet, --silent\n'
    '                 suppress automatic printing of pattern space\n'
    '      --debug\n'
    '                 annotate program execution\n'
    '  -e script, --expression=script\n'
    '                 add the script to the commands to be executed\n'
    '  -f script-file, --file=script-file\n'
    '                 add the contents of script-file to the commands to be executed\n'
    '  --follow-symlinks\n'
    '                 follow symlinks when processing in place\n'
    '  -i[SUFFIX], --in-place[=SUFFIX]\n'
    '                 edit files in place (makes backup if SUFFIX supplied)\n'
    '  -l N, --line-length=N\n'
    "                 specify the desired line-wrap length for the 'l' command\n"
    '  --posix\n'
    '                 disable all GNU extensions.\n'
    '  -E, -r, --regexp-extended\n'
    '                 use extended regular expressions in the script\n'
    '                 (for portability use POSIX -E).\n'
    '  -s, --separate\n'
    '                 consider files as separate rather than as a single,\n'
    '                 continuous long stream.\n'
    '      --sandbox\n'
    '                 operate in sandbox mode (disable e/r/w commands).\n'
    '  -u, --unbuffered\n'
    '                 load minimal amounts of data from the input files and flush\n'
    '                 the output buffers more often\n'
    '  -z, --null-data\n'
    '                 separate lines by NUL characters\n'
    '      --help     display this help and exit\n'
    '      --version  output version information and exit\n'
    '\n'
    'If no -e, --expression, -f, or --file option is given, then the first\n'
    'non-option argument is taken as the sed script to interpret.  All\n'
    'remaining arguments are names of input files; if no input files are\n'
    'specified, then the standard input is read.\n'
    '\n'
    'GNU sed home page: <https://www.gnu.org/software/sed/>.\n'
    'General help using GNU software: <https://www.gnu.org/gethelp/>.\n'
    'E-mail bug reports to: <bug-sed@gnu.org>.\n'
)
MAX_SET = 1024  # characters in one tr set: tr works on bytes, so a real set is never longer than 256


# ---------- sed ----------
@dataclass(frozen=True)
class _SedCall:
    scripts: tuple[str, ...]
    files: tuple[str, ...]
    flags: frozenset[str]


def _sed_call(args: tuple[str, ...]) -> _SedCall | str | None:
    """The options of sed. A str is an error to print; None: an option we do not imitate (-f, -z, -l...)."""
    scripts, files, flags = [], [], set()
    words = list(args)
    while words:
        arg = words.pop(0)
        if arg == "--":
            files += words
            break
        long_names = {"--quiet": "n", "--silent": "n", "--regexp-extended": "E", "--separate": "s",
                      "--in-place": "i", "--posix": "", "--sandbox": "", "--debug": ""}
        if arg in long_names or arg.startswith(("--in-place=", "--expression=")):
            flags.add("i" if arg.startswith("--in-place") else long_names.get(arg, ""))
            scripts += [arg.partition("=")[2]] if arg.startswith("--expression=") else []
        elif arg == "--expression" or (arg.startswith("-") and not arg.startswith("--") and len(arg) > 1):
            letters = "e" if arg == "--expression" else arg[1:]
            for n, letter in enumerate(letters):
                if letter == "i":
                    flags.add("i")
                    break  # -i.bak: the rest is a suffix for the backup copy
                if letter == "e":
                    value = letters[n + 1:] or (words.pop(0) if words else None)
                    if value is None:
                        return "sed: option requires an argument -- 'e'"
                    scripts.append(value)
                    break
                if letter not in "nErs":
                    return None
                flags.add("E" if letter == "r" else letter)
        elif arg.startswith("--"):
            return None
        else:
            files.append(arg)
    if not scripts:
        if not files:
            return _SED_USAGE.rstrip("\n")
        scripts.append(files.pop(0))
    return _SedCall(tuple(scripts), tuple(files), frozenset(flags))


def _read_for_sed(state: State, call: Call, path: str) -> tuple[str | None, str]:
    if path == "-":
        return call.stdin, ""
    try:
        return state.read(path), ""
    except FileError as exc:
        verb = "read error on" if "Is a directory" in str(exc) else "can't read"
        return None, f"sed: {verb} {path}: {exc}"


def sed(state: State, call: Call) -> Result | None:
    parsed = _sed_call(call.args)
    if parsed is None or isinstance(parsed, str):
        return None if parsed is None else failed(parsed)
    edits: list[Edit] = []
    limits = Limits()  # one budget for the whole sed: every pattern and every line take from it
    for number, script in enumerate(parsed.scripts, 1):
        try:
            edits += Script(script, "E" in parsed.flags, limits).edits()
        except BadScript as exc:
            return failed(f"sed: -e expression #{number}, {exc}")
        except Unsupported:
            return None
    quiet = "n" in parsed.flags
    if "i" in parsed.flags:
        return _sed_in_place(state, call, parsed, edits, limits)
    texts, errors = [], []
    for path in parsed.files or ("-",):
        text, error = _read_for_sed(state, call, path)
        errors += [error] if error else []
        texts += [text] if text is not None else []
    joined = "".join(text if text.endswith("\n") or n == len(texts) - 1 else text + "\n" for n, text in enumerate(texts))
    return Result(run_edits(edits, joined, quiet, limits), join_lines(errors), 2 if errors else 0)


def _sed_in_place(state: State, call: Call, parsed: _SedCall, edits: list[Edit], limits: Limits) -> Result:
    if not parsed.files:
        return failed("sed: no input files", 1)
    errors, code = [], 0
    for path in parsed.files:
        text, error = _read_for_sed(state, call, path)
        if text is None:
            errors.append(error)
            code = 2
            continue
        try:
            state = state.write(path, run_edits(edits, text, "n" in parsed.flags, limits))
        except FileError as exc:
            suffix = "".join(random.choices(string.ascii_letters + string.digits, k=6))
            folder = posixpath.dirname(state.path(path))
            errors.append(f"sed: couldn't open temporary file {folder.rstrip('/')}/sed{suffix}: {exc}")
            code = 4
    return Result(err=join_lines(errors), code=code, state=state)


# ---------- tr ----------
_TR_CLASSES = {
    "alnum": string.ascii_letters + string.digits, "alpha": string.ascii_letters, "digit": string.digits,
    "lower": string.ascii_lowercase, "upper": string.ascii_uppercase, "space": " \t\n\v\f\r", "blank": " \t",
    "punct": string.punctuation, "xdigit": string.hexdigits, "print": "".join(map(chr, range(32, 127))),
    "graph": "".join(map(chr, range(33, 127))), "cntrl": "".join(map(chr, [*range(32), 127])),
}
_TR_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "f": "\f", "v": "\v", "a": "\a", "b": "\b", "\\": "\\"}


def _tr_char(text: str, i: int) -> tuple[str, int]:
    """One character of a set, with \\n and \\012 written out."""
    if text[i] != "\\" or i + 1 == len(text):
        return text[i], i + 1
    octal = re.match(r"[0-7]{1,3}", text[i + 1:])
    if octal:
        return chr(int(octal[0], 8) & 0xFF), i + 1 + len(octal[0])
    return _TR_ESCAPES.get(text[i + 1], text[i + 1]), i + 2


def _tr_set(text: str) -> list[str]:
    """a-z0-9  [:upper:]  \\n  ->  the characters in order. Raises ValueError with tr's own words."""
    chars: list[str] = []
    i = 0
    while i < len(text) and len(chars) < MAX_SET:
        if text.startswith("[:", i) and (end := text.find(":]", i + 2)) > 0:
            name = text[i + 2:end]
            if name not in _TR_CLASSES:
                raise ValueError(f"invalid character class ‘{name}’")
            chars += _TR_CLASSES[name]
            i = end + 2
            continue
        low, i = _tr_char(text, i)
        if i + 1 < len(text) and text[i] == "-":
            high, i = _tr_char(text, i + 1)
            if high < low:
                raise ValueError(f"range-endpoints of ‘{low}-{high}’ are in reverse collating sequence order")
            chars += map(chr, range(ord(low), min(ord(high), ord(low) + MAX_SET) + 1))
        else:
            chars.append(low)
    return chars[:MAX_SET]


def _squeeze(text: str, chars: list[str]) -> str:
    """tr -s: "aaabbb" with a, b -> "ab". The pattern is ours, not the attacker's: one class and a back reference."""
    if not chars:
        return text
    return re.sub("([" + "".join(re.escape(ch) for ch in dict.fromkeys(chars)) + r"])\1+", r"\1", text)


def _tr_usage(problem: str, hint: str = "") -> Result:
    return failed(f"tr: {problem}\n{hint}Try 'tr --help' for more information.")


def tr(state: State, call: Call) -> Result | None:
    flags, sets = set(), []
    for arg in call.args:
        if arg.startswith("-") and len(arg) > 1 and not sets and set(arg[1:]) <= set("cdstC"):
            flags |= {"c" if letter == "C" else letter for letter in arg[1:]}
        elif arg.startswith("--") and not sets:
            return None  # --complement and friends: rare
        else:
            sets.append(arg)
    deleting, squeezing = "d" in flags, "s" in flags
    if not sets:
        return _tr_usage("missing operand")
    if len(sets) == 1 and not deleting and not squeezing:
        return _tr_usage(f"missing operand after ‘{sets[0]}’", "Two strings must be given when translating.\n")
    if len(sets) == 2 and deleting and not squeezing:
        return _tr_usage(f"extra operand ‘{sets[1]}’",
                         "Only one string may be given when deleting without squeezing repeats.\n")
    if len(sets) > 2:
        return _tr_usage(f"extra operand ‘{sets[2]}’")
    try:
        first, second = _tr_set(sets[0]), _tr_set(sets[1]) if len(sets) == 2 else []
    except ValueError as exc:
        return failed(f"tr: {exc}")
    if "c" in flags:
        first = [chr(code) for code in range(256) if chr(code) not in set(first)]
    text = call.stdin
    if deleting:
        text = text.translate({ord(ch): None for ch in first})
        return Result(_squeeze(text, second) if squeezing else text)
    if second:
        if "t" in flags:
            first = first[:len(second)]
        padded = second + [second[-1]] * (len(first) - len(second))
        text = text.translate({ord(ch): new for ch, new in zip(first, padded)})
    elif len(sets) == 2:
        return failed("tr: when not truncating set1, string2 must be non-empty")
    return Result(_squeeze(text, second or first) if squeezing else text)


COMMANDS: dict[str, Command] = {"sed": sed, "tr": tr}
