"""printf as bash has it: widths, %x %o %c %f %b %q, -v var, and the format used again while arguments remain.

    printf '%-10s %5d\\n' root 0      printf '%s\\n' a b c      printf -v n '%03d' 7

Before 2026-12-16 only %s and %d worked, without widths, and printf '%s\\n' a b c printed only "a".
Every format we hand to Python's % operator is built here from checked pieces, never taken from the attacker."""

import math
import re
from dataclasses import replace
from fractions import Fraction

from .base import Call, Command, Result, State, failed
from .system import assign
from .text import unescape

MAX_WIDTH = 10_000  # %0999999999d: bash would print a billion zeros; we stop at this width
MAX_PRINTED = 400_000  # all one printf may print, with the format used again for every argument
_SPEC = re.compile(r"%([-+ #0']*)(\*|[0-9]+)?(?:\.(\*|[0-9]*))?[hlLjzt]*(.?)", re.DOTALL)
_FORMAT_ESCAPE = re.compile(r"\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,8}|[0-7]{1,3}|[abeEfnrtv\\\"'?])")
_FORMAT_LETTERS = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t",
                   "v": "\v", "\\": "\\", '"': '"', "'": "'", "?": "?"}
_INTEGER = re.compile(r"\s*([-+]?)(0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)")
_SAFE_IN_Q = re.compile(r"[A-Za-z0-9_./,:=@%^+-]")
_LIMIT = 2 ** 63


class _BadFormat(Exception):
    """printf: `z': invalid format character"""


def _format_escapes(text: str) -> str:
    """\\n \\t \\101 \\x41 in the format itself (in %b arguments octal needs \\0101, as in echo -e)."""
    def letter(m: re.Match[str]) -> str:
        code = m[1]
        if code[0] in "xuU":
            return chr(min(int(code[1:], 16), 0x10FFFF))
        return chr(int(code, 8) % 256) if code[0] in "01234567" else _FORMAT_LETTERS[code]

    return _FORMAT_ESCAPE.sub(letter, text)


def _quoted(word: str) -> str:
    """%q: a\\ b\\$c, or $'a\\tb' when there are characters that cannot be typed."""
    if word == "":
        return "''"
    if any(not ch.isprintable() for ch in word):
        letters = {"\t": "\\t", "\n": "\\n", "\r": "\\r", "\x1b": "\\E", "'": "\\'", "\\": "\\\\"}
        return "$'" + "".join(letters.get(ch, ch if ch.isprintable() else f"\\{ord(ch) % 256:03o}") for ch in word) + "'"
    return "".join(ch if _SAFE_IN_Q.fullmatch(ch) else f"\\{ch}" for ch in word)


def _hex_long_double(word: str, value: float) -> str:
    """%a as bash prints it: the number read into a long double (64 bits of mantissa), whose first hex digit
    holds 4 bits. 1.5 -> 0xcp-3, 0.1 -> 0xc.ccccccccccccccdp-7. word is read exactly when it is short."""
    if value == 0 or not math.isfinite(value):
        return {0.0: "0x0p+0"}.get(value, str(value).replace("infinity", "inf"))
    try:
        exact = abs(Fraction(word.strip())) if len(word) <= 40 else Fraction(abs(value))
    except (ValueError, ZeroDivisionError):
        exact = Fraction(abs(value))
    shift = 63 - (exact.numerator.bit_length() - exact.denominator.bit_length())
    while exact * Fraction(2) ** shift >= 2 ** 64:
        shift -= 1
    while exact * Fraction(2) ** shift < 2 ** 63:
        shift += 1
    mantissa = round(exact * Fraction(2) ** shift)
    if mantissa == 2 ** 64:
        mantissa, shift = 2 ** 63, shift - 1
    digits = f"{mantissa:016x}"
    rest = digits[1:].rstrip("0")
    return f"{'-' if value < 0 else ''}0x{digits[0]}{'.' + rest if rest else ''}p{60 - shift:+d}"


class _Printer:
    def __init__(self, args: list[str]):
        self.args, self.used, self.errors = args, 0, []

    def take(self) -> str | None:
        if self.used >= len(self.args):
            return None
        self.used += 1
        return self.args[self.used - 1]

    def integer(self, word: str | None) -> int:
        """'A -> 65, 0x10 -> 16, 010 -> 8. A wrong number prints an error and counts as what came before it."""
        if word is None or word == "":
            return 0
        if word[0] in "'\"":
            return ord(word[1]) if len(word) > 1 else 0
        m = _INTEGER.match(word)
        digits = m[2] if m else "0"
        if len(digits) > 30:  # int() of thousands of digits is slow, and Python refuses more than 4300
            self.errors.append(f"-bash: printf: {word}: Numerical result out of range")
            return -_LIMIT if m and m[1] == "-" else _LIMIT - 1
        value = int(digits, 16 if digits[1:2] in ("x", "X") else 8 if digits.startswith("0") else 10)
        value = -value if m and m[1] == "-" else value
        if not m or m.end() != len(word.rstrip()):
            self.errors.append(f"-bash: printf: {word}: invalid number")
        elif not -_LIMIT <= value < _LIMIT:
            self.errors.append(f"-bash: printf: {word}: Numerical result out of range")
        return max(-_LIMIT, min(value, _LIMIT - 1))

    def real(self, word: str | None) -> float:
        if not word:
            return 0.0
        try:
            return float(word)
        except ValueError:
            self.errors.append(f"-bash: printf: {word}: invalid number")
            return 0.0

    def size(self, text: str | None) -> int | None:
        if text is None or text == "":
            return None if text is None else 0
        return min(abs(self.integer(self.take()) if text == "*" else int(text[:6])), MAX_WIDTH)

    def one(self, m: re.Match[str]) -> str:
        flags, conversion = m[1].replace("'", ""), m[4]  # ' groups thousands, and the C locale has none
        if conversion == "":
            raise _BadFormat("`%': missing format character")
        if conversion == "%" and m[0] == "%%":
            return "%"
        if conversion not in "diouxXfFeEgGaAscbq":
            raise _BadFormat(f"`{conversion}': invalid format character")
        width, precision = self.size(m[2]), self.size(m[3])
        spec = "%" + flags + ("" if width is None else str(width)) + ("" if precision is None else f".{precision}")
        if conversion in "di":
            return (spec + "d") % self.integer(self.take())
        if conversion in "ouxX":
            value = self.integer(self.take())
            text = (spec + ("d" if conversion == "u" else conversion)) % (value + 2 ** 64 if value < 0 else value)
            return text.replace("0o", "0", 1) if conversion == "o" else text
        if conversion in "fFeEgG":
            return (spec + conversion) % self.real(self.take())
        if conversion in "aA":
            word = self.take() or "0"
            text = _hex_long_double(word, self.real(word))
            return ("%" + flags + ("" if width is None else str(width)) + "s") % (text.upper() if conversion == "A" else text)
        word = self.take() or ""
        if conversion == "s":
            return (spec + "s") % word
        if conversion == "c":
            return (spec + "s") % (word[:1] or "\0")
        if conversion == "b":
            return (spec + "s") % unescape(word)
        return (spec + "s") % _quoted(word)  # q

    def run(self, form: str) -> tuple[str, bool]:
        """Returns what was printed and whether the format was good to the end."""
        out: list[str] = []
        printed = 0
        while True:
            used_before, position = self.used, 0
            try:
                for m in _SPEC.finditer(form):
                    out.append(_format_escapes(form[position:m.start()]))
                    out.append(self.one(m))
                    position = m.end()
                    printed += len(out[-1]) + len(out[-2])
                    if printed > MAX_PRINTED:
                        return "".join(out)[:MAX_PRINTED], True
            except _BadFormat as exc:
                self.errors.append(f"-bash: printf: {exc}")
                return "".join(out), False
            out.append(_format_escapes(form[position:]))
            if self.used >= len(self.args) or self.used == used_before:
                return "".join(out), True


def printf(state: State, call: Call) -> Result:
    args = list(call.args)
    variable = None
    if args[:1] == ["-v"] and len(args) >= 2:
        variable, args = args[1], args[2:]
        if not re.fullmatch(r"[A-Za-z_]\w{0,63}", variable):
            return failed(f"-bash: printf: `{variable}': not a valid identifier", 2)
    if args[:1] == ["--"]:
        args = args[1:]
    if not args:
        return failed("-bash: printf: usage: printf [-v var] format [arguments]", 2)
    printer = _Printer(args[1:])
    out, is_good = printer.run(args[0])
    errors = "".join(f"{line}\n" for line in printer.errors)
    code = 0 if is_good and not printer.errors else 1
    if variable is not None:
        return Result(err=errors, code=code, state=replace(state, env=assign(state.env, {variable: out})))
    return Result(out, errors, code)


COMMANDS: dict[str, Command] = {"printf": printf}
