"""$(( 260*359+67 )) counted the way bash counts: 64-bit whole numbers and the operators of C.

Bots send such sums to find out whether the shell is real. Nothing is executed here, the text is only counted."""

import re
from collections.abc import Mapping
from typing import NoReturn

MAX_LEVEL = 64  # brackets, signs and powers inside each other; bash allows more, nobody needs it
# Tokens read for one command. Without it A=B+B B=C+C ... doubles the work with every name: 2**40 steps.
MAX_WORK = 20_000

_MASK = (1 << 64) - 1
_TOKEN = re.compile(r"\s*(0[xX][0-9a-fA-F]+|\d+|[A-Za-z_]\w*|\*\*|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%()<>!~&|^])")
# operator -> strength; a stronger one is counted first. ** and the signs are handled separately.
_STRENGTH = {"||": 1, "&&": 2, "|": 3, "^": 4, "&": 5, "==": 6, "!=": 6, "<": 7, "<=": 7, ">": 7, ">=": 7,
             "<<": 8, ">>": 8, "+": 9, "-": 9, "*": 10, "/": 10, "%": 10}
_SIMPLE = {
    "+": lambda a, b: a + b, "-": lambda a, b: a - b, "*": lambda a, b: a * b,
    "<<": lambda a, b: a << (b & 63), ">>": lambda a, b: a >> (b & 63),
    "<": lambda a, b: int(a < b), "<=": lambda a, b: int(a <= b), ">": lambda a, b: int(a > b),
    ">=": lambda a, b: int(a >= b), "==": lambda a, b: int(a == b), "!=": lambda a, b: int(a != b),
    "&": lambda a, b: a & b, "^": lambda a, b: a ^ b, "|": lambda a, b: a | b,
    "&&": lambda a, b: int(bool(a) and bool(b)), "||": lambda a, b: int(bool(a) or bool(b)),
}
_SIGNS = {"-": lambda v: -v, "+": lambda v: v, "!": lambda v: int(v == 0), "~": lambda v: ~v}


class ArithmeticFailure(Exception):
    """reason is what bash prints; position is where the error token starts."""

    def __init__(self, reason: str, position: int):
        super().__init__(reason)
        self.reason = reason
        self.position = position


class Budget:
    """How much work is left. One budget is shared by every $((...)) of a command."""

    def __init__(self, work: int = MAX_WORK):
        self.left = work


def evaluate(expression: str, env: Mapping[str, str], budget: Budget | None = None) -> int:
    """Example: evaluate("X*2", {"X": "4"}) -> 8. Raises ArithmeticFailure."""
    return _Counter(expression, env, 0, budget or Budget()).whole()


def _wrap(number: int) -> int:
    """Keeps 64 bits, as a C long does: 9223372036854775807 + 1 becomes -9223372036854775808."""
    number &= _MASK
    return number - (1 << 64) if number >> 63 else number


def _tokens(expression: str, most: int) -> list[tuple[str, int]]:
    """(text, where it starts). A character we do not know becomes a token of its own, so the error names it.
    Stops after most + 1 tokens: the caller only needs to know that there are too many."""
    found: list[tuple[str, int]] = []
    pos = 0
    while pos < len(expression) and len(found) <= most:
        m = _TOKEN.match(expression, pos)
        if m is None:
            rest = expression[pos:]
            if not rest.isspace():
                start = pos + len(rest) - len(rest.lstrip())
                found.append((expression[start], start))
            break
        found.append((m[1], m.start(1)))
        pos = m.end()
    return found


class _Counter:
    """A small recursive-descent parser: sum -> power -> sign -> number, variable or (sum)."""

    def __init__(self, expression: str, env: Mapping[str, str], level: int, budget: Budget):
        self.env = env
        self.level = level
        self.budget = budget
        self.tokens = _tokens(expression, budget.left)
        self.next = 0
        self.last = 0  # where the newest token starts: bash names it in its errors
        budget.left -= len(self.tokens) + 1
        if budget.left < 0:
            self.fail("expression recursion level exceeded")

    def whole(self) -> int:
        if not self.tokens:
            return 0  # $(( )) is 0 in bash
        value = self.sum(1)
        if self.next < len(self.tokens):
            self.fail("syntax error in expression", self.tokens[self.next][1])
        return value

    # ---------- reading tokens ----------
    def peek(self) -> str:
        return self.tokens[self.next][0] if self.next < len(self.tokens) else ""

    def take(self) -> str:
        text, self.last = self.tokens[self.next]
        self.next += 1
        return text

    def fail(self, reason: str, position: int | None = None) -> NoReturn:
        raise ArithmeticFailure(reason, self.last if position is None else position)

    def deeper(self) -> None:
        self.level += 1
        if self.level > MAX_LEVEL:
            self.fail("expression recursion level exceeded")

    # ---------- the grammar ----------
    def sum(self, weakest: int) -> int:
        left = self.power()
        while (operator := self.peek()) in _STRENGTH and _STRENGTH[operator] >= weakest:
            self.take()
            right = self.sum(_STRENGTH[operator] + 1)
            left = self.apply(operator, left, right)
        return left

    def power(self) -> int:
        """** groups from the right, and in bash -2**2 is 4: the sign belongs to the number."""
        base = self.sign()
        if self.peek() != "**":
            return base
        self.take()
        self.deeper()
        exponent = self.power()
        self.level -= 1
        if exponent < 0:
            self.fail("exponent less than 0")
        return _wrap(pow(base, exponent, 1 << 64))

    def sign(self) -> int:
        operator = self.peek()
        if operator not in _SIGNS:
            return self.operand()
        self.take()
        self.deeper()
        value = self.sign()
        self.level -= 1
        return _wrap(_SIGNS[operator](value))

    def operand(self) -> int:
        if self.next >= len(self.tokens):
            self.fail("syntax error: operand expected")
        text = self.take()
        if text == "(":
            self.deeper()
            value = self.sum(1)
            self.level -= 1
            if self.peek() != ")":
                self.fail("missing `)'")
            self.take()
            return value
        if text[0].isdigit():
            return self.number(text)
        if text[0].isalpha() or text[0] == "_":
            return self.variable(text)
        return self.fail("syntax error: operand expected")

    def number(self, text: str) -> int:
        try:
            if text[:2].lower() == "0x":
                return _wrap(int(text, 16))
            if text.startswith("0") and len(text) > 1:
                return _wrap(int(text, 8))  # 010 is 8 in bash
            return _wrap(int(text))
        except ValueError:  # 08, or more digits than Python agrees to read
            return self.fail("value too great for base")

    def variable(self, name: str) -> int:
        """X with X=5 is 5; X=Y*2 is counted too, so X=X must stop at the level limit."""
        value = self.env.get(name, "").strip()
        if not value:
            return 0
        if self.level + 1 > MAX_LEVEL:
            self.fail("expression recursion level exceeded")
        return _Counter(value, self.env, self.level + 1, self.budget).whole()

    def apply(self, operator: str, left: int, right: int) -> int:
        if operator in ("/", "%"):
            if right == 0:
                self.fail("division by 0")
            quotient = abs(left) // abs(right) * (1 if (left < 0) == (right < 0) else -1)  # C cuts towards zero
            return _wrap(quotient if operator == "/" else left - right * quotient)
        return _wrap(_SIMPLE[operator](left, right))
