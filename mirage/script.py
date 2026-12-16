"""Reads a whole bash program into a tree: if, for, while, until, case, { }, ( ), functions, ! and ; && || | &.

A plain command such as  ls -la /tmp > out  stays the text it was typed as: shell.py opens its $VARIABLES,
$(...) and redirects later, when it runs. Nothing is executed here.

Example:  for c in a b; do echo $c; done && id
    Sequence(items=(("", Pipeline((For("c", "a b", body=Sequence(...)),))), ("&&", Pipeline((Simple("id"),)))))"""

import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Union

from .parser import BashSyntaxError, scan, take_input, take_redirects

MAX_NESTING = 40  # ( ( ( ... ) ) ): every level is read again, so a deep pile costs a lot of time

_BLANKS = " \t\r\f\v"
_OPERATORS = (";;&", ";;", ";&", "&&", "||", "|&", ";", "&", "|", ")", "\n")
_ENDS_OF_ARM = (")", ";;", ";&", ";;&")
_RESERVED = frozenset({"then", "elif", "else", "fi", "do", "done", "esac", "}", "]]"})
_NAME = re.compile(r"[A-Za-z_]\w*")
_ARRAY = re.compile(r"[A-Za-z_]\w*\+?=")
_FUNCTION_NAME = re.compile(r"[^\s;&|()<>'\"$`\\=]+")  # bash takes almost any word, even ":"


class Unfinished(BashSyntaxError):
    """The text stops in the middle: an open quote, an if without fi... Bash would wait for the next line."""

    def __init__(self) -> None:
        super().__init__("syntax error: unexpected end of file")


@dataclass(frozen=True)
class Simple:
    text: str  # exactly as typed, e.g.  A=1 ls -la "$HOME" 2>/dev/null
    line: int = 1


@dataclass(frozen=True)
class Pipeline:
    commands: tuple["Node", ...]
    negated: bool = False  # ! in front


@dataclass(frozen=True)
class Sequence:
    items: tuple[tuple[str, Pipeline], ...] = ()  # how each pipeline is joined to the one before: "", ";", "&&", "||"


@dataclass(frozen=True)
class Group:
    body: Sequence
    subshell: bool  # ( ... ) forgets cd and variables, { ...; } does not
    redirects: str = ""  # the text after the closing bracket, e.g.  2>/dev/null


@dataclass(frozen=True)
class If:
    branches: tuple[tuple[Sequence, Sequence], ...]  # (condition, body) for if and every elif
    otherwise: Sequence | None = None
    redirects: str = ""


@dataclass(frozen=True)
class Loop:
    condition: Sequence
    body: Sequence
    until: bool = False
    redirects: str = ""


@dataclass(frozen=True)
class For:
    name: str
    words: str | None  # the text after "in"; None means "$@"
    body: Sequence
    redirects: str = ""


@dataclass(frozen=True)
class Case:
    word: str
    arms: tuple[tuple[tuple[str, ...], Sequence, str], ...]  # (patterns, body, ";;" or ";&" or ";;&")
    redirects: str = ""


@dataclass(frozen=True)
class Function:
    name: str
    body: str  # the text of the body, e.g. "{ echo a; }": it is read again at every call


Node = Union[Simple, Group, If, Loop, For, Case, Function]


@dataclass(frozen=True)
class _Token:
    is_word: bool
    text: str
    start: int
    end: int
    line: int


def _operator_at(text: str, i: int) -> str:
    op = next((o for o in _OPERATORS if text.startswith(o, i)), "")
    is_part_of_redirect = op == "&" and (text[:i].endswith(">") or text.startswith(">", i + 1))  # 2>&1  &>file
    return "" if is_part_of_redirect else op


def _without_line_breaks(text: str) -> str:
    """A backslash at the end of a line joins it with the next one, but not inside '...'."""
    if "\\\n" not in text:
        return text
    marks, _ = scan(text)
    kept, n = [], 0
    while n < len(text):
        if text[n] == "\\" and text[n + 1:n + 2] == "\n" and marks[n] == "\\":
            n += 2
            continue
        kept.append(text[n])
        n += 1
    return "".join(kept)


def _group_end(marks: str, i: int) -> int:
    end = i + 1
    while end < len(marks) and marks[end] == ")":
        end += 1
    return end


def _tokens(text: str, marks: str, first_line: int) -> list[_Token]:
    tokens: list[_Token] = []
    i, line, size = 0, first_line, len(text)
    while i < size:
        ch, is_plain = text[i], marks[i] == " "
        if is_plain and ch in _BLANKS:
            i += 1
            continue
        if is_plain and ch == "#":  # a comment starts only where a word would start
            end = text.find("\n", i)
            i = size if end < 0 else end
            continue
        if is_plain and ch in "(`":  # quote_map leaves a bracket that is never closed unmarked
            raise Unfinished
        op = _operator_at(text, i) if is_plain else ""
        if op:
            tokens.append(_Token(False, op, i, i + len(op), line))
            line += op == "\n"
            i += len(op)
            continue
        if marks[i] == "{":  # ( ... ) is a token of its own, as in bash: f() {  and  :(){
            end = _group_end(marks, i)
            tokens.append(_Token(True, text[i:end], i, end, line))
            line += text.count("\n", i, end)
            i = end
            continue
        start = i
        while i < size and not (marks[i] == " " and (text[i] in _BLANKS or text[i] in "(`" or _operator_at(text, i))):
            if marks[i] == "{" and not _ARRAY.fullmatch(text[start:i]):
                break
            i = _group_end(marks, i) if marks[i] == "{" else i + 1  # x=(a b) is one word
        tokens.append(_Token(True, text[start:i], start, i, line))
        line += text.count("\n", start, i)
    return tokens


class _Parser:
    def __init__(self, text: str, first_line: int, nesting: int):
        if nesting > MAX_NESTING:
            raise BashSyntaxError("maximum nesting level exceeded")
        self.text = _without_line_breaks(text)
        self.marks, is_quote_open = scan(self.text)
        if is_quote_open:
            raise Unfinished
        self.tokens = _tokens(self.text, self.marks, first_line)
        self.nesting = nesting
        self.level = 0  # { { if while ... inside each other: every level is a Python call deeper
        self.i = 0

    # ---------- looking at tokens ----------
    def peek(self) -> _Token | None:
        return self.tokens[self.i] if self.i < len(self.tokens) else None

    def take(self) -> _Token:
        token = self.peek()
        if token is None:
            raise Unfinished
        self.i += 1
        return token

    def at_word(self, *words: str) -> bool:
        token = self.peek()
        return token is not None and token.is_word and token.text in words

    def at_op(self, *ops: str) -> bool:
        token = self.peek()
        return token is not None and not token.is_word and token.text in ops

    def skip_newlines(self) -> None:
        while self.at_op("\n"):
            self.i += 1

    def unexpected(self) -> BashSyntaxError:
        token = self.peek()
        if token is None:
            return Unfinished()
        return BashSyntaxError(f"syntax error near unexpected token `{'newline' if token.text == chr(10) else token.text}'")

    def expect(self, word: str) -> None:
        if not self.at_word(word):
            raise self.unexpected()
        self.i += 1

    def is_group(self, token: _Token) -> bool:
        """( ... ) as one whole word. quote_map marks it as "{" followed by ")"."""
        marks = self.marks[token.start:token.end]
        return marks[:1] == "{" and marks[1:] == ")" * (len(marks) - 1)

    # ---------- grammar ----------
    def sequence(self, ends: frozenset[str] = frozenset(), may_be_empty: bool = False) -> Sequence:
        items: list[tuple[str, Pipeline]] = []
        joined_by = ""
        self.skip_newlines()
        while True:
            token = self.peek()
            if token is None or (token.is_word and token.text in ends) or self.at_op(*_ENDS_OF_ARM):
                break
            items += self.and_or(joined_by)
            if not self.at_op(";", "&", "\n"):
                break
            self.i += 1
            joined_by = ";"
            self.skip_newlines()
        if not items and not may_be_empty:
            raise self.unexpected()
        return Sequence(tuple(items))

    def and_or(self, joined_by: str) -> list[tuple[str, Pipeline]]:
        items = [(joined_by, self.pipeline())]
        while self.at_op("&&", "||"):
            op = self.take().text
            self.skip_newlines()
            items.append((op, self.pipeline()))
        return items

    def pipeline(self) -> Pipeline:
        negated = False
        while self.at_word("!"):
            self.i += 1
            negated = not negated
        commands = [self.command()]
        while self.at_op("|", "|&"):
            self.i += 1
            self.skip_newlines()
            commands.append(self.command())
        return Pipeline(tuple(commands), negated)

    def command(self) -> Node:
        self.level += 1
        try:
            if self.nesting + self.level > MAX_NESTING:
                raise BashSyntaxError("maximum nesting level exceeded")
            return self._command()
        finally:
            self.level -= 1

    def _command(self) -> Node:
        token = self.peek()
        if token is None:
            raise Unfinished
        if not token.is_word or token.text in _RESERVED:
            raise self.unexpected()
        compound = {"if": self.if_, "while": self.loop, "until": self.loop, "for": self.for_, "case": self.case,
                    "{": self.brace_group, "[[": self.test_brackets, "function": self.function}.get(token.text)
        if compound is not None:
            return compound()
        if self.is_group(token):
            return self.subshell()
        if self.is_function_start(token):
            return self.function()
        return self.simple()

    def simple(self) -> Simple:
        first = last = self.take()
        while (token := self.peek()) is not None and token.is_word:
            if self.is_group(token):
                raise self.unexpected()  # echo (a)
            last = self.take()
        return Simple(self.text[first.start:last.end], first.line)

    def redirects(self) -> str:
        """What follows a closing word:  done < file   } 2>/dev/null   ) > out"""
        first = self.peek()
        if first is None or not first.is_word:
            return ""
        last = first
        while (token := self.peek()) is not None and token.is_word:
            last = self.take()
        text = self.text[first.start:last.end]
        rest, _ = take_input(take_redirects(text)[0])
        if rest:
            raise BashSyntaxError(f"syntax error near unexpected token `{rest.split()[0]}'")
        return text

    def if_(self) -> If:
        self.i += 1
        branches = []
        while True:
            condition = self.sequence(frozenset({"then"}))
            self.expect("then")
            branches.append((condition, self.sequence(frozenset({"elif", "else", "fi"}))))
            if not self.at_word("elif"):
                break
            self.i += 1
        otherwise = None
        if self.at_word("else"):
            self.i += 1
            otherwise = self.sequence(frozenset({"fi"}))
        self.expect("fi")
        return If(tuple(branches), otherwise, self.redirects())

    def loop(self) -> Loop:
        until = self.take().text == "until"
        condition = self.sequence(frozenset({"do"}))
        self.expect("do")
        body = self.sequence(frozenset({"done"}))
        self.expect("done")
        return Loop(condition, body, until, self.redirects())

    def for_(self) -> For:
        self.i += 1
        name = self.take()
        if not name.is_word or not _NAME.fullmatch(name.text):
            raise BashSyntaxError(f"`{name.text}': not a valid identifier")
        self.skip_newlines()
        words = None
        if self.at_word("in"):
            self.i += 1
            first = last = None
            while (token := self.peek()) is not None and token.is_word:
                first, last = first or token, self.take()
            words = self.text[first.start:last.end] if first and last else ""
            if not self.at_op(";", "\n"):
                raise self.unexpected()
            self.i += 1
        elif self.at_op(";"):
            self.i += 1
        self.skip_newlines()
        self.expect("do")
        body = self.sequence(frozenset({"done"}))
        self.expect("done")
        return For(name.text, words, body, self.redirects())

    def case(self) -> Case:
        self.i += 1
        word = self.take()
        if not word.is_word:
            raise BashSyntaxError(f"syntax error near unexpected token `{word.text}'")
        self.skip_newlines()
        self.expect("in")
        self.skip_newlines()
        arms = []
        while not self.at_word("esac"):
            token = self.peek()
            if token is not None and self.is_group(token):  # (a|b) cmd ;;  the opening bracket is allowed
                self.i += 1
                patterns = token.text[1:-1].split("|")
            else:
                patterns = [self.pattern()]
                while self.at_op("|"):
                    self.i += 1
                    patterns.append(self.pattern())
                if not self.at_op(")"):
                    raise self.unexpected()
                self.i += 1
            body = self.sequence(frozenset({"esac"}), may_be_empty=True)
            if self.at_op(";;", ";&", ";;&"):
                end = self.take().text
            elif self.at_word("esac"):
                end = ";;"
            else:
                raise self.unexpected()
            arms.append((tuple(patterns), body, end))
            self.skip_newlines()
        self.i += 1
        return Case(word.text, tuple(arms), self.redirects())

    def pattern(self) -> str:
        token = self.take()
        if not token.is_word:
            raise BashSyntaxError(f"syntax error near unexpected token `{token.text}'")
        return token.text

    def brace_group(self) -> Group:
        self.i += 1
        body = self.sequence(frozenset({"}"}))
        self.expect("}")
        return Group(body, False, self.redirects())

    def subshell(self) -> Group:
        token = self.take()
        body = _parse(self.text[token.start + 1:token.end - 1], token.line, self.nesting + 1)
        return Group(body, True, self.redirects())

    def test_brackets(self) -> Simple:
        """[[ a && b ]]: the && inside belongs to the test, it does not join two commands."""
        first = last = self.take()
        while not (last.is_word and last.text == "]]"):
            last = self.take()
            if last.text == "\n":
                raise BashSyntaxError("syntax error in conditional expression")
        return Simple(self.text[first.start:last.end], first.line)

    def is_function_start(self, token: _Token) -> bool:
        """name() {   name () {   :(){"""
        following = self.tokens[self.i + 1] if self.i + 1 < len(self.tokens) else None
        return (following is not None and following.text == "()" and self.is_group(following)
                and _FUNCTION_NAME.fullmatch(token.text) is not None)

    def function(self) -> Function:
        token = self.take()
        if token.text == "function":
            token = self.take()
        name = token.text
        if not _FUNCTION_NAME.fullmatch(name):
            raise BashSyntaxError(f"`{name}': not a valid identifier")
        if self.at_word("()"):
            self.i += 1
        self.skip_newlines()
        start = self.peek()
        if start is None:
            raise Unfinished
        if isinstance(self.command(), Simple):
            raise BashSyntaxError(f"syntax error near unexpected token `{start.text}'")
        return Function(name, self.text[start.start:self.tokens[self.i - 1].end])


@lru_cache(maxsize=128)
def _parse(text: str, first_line: int, nesting: int) -> Sequence:
    parser = _Parser(text, first_line, nesting)
    sequence = parser.sequence(may_be_empty=True)
    if parser.peek() is not None:
        raise parser.unexpected()
    return sequence


def parse(text: str, first_line: int = 1) -> Sequence:
    """The same text gives the same tree, so a loop or a function is read only once."""
    return _parse(text, first_line, 0)
