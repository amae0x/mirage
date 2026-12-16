"""The fake shell. It reads what the attacker types into a tree (script.py), answers every plain command
with our own code (commands/) and joins the answers the way bash does: | && || ; > 2>&1, if, for, while, case.

Nothing is ever executed. If the LLM is switched on, it invents answers for commands we do not know."""

import asyncio
import fnmatch
import posixpath
import random
import re
import shlex
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from datetime import datetime, timezone

from . import llm
from .arithmetic import ArithmeticFailure, evaluate
from .commands import COMMANDS, PROGRAMS, Call, FileError, State
from .commands.base import MAX_INPUT_CHARS
from .commands.conditions import run_test
from .commands.system import assign, environment
from .config import Config
from .disk import build_disk
from .machine import GATEWAY, SHELL_PID, UPTIME_AT_START
from .parser import (BashSyntaxError, Redirect, assignment_end, expand_arithmetic, expand_variables, find_blocks,
                     quote_map, take_input, take_redirects, to_words)
from .persona import SYSTEM_PROMPT
from .script import Case, For, Function, Group, If, Loop, Node, Pipeline, Sequence, Simple, Unfinished, parse
from .session_log import EventLog

# Limits for one typed line. A script that calls itself or never stops must not keep our server busy.
MAX_STEPS = 1000  # plain commands and loop rounds
MAX_PARSED_CHARS = 400_000  # one typed line may run a long script many times
MAX_PENDING_CHARS = 16_384  # a program typed over many lines; each new line reads all of it again
MAX_BUSY_SECONDS = 1.0  # of our own work; the pauses of sleep and wget do not count
MAX_DEPTH = 6
MAX_DELAY = 5.0
MAX_GLOBS = 5
MAX_EXPANDED = 16_000  # characters in one command after $A and $(...) are opened
MAX_PIPE_CHARS = MAX_INPUT_CHARS  # between two commands of a pipe, and all a loop may print
_SIMPLE_EXPANSION = re.compile(r"\$(?:[A-Za-z_]\w*|[0-9?#$@*!-])")
MAX_FUNCTIONS = 50  # per session; a body is one line at most, so this keeps memory small

SHELLS = ("bash", "sh", "dash")
WRAPPERS = ("nohup", "exec", "command", "busybox", "time")
NOT_FOUND, NOT_ALLOWED = 127, 126
KEYWORDS = frozenset({"!", "[[", "]]", "case", "coproc", "do", "done", "elif", "else", "esac", "fi", "for", "function",
                      "if", "in", "select", "then", "time", "until", "while", "{", "}"})
SHELL_BUILTINS = frozenset({
    ".", ":", "[", "alias", "bg", "bind", "break", "builtin", "caller", "cd", "command", "compgen", "complete",
    "continue", "declare", "dirs", "disown", "echo", "enable", "eval", "exec", "exit", "export", "false", "fc", "fg",
    "getopts", "hash", "help", "history", "jobs", "kill", "let", "local", "logout", "mapfile", "popd", "printf",
    "pushd", "pwd", "read", "readarray", "readonly", "return", "set", "shift", "shopt", "source", "suspend", "test",
    "times", "trap", "true", "type", "typeset", "ulimit", "umask", "unalias", "unset", "wait"})

_USER_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}")
_VARIABLE_NAME = re.compile(r"[A-Za-z_]\w{0,63}")
_LET_ASSIGNMENT = re.compile(r"([A-Za-z_]\w{0,63})\s*([-+*/%]?)=(.*)", re.DOTALL)  # x=1  x+=2
_LET_STEP = re.compile(r"([A-Za-z_]\w{0,63})(\+\+|--)")  # x++  x--
_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=")
_COUNT = re.compile(r"[0-9]{1,9}")
_STARTED = datetime.now(timezone.utc)

Chunks = tuple[tuple[str, str], ...]


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class Output:
    """What a command printed, in the right order: (("err", "ls: ..."), ("out", "a.txt")).

    rest: what is left of stdin after `read` took a line from it; None if the command did not read."""

    chunks: Chunks = ()
    code: int = 0
    rest: str | None = None

    def text(self, stream: str) -> str:
        return "".join(text for name, text in self.chunks if name == stream)


@dataclass(frozen=True)
class _Jump:
    """break, continue or return was run: the loops and functions around it stop until it is used up."""

    kind: str
    levels: int = 1


class _Pids:
    """One machine has one pid counter: every new process gets a higher number than the one before.
    A bot that sees the same $$ in two new shells knows it is talking to a honeypot."""

    PID_MAX = 4_194_304  # Ubuntu's kernel.pid_max; after it Linux starts again from the bottom

    def __init__(self, last: int):
        self._last = last
        self._random = random.Random()

    def new(self, most: int = 3) -> int:
        """most: how many other processes may have started in between."""
        self._last += self._random.randint(1, most)
        if self._last >= self.PID_MAX:
            self._last = 1000 + self._random.randint(1, most)
        return self._last


_PIDS = _Pids(SHELL_PID)


def _keep(chunks: Chunks, more: Chunks) -> Chunks:
    """Joins what was printed, up to MAX_PIPE_CHARS: a loop that prints a big file again and again must not fill
    our memory. Nobody could see more anyway: the screen and every pipe are cut long before."""
    room = MAX_PIPE_CHARS - sum(len(text) for _, text in chunks)
    kept = []
    for stream, text in more:
        if room <= 0:
            break
        kept.append((stream, text[:room]))
        room -= len(text)
    return chunks + tuple(kept)


def _quote_expansions(text: str) -> str:
    """Inside [[ ]] bash neither splits nor drops $x, as if it were written "$x":  [[ -n $UNSET ]] is false."""
    marks = quote_map(text)
    blocks = {start: end for start, end, _ in find_blocks(text, "(") if text[start] == "$"}
    out, i = [], 0
    while i < len(text):
        end = blocks.get(i, i)
        if end == i and text[i] == "$" and marks[i] == " ":
            closing = text.find("}", i) if text.startswith("${", i) else -1
            simple = _SIMPLE_EXPANSION.match(text, i)
            end = closing + 1 if closing > 0 else simple.end() if simple else i
        out.append(f'"{text[i:end]}"' if end > i else text[i])
        i = max(end, i + 1)
    return "".join(out)


def _home_of(user: str) -> str:
    return "/root" if user == "root" else f"/home/{user}"


def _skip_flags(args: list[str]) -> list[str]:
    return args[next((n for n, arg in enumerate(args) if not arg.startswith("-")), len(args)):]


def _is_unfinished(text: str) -> bool:
    try:
        parse(text)
    except Unfinished:
        return True
    except BashSyntaxError:
        return False
    return False


class FakeShell:
    def __init__(self, cfg: Config, log: EventLog, session_id: str, user: str, client_ip: str = GATEWAY,
                 interactive: bool = True, clock: Callable[[], datetime] = utc_now):
        self.cfg = cfg
        self.log = log
        self.session_id = session_id
        self.interactive = interactive
        self.clock = clock
        user = user if _USER_NAME.fullmatch(user or "") else "root"
        home, now = _home_of(user), clock()
        pid = _PIDS.new(most=40)  # cron and other sessions start processes between two logins
        booted = _STARTED - UPTIME_AT_START
        disk = build_disk(cfg.hostname, user, home, now, PROGRAMS, booted, pid, client_ip)
        self.state = State(user=user, home=home, hostname=cfg.hostname, cwd=home, now=now, client_ip=client_ip,
                           booted=booted, fs=disk,
                           arg0="-bash" if interactive else "bash", shells=((pid, "bash"),), last_pid=pid)
        self.commands_run = 0
        self.last_code = 0
        self._pending = ""  # the first lines of a program that is not finished yet (if without fi)
        self._transcript: Chunks = ()  # (line, output), the LLM sees the end of it
        self._cache: dict[tuple[str, str, str], str] = {}  # the same question to the LLM gets the same answer
        self._llm_calls_left = cfg.max_llm_calls_per_session
        # where we are inside the program that runs now
        self._dialect = "bash"  # "dash" inside sh -c: its errors look different
        self._line = 1
        self._loops = 0
        self._calls = 0  # functions and sourced files: only there `return` works
        self._jump: _Jump | None = None
        self._frames: list[dict[str, str | None]] = []  # per running function: its local names, old values
        self._start_line()

    def _start_line(self) -> None:
        self._steps_left = MAX_STEPS
        self._chars_left = MAX_PARSED_CHARS
        self._delay_left = MAX_DELAY
        self._busy_from = time.monotonic()
        self._sources: set[str] = set()
        self._unknown: tuple[str, ...] = ()

    @property
    def finished(self) -> bool:
        return self.state.exited or self.commands_run >= self.cfg.max_commands_per_session

    def cancel(self) -> None:
        """Ctrl+C: bash forgets the unfinished program it was waiting for."""
        self._pending = ""

    def prompt(self) -> str:
        if self._pending:
            return "> "  # bash's PS2: the program is not finished yet
        cwd, home = self.state.cwd, self.state.home
        path = "~" + cwd[len(home):] if cwd == home or cwd.startswith(f"{home}/") else cwd
        return f"{self.state.user}@{self.state.hostname}:{path}{'#' if self.state.is_root else '$'} "

    # ---------- main entry ----------
    async def run(self, line: str, last: bool = False) -> str:
        """Answers one typed line and writes both the line and the answer to the log.

        A program cut in the middle (an if without fi, an open quote) waits for its next line, as in bash.
        last: no more lines will come (ssh host 'command')."""
        line = line[: self.cfg.max_command_length]
        self.commands_run += 1
        self._start_line()
        self.log.write(self.session_id, "command", cwd=self.state.cwd, input=line)
        self.state = replace(self.state, now=self.clock(), history=(*self.state.history, line))
        text, self._pending = (f"{self._pending}\n{line}" if self._pending else line), ""
        if not last and len(text) < MAX_PENDING_CHARS and _is_unfinished(text):
            self._pending = text
            self.log.write(self.session_id, "output", source="builtin", output="")
            return ""

        try:
            output = await self._run_line(text, "", to_screen=self.interactive, depth=0)
        except RecursionError:  # a bug of ours: the attacker must not see a Python traceback
            self.log.write(self.session_id, "bug", command=line[:200], error="RecursionError")
            output = Output(code=2)
        self._jump = None
        self.last_code = output.code
        screen = "".join(text for _, text in output.chunks)[: self.cfg.max_output_chars]

        self._transcript = (*self._transcript, (line, screen))[-self.cfg.llm_history:]
        unknown = {"unknown": list(self._unknown)} if self._unknown else {}
        self.log.write(self.session_id, "output", source="+".join(sorted(self._sources)) or "builtin",
                       output=screen[: self.cfg.max_logged_chars], **unknown)
        return screen

    @property
    def _must_stop(self) -> bool:
        too_slow = time.monotonic() - self._busy_from - (MAX_DELAY - self._delay_left) > MAX_BUSY_SECONDS
        return self.state.exited or self._jump is not None or self._steps_left <= 0 or too_slow

    # ---------- programs ----------
    async def _run_line(self, line: str, stdin: str, to_screen: bool, depth: int, first_line: int = 1) -> Output:
        line = line[: self.cfg.max_command_length]
        self._chars_left -= len(line)
        if self._chars_left < 0:
            return Output()
        try:
            program = parse(line, first_line)
        except BashSyntaxError as exc:
            return self._error(str(exc), 2)
        return await self._run_sequence(program, stdin, to_screen, depth)

    async def _run_sequence(self, sequence: Sequence, stdin: str, to_screen: bool, depth: int) -> Output:
        chunks: Chunks = ()
        code, rest = 0, None
        for joined_by, pipeline in sequence.items:
            if self._must_stop:
                break
            if (joined_by == "&&" and code != 0) or (joined_by == "||" and code == 0):
                continue
            output = await self._run_pipeline(pipeline, stdin if rest is None else rest, to_screen, depth)
            chunks, code = _keep(chunks, output.chunks), output.code
            rest = rest if output.rest is None else output.rest
            self.last_code = code
        return Output(chunks, code, rest)

    async def _run_pipeline(self, pipeline: Pipeline, stdin: str, to_screen: bool, depth: int) -> Output:
        """a | b | c: the output of one command is the stdin of the next one."""
        before = self.state
        errors: Chunks = ()
        output, rest = Output(), None
        commands = pipeline.commands
        for n, node in enumerate(commands):
            if self._steps_left <= 0:
                break
            is_last = n == len(commands) - 1
            typed = " | ".join(command.text for command in commands[: n + 1] if isinstance(command, Simple))
            output = await self._run_node(node, stdin, to_screen and is_last, depth, typed)
            rest = output.rest if n == 0 else rest
            if not is_last:
                stdin = output.text("out")[:MAX_PIPE_CHARS]
                errors += tuple(chunk for chunk in output.chunks if chunk[0] == "err")
        if len(commands) > 1:  # bash runs these in subshells: files stay changed, `cd` is forgotten
            self.state = replace(before, fs=self.state.fs)
        code = int(output.code == 0) if pipeline.negated else output.code
        return Output(errors + output.chunks, code, rest)

    async def _run_node(self, node: Node, stdin: str, to_screen: bool, depth: int, typed: str = "") -> Output:
        if isinstance(node, Simple):
            self._steps_left -= 1
            self._line = node.line
            return await self._run_command(node.text, stdin, to_screen, depth, typed or node.text)
        if isinstance(node, Function):
            learned = {**self.state.functions, node.name: node.body}
            self.state = replace(self.state, functions=dict(list(learned.items())[-MAX_FUNCTIONS:]))
            return Output()
        self._sources.add("builtin")
        runners = {Group: self._run_group, If: self._run_if, Loop: self._run_loop, For: self._run_for,
                   Case: self._run_case}
        run = runners[type(node)]
        redirects = expand_variables(node.redirects, self._variables(), self.state.args) if node.redirects else ""
        return await self._redirected(redirects, stdin, to_screen, lambda _, s, t: run(node, s, t, depth))

    async def _run_group(self, node: Group, stdin: str, to_screen: bool, depth: int) -> Output:
        if not node.subshell:
            return await self._run_sequence(node.body, stdin, to_screen, depth)
        return await self._in_subshell(lambda: self._run_sequence(node.body, stdin, to_screen, depth))

    async def _run_if(self, node: If, stdin: str, to_screen: bool, depth: int) -> Output:
        chunks: Chunks = ()
        for condition, body in node.branches:
            test = await self._run_sequence(condition, stdin, to_screen, depth)
            chunks = _keep(chunks, test.chunks)
            if self._must_stop:
                return Output(chunks, test.code)
            if test.code == 0:
                output = await self._run_sequence(body, stdin, to_screen, depth)
                return Output(_keep(chunks, output.chunks), output.code)
        if node.otherwise is None:
            return Output(chunks, 0)
        output = await self._run_sequence(node.otherwise, stdin, to_screen, depth)
        return Output(_keep(chunks, output.chunks), output.code)

    async def _run_loop(self, node: Loop, stdin: str, to_screen: bool, depth: int) -> Output:
        """while and until. `while read line; do ...; done < file` reads one line per round."""
        chunks: Chunks = ()
        code, rest = 0, None
        self._loops += 1
        try:
            while not self._must_stop:
                self._steps_left -= 1
                test = await self._run_sequence(node.condition, stdin if rest is None else rest, to_screen, depth)
                chunks, rest = _keep(chunks, test.chunks), rest if test.rest is None else test.rest
                signal = self._loop_signal()
                if signal == "break" or (not signal and (test.code == 0) == node.until):
                    break
                if signal == "continue":
                    continue
                output = await self._run_sequence(node.body, stdin if rest is None else rest, to_screen, depth)
                chunks, code, rest = _keep(chunks, output.chunks), output.code, rest if output.rest is None else output.rest
                if self._loop_signal() == "break":
                    break
        finally:
            self._loops -= 1
        return Output(chunks, code, rest)

    async def _run_for(self, node: For, stdin: str, to_screen: bool, depth: int) -> Output:
        words, chunks = (list(self.state.args), ()) if node.words is None else await self._expand_words(node.words, depth)
        code = 0
        self._loops += 1
        try:
            for word in words:
                if self._must_stop:
                    break
                self._steps_left -= 1
                self.state = replace(self.state, env={**self.state.env, node.name: word})
                output = await self._run_sequence(node.body, stdin, to_screen, depth)
                chunks, code = _keep(chunks, output.chunks), output.code
                if self._loop_signal() == "break":
                    break
        finally:
            self._loops -= 1
        return Output(chunks, code)

    async def _run_case(self, node: Case, stdin: str, to_screen: bool, depth: int) -> Output:
        words, chunks = await self._expand_words(node.word, depth, glob=False)
        subject = " ".join(words)
        variables = self._variables()
        code, falls_through = 0, False
        for patterns, body, end in node.arms:
            if not falls_through and not any(fnmatch.fnmatchcase(subject, self._pattern(pattern, variables))
                                             for pattern in patterns):
                continue
            output = await self._run_sequence(body, stdin, to_screen, depth)
            chunks, code = _keep(chunks, output.chunks), output.code
            falls_through = end == ";&"
            if end == ";;" or self._must_stop:
                break
        return Output(chunks, code)

    def _pattern(self, pattern: str, variables: dict[str, str]) -> str:
        try:
            return "".join(to_words(expand_variables(pattern, variables, self.state.args))) or ""
        except BashSyntaxError:
            return pattern

    def _loop_signal(self) -> str:
        """After a part of a loop ran: "break", "continue" or "" (go on)."""
        jump = self._jump
        if jump is None:
            return ""
        if jump.kind == "return":
            return "break"  # leave the loop, the function around it uses the jump up
        if jump.levels > 1:
            self._jump = replace(jump, levels=jump.levels - 1)
            return "break"  # break 2: this loop ends too, the one around it gets the rest
        self._jump = None
        return jump.kind

    async def _expand_words(self, text: str, depth: int, glob: bool = True) -> tuple[list[str], Chunks]:
        """The words after `for x in` or `case`, with $A, $(...) and *.sh opened."""
        text, errors = await self._substitute(text, depth)
        variables = self._variables()
        try:
            text = expand_variables(expand_arithmetic(text, variables), variables, self.state.args)[:MAX_EXPANDED]
            return (self._words(text) if glob else to_words(text)), errors
        except BashSyntaxError as exc:
            return [], errors + self._error(str(exc), 1).chunks

    # ---------- one plain command ----------
    async def _run_command(self, text: str, stdin: str, to_screen: bool, depth: int, typed: str) -> Output:
        is_test = text.lstrip().startswith("[[")  # inside [[ ]] bash opens no *, and < > compare words
        text, errors = await self._substitute(_quote_expansions(text) if is_test else text, depth)
        variables = self._variables()
        try:
            text = expand_arithmetic(text, variables)
        except BashSyntaxError as exc:  # bash does not run the command, $? becomes 1
            return Output(errors + self._error(str(exc), 1).chunks, 1)
        text = expand_variables(text, variables, self.state.args)[:MAX_EXPANDED]

        async def launch(command: str, stdin: str, to_screen: bool) -> Output:
            try:
                words = to_words(command) if is_test else self._words(command)
            except BashSyntaxError as exc:
                return self._error(str(exc), 2)
            return await self._launch(words, stdin, to_screen, depth, typed)

        output = await (launch(text, stdin, to_screen) if is_test else self._redirected(text, stdin, to_screen, launch))
        return Output(errors + output.chunks, output.code, output.rest)

    def _variables(self) -> dict[str, str]:
        """$HOME and the others, plus $? $$ $0 $# $@ $* $1 $2 ..."""
        args = self.state.args
        return {**environment(self.state), "?": str(self.last_code), "$": str(self.state.pid), "0": self.state.arg0,
                "#": str(len(args)), "@": " ".join(args), "*": " ".join(args),
                **{str(n): arg for n, arg in enumerate(args, 1)}}

    async def _substitute(self, text: str, depth: int) -> tuple[str, Chunks]:
        """echo $(id -u)  ->  echo 0.   A=$(uname -a) keeps the spaces, as in bash."""
        errors: Chunks = ()
        marks = quote_map(text)
        assigning = assignment_end(text, marks)
        result, last = "", 0
        for start, end, inside in find_blocks(text, "(["):
            output = await self._subshell(inside, "", False, depth)
            answer = output.text("out").rstrip("\n")[:MAX_EXPANDED]
            if marks[start] == "[":
                answer = re.sub(r'([\\"$`])', r"\\\1", answer)
            elif start < assigning:
                answer = shlex.quote(answer) if answer else ""
            else:
                answer = " ".join(map(shlex.quote, answer.split()))
            result += text[last:start] + answer
            last = end
            errors += tuple(chunk for chunk in output.chunks if chunk[0] == "err")
        return result + text[last:], errors

    async def _in_subshell(self, run: Callable[[], Awaitable[Output]]) -> Output:
        """( ... ) and $(...): files stay changed, but cd, variables, exit, break and return stay inside."""
        before, loops, calls = self.state, self._loops, self._calls
        output = await run()
        self.state = replace(before, fs=self.state.fs)
        self._jump, self._loops, self._calls = None, loops, calls
        return output

    async def _subshell(self, text: str, stdin: str, to_screen: bool, depth: int) -> Output:
        return await self._in_subshell(lambda: self._nested(text, stdin, to_screen, depth, self._line))

    def _words(self, text: str) -> list[str]:
        """Cuts a command into words and opens ~ and *.sh"""
        has_glob = any(ch in "*?[" and mark == " " for ch, mark in zip(text, quote_map(text)))
        words = [self.state.home + word[1:] if word == "~" or word.startswith("~/") else word
                 for word in to_words(text)]
        globs = [word for word in words if re.search(r"[*?]|\[.*\]", word)][:MAX_GLOBS] if has_glob else []
        found = {word: self.state.fs.glob(self.state.cwd, word) for word in globs}
        return [name for word in words for name in (found.get(word) or [word])]

    # ---------- redirects ----------
    async def _redirected(self, text: str, stdin: str, to_screen: bool,
                          run: Callable[[str, str, bool], Awaitable[Output]]) -> Output:
        """Takes  < file  > file  2>&1  out of text, runs the rest with them, as bash does around any command."""
        text, redirects = take_redirects(text)
        text, input_file = take_input(text)
        name = input_file  # the file to blame if something goes wrong
        places = {"out": "&1", "err": "&2"}
        try:
            if input_file:
                stdin = self.state.read(input_file)
            for redirect in redirects:
                name = redirect.target
                places = {**places, **self._open(redirect, places)}
        except FileError as exc:
            return self._error(f"{name}: {exc}", 1)
        output = await run(text, stdin, to_screen and places["out"] == "&1")
        output = self._send(output, places) if redirects else output
        return replace(output, rest=None) if input_file else output

    def _open(self, redirect: Redirect, places: dict[str, str]) -> dict[str, str]:
        """Creates the file (as bash does, before the command starts) and says where the text must go."""
        if redirect.target in ("&1", "&2"):
            goal = places["out" if redirect.target == "&1" else "err"]
        else:
            goal = self.state.path(redirect.target)
            self.state = self.state.write(goal, "", append=redirect.append)
        streams = ("out", "err") if redirect.stream == "both" else (redirect.stream,)
        return {stream: goal for stream in streams}

    def _send(self, output: Output, places: dict[str, str]) -> Output:
        left: Chunks = ()
        for stream, text in output.chunks:
            goal = places[stream]
            if goal in ("&1", "&2"):
                left += (("out" if goal == "&1" else "err", text),)
                continue
            try:
                self.state = self.state.write(goal, text, append=True)
            except FileError as exc:
                return Output((*left, ("err", f"{self._label}: {goal}: {exc}\n")), 1, output.rest)
        return Output(left, output.code, output.rest)

    # ---------- one command ----------
    async def _launch(self, words: list[str], stdin: str, to_screen: bool, depth: int, typed: str) -> Output:
        if depth > MAX_DEPTH:
            return Output(code=NOT_ALLOWED)
        split = next((n for n, word in enumerate(words) if not _ASSIGNMENT.match(word)), len(words))
        if split == len(words):  # nothing but A=1 B=2
            return (await self._answer("export", words, "", False) if words else None) or Output()
        assigned = dict(word.split("=", 1) for word in words[:split])
        path, *args = words[split:]
        if path in self.state.functions:
            return await self._call_function(path, args, stdin, to_screen, depth)
        name = self._program(path)
        if name is None:
            return await self._run_file(path, args, stdin, to_screen, depth)
        if name in PROGRAMS and self.state.fs.get(f"/usr/bin/{name}") is None:  # somebody deleted it
            return self._not_found(name)
        if name == "command" and args[:1] in (["-v"], ["-V"]):
            return self._describe(args[1:], "short" if args[0] == "-v" else "long", "command")
        if name in WRAPPERS:
            rest = _skip_flags(args)
            if name == "busybox" and rest and rest[0] not in PROGRAMS:
                # the Mirai botnet runs "busybox MIRAI" and looks for exactly this answer to spot honeypots
                return Output((("err", f"{rest[0]}: applet not found\n"),), NOT_FOUND)
            return await self._launch(rest, stdin, to_screen, depth + 1, typed)
        own = await self._own_builtin(name, args, assigned, stdin, to_screen, depth)
        if own is not None:
            return own
        if name in SHELLS or name in ("source", "."):
            return await self._start_shell(name, args, stdin, to_screen, depth)
        if name == "sudo":
            return await self._sudo(args, stdin, to_screen, depth, typed)
        if name == "su":
            return await self._su(args, stdin, to_screen, depth)
        answer = await self._answer(name, args, stdin, to_screen)
        return answer if answer is not None else await self._improvise(name, typed, is_known=name in PROGRAMS)

    async def _own_builtin(self, name: str, args: list[str], assigned: dict[str, str], stdin: str, to_screen: bool,
                           depth: int) -> Output | None:
        """The builtins that need the shell itself, not only the state: loops, functions, stdin."""
        if name in ("break", "continue"):
            return self._loop_jump(name, args)
        if name == "return":
            return self._return(args)
        if name == "read":
            return self._read(args, stdin, assigned)
        if name == "eval":
            return await self._nested(" ".join(args), stdin, to_screen, depth, self._line)
        if name == "type":
            return self._describe(_skip_flags(args), "word" if "-t" in args else "long", "type")
        if name in ("test", "[", "[["):
            code, problem = run_test(self.state, name, args)
            return self._error(f"{name}: {problem}", code) if problem else Output(code=code)
        if name in ("local", "declare", "typeset", "readonly"):
            return await self._declare(name, args)
        if name == "let":
            return self._let(args)
        return None

    async def _declare(self, name: str, args: list[str]) -> Output:
        """local a=1 b: a and b belong to the function and get their old values back when it ends.
        declare and typeset inside a function do the same (without -g); readonly is only an assignment here."""
        if name == "local" and not self._frames:
            return self._error("local: can only be used in a function", 1)
        words = [arg for arg in args if not arg.startswith(("-", "+"))]
        if not words:
            return await self._answer("export", [], "", True) or Output()
        is_local = bool(self._frames) and name != "readonly" and "-g" not in args
        values: dict[str, str | None] = {}
        for word in words:
            variable, has_value, value = word.partition("=")
            if not _VARIABLE_NAME.fullmatch(variable):
                return self._error(f"{name}: `{word}': not a valid identifier", 1)
            is_new_local = is_local and variable not in self._frames[-1]
            if is_new_local:
                self._frames[-1][variable] = self.state.env.get(variable)
            values[variable] = value if has_value else None if is_new_local else self.state.env.get(variable)
        self._set_variables(values)
        return Output()

    def _set_variables(self, values: dict[str, str | None]) -> None:
        """None removes the variable."""
        self.state = replace(self.state, env=assign(self.state.env, values))

    def _let(self, args: list[str]) -> Output:
        """let x=2+3 y=x*2 c++: the exit code is 1 when the last value is 0."""
        if not args:
            return self._error("let: expression expected", 1)
        value = 0
        for arg in args:
            assignment = _LET_ASSIGNMENT.fullmatch(arg)
            step = _LET_STEP.fullmatch(arg)
            try:
                if assignment:
                    name, operator, expression = assignment.groups()
                    value = evaluate(f"{name} {operator} ({expression})" if operator else expression, self._variables())
                    self._set_variables({name: str(value)})
                elif step:
                    value = evaluate(step[1], self._variables())
                    self._set_variables({step[1]: str(value + (1 if step[2] == "++" else -1))})
                else:
                    value = evaluate(arg, self._variables())
            except ArithmeticFailure as exc:
                return self._error(f"let: {arg}: {exc}", 1)
        return Output(code=0 if value else 1)

    def _loop_jump(self, name: str, args: list[str]) -> Output:
        self._sources.add("builtin")
        if not self._loops:
            return self._error(f"{name}: only meaningful in a `for', `while', or `until' loop", 0)
        if args and not (_COUNT.fullmatch(args[0]) and int(args[0]) > 0):
            return self._error(f"{name}: {args[0]}: loop count out of range", 1)
        self._jump = _Jump(name, min(int(args[0]) if args else 1, self._loops))
        return Output()

    def _return(self, args: list[str]) -> Output:
        self._sources.add("builtin")
        if not self._calls:
            return self._error("return: can only `return' from a function or sourced script", 1)
        self._jump = _Jump("return")
        return Output(code=int(args[0]) % 256 if args and _COUNT.fullmatch(args[0]) else self.last_code)

    def _read(self, args: list[str], stdin: str, assigned: dict[str, str]) -> Output:
        """read -r a b: takes one line of stdin. The rest of stdin stays for the next read."""
        self._sources.add("builtin")
        names, flags, n = [], "", 0
        while n < len(args):
            arg = args[n]
            if arg.startswith("-") and len(arg) > 1:
                flags += arg[1:]
                n += 2 if arg[-1] in "ptndau" else 1  # these letters take a value
            else:
                names.append(arg)
                n += 1
        bad = next((name for name in names if not re.fullmatch(r"[A-Za-z_]\w*", name)), None)
        if bad is not None:
            return self._error(f"read: `{bad}': not a valid identifier", 1)
        end = stdin.find("\n")
        line, rest = (stdin, "") if end < 0 else (stdin[:end], stdin[end + 1:])
        code = 0 if end >= 0 else 1  # the last line without "\n" is read, but read says "no more"
        if "r" not in flags:
            line = re.sub(r"\\(.)", r"\1", line)
        if names:
            separators = assigned.get("IFS", self.state.env.get("IFS", " \t\n"))
            line = line.strip("".join(ch for ch in separators if ch in " \t\n"))
            parts = re.split(f"[{re.escape(separators)}]+", line, maxsplit=len(names) - 1) if separators else [line]
            values = {name: parts[i] if i < len(parts) else "" for i, name in enumerate(names)}
        else:
            values = {"REPLY": line}
        self.state = replace(self.state, env={**self.state.env, **values})
        return Output(code=code, rest=rest)

    def _describe(self, names: list[str], style: str, who: str) -> Output:
        """command -v X (style "short"), command -V X and type X (style "long")."""
        self._sources.add("builtin")
        out, errors, found = "", (), 0
        for name in names:
            kind, where = self._kind_of(name)
            if not kind:
                errors += self._error(f"{who}: {name}: not found", 1).chunks if style == "long" else ()
                continue
            found += 1
            if style == "short":
                out += f"{where or name}\n"
            elif style == "word":  # type -t
                out += f"{kind}\n"
            elif kind == "file":
                out += f"{name} is {where}\n"
            elif kind == "function":
                out += f"{name} is a function\n{name} () \n{self.state.functions[name]}\n"
            else:
                out += f"{name} is a shell {kind}\n"
        code = 0 if names and found == len(names) else 1
        return Output(errors + ((("out", out),) if out else ()), code)

    def _kind_of(self, name: str) -> tuple[str, str]:
        if name in self.state.functions:
            return "function", ""
        if name in KEYWORDS:
            return "keyword", ""
        if name in SHELL_BUILTINS:
            return "builtin", ""
        if "/" in name:
            node = self.state.fs.get(self.state.path(name))
            return ("file", name) if node is not None and not node.is_dir and "x" in node.mode else ("", "")
        if self.state.fs.get(f"/usr/bin/{name}") is not None:
            return "file", f"/usr/bin/{name}"
        return "", ""

    def _program(self, path: str) -> str | None:
        """Example: ls or /bin/ls  ->  ls.  Other paths, like ./x.sh, give None."""
        if "/" not in path:
            return path
        full = self.state.path(path)
        is_program = posixpath.dirname(full) == "/usr/bin" and self.state.fs.get(full) is not None
        return posixpath.basename(full) if is_program else None

    async def _answer(self, name: str, args: list[str], stdin: str, to_screen: bool) -> Output | None:
        """Asks our own code. None means that it does not know this command or these arguments."""
        command = COMMANDS.get(name)
        if command is None:
            return None
        self.state = replace(self.state, last_pid=_PIDS.new())  # every command is a new process, ps shows its pid
        try:
            result = command(self.state, Call(name, tuple(args), stdin, to_screen))
        except Exception as exc:  # a bug in one command must not show the attacker that this is Python
            self.log.write(self.session_id, "bug", command=name, args=args, error=repr(exc))
            return None
        if result is None:
            return None
        self._sources.add("builtin")
        self.state = result.state or self.state
        for url in result.urls:
            self.log.write(self.session_id, "download", command=name, url=url)
        delay = min(result.delay, self._delay_left)
        self._delay_left -= delay
        await asyncio.sleep(delay)
        error = re.sub(r"(?m)^-bash:", f"{self._label}:", result.err)  # every line: printf may complain twice
        return Output(tuple(chunk for chunk in (("err", error), ("out", result.out)) if chunk[1]), result.code)

    # ---------- commands that start other commands ----------
    async def _nested(self, text: str, stdin: str, to_screen: bool, depth: int, first_line: int = 1) -> Output:
        self._sources.add("builtin")
        if depth >= MAX_DEPTH:
            return Output(code=NOT_ALLOWED)
        return await self._run_line(text, stdin, to_screen, depth + 1, first_line)

    async def _run_file(self, path: str, args: list[str], stdin: str, to_screen: bool, depth: int) -> Output:
        """./x.sh a b  A "downloaded" file is empty inside, so it silently does nothing."""
        try:
            node = self.state.find(path)
        except FileError as exc:
            text = "not found" if self._dialect == "dash" and "No such" in str(exc) else str(exc)
            return self._error(f"{path}: {text}", NOT_FOUND)
        if node.is_dir:
            return self._error(f"{path}: Is a directory", NOT_ALLOWED)
        if "x" not in node.mode:
            return self._error(f"{path}: Permission denied", NOT_ALLOWED)
        dialect = "dash" if re.match(r"#!\s*/(usr/)?bin/(sh|dash)\b", node.text) else "bash"
        return await self._child_shell(posixpath.basename(path), node.text, path, args, stdin, to_screen, depth,
                                       dialect)

    async def _start_shell(self, name: str, args: list[str], stdin: str, to_screen: bool, depth: int) -> Output:
        """bash -c "..." a b, bash x.sh a b and ... | bash start a new shell; source x.sh runs in ours."""
        self._sources.add("builtin")
        is_new = name in SHELLS
        dialect = "bash" if name == "bash" else "dash"
        for n, arg in enumerate(args):
            if arg.startswith("-") and not arg.startswith("--") and "c" in arg:
                extra = args[n + 2:]  # sh -c 'echo $0 $1' zero one
                text = " ".join(args[n + 1:n + 2])
                return await self._child_shell(name, text, (extra or [name])[0], extra[1:], stdin, to_screen, depth,
                                               dialect)
            if arg.startswith("-"):
                continue
            try:
                node = self.state.find(arg)
                text = "" if node.fake_size is not None else self.state.read(arg)
            except FileError as exc:
                return Output((("err", f"{name}: {arg}: {exc}\n"),), NOT_FOUND)
            if is_new:
                return await self._child_shell(name, text, arg, args[n + 1:], stdin, to_screen, depth, dialect)
            return await self._with_args(text, tuple(args[n + 1:]) or None, stdin, to_screen, depth)
        if is_new:
            return await self._child_shell(name, stdin, name, [], "", to_screen, depth, dialect)
        return await self._with_args(stdin, None, "", to_screen, depth)

    async def _child_shell(self, name: str, text: str, arg0: str, args: list[str], stdin: str, to_screen: bool,
                           depth: int, dialect: str = "bash") -> Output:
        """A new process with its own $$, $0 and $1. Like a subshell, it cannot change our cd, variables or exit."""
        before, saved = self.state, (self._dialect, self._line, self._loops, self._calls)
        self.state = replace(before, shells=(*before.shells, (_PIDS.new(), name[:15])), arg0=arg0, args=tuple(args))
        self._dialect, self._loops, self._calls = dialect, 0, 0
        output = await self._in_subshell(lambda: self._nested(text, stdin, to_screen, depth))
        self.state = replace(before, fs=self.state.fs)
        self._dialect, self._line, self._loops, self._calls = saved
        return output

    async def _call_function(self, name: str, args: list[str], stdin: str, to_screen: bool, depth: int) -> Output:
        """Runs the body; the names it made `local` get their old values back afterwards."""
        self._frames.append({})
        try:
            return await self._with_args(self.state.functions[name], tuple(args), stdin, to_screen, depth)
        finally:
            self._set_variables(self._frames.pop())

    async def _with_args(self, text: str, args: tuple[str, ...] | None, stdin: str, to_screen: bool,
                         depth: int) -> Output:
        """A function call or `source x.sh a b`: runs in our shell, only $1 $2 ... are its own. `return` ends it."""
        before, line = self.state.args, self._line
        self.state = replace(self.state, args=before if args is None else args)
        self._calls += 1
        try:
            output = await self._nested(text, stdin, to_screen, depth)
        finally:
            self._calls -= 1
            self._line = line
        if self._jump is not None and self._jump.kind == "return":
            self._jump = None
        self.state = replace(self.state, args=before)
        return output

    async def _sudo(self, args: list[str], stdin: str, to_screen: bool, depth: int, typed: str) -> Output:
        """We let everybody use sudo: the more they do, the more we learn."""
        self._sources.add("builtin")
        rest = _skip_flags(args[2:] if args[:1] == ["-u"] else args)
        if not rest and {"-i", "-s"} & set(args):
            return self._become("root", moves_home=True)
        if not rest:
            text = (f"User {self.state.user} may run the following commands on {self.state.hostname}:\n"
                    "    (ALL : ALL) NOPASSWD: ALL\n")
            return Output((("out", text),)) if "-l" in args else Output(code=1)
        if rest[0] in SHELLS and len(rest) == 1 and not stdin:
            return self._become("root", moves_home=False)
        before = self.state
        self.state = replace(before, user="root", home="/root")
        output = await self._launch(rest, stdin, to_screen, depth + 1, typed)
        if rest[0] != "su":
            self.state = replace(self.state, user=before.user, home=before.home)
        return output

    async def _su(self, args: list[str], stdin: str, to_screen: bool, depth: int) -> Output:
        self._sources.add("builtin")
        if not self.state.is_root:
            return Output((("err", "Password: \nsu: Authentication failure\n"),), 1)
        line = args[args.index("-c") + 1:][:1] if "-c" in args else []
        user = next((arg for arg in args if not arg.startswith("-") and arg not in line), "root")
        accounts = self.state.fs.get("/etc/passwd")
        if accounts is None or f"\n{user}:" not in f"\n{accounts.text}":
            text = f"su: user {user} does not exist or the user entry does not contain all the required fields\n"
            return Output((("err", text),), 1)
        before = self.state
        self._become(user, moves_home="-" in args or "-l" in args)
        if not line:
            return Output()
        output = await self._nested(line[0], stdin, to_screen, depth)
        self.state = replace(self.state, user=before.user, home=before.home, cwd=before.cwd)
        return output

    def _become(self, user: str, moves_home: bool) -> Output:
        home = _home_of(user)
        self.state = replace(self.state, user=user, home=home, cwd=home if moves_home else self.state.cwd)
        return Output()

    # ---------- errors and everything we do not know ----------
    @property
    def _label(self) -> str:
        """How bash (or dash, which is /bin/sh on Ubuntu) starts an error:  -bash:  bash: line 3:  sh: 3:"""
        if self._dialect == "dash":
            return f"{self.state.arg0}: {self._line}"
        if len(self.state.shells) > 1 or not self.interactive:
            return f"{self.state.arg0}: line {self._line}"
        return "-bash"

    def _error(self, text: str, code: int) -> Output:
        return Output((("err", f"{self._label}: {text}\n"),), code)

    def _not_found(self, name: str) -> Output:
        return self._error(f"{name}: {'not found' if self._dialect == 'dash' else 'command not found'}", NOT_FOUND)

    async def _improvise(self, name: str, typed: str, is_known: bool) -> Output:
        self._unknown += (name,)
        answer = await self._ask_llm(typed) if self.cfg.llm_enabled else None
        if answer is not None:
            return Output((("out", answer),) if answer else (), NOT_FOUND if "command not found" in answer else 0)
        self._sources.add("unknown")
        return Output() if is_known else self._not_found(name)

    async def _ask_llm(self, typed: str) -> str | None:
        """Returns None if the model failed. Failures are not cached, so the next try can work."""
        key = (self.state.user, self.state.cwd, typed)
        if key in self._cache:
            self._sources.add("cache")
            return self._cache[key]
        if self._llm_calls_left <= 0:
            return None
        self._llm_calls_left -= 1
        system = SYSTEM_PROMPT.format(hostname=self.state.hostname, user=self.state.user, cwd=self.state.cwd)
        past = [message for line, screen in self._transcript for message in (
            {"role": "user", "content": line[: self.cfg.llm_context_chars]}, {"role": "assistant", "content": screen[: self.cfg.llm_context_chars]})]
        messages = [{"role": "system", "content": system}, *past, {"role": "user", "content": typed}]
        try:
            answer = (await llm.chat(self.cfg, messages)).strip("\n")
        except llm.LLMError as exc:
            self.log.write(self.session_id, "llm_error", error=str(exc))
            return None
        self._sources.add("llm")
        self._cache[key] = f"{answer}\n" if answer else ""
        return self._cache[key]
