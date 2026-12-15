"""The fake shell. It takes one line, cuts it into commands (parser.py), answers each of them
with our own code (commands/) and joins the pieces the way bash does: | && || ; > 2>&1.

Nothing is ever executed. If the LLM is switched on, it invents answers for commands we do not know."""

import asyncio
import posixpath
import random
import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime, timezone

from . import llm
from .commands import COMMANDS, PROGRAMS, Call, FileError, State
from .commands.system import environment
from .config import Config
from .disk import build_disk
from .machine import GATEWAY, SHELL_PID, UPTIME_AT_START
from .parser import (BashSyntaxError, Redirect, Step, expand_arithmetic, expand_variables, find_blocks, is_script,
                     quote_map, split_line, take_functions, take_input, take_redirects, to_words)
from .persona import SYSTEM_PROMPT
from .session_log import EventLog
from .vfs import MAX_FILE_CHARS

# Limits for one typed line. A script that calls itself must not keep our server busy.
MAX_STEPS = 200
MAX_PARSED_CHARS = 40_000  # one typed line may run a long script many times
MAX_DEPTH = 6
MAX_DELAY = 5.0
MAX_GLOBS = 5
MAX_EXPANDED = 16_000  # characters in one command after $A and $(...) are opened
MAX_FUNCTIONS = 50  # per session; a body is one line at most, so this keeps memory small

SHELLS = ("bash", "sh", "dash")
WRAPPERS = ("nohup", "exec", "command", "busybox", "time", "eval")
NOT_FOUND, NOT_ALLOWED = 127, 126

_USER_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}")
_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=")
_STARTED = datetime.now(timezone.utc)

Chunks = tuple[tuple[str, str], ...]


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class Output:
    """What a command printed, in the right order: (("err", "ls: ..."), ("out", "a.txt"))."""

    chunks: Chunks = ()
    code: int = 0

    def text(self, stream: str) -> str:
        return "".join(text for name, text in self.chunks if name == stream)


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


def _home_of(user: str) -> str:
    return "/root" if user == "root" else f"/home/{user}"


def _skip_flags(args: list[str]) -> list[str]:
    return args[next((n for n, arg in enumerate(args) if not arg.startswith("-")), len(args)):]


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
        self.state = State(user=user, home=home, hostname=cfg.hostname, cwd=home, now=now, client_ip=client_ip,
                           booted=_STARTED - UPTIME_AT_START, fs=build_disk(cfg.hostname, user, home, now, PROGRAMS),
                           arg0="-bash" if interactive else "bash", shells=((pid, "bash"),), last_pid=pid)
        self.commands_run = 0
        self.last_code = 0
        self._transcript: Chunks = ()  # (line, output), the LLM sees the end of it
        self._cache: dict[tuple[str, str, str], str] = {}  # the same question to the LLM gets the same answer
        self._llm_calls_left = cfg.max_llm_calls_per_session
        self._start_line()

    def _start_line(self) -> None:
        self._steps_left = MAX_STEPS
        self._chars_left = MAX_PARSED_CHARS
        self._delay_left = MAX_DELAY
        self._sources: set[str] = set()
        self._unknown: tuple[str, ...] = ()

    @property
    def finished(self) -> bool:
        return self.state.exited or self.commands_run >= self.cfg.max_commands_per_session

    def prompt(self) -> str:
        cwd, home = self.state.cwd, self.state.home
        path = "~" + cwd[len(home):] if cwd == home or cwd.startswith(f"{home}/") else cwd
        return f"{self.state.user}@{self.state.hostname}:{path}{'#' if self.state.is_root else '$'} "

    # ---------- main entry ----------
    async def run(self, line: str) -> str:
        """Answers one typed line and writes both the line and the answer to the log."""
        line = line[: self.cfg.max_command_length]
        self.commands_run += 1
        self._start_line()
        self.log.write(self.session_id, "command", cwd=self.state.cwd, input=line)
        self.state = replace(self.state, now=self.clock(), history=(*self.state.history, line))

        output = await self._run_line(line, "", to_screen=self.interactive, depth=0)
        self.last_code = output.code
        screen = "".join(text for _, text in output.chunks)[: self.cfg.max_output_chars]

        self._transcript = (*self._transcript, (line, screen))[-self.cfg.llm_history:]
        unknown = {"unknown": list(self._unknown)} if self._unknown else {}
        self.log.write(self.session_id, "output", source="+".join(sorted(self._sources)) or "builtin",
                       output=screen[: self.cfg.max_logged_chars], **unknown)
        return screen

    # ---------- lines and pipelines ----------
    async def _run_line(self, line: str, stdin: str, to_screen: bool, depth: int) -> Output:
        line = line[: self.cfg.max_command_length]
        self._chars_left -= len(line)
        if self._chars_left < 0:
            return Output()
        line, functions = take_functions(line)
        if functions:
            learned = {**self.state.functions, **dict(functions)}
            self.state = replace(self.state, functions=dict(list(learned.items())[-MAX_FUNCTIONS:]))
        if is_script(line):
            return await self._improvise("script", line, is_known=True)
        try:
            steps = split_line(line)
        except BashSyntaxError as exc:
            return self._error(str(exc), 2)
        chunks: Chunks = ()
        code = 0
        for step in steps:
            if self.state.exited or self._steps_left <= 0:
                break
            if (step.joined_by == "&&" and code != 0) or (step.joined_by == "||" and code == 0):
                continue
            output = await self._run_pipeline(step, stdin, to_screen, depth)
            chunks, code = chunks + output.chunks, output.code
            self.last_code = code
        return Output(chunks, code)

    async def _run_pipeline(self, step: Step, stdin: str, to_screen: bool, depth: int) -> Output:
        """a | b | c: the output of one command is the stdin of the next one."""
        before = self.state
        errors: Chunks = ()
        output = Output()
        for n, text in enumerate(step.commands):
            if self._steps_left <= 0:
                break
            self._steps_left -= 1
            is_last = n == len(step.commands) - 1
            typed = " | ".join(step.commands[: n + 1])
            output = await self._run_command(text, stdin, to_screen and is_last, depth, typed)
            if not is_last:
                stdin = output.text("out")[:MAX_FILE_CHARS]
                errors += tuple(chunk for chunk in output.chunks if chunk[0] == "err")
        if len(step.commands) > 1:  # bash runs these in subshells: files stay changed, `cd` is forgotten
            self.state = replace(before, fs=self.state.fs)
        return Output(errors + output.chunks, output.code)

    async def _run_command(self, text: str, stdin: str, to_screen: bool, depth: int, typed: str) -> Output:
        variables = {**environment(self.state), **self._specials()}
        text, errors = await self._substitute(text, depth)
        try:
            text = expand_arithmetic(text, variables)
        except BashSyntaxError as exc:  # bash does not run the command, $? becomes 1
            return Output(errors + self._error(str(exc), 1).chunks, 1)
        text, redirects = take_redirects(expand_variables(text, variables)[:MAX_EXPANDED])
        text, input_file = take_input(text)
        group = find_blocks(text, "{")[:1] if text.startswith("(") else []
        name = input_file  # the file to blame if something goes wrong
        places = {"out": "&1", "err": "&2"}
        try:
            words = [] if group else self._words(text)
            if input_file:
                stdin = self.state.read(input_file)
            for redirect in redirects:
                name = redirect.target
                places = {**places, **self._open(redirect, places)}
        except BashSyntaxError as exc:
            return self._error(str(exc), 2)
        except FileError as exc:
            return self._error(f"{name}: {exc}", 1)
        to_screen = to_screen and places["out"] == "&1"
        output = (await self._subshell(group[0][2], stdin, to_screen, depth) if group
                  else await self._launch(words, stdin, to_screen, depth, typed))
        output = self._send(output, places) if redirects else output
        return Output(errors + output.chunks, output.code)

    def _specials(self) -> dict[str, str]:
        """$? $$ $0 $# $@ $* $1 $2 ..."""
        args = self.state.args
        return {"?": str(self.last_code), "$": str(self.state.pid), "0": self.state.arg0, "#": str(len(args)),
                "@": " ".join(args), "*": " ".join(args), **{str(n): arg for n, arg in enumerate(args, 1)}}

    async def _substitute(self, text: str, depth: int) -> tuple[str, Chunks]:
        """echo $(id -u)  ->  echo 0"""
        errors: Chunks = ()
        result, last = "", 0
        for start, end, inside in find_blocks(text, "(["):
            is_quoted = quote_map(text)[start] == "["
            output = await self._subshell(inside, "", False, depth)
            answer = output.text("out").rstrip("\n")[: self.cfg.max_command_length]
            answer = re.sub(r'([\\"$`])', r"\\\1", answer) if is_quoted else " ".join(map(shlex.quote, answer.split()))
            result += text[last:start] + answer
            last = end
            errors += tuple(chunk for chunk in output.chunks if chunk[0] == "err")
        return result + text[last:], errors

    async def _subshell(self, text: str, stdin: str, to_screen: bool, depth: int) -> Output:
        """(...) and $(...): files stay changed, but `cd`, `export` and `exit` are forgotten."""
        before = self.state
        output = await self._nested(text, stdin, to_screen, depth)
        self.state = replace(before, fs=self.state.fs)
        return output

    def _words(self, text: str) -> list[str]:
        """Cuts a command into words and opens ~ and *.sh"""
        has_glob = any(ch in "*?[" and mark == " " for ch, mark in zip(text, quote_map(text)))
        words = [self.state.home + word[1:] if word == "~" or word.startswith("~/") else word
                 for word in to_words(text)]
        globs = [word for word in words if re.search(r"[*?\[]", word)][:MAX_GLOBS] if has_glob else []
        found = {word: self.state.fs.glob(self.state.cwd, word) for word in globs}
        return [name for word in words for name in (found.get(word) or [word])]

    # ---------- redirects ----------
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
                return Output((*left, ("err", f"{self._label}: {goal}: {exc}\n")), 1)
        return Output(left, output.code)

    # ---------- one command ----------
    async def _launch(self, words: list[str], stdin: str, to_screen: bool, depth: int, typed: str) -> Output:
        if depth > MAX_DEPTH:
            return Output(code=NOT_ALLOWED)
        split = next((n for n, word in enumerate(words) if not _ASSIGNMENT.match(word)), len(words))
        if split == len(words):  # nothing but A=1 B=2
            return (await self._answer("export", words, "", False) if words else None) or Output()
        path, *args = words[split:]
        if path in self.state.functions:
            return await self._with_args(self.state.functions[path], tuple(args), stdin, to_screen, depth)
        name = self._program(path)
        if name is None:
            return await self._run_file(path, args, stdin, to_screen, depth)
        if name in PROGRAMS and self.state.fs.get(f"/usr/bin/{name}") is None:  # somebody deleted it
            return self._error(f"{name}: command not found", NOT_FOUND)
        if name in WRAPPERS:
            rest = _skip_flags(args)
            if name == "busybox" and rest and rest[0] not in PROGRAMS:
                # the Mirai botnet runs "busybox MIRAI" and looks for exactly this answer to spot honeypots
                return Output((("err", f"{rest[0]}: applet not found\n"),), NOT_FOUND)
            return await self._launch(rest, stdin, to_screen, depth + 1, typed)
        if name in SHELLS or name in ("source", "."):
            return await self._start_shell(name, args, stdin, to_screen, depth)
        if name == "sudo":
            return await self._sudo(args, stdin, to_screen, depth, typed)
        if name == "su":
            return await self._su(args, stdin, to_screen, depth)
        answer = await self._answer(name, args, stdin, to_screen)
        return answer if answer is not None else await self._improvise(name, typed, is_known=name in PROGRAMS)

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
        is_bash = result.err.startswith("-bash:")
        error = result.err.replace("-bash:", f"{self._label}:", 1) if is_bash else result.err
        return Output(tuple(chunk for chunk in (("err", error), ("out", result.out)) if chunk[1]), result.code)

    # ---------- commands that start other commands ----------
    async def _nested(self, text: str, stdin: str, to_screen: bool, depth: int) -> Output:
        self._sources.add("builtin")
        return await self._run_line(text, stdin, to_screen, depth + 1) if depth < MAX_DEPTH else Output(code=NOT_ALLOWED)

    async def _run_file(self, path: str, args: list[str], stdin: str, to_screen: bool, depth: int) -> Output:
        """./x.sh a b  A "downloaded" file is empty inside, so it silently does nothing."""
        try:
            node = self.state.find(path)
        except FileError as exc:
            return self._error(f"{path}: {exc}", NOT_FOUND)
        if node.is_dir:
            return self._error(f"{path}: Is a directory", NOT_ALLOWED)
        if "x" not in node.mode:
            return self._error(f"{path}: Permission denied", NOT_ALLOWED)
        return await self._child_shell(posixpath.basename(path), node.text, path, args, stdin, to_screen, depth)

    async def _start_shell(self, name: str, args: list[str], stdin: str, to_screen: bool, depth: int) -> Output:
        """bash -c "..." a b, bash x.sh a b and ... | bash start a new shell; source x.sh runs in ours."""
        is_new = name in SHELLS
        for n, arg in enumerate(args):
            if arg.startswith("-") and not arg.startswith("--") and "c" in arg:
                extra = args[n + 2:]  # sh -c 'echo $0 $1' zero one
                text = " ".join(args[n + 1:n + 2])
                return await self._child_shell(name, text, (extra or [name])[0], extra[1:], stdin, to_screen, depth)
            if arg.startswith("-"):
                continue
            try:
                node = self.state.find(arg)
                text = "" if node.fake_size is not None else self.state.read(arg)
            except FileError as exc:
                return Output((("err", f"{name}: {arg}: {exc}\n"),), NOT_FOUND)
            if is_new:
                return await self._child_shell(name, text, arg, args[n + 1:], stdin, to_screen, depth)
            rest = tuple(args[n + 1:])
            return await (self._with_args(text, rest, stdin, to_screen, depth) if rest
                          else self._nested(text, stdin, to_screen, depth))
        if is_new:
            return await self._child_shell(name, stdin, name, [], "", to_screen, depth)
        return await self._nested(stdin, "", to_screen, depth)

    async def _child_shell(self, name: str, text: str, arg0: str, args: list[str], stdin: str, to_screen: bool,
                           depth: int) -> Output:
        """A new process with its own $$, $0 and $1. Like a subshell, it cannot change our cd, variables or exit."""
        before = self.state
        self.state = replace(before, shells=(*before.shells, (_PIDS.new(), name[:15])), arg0=arg0, args=tuple(args))
        output = await self._nested(text, stdin, to_screen, depth)
        self.state = replace(before, fs=self.state.fs)
        return output

    async def _with_args(self, text: str, args: tuple[str, ...], stdin: str, to_screen: bool, depth: int) -> Output:
        """A function call or `source x.sh a b`: runs in our shell, only $1 $2 ... are its own."""
        before = self.state.args
        self.state = replace(self.state, args=args)
        output = await self._nested(text, stdin, to_screen, depth)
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

    # ---------- everything we do not know ----------
    @property
    def _label(self) -> str:
        return "-bash" if self.interactive else "bash: line 1"

    def _error(self, text: str, code: int) -> Output:
        return Output((("err", f"{self._label}: {text}\n"),), code)

    async def _improvise(self, name: str, typed: str, is_known: bool) -> Output:
        self._unknown += (name,)
        answer = await self._ask_llm(typed) if self.cfg.llm_enabled else None
        if answer is not None:
            return Output((("out", answer),) if answer else (), NOT_FOUND if "command not found" in answer else 0)
        self._sources.add("unknown")
        return Output() if is_known else self._error(f"{name}: command not found", NOT_FOUND)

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
            {"role": "user", "content": line}, {"role": "assistant", "content": screen[: self.cfg.llm_context_chars]})]
        messages = [{"role": "system", "content": system}, *past, {"role": "user", "content": typed}]
        try:
            answer = (await llm.chat(self.cfg, messages)).strip("\n")
        except llm.LLMError as exc:
            self.log.write(self.session_id, "llm_error", error=str(exc))
            return None
        self._sources.add("llm")
        self._cache[key] = f"{answer}\n" if answer else ""
        return self._cache[key]
