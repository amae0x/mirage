"""Commands that work with the fake disk: ls, cd, cat, rm, find..."""

import fnmatch
import posixpath
import re
from dataclasses import replace
from datetime import timedelta

from ..procfs import MOUNT_POINTS
from ..vfs import Node
from .base import Call, Command, FileError, Result, State, failed, human_size, join_lines, options, read_inputs

SCREEN_WIDTH = 80
HALF_A_YEAR = timedelta(days=182)
MAX_MODE_CLAUSES = 10


# ---------- ls ----------
def _columns(names: list[str]) -> list[str]:
    """Puts names side by side, top to bottom, like the real ls."""
    for rows in range(1, len(names) + 1):
        columns = [names[i:i + rows] for i in range(0, len(names), rows)]
        widths = [max(map(len, column)) + 2 for column in columns]
        if sum(widths) - 2 <= SCREEN_WIDTH:
            break
    return ["".join(column[row].ljust(width) for column, width in zip(columns, widths) if row < len(column)).rstrip()
            for row in range(rows)] if names else []


def _long_lines(state: State, entries: list[tuple[str, Node]], human: bool) -> list[str]:
    rows = []
    for name, node in entries:
        kind = "d" if node.is_dir else "l" if node.link else "-"
        is_recent = state.now - HALF_A_YEAR < node.mtime
        when = f"{node.mtime:%b} {node.mtime.day:>2} " + (f"{node.mtime:%H:%M}" if is_recent else f" {node.mtime:%Y}")
        size = human_size(node.size) if human else str(node.size)
        arrow = f" -> {node.link}" if node.link else ""
        rows.append((kind + node.mode, "2" if node.is_dir else "1", node.owner, size, when, name + arrow))
    owner_width = max((len(row[2]) for row in rows), default=0)
    size_width = max((len(row[3]) for row in rows), default=0)
    return [f"{mode} {links} {owner:<{owner_width}} {owner:<{owner_width}} {size:>{size_width}} {when} {name}"
            for mode, links, owner, size, when, name in rows]


def _list(state: State, entries: list[tuple[str, Node]], flags: dict[str, str], to_screen: bool) -> str:
    if "t" in flags:
        entries = sorted(entries, key=lambda entry: entry[1].mtime, reverse=True)
    if "S" in flags:
        entries = sorted(entries, key=lambda entry: entry[1].size, reverse=True)
    if "r" in flags:
        entries = entries[::-1]
    if "l" in flags:
        return join_lines(_long_lines(state, entries, "h" in flags))
    names = [name for name, _ in entries]
    return join_lines(_columns(names) if to_screen and "1" not in flags else names)


def _folder_entries(state: State, path: str, flags: dict[str, str]) -> list[tuple[str, Node]]:
    entries = list(state.fs.children(path).items())
    if "a" in flags:
        dots = [(".", path), ("..", posixpath.dirname(path))]
        return [(name, node) for name, p in dots if (node := state.fs.get(p))] + entries
    return entries if "A" in flags else [entry for entry in entries if not entry[0].startswith(".")]


def ls(state: State, call: Call) -> Result:
    flags, paths = options(call.args)
    files: list[tuple[str, Node]] = []
    folders: list[str] = []
    errors: list[str] = []
    for text in paths or ["."]:
        try:
            node = state.find(text)
        except FileError as exc:
            errors.append(f"ls: cannot access '{text}': {exc}")
            continue
        if not node.is_dir or "d" in flags:
            files.append((text, node))
        elif state.allows(node, "r"):
            folders.append(text)
        else:
            errors.append(f"ls: cannot open directory '{text}': Permission denied")

    blocks = [_list(state, files, flags, call.to_screen)] if files else []
    for text in folders:
        entries = _folder_entries(state, state.path(text), flags)
        title = f"{text}:\n" if len(paths) > 1 else ""
        total = sum(-(-node.size // 4096) * 4 for _, node in entries if not node.link)
        total_text = human_size(total * 1024) if "h" in flags else str(total)
        blocks.append(title + (f"total {total_text}\n" if "l" in flags else "")
                      + _list(state, entries, flags, call.to_screen))
    return Result("\n".join(blocks), join_lines(errors), 2 if errors else 0)


# ---------- moving around and reading ----------
def cd(state: State, call: Call) -> Result:
    target = call.args[0] if call.args else state.home
    if target == "-":
        if not state.old_cwd:
            return failed("-bash: cd: OLDPWD not set")
        target = state.old_cwd
    try:
        node = state.find(target)
        if not node.is_dir:
            raise FileError("Not a directory")
        if not state.allows(node, "x"):
            raise FileError("Permission denied")
    except FileError as exc:
        return failed(f"-bash: cd: {target}: {exc}")
    path = state.path(target)
    printed = f"{path}\n" if call.args == ("-",) else ""
    return Result(printed, state=replace(state, cwd=path, old_cwd=state.cwd))


def pwd(state: State, call: Call) -> Result:
    return Result(f"{state.cwd}\n")


def cat(state: State, call: Call) -> Result:
    _, paths = options(call.args)
    texts, errors = read_inputs(state, call, paths)
    return Result("".join(text for _, text in texts), errors, 1 if errors else 0)


# ---------- changing the disk ----------
def _for_each(state: State, paths: list[str], change, message: str) -> Result:
    """Runs change(state, path) for every path. One bad path does not stop the others, as in Linux."""
    errors = []
    for text in paths:
        try:
            state = change(state, text)
        except FileError as exc:
            errors.append(message.format(text, exc))
    return Result(err=join_lines(errors), code=1 if errors else 0, state=state)


def mkdir(state: State, call: Call) -> Result:
    flags, paths = options(call.args, "m")
    if not paths:
        return failed("mkdir: missing operand\nTry 'mkdir --help' for more information.")

    def make(current: State, text: str) -> State:
        path = current.path(text)
        node = current.fs.get(path)
        if node is not None:
            if "p" in flags and node.is_dir:
                return current
            raise FileError("File exists")
        missing = [path]
        while "p" in flags and current.fs.get(posixpath.dirname(missing[0])) is None:
            missing = [posixpath.dirname(missing[0]), *missing]
        current.check_write(missing[0])  # the others are inside a folder that this user has just made
        new = Node(is_dir=True, owner=current.user, mode="rwxr-xr-x", mtime=current.now)
        return current.with_folders(missing, new)

    return _for_each(state, paths, make, "mkdir: cannot create directory ‘{}’: {}")


def touch(state: State, call: Call) -> Result:
    _, paths = options(call.args, "drt")

    def update(current: State, text: str) -> State:
        node = current.fs.get(current.path(text))
        if node is None:
            return current.write(text, "")
        if not current.allows(node, "w"):
            raise FileError("Permission denied")
        return current.with_node(current.path(text), replace(node, mtime=current.now))

    return _for_each(state, paths, update, "touch: cannot touch '{}': {}")


def _check_removable(state: State, text: str) -> None:
    folder = state.fs.get(posixpath.dirname(state.path(text)))
    if folder is None or not state.allows(folder, "w"):
        raise FileError("Permission denied")


def rm(state: State, call: Call) -> Result:
    flags, paths = options(call.args)
    is_recursive = bool({"r", "R", "recursive"} & flags.keys())
    if any(state.path(text) == "/" for text in paths):
        return failed("rm: it is dangerous to operate recursively on '/'\n"
                      "rm: use --no-preserve-root to override this failsafe")

    def delete(current: State, text: str) -> State:
        if "f" in flags and current.fs.get(current.path(text)) is None:
            return current
        if current.find(text).is_dir and not is_recursive:
            raise FileError("Is a directory")
        _check_removable(current, text)
        return replace(current, fs=current.fs.remove(current.path(text)))

    return _for_each(state, paths, delete, "rm: cannot remove '{}': {}")


def rmdir(state: State, call: Call) -> Result:
    _, paths = options(call.args)

    def delete(current: State, text: str) -> State:
        if not current.find(text).is_dir:
            raise FileError("Not a directory")
        if current.fs.children(current.path(text)):
            raise FileError("Directory not empty")
        _check_removable(current, text)
        return replace(current, fs=current.fs.remove(current.path(text)))

    return _for_each(state, paths, delete, "rmdir: failed to remove '{}': {}")


def _copy_or_move(state: State, call: Call) -> Result:
    flags, paths = options(call.args)
    is_move = call.name == "mv"
    if len(paths) < 2:
        return failed(f"{call.name}: missing file operand\nTry '{call.name} --help' for more information.")
    *sources, target = paths
    target_node = state.fs.get(state.path(target))
    into_folder = target_node is not None and target_node.is_dir
    if len(sources) > 1 and not into_folder:
        return failed(f"{call.name}: target '{target}' is not a directory")

    def transfer(current: State, text: str) -> State:
        source = current.path(text)
        node = current.find(text)
        if node.is_dir and not is_move and not {"r", "R", "a"} & flags.keys():
            raise FileError("omitting directory (-r not specified)")
        if not current.allows(node, "r"):
            raise FileError("Permission denied")
        goal = current.path(target)
        goal = posixpath.join(goal, posixpath.basename(source)) if into_folder else goal
        if goal == source or goal.startswith(source.rstrip("/") + "/"):
            raise FileError("source and destination are the same")
        current.check_write(goal)
        if is_move:
            _check_removable(current, text)
        current = current.with_copy(source, goal)
        return replace(current, fs=current.fs.remove(source)) if is_move else current

    return _for_each(state, sources, transfer, call.name + ": cannot stat '{}': {}")


# ---------- chmod ----------
def _octal_mode(digits: str) -> str:
    return "".join("".join(letter if int(digit) & bit else "-" for letter, bit in (("r", 4), ("w", 2), ("x", 1)))
                   for digit in digits[-3:])


def _new_mode(old: str, text: str) -> str | None:
    """Understands 755 and +x, go=, u+rw,o-r. Returns None for anything else."""
    if re.fullmatch(r"[0-7]{3,4}", text):
        return _octal_mode(text)
    mode = old
    for clause in text.split(",")[:MAX_MODE_CLAUSES]:
        m = re.fullmatch(r"([ugoa]{0,4})([-+=])([rwxXst]{0,6})", clause)
        if m is None:
            return None
        who = m[1].replace("a", "ugo") or "ugo"
        for place, letter in enumerate("ugo"):
            if letter not in who:
                continue
            kept = {"+": set(mode[place * 3:place * 3 + 3]) | set(m[3]),
                    "-": set(mode[place * 3:place * 3 + 3]) - set(m[3]),
                    "=": set(m[3])}[m[2]]
            mode = mode[:place * 3] + "".join(r if r in kept else "-" for r in "rwx") + mode[place * 3 + 3:]
    return mode


def chmod(state: State, call: Call) -> Result:
    words = [arg for arg in call.args if arg not in ("-R", "-f", "-v", "--recursive")]
    if len(words) < 2:
        return failed("chmod: missing operand\nTry 'chmod --help' for more information.")
    spec, *paths = words
    if _new_mode("rw-r--r--", spec) is None:
        return failed(f"chmod: invalid mode: ‘{spec}’\nTry 'chmod --help' for more information.")

    def change(current: State, text: str) -> State:
        node = current.find(text)
        if not current.is_root and node.owner != current.user:
            raise FileError("Operation not permitted")
        return current.with_node(current.path(text), replace(node, mode=_new_mode(node.mode, spec)))

    return _for_each(state, paths, change, "chmod: cannot access '{}': {}")


# ---------- find, tee ----------
_FIND_WITH_VALUE = ("-name", "-iname", "-type", "-maxdepth")
MAX_VISITS = 20_000  # paths one find looks at: "find / / / / ..." must not walk the disk a thousand times
_FIND_ALONE = ("-xdev", "-mount", "-print")


def _find_tests(tests: list[str]) -> dict[str, str] | None:
    """Example: ["-maxdepth", "4", "-xdev"] -> {"-maxdepth": "4", "-xdev": ""}. None for -perm, -exec and others."""
    known, n = {}, 0
    while n < len(tests):
        if tests[n] in _FIND_ALONE:
            known[tests[n]], n = "", n + 1
        elif tests[n] in _FIND_WITH_VALUE and n + 1 < len(tests):
            known[tests[n]], n = tests[n + 1], n + 2
        else:
            return None
    return known


def _on_other_disk(path: str, start: str) -> bool:
    """-xdev: /proc, /dev and the others are file systems of their own; find shows the folder, not what is inside."""
    return any(path.startswith(point + "/") and not (start + "/").startswith(point + "/") for point in MOUNT_POINTS)


def find(state: State, call: Call) -> Result | None:
    split = next((i for i, arg in enumerate(call.args) if arg.startswith("-")), len(call.args))
    roots, known = list(dict.fromkeys(call.args[:split])) or ["."], _find_tests(list(call.args[split:]))
    if known is None:
        return None
    one_disk = "-xdev" in known or "-mount" in known
    visits_left = MAX_VISITS
    pattern = known.get("-name", known.get("-iname", "*").lower())
    depth = int(known["-maxdepth"]) if re.fullmatch(r"\d{1,3}", known.get("-maxdepth", "")) else 999
    out, errors = [], []
    walked: set[str] = set()
    for root in roots:
        if visits_left <= 0 or state.path(root) in walked:
            continue  # "/", "//" and "/." are the same tree
        walked.add(state.path(root))
        try:
            state.find(root)
        except FileError as exc:
            errors.append(f"find: ‘{root}’: {exc}")
            continue
        start = state.path(root)
        for path in state.fs.walk(start)[:max(visits_left, 0)]:
            visits_left -= 1
            inside = path[len(start):].strip("/")
            name = posixpath.basename(path) or "/"
            name = name.lower() if "-iname" in known else name
            node = state.fs.get(path)
            kind = "d" if node.is_dir else "l" if node.link else "f"
            if (state.is_hidden(path) or (inside and inside.count("/") + 1 > depth) or (one_disk and _on_other_disk(path, start))
                    or known.get("-type", kind) != kind or not fnmatch.fnmatchcase(name, pattern)):
                continue
            out.append(f"{root.rstrip('/')}/{inside}" if inside else root)
    return Result(join_lines(out), join_lines(errors), 1 if errors else 0)


def tee(state: State, call: Call) -> Result:
    flags, paths = options(call.args)
    result = _for_each(state, paths, lambda current, text: current.write(text, call.stdin, "a" in flags), "tee: {}: {}")
    return replace(result, out=call.stdin)


def crontab(state: State, call: Call) -> Result:
    """The classic way to survive a reboot, so we let it work."""
    flags, paths = options(call.args, "u")
    path = f"/var/spool/cron/crontabs/{state.user}"
    node = state.fs.get(path)
    if "l" in flags:
        return Result(node.text) if node else failed(f"no crontab for {state.user}")
    if "r" in flags:
        return Result(state=replace(state, fs=state.fs.remove(path))) if node else failed(f"no crontab for {state.user}")
    if "e" in flags:
        return Result()
    try:
        text = state.read(paths[0]) if paths and paths[0] != "-" else call.stdin
        folder = Node(is_dir=True, mode="rwx-wx--T", mtime=state.now)
        state = state.with_node(posixpath.dirname(path), folder)
        return Result(state=state.with_node(path, Node(text=text, owner=state.user, mode="rw-------", mtime=state.now)))
    except FileError as exc:
        return failed(f"{paths[0] if paths else '-'}: {exc}")


COMMANDS: dict[str, Command] = {
    "ls": ls, "cd": cd, "pwd": pwd, "cat": cat, "mkdir": mkdir, "touch": touch, "rm": rm, "rmdir": rmdir,
    "cp": _copy_or_move, "mv": _copy_or_move, "chmod": chmod, "find": find, "tee": tee, "crontab": crontab,
}
