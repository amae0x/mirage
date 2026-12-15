"""Turns the logs into two web pages. No server, no JavaScript, nothing to install.

    python tools/dashboard.py   -> data/dashboard-private.html  everything, only for us
                                   data/dashboard-public.html   no addresses and no rare passwords, can be published

Addresses listed in data/own_addresses.txt (one per line) are our own and are not counted.
"""

import os
from datetime import timedelta
from html import escape
from pathlib import Path

from log_stats import PUBLIC_MIN_SOURCES, Stats, Table, collect
from replay import load, safe

DATA_DIR = Path(os.getenv("MIRAGE_DATA_DIR", "data"))
MAX_ROWS = 15
MAX_TEXT = 300
MAX_TICKS = 4
STYLE = (Path(__file__).parent / "dashboard.css").read_text(encoding="utf-8")

# table -> (title, what one row is)
TITLES = {
    "usernames": ("User names", "name"),
    "passwords": ("Passwords", "password"),
    "commands": ("Commands", "command line"),
    "links": ("Files they wanted to download", "link"),
    "clients": ("SSH programs they used", "program"),
    "addresses": ("Addresses", "address"),
    "unknown": ("Commands Mirage could not answer", "command"),
}
WIDE = {"commands", "links"}

# The page shows text written by attackers. Even if a script got through escape(), this line forbids the browser to run it.
CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"


def show(text: str) -> str:
    """Attacker's text -> harmless HTML. Invisible characters become visible, long text is cut."""
    if not text:
        return "<i>(empty)</i>"
    cut = safe(text[:MAX_TEXT]).replace("\n", "\\n")
    rest = f" <i>… {len(text):,} characters</i>" if len(text) > MAX_TEXT else ""
    return f"<code>{escape(cut)}</code>{rest}"


def plural(number: int, word: str) -> str:
    many = f"{word}es" if word.endswith("s") else f"{word}s"
    return f"{number:,} {word if number == 1 else many}"


def bar(value: int, biggest: int) -> str:
    return f'<div class="bar" style="width:{100 * value / max(biggest, 1):.1f}%"></div>'


def funnel(stats: Stats) -> str:
    steps = (("Connected", stats.connections), ("Tried a password", stats.logged_in), ("Got in", stats.got_in),
             ("Ran a command", stats.ran_commands), ("Wanted to download a file", stats.wanted_files))
    rows = "".join(f"<tr><th scope=row>{name}{bar(count, stats.connections)}</th><td>{count:,}</td>"
                   f"<td>{100 * count / max(stats.connections, 1):.0f}%</td></tr>" for name, count in steps)
    return (f"<section class=wide><h2>How far they got</h2><table><thead><tr><th scope=col>Step</th>"
            f"<th scope=col>Visits</th><th scope=col>Share</th></tr></thead><tbody>{rows}</tbody></table></section>")


def ticks(biggest: int) -> list[int]:
    """Round numbers for the axis: 0, 20, 40, 60."""
    power = 1
    while True:
        for step in (power, 2 * power, 5 * power):
            if step * MAX_TICKS >= biggest:
                return list(range(0, biggest + step, step))
        power *= 10


def timeline(stats: Stats) -> str:
    hourly = stats.step == timedelta(hours=1)
    names = [f"{start:%-d %b %H:%M}" if hourly else f"{start:%-d %b}" for start, _ in stats.timeline]
    counts = [count for _, count in stats.timeline]
    axis = ticks(max(counts))
    grid = "".join(f'<div class=tick style="bottom:{100 * tick / axis[-1]:.1f}%"><span>{tick:,}</span></div>' for tick in axis)
    middle = len(names) / 2
    columns = "".join(
        f'<div class="column{" right" if number >= middle else ""}"><div class=fill style="height:{100 * count / axis[-1]:.1f}%">'
        f"</div><div class=tip><b>{count:,}</b> {name}</div></div>" for number, (name, count) in enumerate(zip(names, counts)))
    ends = f"<span>{names[0]}</span>" + (f"<span>{names[-1]}</span>" if len(names) > 1 else "")
    table = "".join(f"<tr><th scope=row>{name}</th><td>{count:,}</td></tr>" for name, count in zip(names, counts))
    return (f"<section class=wide><h2>Connections per {'hour' if hourly else 'day'}</h2>"
            f"<div class=plot aria-hidden=true>{grid}<div class=columns>{columns}</div></div><div class=ends>{ends}</div>"
            f"<details><summary>Show as a table</summary><table><thead><tr><th scope=col>Time, UTC</th>"
            f"<th scope=col>Connections</th></tr></thead><tbody>{table}</tbody></table></details></section>")


def top(name: str, table: Table) -> str:
    title, word = TITLES[name]
    shown = table.rows[:MAX_ROWS]
    rest = len(table.rows) - len(shown)
    notes = [f"And {plural(rest, f'more {word}')}."] if rest else []
    if table.hidden:
        notes.append(f"{plural(table.hidden, word)} not shown: seen from fewer than {PUBLIC_MIN_SOURCES} addresses.")
    if not table.rows and not table.hidden:
        notes.append("Nothing yet.")
    by_address = name != "addresses"  # an address always comes from one address
    head = "<th scope=col>Addresses</th>" if by_address else ""
    rows = "".join(f"<tr><th scope=row>{show(row.text)}{bar(row.times, shown[0].times)}</th><td>{row.times:,}</td>"
                   + (f"<td>{row.sources:,}</td>" if by_address else "") + "</tr>" for row in shown)
    body = (f"<table><thead><tr><th scope=col>{word.capitalize()}</th><th scope=col>Times</th>{head}</tr></thead>"
            f"<tbody>{rows}</tbody></table>") if shown else ""
    return (f"<section{' class=wide' if name in WIDE else ''}><h2>{title}</h2>{body}"
            f"{''.join(f'<p>{note}</p>' for note in notes)}</section>")


def render(stats: Stats, public: bool) -> str:
    if stats.connections:
        period = f"{stats.first:%-d %B %Y, %H:%M} to {stats.last:%-d %B %Y, %H:%M} UTC"
        intro = (f"<p class=hero><strong>{stats.connections:,}</strong> {'connection' if stats.connections == 1 else 'connections'}"
                 f" from {plural(stats.sources, 'address')}</p><p>{period}. Our own visits are not counted.</p>")
        body = funnel(stats) + timeline(stats) + "".join(top(name, table) for name, table in stats.tables.items())
    else:
        intro, body = "<p>Nobody has come yet.</p>", ""
    about = (f"<p>Addresses are hidden. A value is shown only if at least {PUBLIC_MIN_SOURCES} different addresses sent it.</p>"
             if public else "<p class=warning>⚠ Private page: it holds addresses and passwords of real people. Do not publish it.</p>")
    return (f'<!DOCTYPE html>\n<html lang=en><head><meta charset=utf-8><meta http-equiv="Content-Security-Policy" content="{CSP}">'
            f'<meta name=viewport content="width=device-width,initial-scale=1"><meta name=referrer content=no-referrer>'
            f"<title>Mirage: what attackers did</title><style>{STYLE}</style></head><body><header><h1>Mirage: what attackers did</h1>"
            f"{intro}{about}</header><main>{body}</main></body></html>\n")


def main(data_dir: Path = DATA_DIR) -> None:
    own_file = data_dir / "own_addresses.txt"
    own = frozenset(own_file.read_text().split()) if own_file.exists() else frozenset()
    sessions = load(data_dir / "logs")
    for name, public in (("private", False), ("public", True)):
        path = data_dir / f"dashboard-{name}.html"
        path.touch(mode=0o600)
        path.write_text(render(collect(sessions, own, public), public), encoding="utf-8")
        print(path)


if __name__ == "__main__":
    main()
