"""Counts what the attackers did. Knows nothing about HTML, see dashboard.py for that."""

import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Set
from dataclasses import dataclass
from datetime import datetime, timedelta

# The public page shows a password or a command only if this many different addresses sent it.
# What many bots send comes from their lists; what one address sent may be somebody's real password.
PUBLIC_MIN_SOURCES = 3
HOURLY_UP_TO = timedelta(days=3)

# event name -> (table, field with the text)
TABLE_FIELDS = {
    "login": (("usernames", "username"), ("passwords", "password")),
    "client": (("clients", "version"),),
    "command": (("commands", "input"),),
    "download": (("links", "url"),),
}
PUBLIC_TABLES = ("usernames", "passwords", "commands", "links", "clients")
PRIVATE_TABLES = (*PUBLIC_TABLES, "addresses", "unknown")

_URL_HOST = re.compile(r"(https?|t?ftps?)://[^\s/'\"|;<>]+", re.IGNORECASE)
_IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
_IPV6 = re.compile(r"(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}")


@dataclass(frozen=True)
class Row:
    text: str
    times: int
    sources: int  # how many different addresses sent it


@dataclass(frozen=True)
class Table:
    rows: tuple[Row, ...]  # the most frequent first
    hidden: int = 0  # how many different values the public page does not show


@dataclass(frozen=True)
class Stats:
    connections: int
    sources: int
    logged_in: int  # tried a password
    got_in: int  # one of the passwords worked
    ran_commands: int
    wanted_files: int
    first: datetime | None
    last: datetime | None
    step: timedelta
    timeline: tuple[tuple[datetime, int], ...]
    tables: dict[str, Table]


def mask(text: str) -> str:
    """Hides addresses. May hide too much (1.2.3.4 can be a version), but never too little."""
    text = _URL_HOST.sub(r"\1://[host]", text)
    return _IPV6.sub("[address]", _IPV4.sub("[address]", text))


def _values(events: Iterable[dict]) -> Iterator[tuple[str, str]]:
    """(table, text) for everything one attacker sent."""
    for event in events:
        for table, field in TABLE_FIELDS.get(event["event"], ()):
            yield table, str(event[field])
        for name in event.get("unknown", ()):
            yield "unknown", str(name)


def _tables(visits: list[tuple[str, list[dict]]], public: bool) -> dict[str, Table]:
    times: dict[str, Counter] = defaultdict(Counter)
    sources: dict[tuple[str, str], set[str]] = defaultdict(set)
    for ip, events in visits:
        for table, text in (("addresses", ip), *_values(events)):
            text = mask(text) if public else text
            times[table][text] += 1
            sources[table, text].add(ip)

    def build(name: str) -> Table:
        rows = [Row(text, count, len(sources[name, text])) for text, count in times[name].most_common()]
        shown = tuple(row for row in rows if not public or row.sources >= PUBLIC_MIN_SOURCES)
        return Table(shown, hidden=len(rows) - len(shown))

    return {name: build(name) for name in (PUBLIC_TABLES if public else PRIVATE_TABLES)}


def _timeline(moments: list[datetime]) -> tuple[timedelta, tuple[tuple[datetime, int], ...]]:
    """Connections per hour, or per day on a long run. Quiet hours are there too, with a zero."""
    if not moments:
        return timedelta(hours=1), ()
    hourly = max(moments) - min(moments) <= HOURLY_UP_TO
    step = timedelta(hours=1) if hourly else timedelta(days=1)

    def start_of(moment: datetime) -> datetime:
        return moment.replace(minute=0, second=0, microsecond=0, **({} if hourly else {"hour": 0}))

    counts = Counter(start_of(moment) for moment in moments)
    first, last = min(counts), max(counts)
    return step, tuple((first + step * n, counts[first + step * n]) for n in range((last - first) // step + 1))


def collect(sessions: dict[str, list[dict]], own_addresses: Set[str] = frozenset(), public: bool = False) -> Stats:
    visits: list[tuple[str, list[dict]]] = []
    moments: list[datetime] = []
    for events in sessions.values():
        connect = next((event for event in events if event["event"] == "connect"), None)
        if connect is None or connect["src_ip"] in own_addresses:
            continue
        visits.append((connect["src_ip"], events))
        moments.append(datetime.fromisoformat(connect["ts"]))

    def visits_with(name: str) -> int:
        return sum(any(event["event"] == name for event in events) for _, events in visits)

    step, timeline = _timeline(moments)
    return Stats(
        connections=len(visits),
        sources=len({ip for ip, _ in visits}),
        logged_in=visits_with("login"),
        got_in=sum(any(event["event"] == "login" and event.get("accepted", True) for event in events)
                   for _, events in visits),  # logs before 2026-12-15 have no "accepted": every login got in
        ran_commands=visits_with("command"),
        wanted_files=visits_with("download"),
        first=min(moments, default=None),
        last=max(moments, default=None),
        step=step,
        timeline=timeline,
        tables=_tables(visits, public),
    )
