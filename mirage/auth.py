"""Who may log in.

A server that takes every password is a honeypot, and bots notice that: one of them logged in 75 times
in a row with 75 different passwords. So, like a weak real server, Mirage says no a few times first.
Then one try works, and from then on only that same name and password work for that address.
The honeypot Cowrie does the same ("AuthRandom")."""

import random
from collections import OrderedDict
from dataclasses import dataclass, replace

MAX_ADDRESSES = 10_000  # remembered at once; the oldest is forgotten first, so memory stays small


@dataclass(frozen=True)
class _Address:
    needed: int  # how many tries must fail before one works
    failed: int = 0
    accepted: tuple[str, str] | None = None  # (user, password) that worked


class LoginPolicy:
    def __init__(self, fails: tuple[int, int] = (2, 5), max_addresses: int = MAX_ADDRESSES,
                 rng: random.Random | None = None):
        self._fails = fails
        self._max = max_addresses
        self._random = rng or random.Random()
        self._addresses: OrderedDict[str, _Address] = OrderedDict()

    @property
    def remembered(self) -> int:
        return len(self._addresses)

    def check(self, address: str, user: str, password: str) -> bool:
        """True if this try lets the attacker in."""
        known = self._addresses.pop(address, None) or _Address(needed=self._random.randint(*self._fails))
        if known.accepted is not None:
            allowed, now = known.accepted == (user, password), known
        elif known.failed >= known.needed:
            allowed, now = True, replace(known, accepted=(user, password))
        else:
            allowed, now = False, replace(known, failed=known.failed + 1)
        self._addresses[address] = now  # now the newest
        while len(self._addresses) > self._max:
            self._addresses.popitem(last=False)
        return allowed
