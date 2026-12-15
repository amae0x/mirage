"""A server that takes any password gives itself away. Mirage says no a few times first."""

import random

from mirage.auth import LoginPolicy


def tries(policy: LoginPolicy, address: str, *pairs: tuple[str, str]) -> list[bool]:
    return [policy.check(address, user, password) for user, password in pairs]


def test_first_tries_fail_then_one_password_works_and_stays_the_only_one():
    policy = LoginPolicy(fails=(2, 2))
    assert tries(policy, "198.51.100.1", ("root", "a"), ("root", "b"), ("root", "c"), ("root", "d")) == [
        False, False, True, False]
    assert tries(policy, "198.51.100.1", ("root", "c"), ("admin", "c")) == [True, False]


def test_every_address_counts_on_its_own():
    policy = LoginPolicy(fails=(1, 1))
    assert tries(policy, "198.51.100.1", ("root", "a")) == [False]
    assert tries(policy, "198.51.100.2", ("root", "a"), ("root", "a")) == [False, True]
    assert tries(policy, "198.51.100.1", ("root", "x")) == [True]


def test_the_number_of_failures_is_random_within_the_limits():
    policy = LoginPolicy(fails=(2, 5), rng=random.Random(1))
    needed = []
    for n in range(40):
        results = tries(policy, f"203.0.113.{n}", *[("root", str(k)) for k in range(7)])
        needed.append(results.index(True))
    assert set(needed) == {2, 3, 4, 5}


def test_forgets_the_oldest_addresses_so_memory_stays_small():
    policy = LoginPolicy(fails=(0, 0), max_addresses=2)
    for address in ("a", "b", "c"):
        policy.check(address, "root", address)
    assert policy.remembered == 2
    assert policy.check("a", "root", "new")  # "a" was forgotten, so its first try works again
