"""Reading whole bash programs: if, for, while, case, { }, ( ), functions. Nothing is executed here."""

import pytest

from mirage.parser import BashSyntaxError
from mirage.script import Case, For, Function, Group, If, Loop, Simple, Unfinished, parse


def flat(text: str) -> list[tuple[str, list[str]]]:
    """Example: "a | b; c"  ->  [("", ["a", "b"]), (";", ["c"])]"""
    return [(joined_by, [command.text for command in pipeline.commands]) for joined_by, pipeline in parse(text).items]


def test_splits_by_every_operator():
    assert flat("cd /tmp && ls -la | head -3; id || pwd") == [
        ("", ["cd /tmp"]), ("&&", ["ls -la", "head -3"]), (";", ["id"]), ("||", ["pwd"])]


@pytest.mark.parametrize("line", ['echo "a && b | c"', "echo 'a; b'", r"echo a\;b", "echo $(id; pwd | wc)",
                                  "echo 'for x; do'", "x=$(case a in a) echo;; esac)"])
def test_does_not_split_inside_quotes_and_substitutions(line):
    assert flat(line) == [("", [line])]


def test_comment_ends_with_its_line():
    assert flat("#!/bin/bash\nid # who\npwd") == [("", ["id"]), (";", ["pwd"])]
    assert flat("echo a#b $#") == [("", ["echo a#b $#"])]


def test_keeps_the_line_of_every_command():
    sequence = parse("id\n\nif true\nthen\n  pwd\nfi")
    assert sequence.items[0][1].commands[0].line == 1
    branch = sequence.items[1][1].commands[0].branches[0]
    assert (branch[0].items[0][1].commands[0].line, branch[1].items[0][1].commands[0].line) == (3, 5)


def test_a_backslash_at_the_end_joins_two_lines():
    assert flat("echo a \\\nb") == [("", ["echo a b"])]
    assert flat("echo 'a \\\nb'") == [("", ["echo 'a \\\nb'"])]


@pytest.mark.parametrize("line", ["ls || ; x", "| head", "ls ;; id", "if; then x; fi", "{ }", "fi", "done",
                                  "for 1 in a; do x; done", "f() echo", "(id) x", "case a in a) x;; esac x"])
def test_reports_syntax_errors(line):
    with pytest.raises(BashSyntaxError):
        parse(line)


@pytest.mark.parametrize("line", ["if true; then", "for x in a; do echo", "echo 'open", 'echo "open', "echo $(id",
                                  "f() {", "case a in", "echo a &&", "echo a |", "echo `id", "while x; do y; done; {"])
def test_a_program_cut_in_the_middle_is_unfinished(line):
    with pytest.raises(Unfinished, match="unexpected end of file"):
        parse(line)


def test_if_elif_else():
    node = parse("if a; then b; elif c; then d; else e; fi > out").items[0][1].commands[0]
    assert isinstance(node, If)
    assert [(c.items[0][1].commands[0].text, b.items[0][1].commands[0].text) for c, b in node.branches] == [
        ("a", "b"), ("c", "d")]
    assert node.otherwise.items[0][1].commands[0].text == "e"
    assert node.redirects == "> out"


def test_loops():
    for_node = parse("for c in uname 'busybox uname'; do $c -m; done").items[0][1].commands[0]
    assert isinstance(for_node, For)
    assert (for_node.name, for_node.words) == ("c", "uname 'busybox uname'")
    assert parse("for x\ndo echo $x; done").items[0][1].commands[0].words is None  # = "$@"
    loop = parse("until read -r line; do echo $line; done < /etc/passwd").items[0][1].commands[0]
    assert isinstance(loop, Loop) and loop.until and loop.redirects == "< /etc/passwd"


def test_case_with_patterns_and_empty_arms():
    node = parse('case "$out" in *xxxxxx*) ;; ""|*[!0-9]*) echo no;& *) echo any ;; esac').items[0][1].commands[0]
    assert isinstance(node, Case)
    assert node.word == '"$out"'
    assert [(patterns, len(body.items), end) for patterns, body, end in node.arms] == [
        (("*xxxxxx*",), 0, ";;"), (('""', "*[!0-9]*"), 1, ";&"), (("*",), 1, ";;")]


def test_groups_and_subshells():
    group = parse("{ lscpu; cat /proc/cpuinfo; } | head -1").items[0][1]
    assert isinstance(group.commands[0], Group) and not group.commands[0].subshell
    assert group.commands[1].text == "head -1"
    sub = parse("( ./xxxxxx 2>&1 || true ) 2>/dev/null").items[0][1].commands[0]
    assert sub.subshell and sub.redirects == "2>/dev/null"
    assert [joined for joined, _ in sub.body.items] == ["", "||"]


@pytest.mark.parametrize("line, name, body", [
    ("f() { echo a; }", "f", "{ echo a; }"),
    ("function g { id; }", "g", "{ id; }"),
    ("function h() { id; }", "h", "{ id; }"),
    ("_filter_try () {\n \"$@\" </dev/null; }", "_filter_try", "{\n \"$@\" </dev/null; }"),
    (":(){ :|:& }", ":", "{ :|:& }"),
    ("r() ( cd /tmp )", "r", "( cd /tmp )"),
])
def test_function_definitions_keep_their_body_as_text(line, name, body):
    node = parse(line).items[0][1].commands[0]
    assert isinstance(node, Function) and (node.name, node.body) == (name, body)


def test_negation_and_test_brackets():
    pipeline = parse("! [[ -f /x && -r /x ]]").items[0][1]
    assert pipeline.negated and pipeline.commands[0].text == "[[ -f /x && -r /x ]]"


def test_the_real_bot_probe_reads_completely():
    """The second stage of the bot that came back after the 2026-12-15 fix, word for word."""
    probe = ("_filter_find_utility() {     _filter_name=$1;     shift;     if _filter_try \"$_filter_name\" \"$@\"; "
             "then return 0; fi;     _filter_resolved=$(which \"$_filter_name\" 2>/dev/null) || _filter_resolved=;     "
             "case \"$_filter_resolved\" in         /*)             if _filter_try \"$_filter_resolved\" \"$@\"; "
             "then return 0; fi             ;;     esac;     for _filter_dir in /usr/local/bin /usr/bin /bin; do  "
             "       _filter_path=$_filter_dir/$_filter_name;         if [ \"$_filter_path\" = \"$_filter_resolved\" ];"
             " then continue; fi;         if _filter_try \"$_filter_path\" \"$@\"; then return 0; fi;     done;     "
             "return 1; };  _filter_try() { \"$@\" </dev/null >/dev/null 2>&1; }; for _filter_utility in uname true;"
             " do     if ! _filter_find_utility \"$_filter_utility\"; then         printf '%s\\n' utility-failed;  "
             "       exit 1;     fi; done")
    kinds = [type(pipeline.commands[0]).__name__ for _, pipeline in parse(probe).items]
    assert kinds == ["Function", "Function", "For"]


def test_simple_commands_are_kept_as_typed():
    assert isinstance(parse("echo  a   b").items[0][1].commands[0], Simple)
    assert flat("A=1  B=2 env") == [("", ["A=1  B=2 env"])]
