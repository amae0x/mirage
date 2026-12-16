import re

import pytest

from mirage.arithmetic import ArithmeticFailure, evaluate
from mirage.parser import (BashSyntaxError, Redirect, assignment_end, expand_arithmetic, expand_variables, find_blocks,
                           take_input, take_redirects, to_words)


def test_open_quote_is_an_error():
    with pytest.raises(BashSyntaxError, match="unexpected end of file"):
        to_words('echo "open')


def test_takes_redirects_out_of_the_command():
    assert take_redirects('echo "1 > 0" >> a.txt 2>&1') == (
        'echo "1 > 0"', [Redirect("out", True, "a.txt"), Redirect("err", False, "&1")])
    assert take_redirects("x &> /dev/null") == ("x", [Redirect("both", False, "/dev/null")])


def test_takes_the_input_file():
    assert take_input("wc -l < a.txt") == ("wc -l", "a.txt")
    assert take_input("cat <<EOF") == ("cat <<EOF", "")


def test_expands_variables_only_where_bash_does():
    env = {"HOME": "/root", "?": "1"}
    assert expand_variables("echo $HOME ${HOME} \"$?\" '$HOME' \\$HOME $NO", env) == \
        "echo /root /root \"1\" '$HOME' \\$HOME "


def test_finds_substitutions():
    assert find_blocks('echo $(id) "`pwd`" \'$(no)\'', "([") == [(5, 10, "id"), (12, 17, "pwd")]
    assert find_blocks("echo $(echo $(id))", "(") == [(5, 18, "echo $(id)")]


def test_expands_variables_like_bash_does_with_numbers_and_specials():
    env = {"1": "a", "#": "2", "$": "48213", "@": "a b"}
    assert expand_variables('echo $1x $# $$ "$@" ${1}', env) == 'echo ax 2 48213 "a b" a'


def test_counts_only_outside_single_quotes():
    assert expand_arithmetic("echo $((1+2)) \"$((X*2))\" '$((3))'", {"X": "4"}) == "echo 3 \"8\" '$((3))'"


@pytest.mark.parametrize("expression, error", [
    ("1/0", "division by 0"), ("1+", "operand expected"), ("2**-1", "exponent less than 0"), ("08", "value too great"),
    ("1 2", "syntax error in expression"), ("$(id)", "operand expected"),
    ("(" * 300 + "1" + ")" * 300, "recursion level exceeded"), ("A", "recursion level exceeded"),
])
def test_bad_arithmetic_is_an_error(expression, error):
    with pytest.raises(BashSyntaxError, match=re.escape(error)):
        expand_arithmetic(f"echo $(({expression}))", {"A": "A"})


def test_a_bracket_left_open_is_named():
    with pytest.raises(ArithmeticFailure, match="missing `\\)'"):
        evaluate("(1", {})
