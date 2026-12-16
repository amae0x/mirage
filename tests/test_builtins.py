"""Builtins that bot scripts use all the time: [ ], [[ ]], local, let, trap... Every expected answer was
checked in real bash first; error texts are those of bash 5.1, the one Ubuntu 22.04 has."""

import pytest


@pytest.mark.parametrize("line, expected", [
    ("[ -d /tmp ] && echo yes", "yes\n"),
    ("[ -f /etc/passwd ] && [ ! -d /etc/passwd ] && echo file", "file\n"),
    ("test -e /nonexistent || echo missing", "missing\n"),
    ('[ "a" = "a" ] && [ "a" != "b" ] && [ a == a ] && echo strings', "strings\n"),
    ('[ -z "" ] && [ -n "x" ] && echo lengths', "lengths\n"),
    ("[ 3 -gt 2 -a 1 -le 1 ] && echo numbers", "numbers\n"),
    ("[ 1 -eq 2 -o x = x ] && echo either", "either\n"),
    ("[ abc -gt 1 ]; echo $?", "-bash: [: abc: integer expression expected\n2\n"),
    ("[ 1 = 1; echo $?", "-bash: [: missing `]'\n2\n"),
    ("[ ]; echo $?; [ x ]; echo $?; [ -n ]; echo $?", "1\n0\n0\n"),
    ("[ -s /etc/hostname ] && [ -r /etc/shadow ] && [ -x /usr/bin/ls ] && [ -L /bin ] && echo kinds", "kinds\n"),
    ("[[ -d /tmp && ! -f /tmp ]] && echo double", "double\n"),
    ("x=hello; [[ $x == h* ]] && [[ $x != b* ]] && echo glob", "glob\n"),
    ("[[ 10 -lt 9 || abc < abd ]] && echo or", "or\n"),
    ("[[ abc =~ ^a[a-z]+$ ]] && echo regex", "regex\n"),
    ("g() { local v=inner; echo $v; }; v=outer; g; echo $v", "inner\nouter\n"),
    ('h() { local a=1 b; b=2; echo $a$b; }; h; echo "[$a$b]"', "12\n[]\n"),
    ("local q=1; echo $?", "-bash: local: can only be used in a function\n1\n"),
    ("declare -i n=5; typeset s=t; readonly r=1; echo $n $s $r", "5 t 1\n"),
    ("let x=2+3 y=x*2; echo $x $y; let z=0; echo $?; let c=1 c++; echo $c", "5 10\n1\n2\n"),
    ("trap 'echo bye' INT; trap - INT; echo ok", "ok\n"),
    ("hash -r; echo $?", "0\n"),
    ("while getopts ab: o; do echo $o; done; echo done", "done\n"),
    ('type -t cd ls nosuch if; echo "code $?"', "builtin\nfile\nkeyword\ncode 1\n"),
    # [[ ]] keeps an empty $x as an empty word; [ ] has no such rule, but an empty path is no file
    ('[[ -n $UNSET ]] || [[ -d $UNSET ]] || echo empty', "empty\n"),
    ('[[ $UNSET == "" ]] && [[ ${UNSET} != a ]] && [[ $(echo) == \'\' ]] && echo same', "same\n"),
    ('x="a b"; [[ $x == "a b" ]] && echo whole', "whole\n"),
    ('[ -e "" ] || [ -d "$UNSET" ] || echo nothing', "nothing\n"),
    ("f() { local x=1; local x; echo $x; }; f", "1\n"),
    # printf, rewritten on 2026-12-16: before it knew only %s and %d, and used the format once
    ("printf '%5s|%-5s|%.2s|\\n' ab cd xyz", "   ab|cd   |xy|\n"),
    ("printf '%s\\n' a b c", "a\nb\nc\n"),
    ("printf '%s=%s\\n' a 1 b 2 c", "a=1\nb=2\nc=\n"),
    ("printf '%05.1f|%x|%X|%o|%c|%e\\n' 3.14159 255 255 8 hello 1234.5", "003.1|ff|FF|10|h|1.234500e+03\n"),
    ("printf '%d\\n' 12abc 3; echo code $?", "-bash: printf: 12abc: invalid number\n12\n3\ncode 1\n"),
    ("printf '%x|%#o|%#x|%.3d\\n' -1 8 255 5", "ffffffffffffffff|010|0xff|005\n"),
    ("printf '%d|%d|%d\\n' \"'A\" 0x10 010", "65|16|8\n"),
    ("printf '%*d|%.*f|\\n' 5 42 2 3.14159", "   42|3.14|\n"),
    ("printf '%q|%q\\n' '' 'a b$c'", "''|a\\ b\\$c\n"),
    ("printf '%b|\\x41\\101\\n' 'a\\tb'", "a\tb|AA\n"),
    ("printf -v v '%03d' 7; echo $v", "007\n"),
    ("printf '%5%|'; echo code $?", "-bash: printf: `%': invalid format character\ncode 1\n"),
])
def test_builtin_answers_like_bash(root, line, expected):
    assert root.type(line) == expected


@pytest.mark.parametrize("line, expected", [
    ("i=0; while [ $i -lt 3 ]; do echo $i; i=$((i+1)); done", "0\n1\n2\n"),
    ("i=0; until [ $i -ge 2 ]; do echo u$i; i=$((i+1)); done", "u0\nu1\n"),
    ("for x in a b c d; do [ $x = b ] && continue; [ $x = d ] && break; echo $x; done", "a\nc\n"),
    ("for i in 1 2; do for j in 1 2 3; do [ $j = 2 ] && continue 2; echo $i$j; done; done", "11\n21\n"),
    ("for i in 1 2; do for j in 1 2; do echo $i$j; break 2; done; done", "11\n"),
    ("case x in a|b) echo ab;; x) echo x;& y) echo fell;; z) echo z;; esac", "x\nfell\n"),
    ("f() { echo in; return 3; echo never; }; f; echo $?", "in\n3\n"),
    ("printf 'one two\\nthree\\n' | while read a b; do echo \"[$a][$b]\"; done", "[one][two]\n[three][]\n"),
    ("if [ -d /tmp ]; then echo dir; elif [ -f /tmp ]; then echo file; else echo none; fi", "dir\n"),
    ("x=5; while true; do x=$((x-1)); [ $x -le 2 ] && break; done; echo $x", "2\n"),
    ('for f in /etc/hostname /etc/nope; do [ -e "$f" ] && echo "have $f" || echo "no $f"; done',
     "have /etc/hostname\nno /etc/nope\n"),
])
def test_programs_with_conditions(root, line, expected):
    assert root.type(line) == expected
