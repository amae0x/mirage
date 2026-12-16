"""sed, tr and grep -m: a bot cleans the answers it collects with them. Until 2026-12-16 sed and tr printed
nothing, so the bot got empty answers where a real machine names its CPU. Every expected answer here was
checked with GNU sed, tr and grep first (sed error texts are those of sed 4.8, the one Ubuntu 22.04 has)."""

import pytest

from mirage.commands.base import MAX_INPUT_CHARS
from mirage.commands.sed_script import MAX_LINE
from mirage.commands.system import MAX_ENV_CHARS, MAX_VARIABLES


@pytest.mark.parametrize("line, expected", [
    ("echo abc | sed 's/b*/x/g'", "xaxcx\n"),
    ("echo 'a,b,,c' | sed 's/,//g'", "abc\n"),
    ("printf '  Intel Xeon CPU  \\n\\nunknown thing\\nARM AArch64 Processor\\n' | sed '/^$/d; /unknown/d; "
     "s/^[[:space:]]*//; s/[[:space:]]*$//; s/ AArch64 Processor$//; s/ Processor$//; s/ CPU$//'", "Intel Xeon\nARM\n"),
    ("printf 'one\\ntwo\\nthree\\nfour\\n' | sed -n '2,3p'", "two\nthree\n"),
    ("printf 'one\\ntwo\\nthree\\n' | sed '$d'", "one\ntwo\n"),
    ("printf 'one\\ntwo\\nthree\\n' | sed -n '$='", "3\n"),
    ("printf 'one\\ntwo\\nthree\\n' | sed '2q'", "one\ntwo\n"),
    ("printf 'one\\ntwo' | sed 's/o/0/'", "0ne\ntw0"),  # no \n at the end in, none out
    ("echo hello | sed 's/l\\+/L/'", "heLo\n"),
    ("echo hello | sed -E 's/l+/[&]/'", "he[ll]o\n"),
    ("echo hello | sed 's/x/y/; s/h/H/'", "Hello\n"),
    ("echo hello | sed 's/L/_/2gI'", "hel_o\n"),
    ("echo 'aaa bbb' | sed 's/[[:alpha:]]*$/X/'", "aaa X\n"),
    ("echo hello | sed 'k'", "sed: -e expression #1, char 1: unknown command: `k'\n"),
    ("echo hello | sed 's/a/b'", "sed: -e expression #1, char 5: unterminated `s' command\n"),
    ("echo hello | sed 's/h/\\1/'", "sed: -e expression #1, char 7: invalid reference \\1 on `s' command's RHS\n"),
    ("sed 's/a/b/' /nosuch; echo \"code $?\"", "sed: can't read /nosuch: No such file or directory\ncode 2\n"),
    ("sed 2>&1 | head -1", "Usage: sed [OPTION]... {script-only-if-no-other-script} [input-file]...\n"),
    ("printf 'a\\nb\\n' | tr -d '\\n'; echo", "ab\n"),
    ("echo '\"quoted\"' | tr -d '\"'", "quoted\n"),
    ("echo 'Hello World' | tr '[:upper:]' '[:lower:]'", "hello world\n"),
    ("echo 'Hello World' | tr a-z A-Z", "HELLO WORLD\n"),
    ("echo 'aaabbbccc' | tr -s 'ab'", "abccc\n"),
    ("echo 'abc123' | tr -cd '0-9'; echo", "123\n"),
    ("echo abc | tr 'a-c' 'x'", "xxx\n"),
    ('echo abc | tr a; echo "code $?"',
     "tr: missing operand after ‘a’\nTwo strings must be given when translating.\n"
     "Try 'tr --help' for more information.\ncode 1\n"),
    ('echo abc | tr -d a b; echo "code $?"',
     "tr: extra operand ‘b’\nOnly one string may be given when deleting without squeezing repeats.\n"
     "Try 'tr --help' for more information.\ncode 1\n"),
    ("echo 'a 1' | grep '[[:digit:]]'", "a 1\n"),
    ("echo 'a 1' | grep 'a[[:space:]]1'", "a 1\n"),
    ("grep -m 2 -c processor /proc/cpuinfo", "2\n"),
    # found by the second review: \s \w \t, | and groups, y, 1~2, 2,+1, 0,/re/ (each checked with GNU sed)
    ("echo 'a b' | sed 's/\\s/_/'", "a_b\n"),
    ("printf 'a\\tb\\n' | sed 's/\\t/X/'", "aXb\n"),
    ("echo 'ab cd' | sed 's/\\w\\+/X/g'", "X X\n"),
    ("echo abc | sed -E 's/b+|c/x/g'", "axx\n"),
    ("echo x86_64 | sed -E 's/^(x86_64|amd64)$/64-bit/'", "64-bit\n"),
    ("echo hello | sed 'y/hel/HEL/'", "HELLo\n"),
    ("echo hello | sed 'y/ab/x/'", "sed: -e expression #1, char 7: strings for `y' command are different lengths\n"),
    ("printf '1\\n2\\n3\\n4\\n5\\n6\\n' | sed -n '1~2p'", "1\n3\n5\n"),
    ("printf '1\\n2\\n3\\n4\\n5\\n6\\n' | sed -n '2,+1p'", "2\n3\n"),
    ("printf '1\\n2\\n3\\n4\\n5\\n6\\n' | sed -n '2,~4p'", "2\n3\n4\n"),
    ("printf 'a\\nb\\na\\nb\\n' | sed -n '0,/a/p'", "a\n"),
    ("printf 'a\\nb\\na\\nb\\n' | sed -n '1,/a/p'", "a\nb\na\n"),
    ("printf '1\\n2\\n3\\n4\\n' | sed -n '3,1p'", "3\n"),
    ("printf '1\\n2\\n3\\n' | sed '0p'", "sed: -e expression #1, char 2: invalid usage of line address 0\n"),
    ("echo 'foo bar' | grep -E '(foo|baz) bar'", "foo bar\n"),
    ("echo 'foo bar' | grep 'baz\\|foo'", "foo bar\n"),
    ("[[ $(uname -m) =~ ^(x86_64|amd64)$ ]] && echo intel", "intel\n"),
    ("printf \"%'d|%a|%a\\n\" 1234567 1.5 0.1", "1234567|0xcp-3|0xc.ccccccccccccccdp-7\n"),
])
def test_tools_answer_like_gnu(root, line, expected):
    assert root.type(line) == expected


def test_config_edit_stays_in_the_file(root):
    root.type("echo '#PermitRootLogin prohibit-password' > /tmp/sshd_config",
              "sed -i 's/^#PermitRootLogin.*/PermitRootLogin yes/' /tmp/sshd_config")
    assert root.type("cat /tmp/sshd_config") == "PermitRootLogin yes\n"


def test_cpu_check_of_a_real_bot(root):
    """The checks of a mining bot seen on 2026-12-16, shortened: it wants the CPU name and the shell's errors."""
    cpu = root.type("{ grep -m1 -E '^model name' /proc/cpuinfo | cut -d: -f2-; } | sed 's/^[[:space:]]*//' | head -1")
    assert cpu.startswith("Intel(R) Xeon(R)")
    error = root.type("( ./xxxxxx 2>&1 || true ) | ( head -c 250 2>/dev/null ) | ( tr -d '\\n' 2>/dev/null || cat )")
    assert error == "-bash: ./xxxxxx: No such file or directory"


def test_long_scripts_and_big_variables_stay_whole(root):
    assert root.type("echo " + "a" * 12_000 + " | wc -c") == "12001\n"  # longer than the old 4096 limit
    assert root.type('x=$(cat /proc/cpuinfo); echo "$x" | wc -l') == root.type("cat /proc/cpuinfo | wc -l")


def test_variables_cannot_fill_our_memory(root):
    root.type("big=" + "a" * 1000)
    for round_ in range(8):  # big values: far more than MAX_ENV_CHARS if nothing stopped them
        root.type(f"i=0; while [ $i -lt 900 ]; do export V{round_}_$i=$big; let i++; done")
    for round_ in range(3):  # 3000 small ones: more names than MAX_VARIABLES
        root.type("export " + " ".join(f"N{round_}_{n}=1" for n in range(1000)))
    env = root.shell.state.env
    assert len(env) <= MAX_VARIABLES
    assert sum(len(value) for value in env.values()) <= MAX_ENV_CHARS


def test_one_sed_cannot_make_a_huge_answer(root):
    root.type("printf '%010000d' 0 | sed 's/0/a\\n/g' > b", "printf '%064000d' 0 > a")
    assert int(root.type("sed -n '" + "p;" * 1000 + "' b | wc -c")) <= MAX_INPUT_CHARS
    grown = "s/0/" + "&" * 28 + "/g; "
    assert int(root.type("sed '" + grown * 3 + "' a | wc -c")) <= MAX_LINE + 1
