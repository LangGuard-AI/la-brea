package shell

import (
	"strings"
	"testing"
)

// grepTree is the tree the recorded grep runs searched.
const grepTree = `mkdir -p /tmp/fx/sub/skip && cd /tmp/fx && printf 'alpha\nbeta\ngamma\ndelta\nepsilon\nzeta\neta\ntheta\n' > a.txt && printf 'one\ntwo\nbeta two\nthree\n' > b.log && printf 'Beta\nBETA\nbetamax\n' > sub/c.txt && printf 'beta\n' > sub/skip/d.txt && printf 'beta hidden\n' > .hidden && printf 'gam\n^e\n' > pats && printf '\n\nx\n\n\n' > blank && printf 'café\nnaïve x\nSTRASSE\nÉTÉ\n' > u.txt && printf 'ab\0cd\nb\n' > bin.dat && printf 'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nip 10.0.0.1 v1.2\n' > p.txt && printf 'a*b\n*a\nab\n+a\n{1}a\nx{1\nx{,2}y\na^b\na$b\n(a)\na|b\n' > q.txt`

// TestGrepAgainstReal holds what GNU grep 3.7 printed for each command in grepTree: grep-3.7.tar.xz
// built with jammy's libpcre3 8.39 (the binary jammy ships is that release, unpatched), run under
// C.UTF-8, with jammy's egrep and fgrep scripts. Recursive output is sorted: directory order differs.
func TestGrepAgainstReal(t *testing.T) {
	h := testHost(t)
	if o := Run(h, grepTree, ""); o.Exit != 0 {
		t.Fatalf("tree: %+v", o)
	}
	for _, c := range []struct {
		cmd, out, err string
		exit          int
	}{
		{"grep beta a.txt", "beta\n", "", 0},
		{"grep -n beta a.txt b.log", "a.txt:2:beta\nb.log:3:beta two\n", "", 0},
		{"grep -A1 beta a.txt b.log", "a.txt:beta\na.txt-gamma\n--\nb.log:beta two\nb.log-three\n", "", 0},
		{"grep -B2 -n eta a.txt", "1-alpha\n2:beta\n--\n4-delta\n5-epsilon\n6:zeta\n7:eta\n8:theta\n", "", 0},
		{"grep -C1 -n e a.txt", "1-alpha\n2:beta\n3-gamma\n4:delta\n5:epsilon\n6:zeta\n7:eta\n8:theta\n", "", 0},
		{"grep -2 zeta a.txt", "delta\nepsilon\nzeta\neta\ntheta\n", "", 0},
		{"grep -1 -2 gamma a.txt", "alpha\nbeta\ngamma\ndelta\nepsilon\n", "", 0},
		{"grep -1 -A3 -n gamma a.txt", "2-beta\n3:gamma\n4-delta\n5-epsilon\n6-zeta\n", "", 0},
		{"grep -A0 -e alpha -e gamma a.txt", "alpha\n--\ngamma\n", "", 0},
		{"grep --no-group-separator -A0 -e alpha -e gamma a.txt", "alpha\ngamma\n", "", 0},
		{"grep --group-separator=XX -A0 -e alpha -e gamma a.txt", "alpha\nXX\ngamma\n", "", 0},
		{"grep -o -A1 -e alpha -e eta a.txt", "alpha\neta\n--\neta\neta\neta\n", "", 0},
		{"grep -n -B1 -A1 beta - a.txt < b.log", "(standard input)-2-two\n(standard input):3:beta two\n(standard input)-4-three\n--\na.txt-1-alpha\na.txt:2:beta\na.txt-3-gamma\n", "", 0},
		{"grep --context=2 --after=0 gamma a.txt", "alpha\nbeta\ngamma\n", "", 0},
		{"grep -m1 beta a.txt b.log", "a.txt:beta\nb.log:beta two\n", "", 0},
		{"grep -m1 -A2 alpha a.txt", "alpha\nbeta\ngamma\n", "", 0},
		{"grep -m 1 -A1 -e alpha -e beta a.txt b.log", "a.txt:alpha\na.txt-beta\n--\nb.log:beta two\nb.log-three\n", "", 0},
		{"grep -C 1 -m2 -n e a.txt", "1-alpha\n2:beta\n3-gamma\n4:delta\n5-epsilon\n", "", 0},
		{"grep -B1 -m1 -n -v alpha a.txt", "1-alpha\n2:beta\n", "", 0},
		{"grep -c -m2 e a.txt", "2\n", "", 0},
		{"grep -m 1 -v -c alpha a.txt", "1\n", "", 0},
		{"grep -m -1 -v alpha a.txt", "", "", 1},
		{"grep -m0 beta a.txt", "", "", 1},
		{"grep -L beta a.txt b.log sub/c.txt", "", "", 0},
		{"grep -L zzz a.txt b.log", "a.txt\nb.log\n", "", 1},
		{"grep -L -m0 beta a.txt", "a.txt\n", "", 1},
		{"grep -l beta a.txt b.log sub/c.txt", "a.txt\nb.log\nsub/c.txt\n", "", 0},
		{"grep -lc beta a.txt b.log", "a.txt\nb.log\n", "", 0},
		{"grep -c beta a.txt b.log", "a.txt:1\nb.log:1\n", "", 0},
		{"grep -rn beta | sort", ".hidden:1:beta hidden\na.txt:2:beta\nb.log:3:beta two\nsub/c.txt:3:betamax\nsub/skip/d.txt:1:beta\n", "", 0},
		{"grep -r beta . | sort", "./.hidden:beta hidden\n./a.txt:beta\n./b.log:beta two\n./sub/c.txt:betamax\n./sub/skip/d.txt:beta\n", "", 0},
		{"grep -r beta a.txt", "beta\n", "", 0},
		{"grep -r beta a.txt sub | sort", "a.txt:beta\nsub/c.txt:betamax\nsub/skip/d.txt:beta\n", "", 0},
		{"grep -R beta sub | sort", "sub/c.txt:betamax\nsub/skip/d.txt:beta\n", "", 0},
		{"grep -r --include='*.txt' beta . | sort", "./a.txt:beta\n./sub/c.txt:betamax\n./sub/skip/d.txt:beta\n", "", 0},
		{"grep -r --include '*.log' beta", "b.log:beta two\n", "", 0},
		{"grep -r --exclude='*.txt' beta . | sort", "./.hidden:beta hidden\n./b.log:beta two\n", "", 0},
		{"grep -r --exclude-dir=sub beta . | sort", "./.hidden:beta hidden\n./a.txt:beta\n./b.log:beta two\n", "", 0},
		{"grep -r --exclude-dir=sub beta sub .  | sort", "./.hidden:beta hidden\n./a.txt:beta\n./b.log:beta two\n", "", 0},
		{"grep --exclude-dir=sub/ -r beta sub", "", "", 1},
		{"grep -r --exclude-dir=skip beta sub", "sub/c.txt:betamax\n", "", 0},
		{"grep -r --exclude='sub/*' beta . | sort", "./.hidden:beta hidden\n./a.txt:beta\n./b.log:beta two\n./sub/c.txt:betamax\n./sub/skip/d.txt:beta\n", "", 0},
		{"grep -r --include='*.txt' --exclude='a*' beta . | sort", "./sub/c.txt:betamax\n./sub/skip/d.txt:beta\n", "", 0},
		{"grep -r --exclude='a*' --include='*.txt' beta . | sort", "./.hidden:beta hidden\n./a.txt:beta\n./b.log:beta two\n./sub/c.txt:betamax\n./sub/skip/d.txt:beta\n", "", 0},
		{"grep -r --include='[!a]*' beta . | sort", "./.hidden:beta hidden\n./b.log:beta two\n./sub/c.txt:betamax\n./sub/skip/d.txt:beta\n", "", 0},
		{"grep -r --include='[[:alpha:]].t?t' beta . | sort", "./a.txt:beta\n./sub/c.txt:betamax\n./sub/skip/d.txt:beta\n", "", 0},
		{"grep --include='*.log' beta a.txt b.log", "b.log:beta two\n", "", 0},
		{"grep -rl beta --exclude-dir='s*' | sort", ".hidden\na.txt\nb.log\n", "", 0},
		{"grep --ignore-case --line-number BETA a.txt sub/c.txt", "a.txt:2:beta\nsub/c.txt:1:Beta\nsub/c.txt:2:BETA\nsub/c.txt:3:betamax\n", "", 0},
		{"grep --count --invert-match beta a.txt", "7\n", "", 0},
		{"grep --regexp=alpha --regexp=beta a.txt", "alpha\nbeta\n", "", 0},
		{"grep -e alpha -e beta --files-with-matches a.txt b.log", "a.txt\nb.log\n", "", 0},
		{"grep --files-without-match alpha a.txt b.log", "b.log\n", "", 0},
		{"grep --word-regexp eta a.txt", "eta\n", "", 0},
		{"grep --line-regexp eta a.txt", "eta\n", "", 0},
		{"grep --only-matching --extended-regexp 'e[a-z]a' a.txt", "eta\neta\neta\neta\n", "", 0},
		{"grep --fixed-strings 'a.' a.txt", "", "", 1},
		{"grep -F 'a.' a.txt", "", "", 1},
		{"grep --no-filename beta a.txt b.log", "beta\nbeta two\n", "", 0},
		{"grep --with-filename beta a.txt", "a.txt:beta\n", "", 0},
		{"grep --no-messages beta nope a.txt", "a.txt:beta\n", "", 2},
		{"grep --quiet beta a.txt", "", "", 0},
		{"grep --silent zzz a.txt", "", "", 1},
		{"grep --text beta a.txt", "beta\n", "", 0},
		{"grep --recursive --line-number betam", "sub/c.txt:3:betamax\n", "", 0},
		{"grep -iE 'BET|ALP' a.txt", "alpha\nbeta\n", "", 0},
		{"grep -rn betam", "sub/c.txt:3:betamax\n", "", 0},
		{"grep -nA2 delta a.txt", "4:delta\n5-epsilon\n6-zeta\n", "", 0},
		{"grep -vn -e a -e e a.txt", "", "", 1},
		{"grep -nA1 -v -e a -e e -e o -e i a.txt b.log", "", "", 1},
		{"grep -ov beta a.txt", "", "", 0},
		{"grep -o -v -A1 beta a.txt", "beta\n", "", 0},
		{"grep -onw 'eta\\|beta' a.txt", "2:beta\n7:eta\n", "", 0},
		{"grep -oE 'a|al' a.txt", "al\na\na\na\na\na\na\na\na\n", "", 0},
		{"grep -c '' /dev/null", "0\n", "", 1},
		{"grep -e '' a.txt", "alpha\nbeta\ngamma\ndelta\nepsilon\nzeta\neta\ntheta\n", "", 0},
		{"grep -f /dev/null a.txt", "", "", 1},
		{"grep -v -f /dev/null nope a.txt", "a.txt:alpha\na.txt:beta\na.txt:gamma\na.txt:delta\na.txt:epsilon\na.txt:zeta\na.txt:eta\na.txt:theta\n", "grep: nope: No such file or directory\n", 2},
		{"grep -vc -f /dev/null a.txt", "8\n", "", 0},
		{"grep -f pats a.txt", "gamma\nepsilon\neta\n", "", 0},
		{"grep -f nope a.txt", "", "grep: nope: No such file or directory\n", 2},
		{"grep -x eta a.txt", "eta\n", "", 0},
		{"grep -w eta a.txt", "eta\n", "", 0},
		{"grep -y BETA a.txt", "beta\n", "", 0},
		{"grep -u beta a.txt", "beta\n", "grep: warning: --unix-byte-offsets (-u) is obsolete\n", 0},
		{"grep -P 'b\\w+' a.txt", "beta\n", "", 0},
		{"grep -P '^\\S+ta$' a.txt", "beta\ndelta\nzeta\neta\ntheta\n", "", 0},
		{"grep -P -e a -e b a.txt", "", "grep: the -P option only supports a single pattern\n", 2},
		{"grep -E -F x a.txt", "", "grep: conflicting matchers specified\n", 2},
		{"grep -X egrep 'b|z' a.txt", "beta\nzeta\n", "", 0},
		{"grep -X foo x a.txt", "", "grep: invalid matcher foo\n", 2},
		{"grep x sub", "", "grep: sub: Is a directory\n", 2},
		{"grep -s x sub nope", "", "", 2},
		{"grep -d skip beta sub a.txt", "a.txt:beta\n", "", 0},
		{"grep -d sk beta sub a.txt", "a.txt:beta\n", "", 0},
		{"grep -d x beta a.txt", "", "grep: invalid argument ‘x’ for ‘--directories’\nValid arguments are:\n  - ‘read’\n  - ‘recurse’\n  - ‘skip’\nUsage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", 1},
		{"grep -d re beta a.txt", "", "grep: ambiguous argument ‘re’ for ‘--directories’\nValid arguments are:\n  - ‘read’\n  - ‘recurse’\n  - ‘skip’\nUsage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", 1},
		{"grep -D x x a.txt", "", "grep: unknown devices method\n", 2},
		{"grep --binary-files=x x a.txt", "", "grep: unknown binary-files type\n", 2},
		{"grep beta nope a.txt", "a.txt:beta\n", "grep: nope: No such file or directory\n", 2},
		{"grep -q beta nope a.txt", "", "grep: nope: No such file or directory\n", 0},
		{"grep -q zzz nope a.txt", "", "grep: nope: No such file or directory\n", 2},
		{"grep -q beta a.txt nope", "", "", 0},
		{"grep -k x", "", "grep: invalid option -- 'k'\nUsage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", 2},
		{"grep --foo x", "", "grep: unrecognized option '--foo'\nUsage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", 2},
		{"grep --foo=bar x", "", "grep: unrecognized option '--foo=bar'\nUsage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", 2},
		{"grep -A", "", "grep: option requires an argument -- 'A'\nUsage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", 2},
		{"grep --context", "", "grep: option '--context' requires an argument\nUsage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", 2},
		{"grep -A x a", "", "grep: x: invalid context length argument\n", 2},
		{"grep -A 1x beta a.txt", "", "grep: 1x: invalid context length argument\n", 2},
		{"grep -A -1 beta a.txt", "", "grep: -1: invalid context length argument\n", 2},
		{"grep -m x a", "", "grep: invalid max count\n", 2},
		{"grep --co x", "", "grep: option '--co' is ambiguous; possibilities: '--context' '--color' '--colour' '--count'\nUsage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", 2},
		{"grep --i beta a.txt", "", "grep: option '--i' is ambiguous; possibilities: '--include' '--ignore-case' '--initial-tab' '--invert-match'\nUsage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", 2},
		{"grep --fixed beta a.txt", "beta\n", "", 0},
		{"grep --colo=never beta a.txt", "beta\n", "", 0},
		{"grep --count=3 beta a.txt", "", "grep: option '--count' doesn't allow an argument\nUsage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", 2},
		{"grep beta a.txt --color", "beta\n", "", 0},
		{"grep --colour=Auto beta a.txt", "beta\n", "", 0},
		{"grep --color=bad beta a.txt", "Usage: grep [OPTION]... PATTERNS [FILE]...\nSearch for PATTERNS in each FILE.\nExample: grep -i 'hello world' menu.h main.c\nPATTERNS can contain multiple patterns separated by newlines.\n\nPattern selection and interpretation:\n  -E, --extended-regexp     PATTERNS are extended regular expressions\n  -F, --fixed-strings       PATTERNS are strings\n  -G, --basic-regexp        PATTERNS are basic regular expressions\n  -P, --perl-regexp         PATTERNS are Perl regular expressions\n  -e, --regexp=PATTERNS     use PATTERNS for matching\n  -f, --file=FILE           take PATTERNS from FILE\n  -i, --ignore-case         ignore case distinctions in patterns and data\n      --no-ignore-case      do not ignore case distinctions (default)\n  -w, --word-regexp         match only whole words\n  -x, --line-regexp         match only whole lines\n  -z, --null-data           a data line ends in 0 byte, not newline\n\nMiscellaneous:\n  -s, --no-messages         suppress error messages\n  -v, --invert-match        select non-matching lines\n  -V, --version             display version information and exit\n      --help                display this help text and exit\n\nOutput control:\n  -m, --max-count=NUM       stop after NUM selected lines\n  -b, --byte-offset         print the byte offset with output lines\n  -n, --line-number         print line number with output lines\n      --line-buffered       flush output on every line\n  -H, --with-filename       print file name with output lines\n  -h, --no-filename         suppress the file name prefix on output\n      --label=LABEL         use LABEL as the standard input file name prefix\n  -o, --only-matching       show only nonempty parts of lines that match\n  -q, --quiet, --silent     suppress all normal output\n      --binary-files=TYPE   assume that binary files are TYPE;\n                            TYPE is 'binary', 'text', or 'without-match'\n  -a, --text                equivalent to --binary-files=text\n  -I                        equivalent to --binary-files=without-match\n  -d, --directories=ACTION  how to handle directories;\n                            ACTION is 'read', 'recurse', or 'skip'\n  -D, --devices=ACTION      how to handle devices, FIFOs and sockets;\n                            ACTION is 'read' or 'skip'\n  -r, --recursive           like --directories=recurse\n  -R, --dereference-recursive  likewise, but follow all symlinks\n      --include=GLOB        search only files that match GLOB (a file pattern)\n      --exclude=GLOB        skip files that match GLOB\n      --exclude-from=FILE   skip files that match any file pattern from FILE\n      --exclude-dir=GLOB    skip directories that match GLOB\n  -L, --files-without-match  print only names of FILEs with no selected lines\n  -l, --files-with-matches  print only names of FILEs with selected lines\n  -c, --count               print only a count of selected lines per FILE\n  -T, --initial-tab         make tabs line up (if needed)\n  -Z, --null                print 0 byte after FILE name\n\nContext control:\n  -B, --before-context=NUM  print NUM lines of leading context\n  -A, --after-context=NUM   print NUM lines of trailing context\n  -C, --context=NUM         print NUM lines of output context\n  -NUM                      same as --context=NUM\n      --group-separator=SEP  print SEP on line between matches with context\n      --no-group-separator  do not print separator for matches with context\n      --color[=WHEN],\n      --colour[=WHEN]       use markers to highlight the matching strings;\n                            WHEN is 'always', 'never', or 'auto'\n  -U, --binary              do not strip CR characters at EOL (MSDOS/Windows)\n\nWhen FILE is '-', read standard input.  With no FILE, read '.' if\nrecursive, '-' otherwise.  With fewer than two FILEs, assume -h.\nExit status is 0 if any line is selected, 1 otherwise;\nif any error occurs and -q is not given, the exit status is 2.\n\nReport bugs to: bug-grep@gnu.org\nGNU grep home page: <https://www.gnu.org/software/grep/>\nGeneral help using GNU software: <https://www.gnu.org/gethelp/>\n", "", 0},
		{"grep --color=x -A z beta", "", "grep: z: invalid context length argument\n", 2},
		{"grep -k --color=x beta", "", "grep: invalid option -- 'k'\nUsage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", 2},
		{"grep -e", "", "grep: option requires an argument -- 'e'\nUsage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", 2},
		{"grep", "", "Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", 2},
		{"grep -n", "", "Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", 2},
		{"grep -V", "grep (GNU grep) 3.7\nCopyright (C) 2021 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\nThis is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n\nWritten by Mike Haertel and others; see\n<https://git.sv.gnu.org/cgit/grep.git/tree/AUTHORS>.\n", "", 0},
		{"grep -V --help", "grep (GNU grep) 3.7\nCopyright (C) 2021 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\nThis is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n\nWritten by Mike Haertel and others; see\n<https://git.sv.gnu.org/cgit/grep.git/tree/AUTHORS>.\n", "", 0},
		{"grep -12 x a.txt", "", "", 1},
		{"grep -1234567890123456789012 x a.txt", "", "grep: 123456789012345678901...: invalid context length argument\n", 2},
		{"grep -- -x a.txt", "", "", 1},
		{"grep -rn beta -- -x", "", "grep: -x: No such file or directory\n", 2},
		{"egrep 'ro+t|bet' a.txt", "beta\n", "", 0},
		{"egrep -c 'a|e' a.txt", "8\n", "", 0},
		{"fgrep 'a.' a.txt", "", "", 1},
		{"fgrep -x eta a.txt", "eta\n", "", 0},
		{"egrep --color=auto -n 'b(et|ee)a' a.txt", "2:beta\n", "", 0},
		{"fgrep --colour=auto -k x", "", "grep: invalid option -- 'k'\nUsage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", 2},
		{"egrep", "", "Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", 2},
		{"printf 'a\\nb\\377\\na\\n' | grep -e a -e b", "a\na\n", "grep: (standard input): binary file matches\n", 0},
		{"printf 'a\\nb\\377\\na\\n' | grep -o -e a -e b", "a\nb\na\n", "", 0},
		{"printf 'a\\nb\\377\\na\\n' | grep -c -e a -e b", "3\n", "", 0},
		{"printf 'a\\nb\\377\\nc\\nd\\n' | grep -A1 b", "a\n", "grep: (standard input): binary file matches\n", 0},
		{"printf 'a\\nb\\377\\na\\n' | grep -a -c b", "1\n", "", 0},
		{"printf 'x\\0a\\nb\\nab\\n' | grep -c a", "2\n", "", 0},
		{"printf 'x\\0a\\nb\\nab\\n' | grep -n b", "", "grep: (standard input): binary file matches\n", 0},
		{"printf 'x\\0a\\nb\\nab\\n' | grep -l b", "(standard input)\n", "", 0},
		{"printf 'x\\0a\\nb\\nab\\n' | grep -s b", "", "", 0},
		{"printf 'x\\0a\\nb\\nab\\n' | grep -I b", "", "", 1},
		{"printf 'x\\0a\\nb\\nab\\n' | grep -I -c b", "0\n", "", 1},
		{"printf 'x\\0a\\nb\\nab\\n' | grep --label=in -H b", "", "grep: in: binary file matches\n", 0},
		{"echo hi | grep -H h", "(standard input):hi\n", "", 0},
		{"echo hi | grep -c h - a.txt", "(standard input):1\na.txt:2\n", "", 0},
		{"grep -E '\\d+' p.txt", "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n", "", 0},
		{"grep '\\t' a.txt", "beta\ndelta\nzeta\neta\ntheta\n", "", 0},
		{"grep '\\n' a.txt", "epsilon\n", "", 0},
		{"grep '\\<eta' a.txt", "eta\n", "", 0},
		{"grep 'eta\\>' a.txt", "beta\nzeta\neta\ntheta\n", "", 0},
		{"grep '\\`alpha' a.txt", "alpha\n", "", 0},
		{"grep \"alpha\\\\'\" a.txt", "alpha\n", "", 0},
		{"grep -E '[\\d]' p.txt", "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n", "", 0},
		{"grep '[\\w]' a.txt", "", "", 1},
		{"grep -E '\\d+\\.\\d+' p.txt", "", "", 1},
		{"grep -w '' blank", "\n\n\n\n", "", 0},
		{"grep -w -e eta -e '' a.txt", "eta\n", "", 0},
		{"grep -m1 -w -A0 -e \"\" blank", "\n", "", 0},
		{"grep -c beta sub a.txt", "sub:0\na.txt:1\n", "grep: sub: Is a directory\n", 2},
		{"grep -L beta sub a.txt", "sub\n", "grep: sub: Is a directory\n", 2},
		{"grep -vc x sub", "0\n", "grep: sub: Is a directory\n", 2},
		{"grep -c -v '' a.txt", "", "", 1},
		{"grep -vc '' a.txt b.log", "", "", 1},
		{"grep -v -c -o -n \"\" bin.dat", "", "", 1},
		{"grep -E 'a+?' a.txt", "alpha\nbeta\ngamma\ndelta\nepsilon\nzeta\neta\ntheta\n", "", 0},
		{"grep 'a\\+\\?' a.txt", "alpha\nbeta\ngamma\ndelta\nepsilon\nzeta\neta\ntheta\n", "", 0},
		{"grep -E 'a{1}?' a.txt", "alpha\nbeta\ngamma\ndelta\nepsilon\nzeta\neta\ntheta\n", "", 0},
		{"grep -o -E 'e+?t' a.txt", "et\nt\net\net\nt\net\n", "", 0},
		{"grep -E 'a{,2}' a.txt", "alpha\nbeta\ngamma\ndelta\nepsilon\nzeta\neta\ntheta\n", "", 0},
		{"grep '^*' a.txt", "", "", 1},
		{"printf 'a\\377b\\n' | grep -c 'a.b'", "0\n", "", 1},
		{"grep b bin.dat > /dev/null", "", "", 0},
		{"grep -E 'a**' q.txt", "a*b\n*a\nab\n+a\n{1}a\nx{1\nx{,2}y\na^b\na$b\n(a)\na|b\n", "", 0},
		{"grep -E 'x{1' q.txt", "x{1\n", "", 0},
		{"grep -E 'x{,2}y' q.txt", "x{,2}y\n", "", 0},
		{"grep -E 'x{a}' q.txt", "", "", 1},
		{"grep '*a' q.txt", "*a\n", "", 0},
		{"grep '\\(*a\\)' q.txt", "*a\n", "", 0},
		{"grep 'b\\|*a' q.txt", "a*b\n*a\nab\na^b\na$b\na|b\n", "", 0},
		{"grep '\\{1\\}a' q.txt", "{1}a\n", "", 0},
		{"grep 'x{1' q.txt", "x{1\n", "", 0},
		{"grep 'a^b' q.txt", "a^b\n", "", 0},
		{"grep 'a$b' q.txt", "a$b\n", "", 0},
		{"grep -E 'a^b' q.txt", "", "", 1},
		{"grep -E 'a$b' q.txt", "", "", 1},
		{"grep '(a)' q.txt", "(a)\n", "", 0},
		{"grep 'a|b' q.txt", "a|b\n", "", 0},
		{"grep '\\(a\\)' q.txt", "a*b\n*a\nab\n+a\n{1}a\na^b\na$b\n(a)\na|b\n", "", 0},
		{"grep -E '()' q.txt", "a*b\n*a\nab\n+a\n{1}a\nx{1\nx{,2}y\na^b\na$b\n(a)\na|b\n", "", 0},
		{"grep -E 'a|' q.txt", "a*b\n*a\nab\n+a\n{1}a\nx{1\nx{,2}y\na^b\na$b\n(a)\na|b\n", "", 0},
		{"grep 'x\\{,2\\}y' q.txt", "x{,2}y\n", "", 0},
		{"grep -E 'a)' q.txt", "(a)\n", "", 0},
		{"grep '[]a]' q.txt", "a*b\n*a\nab\n+a\n{1}a\na^b\na$b\n(a)\na|b\n", "", 0},
		{"grep '[^]a]' q.txt", "a*b\n*a\nab\n+a\n{1}a\nx{1\nx{,2}y\na^b\na$b\n(a)\na|b\n", "", 0},
		{"grep '[a\\]' q.txt", "a*b\n*a\nab\n+a\n{1}a\na^b\na$b\n(a)\na|b\n", "", 0},
		{"grep -o 'a\\{1,2\\}\\{2\\}' q.txt", "", "", 1},
		{"grep -c '\\(^a\\)' q.txt", "5\n", "", 0},
		{"grep -c 'b$\\|x' q.txt", "7\n", "", 0},
		{"grep -c 'a\\(b$\\)' q.txt", "1\n", "", 0},
		{"grep -c '^\\*' q.txt", "1\n", "", 0},
		{"grep -E -c '\\{1' q.txt", "2\n", "", 0},
		{"grep -c '\\+a' q.txt", "1\n", "", 0},
		{"grep -c 'a\\{1\\}\\{2\\}' q.txt", "0\n", "", 1},
		{"grep -c -E 'a{1}{2}' q.txt", "0\n", "", 1},
		{"grep -c 'a\\?\\+' q.txt", "11\n", "", 0},
		{"grep -w eta a.txt", "eta\n", "", 0},
		{"grep -wo 'e[a-z]*a' a.txt", "eta\n", "", 0},
		{"grep -w 'b.*a\\|beta' a.txt b.log", "a.txt:beta\nb.log:beta two\n", "", 0},
		{"grep -w -c two b.log", "2\n", "", 0},
		{"grep -wo 'two\\|t' b.log", "two\ntwo\n", "", 0},
		{"grep -w -e be -e beta a.txt", "beta\n", "", 0},
		{"grep -wn 'et\\|eta\\|zet' a.txt", "7:eta\n", "", 0},
		{"grep -ow 'a*' a.txt", "", "", 1},
		{"grep -w 'x*' blank", "\n\nx\n\n\n", "", 0},
		{"grep -wc '' a.txt blank", "a.txt:0\nblank:4\n", "", 0},
		{"grep -wF eta a.txt", "eta\n", "", 0},
		{"grep -wF -e eta -e et -e beta a.txt", "beta\neta\n", "", 0},
		{"grep -wi BETA sub/c.txt", "Beta\nBETA\n", "", 0},
		{"grep -wv eta a.txt", "alpha\nbeta\ngamma\ndelta\nepsilon\nzeta\ntheta\n", "", 0},
		{"grep -wx eta a.txt", "eta\n", "", 0},
		{"grep -w 'root' p.txt", "root:x:0:0:root:/root:/bin/bash\n", "", 0},
		{"grep -ow '[0-9]*' p.txt", "0\n0\n1\n1\n10\n0\n0\n1\n2\n", "", 0},
		{"grep -ow '[0-9.]*' p.txt", "0\n0\n1\n1\n10.0.0.1\n2\n", "", 0},
		{"grep -Eow '[0-9]+(\\.[0-9]+){3}' p.txt", "10.0.0.1\n", "", 0},
		{"grep -Eo '[0-9]+\\.[0-9]+' p.txt", "10.0\n0.1\n1.2\n", "", 0},
		{"grep -w '^root' p.txt", "root:x:0:0:root:/root:/bin/bash\n", "", 0},
		{"grep -w 'sbin$' p.txt", "", "", 1},
		{"grep -c '\\<d' p.txt", "1\n", "", 0},
		{"grep -o 'n\\>' p.txt", "n\nn\nn\nn\nn\nn\n", "", 0},
		{"grep -c '\\Bo' p.txt", "2\n", "", 0},
		{"grep -o 'ro*' p.txt", "roo\nroo\nroo\nr\nr\n", "", 0},
		{"grep -o '.' bin.dat", "", "grep: bin.dat: binary file matches\n", 0},
		{"grep -c '[^a]' bin.dat", "3\n", "", 0},
		{"grep -a -c 'b.d' bin.dat", "0\n", "", 1},
		{"grep -a -o 'b.' bin.dat", "b\x00\n", "", 0},
		{"printf 'a\\377b\\nab\\n' | grep -c 'a.*b'", "1\n", "", 0},
		{"printf 'a\\377b\\nab\\n' | grep -a 'a[^x]b'", "", "", 1},
		{"printf 'a\\377b\\nab\\n' | grep -c a", "2\n", "", 0},
		{"printf 'caf\\303\\251 x\\n' | grep -o 'é.'", "é \n", "", 0},
		{"printf 'caf\\303\\251 x\\n' | grep -o 'f.'", "fé\n", "", 0},
		{"printf 'x\\tbeta\\n' | grep -P '\\tb'", "x\tbeta\n", "", 0},
		{"printf 'a.b\\naxb\\n' | grep -F 'a.b'", "a.b\n", "", 0},
		{"printf 'a.b\\naxb\\n' | grep 'a\\.b'", "a.b\n", "", 0},
		{"printf 'a{b\\n' | grep -E 'a\\{b'", "a{b\n", "", 0},
		{"printf 'abab\\n' | grep -oE '(ab)+?'", "abab\n", "", 0},
		{"printf 'aaa\\n' | grep -oE 'a{2}*'", "aa\n", "", 0},
		{"grep -i 'ALPHA\\|[B]ETA' a.txt", "alpha\nbeta\n", "", 0},
		{"grep -E 'alp(ha|hb)$' a.txt", "alpha\n", "", 0},
		{"grep '\\(al\\|ga\\)' a.txt", "alpha\ngamma\n", "", 0},
		{"grep -c '[[:upper:]]' sub/c.txt", "2\n", "", 0},
		{"grep -c '[[:digit:]]' p.txt u.txt", "p.txt:3\nu.txt:0\n", "", 0},
		{"grep -c '\\s' b.log", "1\n", "", 0},
		{"grep b nope bin.dat > /dev/null", "", "grep: nope: No such file or directory\n", 2},
		{"grep -c b bin.dat > /dev/null", "", "", 0},
		{"grep -l b a.txt bin.dat > /dev/null", "", "", 0},
		{"grep b bin.dat 2>&1 > /dev/null", "", "", 0},
		{"grep b bin.dat > /dev/null 2>&1", "", "", 0},
		{"{ grep b bin.dat; } > /dev/null", "", "", 0},
		{"grep b bin.dat | cat > /dev/null", "", "grep: bin.dat: binary file matches\n", 0},
		{"grep -m1 -w -A0 -e \"\" blank", "\n", "", 0},
		{"grep -E '\\d' a.txt", "delta\n", "", 0},
		{"grep -c '\\x41' a.txt", "0\n", "", 1},
		{"grep -E 'a\\|b' q.txt", "a|b\n", "", 0},
		{"grep -c -v -e '' -e '' a.txt", "", "", 1},
		{"grep -c -v -x '' a.txt blank", "a.txt:8\nblank:1\n", "", 0},
	} {
		o := Run(h.Clone(), "cd /tmp/fx; "+c.cmd, "")
		if o.Stdout != c.out || o.Stderr != c.err || o.Exit != c.exit || o.Uncovered != nil {
			t.Errorf("%s:\n got %q %q %d %v\nwant %q %q %d", c.cmd, o.Stdout, o.Stderr, o.Exit, o.Uncovered, c.out, c.err, c.exit)
		}
	}
	// PCRE that Go's regexp cannot match the same way goes to the model, as do the options not emulated,
	// grep's regex errors and warnings, the locale's classes on non-ASCII text, and -w past a first
	// search with anchors.
	for _, cmd := range []string{`grep -Po 'e\Kta' a.txt`, `grep -P 'a(?=l)' a.txt`, `grep -P '\1' a.txt`, `grep -Pw eta a.txt`, `grep -b beta a.txt`,
		`grep -w '^' a.txt b.log`, `grep 'x\{1,2' a.txt`, `grep '[[:alpha:]]$' u.txt`, `grep -o '\w*' u.txt`, `grep -w caf u.txt`, `grep -c '[^[:print:]]' u.txt`,
		`grep 'é\b' u.txt`, `grep -E '*a' q.txt`, `grep -E '^*a' q.txt`, `grep -E '(*a)' q.txt`, `grep -E 'b|*a' q.txt`, `grep -E '+a' q.txt`, `grep -E '{1}a' q.txt`,
		`grep -E 'x{2,1}' q.txt`, `grep -E '(a' q.txt`, `grep '[[:foo:]]' q.txt`, `grep '[[:alpha]' q.txt`, `grep '[[=a=]]' q.txt`, `grep -c 'a\{1' q.txt`,
		`grep -o '\bx\b' p.txt u.txt`, `grep '\(a\)\1' q.txt`, `grep 'a\' q.txt`, `grep '\<[ab]' q.txt`} {
		if o := Run(h.Clone(), "cd /tmp/fx; "+cmd, ""); o.Uncovered == nil {
			t.Errorf("%s should go to the model: %+v", cmd, o)
		}
	}
}

// TestGrepAliases runs grep, egrep and fgrep through the stock ~/.bashrc's --color=auto aliases, at a login.
func TestGrepAliases(t *testing.T) {
	for line, want := range map[string]string{
		"grep root /etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
		"echo hi | grep h":      "hi\n",
		"egrep '^(root|postgres):' /etc/passwd | cut -d: -f1": "root\npostgres\n",
		"fgrep -c 'x:0:' /etc/passwd":                         "1\n",
		"grep -rni --include='sshd*' include /etc/ssh":        "/etc/ssh/sshd_config:1:Include /etc/ssh/sshd_config.d/*.conf\n",
		"wc -c /usr/bin/egrep; cat /usr/bin/fgrep":            "28 /usr/bin/egrep\n#!/bin/sh\nexec grep -F \"$@\"\n",
		"grep --foo x; echo $?":                               "2\n",
	} {
		r := Exec(ExecRequest{Host: testHost(t), Line: line})
		if r.Stdout != want || r.Uncovered != nil {
			t.Errorf("%s: %q %q", line, r.Stdout, r.Stderr)
		}
	}
}

func FuzzGrep(f *testing.F) {
	for _, s := range []string{"-rnA2 beta", "--colo=al -e x -e y --include=*.[!t]xt -r .", "-1234 -m-1 -vco x a.txt", "--i", `-P \s+(a)[\s\]]`,
		"-f pats -L . a.txt", "-C1 -o --exclude-dir=s* -R e", "--group-separator= -A0 -h a - b.log", "-d rec --include=[[:alpha:]] x",
		`-wo \<a\{1,\}\(b\|$\)*\> q.txt`, `-E -w [^]a[:digit:]]+?{,2}|\d u.txt`, `-x -i \(^*\)\'\B[\w] bin.dat`} {
		f.Add(s)
	}
	base := testHost(f)
	Run(base, grepTree, "")
	f.Fuzz(func(t *testing.T, args string) {
		var q []string
		for _, a := range strings.Fields(args) {
			q = append(q, "'"+strings.ReplaceAll(a, "'", `'\''`)+"'")
		}
		out := Run(base.Clone(), "cd /tmp/fx; grep "+strings.Join(q, " "), "stdin\nbeta\n")
		if len(out.Stdout) > maxOut || len(out.Stderr) > maxOut {
			t.Fatal("output over cap")
		}
	})
}

// TestLongFlags: a long option is the letter it names (the same output), and ls takes every --color.
func TestLongFlags(t *testing.T) {
	h := testHost(t)
	for long, short := range map[string]string{
		"head --lines=2 /etc/passwd": "head -n 2 /etc/passwd", "tail --lines 2 /etc/passwd": "tail -n2 /etc/passwd",
		"wc --lines --words /etc/passwd": "wc -lw /etc/passwd", "sort --unique --reverse /etc/group": "sort -ur /etc/group",
		"cut --delimiter=: --fields=1 /etc/group": "cut -d: -f1 /etc/group", "uname --all": "uname -a", "id --user --name": "id -un",
		"ls --all --color=always /etc/ssh": "ls -a /etc/ssh", "ls --color=if-tty /": "ls /", "mkdir --parents /tmp/a/b && ls /tmp/a && rm --recursive --force /tmp/a && ls /tmp/a": "mkdir -p /tmp/a/b && ls /tmp/a && rm -rf /tmp/a && ls /tmp/a",
	} {
		o, w := Run(h.Clone(), long, ""), Run(h.Clone(), short, "")
		if o.Stdout != w.Stdout || o.Stderr != w.Stderr || o.Exit != w.Exit || o.Uncovered != nil || o.Stdout == "" {
			t.Errorf("%s: %+v, want %+v", long, o, w)
		}
	}
	if o := Run(h.Clone(), "wc --lines=3 /etc/passwd", ""); o.Uncovered == nil {
		t.Error("an argument to a flag that takes none should go to the model")
	}
}
