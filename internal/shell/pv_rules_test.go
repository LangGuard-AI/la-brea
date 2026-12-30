package shell

import "testing"

// TestPvExecLastRules: the item of a bash -c string that bash runs in place of itself (exec) when it
// is a program, as bash 5.1 picks it (should_suppress_fork, optimize_fork): the last command, alone
// or after ; && || at the top of the string's last list, simple, with nothing left to read after its
// line. The rules are from bash 5.1's source; each case was also run on a real bash.
func TestPvExecLastRules(t *testing.T) {
	const p = "ps -o args= -p $$"
	for _, c := range []struct {
		src  string
		exec bool
	}{
		{p, true}, {p + "\n", true}, {p + ";", true}, {p + " # c", true}, {"FOO=1 " + p, true},
		{"echo x; " + p, true}, {"true && " + p, true}, {"false || " + p, true}, {"true && echo x; " + p, true},
		{"true || false && " + p, true}, {"echo a & echo b; " + p, true}, {"if true; then :; fi; " + p, true},
		{"echo x\n" + p, true}, {"echo x;\n" + p, true}, {"true &&\n" + p, true}, {"echo a &\n" + p, true},
		{"echo a;\ntrue && " + p, true}, {"if true; then\n:\nfi &\n" + p, true},
		{"echo trap; " + p, true}, {"echo x &&\n" + p, true},
		{"cat >/dev/null <<E\nx\nE\n" + p, true}, {"cat >/dev/null <<E && " + p + "\nx\nE", true},
		{"echo x; true && " + p, false}, {"sleep 0 & " + p, false}, {"if true; then\n:\nfi & " + p, false},
		{"echo x; true &&\n" + p, false}, {"for i in 1; do\n:\ndone; true && " + p, false},
		{p + " > /dev/stdout", false}, {p + " | cat", false}, {p + " &", false}, {"time " + p, false},
		{"{ " + p + "; }", false}, {"(" + p + ")", false}, {"trap 'true' EXIT; " + p, false},
		{p + "\n\n", false}, {p + "\n# c", false}, {p + "\n   ", false},
	} {
		items, err := lexParse(c.src, true)
		if err != nil {
			t.Fatalf("%q: %v", c.src, err)
		}
		if got := execsLast(c.src, items) == len(items)-1; got != c.exec {
			t.Errorf("%q: exec %v, want %v", c.src, got, c.exec)
		}
	}
}
