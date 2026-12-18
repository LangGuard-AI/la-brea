package shell

import (
	"strconv"
	"strings"
)

// numPrefix is the leading number of s, as awk reads "40.5%" as 40.5.
func numPrefix(s string) string {
	s = strings.TrimSpace(s)
	end := 0
	for end < len(s) && (s[end] >= '0' && s[end] <= '9' || s[end] == '.' || end == 0 && (s[end] == '-' || s[end] == '+')) {
		end++
	}
	return s[:end]
}

// randName is the six-character suffix of sed's temporary file, stable per path.
func randName(h *Host, p string) string {
	const a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	x, b := h.hash("sedtmp:"+p), make([]byte, 6)
	for i := range b {
		b[i], x = a[x%62], x/62
	}
	return string(b)
}

// cmdSeq covers integer sequences: seq LAST, seq FIRST LAST, seq FIRST INC LAST (and -s SEP).
func cmdSeq(c *call) int {
	_, vals, rest, ok := c.flags("", "s")
	if !ok || len(rest) < 1 || len(rest) > 3 {
		return uncov
	}
	n := make([]int, len(rest))
	for i, a := range rest {
		v, err := strconv.Atoi(a)
		if err != nil {
			return uncov // floats, -w and formats go to the model
		}
		n[i] = v
	}
	first, inc, last := 1, 1, n[len(n)-1]
	switch len(n) {
	case 2:
		first = n[0]
	case 3:
		first, inc = n[0], n[1]
	}
	if inc == 0 {
		c.errf("invalid Zero increment value: '0'")
		return 1
	}
	sep, has := vals['s']
	if !has {
		sep = "\n"
	}
	var b strings.Builder
	for v, i := first, 0; (inc > 0 && v <= last || inc < 0 && v >= last) && b.Len() <= maxOut; v, i = v+inc, i+1 {
		if i > 0 {
			b.WriteString(sep)
		}
		b.WriteString(strconv.Itoa(v))
	}
	if b.Len() > 0 {
		b.WriteString("\n")
	}
	c.out.WriteString(b.String())
	return 0
}
