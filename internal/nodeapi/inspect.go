package nodeapi

import (
	"math"
	"strconv"
	"strings"
)

// util.inspect of the Buffers an uncaught execSync error carries, as node 26.15.0 prints them
// (customInspect off: "Buffer(n) [Uint8Array] [...]"), from lib/internal/util/inspect.js:
// formatTypedArray, groupArrayElements, reduceToSingleString with breakLength 128, compact 3.

const breakLength = 128

// inspectBytes is a Buffer printed as a property at indentation lvl.
func inspectBytes(b []byte, lvl int) string {
	head := "Buffer(" + strconv.Itoa(len(b)) + ") [Uint8Array] ["
	if len(b) == 0 {
		return head + "]"
	}
	n := min(len(b), 100) // maxArrayLength
	out := make([]string, n, n+1)
	for i := range n {
		out[i] = strconv.Itoa(int(b[i]))
	}
	more := len(b) > n
	if more {
		s := "s"
		if len(b)-n == 1 {
			s = ""
		}
		out = append(out, "... "+strconv.Itoa(len(b)-n)+" more item"+s)
	}
	return reduce(out, head, lvl, more, true)
}

// inspectOutput is the error's output array, [null, stdout, stderr], printed at indentation 2.
func inspectOutput(stdout, stderr []byte) string {
	return reduce([]string{"null", inspectBytes(stdout, 4), inspectBytes(stderr, 4)}, "[", 2, false, false)
}

// reduce is reduceToSingleString for an array's entries; numbers says they are all numbers.
func reduce(out []string, open string, lvl int, more, numbers bool) string {
	entries := len(out)
	if entries > 6 {
		out = group(out, lvl, more, numbers)
	}
	if entries == len(out) {
		start := len(out) + lvl + len(open) + 10
		if below(out, start) {
			if j := strings.Join(out, ", "); !strings.Contains(j, "\n") {
				return open + " " + j + " ]"
			}
		}
	}
	ind := "\n" + strings.Repeat(" ", lvl)
	return open + ind + "  " + strings.Join(out, ","+ind+"  ") + ind + "]"
}

func below(out []string, start int) bool {
	total := len(out) + start
	if total+len(out) > breakLength {
		return false
	}
	for _, s := range out {
		if total += len(s); total > breakLength {
			return false
		}
	}
	return true
}

// group is groupArrayElements.
func group(out []string, lvl int, more, numbers bool) []string {
	total, maxLen, n := 0, 0, len(out)
	if more {
		n-- // the "... more items" entry is not grouped
	}
	const sep = 2
	data := make([]int, n)
	for i := range n {
		data[i] = len(out[i])
		total += data[i] + sep
		maxLen = max(maxLen, data[i])
	}
	actual := maxLen + sep
	if actual*3+lvl >= breakLength || !(float64(total)/float64(actual) > 5 || maxLen <= 6) {
		return out
	}
	bias := math.Sqrt(float64(actual) - float64(total)/float64(len(out)))
	biased := math.Max(float64(actual)-3-bias, 1)
	cols := min(int(math.Round(math.Sqrt(2.5*biased*float64(n))/biased)), (breakLength-lvl)/actual, 3*4, 15)
	if cols <= 1 {
		return out
	}
	var widths []int
	for i := range cols {
		w := 0
		for j := i; j < n; j += cols {
			w = max(w, data[j])
		}
		widths = append(widths, w+sep)
	}
	pad := func(s string, w int) string {
		if numbers {
			return strings.Repeat(" ", max(0, w-len(s))) + s
		}
		return s + strings.Repeat(" ", max(0, w-len(s)))
	}
	var tmp []string
	for i := 0; i < n; i += cols {
		end := min(i+cols, n)
		var b strings.Builder
		j := i
		for ; j < end-1; j++ {
			b.WriteString(pad(out[j]+", ", widths[j-i]))
		}
		if numbers {
			b.WriteString(pad(out[j], widths[j-i]-sep))
		} else {
			b.WriteString(out[j])
		}
		tmp = append(tmp, b.String())
	}
	if more {
		tmp = append(tmp, out[n])
	}
	return tmp
}
