package winshell

import (
	"strings"
	"testing"
	"time"
)

// eval reads expressions inside one another down to evalDepthMax: a statement nested deeper is
// unparsed, and calls or parentheses nested 8000 deep are read in well under a second (calls took
// about 10 s before the bound).
func TestVBEvalDepth(t *testing.T) {
	nest := func(open, close string, n int) string {
		return strings.Repeat(open, n) + `"x"` + strings.Repeat(close, n)
	}
	id := "Encoding.UTF8.GetBytes(" // gives its argument
	if r := inject(t, "Response.Write("+nest(id, ")", evalDepthMax-8)+")"); r.Body != "x" || len(r.Unparsed) != 0 {
		t.Errorf("calls %d deep: %q %v", evalDepthMax-8, r.Body, r.Unparsed)
	}
	if r := inject(t, "Response.Write("+nest(id, ")", evalDepthMax)+")"); r.Body != "" || len(r.Unparsed) != 1 {
		t.Errorf("calls %d deep: %q, %d unparsed", evalDepthMax, r.Body, len(r.Unparsed))
	}
	for _, deep := range []string{nest("o.M(", ")", 8000), nest("(", ")", 8000)} {
		start := time.Now()
		r := inject(t, "Response.Write("+deep+")")
		if d := time.Since(start); d > 2*time.Second || r.Body != "" || len(r.Unparsed) != 1 {
			t.Errorf("%.8s 8000 deep: %v, body %q, %d unparsed", deep, d, r.Body, len(r.Unparsed))
		}
	}
}
