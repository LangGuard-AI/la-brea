package world

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	"labrea/internal/salt"
)

// hashDigits is the decimal a pod-template hash encodes ("" if it is not one Kubernetes makes:
// each digit one of 456789bcdf, no leading zero, a 32-bit value).
func hashDigits(h string) string {
	d := []byte(h)
	for i, c := range d {
		j := strings.IndexByte("456789bcdf", c)
		if j < 0 {
			return ""
		}
		d[i] = byte('0' + j)
	}
	if _, err := strconv.ParseUint(string(d), 10, 32); err != nil || len(d) == 0 || d[0] == '0' {
		return ""
	}
	return string(d)
}

// hashSpread counts hashes by length, and ten-character ones starting with 8 (a value from
// 4,000,000,000): they fail when one is not a hash Kubernetes makes or is under 8 characters.
func hashSpread(t *testing.T, hashes []string) (byLen map[int]int, lead8 int) {
	t.Helper()
	byLen = map[int]int{}
	for _, h := range hashes {
		if hashDigits(h) == "" || len(h) < 8 || len(h) > 10 {
			t.Fatalf("hash %q: not 8 to 10 characters of a 32-bit value as Kubernetes encodes it", h)
		}
		byLen[len(h)]++
		if len(h) == 10 && h[0] == '8' {
			lead8++
		}
	}
	return byLen, lead8
}

// A pod-template hash is never under 8 characters (k8s reads a pod's Deployment from its name only
// with 8 to 10), and otherwise spreads as a 32-bit hash does: about 2% have 8 characters and 7% are
// ten starting with 8.
func TestPodHash(t *testing.T) {
	r := rng(salt.For(""), "podhash test")
	var hashes []string
	for range 50000 { // about 116 of them under 10,000,000
		hashes = append(hashes, podHash(r))
	}
	byLen, lead8 := hashSpread(t, hashes)
	if byLen[8] < 500 || byLen[8] > 1500 || lead8 < 2800 || lead8 > 4000 {
		t.Errorf("%d hashes of 8 characters, %d of ten starting with 8, of %d", byLen[8], lead8, len(hashes))
	}
}

// The persona's pod_hash define draws its hashes as podHash does: stable for a name, different by
// name, and spread as a 32-bit hash, so its 8-character hashes and ten starting with 8 exist too.
func TestPodHashTemplate(t *testing.T) {
	defer salt.Set(nil)
	b, err := os.ReadFile("../../personas/brindlewood/world.yaml")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	i, j := strings.Index(src, `{% define "pod_hash" %}`), strings.Index(src, `{% define "pod" %}`)
	if i < 0 || j < i {
		t.Fatal("world.yaml has no pod_hash define before the pod one")
	}
	page := src[i:j]
	for k := range 3000 {
		page += fmt.Sprintf("{%% template \"pod_hash\" \"app-%d\" %%}\n", k)
	}
	page += `{% template "pod_hash" "app-0" %}`
	for _, seed := range []string{"", "podhash-template-seed-0123456789"} {
		salt.Set([]byte(seed))
		c, err := LoadChoices(t.TempDir(), RootOpts())
		if err != nil {
			t.Fatal(err)
		}
		out, err := c.Expand("pods.yaml", []byte(page))
		if err != nil {
			t.Fatal(err)
		}
		hashes := strings.Split(string(out), "\n")
		if len(hashes) != 3001 || hashes[3000] != hashes[0] || hashes[1] == hashes[0] {
			t.Fatalf("seed %q: %d hashes, app-0 %q then %q, app-1 %q", seed, len(hashes), hashes[0], hashes[3000], hashes[1])
		}
		byLen, lead8 := hashSpread(t, hashes)
		if byLen[8] == 0 || lead8 < 100 {
			t.Errorf("seed %q: %d hashes of 8 characters, %d of ten starting with 8, of %d", seed, byLen[8], lead8, len(hashes))
		}
	}
}
