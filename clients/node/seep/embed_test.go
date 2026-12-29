package seepjs

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// entries is the tarball's files: their paths under package/ and their modes, in tar order.
func entries(t *testing.T, data []byte) ([]string, map[string]int64, map[string][]byte) {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	var names []string
	modes, bodies := map[string]int64{}, map[string][]byte{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		n, ok := strings.CutPrefix(h.Name, "package/")
		if !ok || h.Typeflag != tar.TypeReg || !h.ModTime.Equal(mtime) {
			t.Fatalf("entry %s: type %c, time %v; want a file under package/ at %v", h.Name, h.Typeflag, h.ModTime, mtime)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, n)
		modes[n], bodies[n] = h.Mode, b
	}
	return names, modes, bodies
}

// The tarball holds the package's source as it ships, and no test, dependency or Go file. It is the
// same bytes on each build, and its version is the one the code reports to La Brea.
func TestTarball(t *testing.T) {
	file, data, err := Tarball()
	if err != nil {
		t.Fatal(err)
	}
	again, err := build()
	if err != nil || !bytes.Equal(again.data, data) {
		t.Fatalf("a second build gave other bytes (%v)", err)
	}
	names, modes, bodies := entries(t, data)
	if !slices.IsSorted(names) {
		t.Errorf("entries not sorted: %v", names)
	}
	var pkg struct {
		Name, Version string
		Exports       map[string]any
		Bin           map[string]string
	}
	if err := json.Unmarshal(bodies["package.json"], &pkg); err != nil {
		t.Fatal(err)
	}
	if pkg.Name != "labrea-seep" || file != "labrea-seep-"+pkg.Version+".tgz" || Version() != pkg.Version {
		t.Errorf("file %s, version %s, package %s %s", file, Version(), pkg.Name, pkg.Version)
	}
	for _, n := range names {
		if strings.HasPrefix(n, "test/") || strings.Contains(n, "node_modules") || strings.HasSuffix(n, ".go") || n == "package-lock.json" || strings.HasPrefix(n, ".") {
			t.Errorf("the tarball holds %s", n)
		}
		want := int64(0o644)
		if strings.HasPrefix(n, "bin/") {
			want = 0o755
		}
		if modes[n] != want {
			t.Errorf("%s: mode %o, want %o", n, modes[n], want)
		}
	}
	// every file the exports and bin name is there
	var targets []string
	for _, v := range pkg.Exports {
		switch x := v.(type) {
		case string:
			targets = append(targets, x)
		case map[string]any:
			for _, y := range x {
				targets = append(targets, y.(string))
			}
		}
	}
	for _, b := range pkg.Bin {
		targets = append(targets, b)
	}
	for _, x := range targets {
		if !slices.Contains(names, strings.TrimPrefix(x, "./")) {
			t.Errorf("package.json names %s, which the tarball does not hold", x)
		}
	}
	m := regexp.MustCompile(`VERSION = '([^']+)'`).FindSubmatch(bodies["src/config.js"])
	if m == nil || string(m[1]) != pkg.Version {
		t.Errorf("src/config.js VERSION %q, package.json %s: the User-Agent La Brea shows would be wrong", m, pkg.Version)
	}
}

// The tarball holds the files npm pack would take, no more and no fewer.
func TestTarballMatchesNpmPack(t *testing.T) {
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Skip("npm is not installed")
	}
	cmd := exec.Command(npm, "pack", "--dry-run", "--json", "--ignore-scripts")
	cmd.Env = append(os.Environ(), "npm_config_cache="+t.TempDir(), "npm_config_update_notifier=false")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("npm pack --dry-run: %v\n%s", err, out)
	}
	var packs []struct {
		Files []struct{ Path string }
	}
	if err := json.Unmarshal(out, &packs); err != nil || len(packs) != 1 {
		t.Fatalf("npm pack --json: %v\n%s", err, out)
	}
	var want []string
	for _, f := range packs[0].Files {
		want = append(want, f.Path)
	}
	slices.Sort(want)
	_, data, _ := Tarball()
	if got, _, _ := entries(t, data); !slices.Equal(got, want) {
		t.Errorf("the tarball holds\n%v\nnpm pack takes\n%v\n(add what is missing to the go:embed line in embed.go)", got, want)
	}
}

// npm installs the tarball from the file, with no registry, and an app can import the package and
// its adapters. The installed package holds no test file.
func TestTarballInstalls(t *testing.T) {
	npm, err1 := exec.LookPath("npm")
	node, err2 := exec.LookPath("node")
	if err1 != nil || err2 != nil {
		t.Skip("npm or node is not installed")
	}
	file, data, _ := Tarball()
	dir := t.TempDir()
	app := filepath.Join(dir, "app")
	if err := os.MkdirAll(app, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(app, file), data, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(app, "package.json"), []byte(`{"name":"app","version":"1.0.0","private":true,"type":"module"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run := func(argv ...string) string {
		t.Helper()
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Dir = app
		cmd.Env = append(os.Environ(), "npm_config_cache="+filepath.Join(dir, "cache"), "npm_config_update_notifier=false")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", strings.Join(argv, " "), err, out)
		}
		return string(out)
	}
	start := time.Now()
	run(npm, "install", "--offline", "--no-audit", "--no-fund", "--ignore-scripts", "./"+file)
	check := `import * as m from 'labrea-seep';
import * as e from 'labrea-seep/express';
import * as c from 'labrea-seep/connect';
import * as k from 'labrea-seep/koa';
import * as h from 'labrea-seep/hono';
import * as r from 'labrea-seep/routes';
const fns = [m.createSeep, m.defaultSeep, m.keepRaw, e.seep, e.fallback, e.keepRaw, c.seep, k.seep, h.seep];
if (fns.some((f) => typeof f !== 'function') || Object.keys(r).length === 0) process.exit(3);
const s = m.createSeep({ logger: false });
if (s.enabled || s.offReason !== 'no-site') process.exit(4);
console.log(m.VERSION);
`
	if err := os.WriteFile(filepath.Join(app, "check.mjs"), []byte(check), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(run(node, "check.mjs")); got != Version() {
		t.Errorf("the installed package reports version %q, want %s", got, Version())
	}
	inst := filepath.Join(app, "node_modules", "labrea-seep")
	if _, err := os.Stat(filepath.Join(inst, "test")); err == nil {
		t.Error("the installed package holds test/")
	}
	if fi, err := os.Stat(filepath.Join(app, "node_modules", ".bin", "seep-routes")); err != nil || fi.Mode()&0o111 == 0 {
		t.Errorf("node_modules/.bin/seep-routes: %v %v", fi, err)
	}
	t.Logf("npm installed %s with no registry and node imported it (%v)", file, time.Since(start).Round(time.Millisecond))
}
