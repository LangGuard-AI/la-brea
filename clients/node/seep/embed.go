// Package seepjs holds labrea-seep, the JavaScript package of the 404 seep
// (docs/node-lure-design.md), as La Brea's status page serves it: an npm tarball that the customer
// installs with npm install ./labrea-seep-VERSION.tgz. The package has no build step, so the
// tarball holds the source as it is in this folder.
package seepjs

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// files is what the package ships: package.json and what its "files" list names. Never test/,
// node_modules/ or this file. npm pack always takes README.md and LICENSE, so they are listed here:
// TestTarballMatchesNpmPack fails until the two lists agree.
//
//go:embed package.json README.md LICENSE *.d.ts src bin
var files embed.FS

// mtime is the time npm pack gives every entry, so that the same files always give the same bytes.
var mtime = time.Date(1985, time.October, 26, 8, 15, 0, 0, time.UTC)

var (
	nameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,213}$`)
	versionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)
)

type tgz struct {
	name, version, file string
	data                []byte
}

var tarball = sync.OnceValues(build)

// Tarball is the package as npm pack makes it: a gzip of a tar whose entries are under package/, in
// sorted order, with a fixed time and mode 0644 (0755 under bin/). file is its file name,
// NAME-VERSION.tgz from package.json.
func Tarball() (file string, data []byte, err error) {
	t, err := tarball()
	return t.file, t.data, err
}

// Version is the package's version, from package.json; "" when package.json cannot be read.
func Version() string {
	t, _ := tarball()
	return t.version
}

func build() (tgz, error) {
	b, err := files.ReadFile("package.json")
	if err != nil {
		return tgz{}, err
	}
	var p struct{ Name, Version string }
	if err := json.Unmarshal(b, &p); err != nil {
		return tgz{}, fmt.Errorf("labrea-seep package.json: %w", err)
	}
	if !nameRe.MatchString(p.Name) || !versionRe.MatchString(p.Version) {
		return tgz{}, fmt.Errorf("labrea-seep package.json: name %q or version %q is not valid", p.Name, p.Version)
	}
	var names []string
	err = fs.WalkDir(files, ".", func(n string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			names = append(names, n)
		}
		return err
	})
	if err != nil {
		return tgz{}, err
	}
	slices.Sort(names)
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return tgz{}, err
	}
	tw := tar.NewWriter(zw)
	for _, n := range names {
		body, err := files.ReadFile(n)
		if err != nil {
			return tgz{}, err
		}
		mode := int64(0o644)
		if strings.HasPrefix(n, "bin/") {
			mode = 0o755
		}
		h := &tar.Header{Typeflag: tar.TypeReg, Name: "package/" + n, Mode: mode, Size: int64(len(body)), ModTime: mtime, Format: tar.FormatUSTAR}
		if err := tw.WriteHeader(h); err != nil {
			return tgz{}, err
		}
		if _, err := tw.Write(body); err != nil {
			return tgz{}, err
		}
	}
	if err := tw.Close(); err != nil {
		return tgz{}, err
	}
	if err := zw.Close(); err != nil {
		return tgz{}, err
	}
	return tgz{name: p.Name, version: p.Version, file: p.Name + "-" + p.Version + ".tgz", data: buf.Bytes()}, nil
}
