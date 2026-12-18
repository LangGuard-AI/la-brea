//go:build !(linux && (amd64 || arm64))

package sandbox

import "errors"

// Fail closed: without the seccomp filter the engines don't run.
func confine() error { return errors.New("sandbox needs linux on amd64 or arm64") }
