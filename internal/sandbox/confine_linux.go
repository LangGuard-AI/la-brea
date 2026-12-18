//go:build linux && (amd64 || arm64)

package sandbox

import (
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	retAllow = 0x7fff0000
	retErrno = 0x00050000
	retKill  = 0x80000000
)

// allowed is every syscall a confined engine may make; anything else fails with EPERM. The set was
// measured with strace over the core and sandbox test suites (every engine), plus what the Go
// runtime and glibc's thread start can reach. openat (read-only) and clone (threads only) are
// checked separately; clone3 gets ENOSYS so glibc falls back to clone.
var allowed = append([]uintptr{
	unix.SYS_READ, unix.SYS_WRITE, unix.SYS_CLOSE, unix.SYS_FCNTL, unix.SYS_LSEEK, unix.SYS_PREAD64,
	unix.SYS_FSTAT, unix.SYS_NEWFSTATAT, unix.SYS_FUTEX, unix.SYS_NANOSLEEP, unix.SYS_CLOCK_NANOSLEEP,
	unix.SYS_CLOCK_GETTIME, unix.SYS_GETTIMEOFDAY, unix.SYS_SCHED_YIELD, unix.SYS_SCHED_GETAFFINITY,
	unix.SYS_MMAP, unix.SYS_MUNMAP, unix.SYS_MPROTECT, unix.SYS_MADVISE, unix.SYS_MREMAP, unix.SYS_MINCORE, unix.SYS_BRK,
	unix.SYS_RT_SIGACTION, unix.SYS_RT_SIGPROCMASK, unix.SYS_RT_SIGRETURN, unix.SYS_SIGALTSTACK,
	unix.SYS_GETPID, unix.SYS_GETTID, unix.SYS_TGKILL, unix.SYS_EXIT, unix.SYS_EXIT_GROUP,
	unix.SYS_EPOLL_CREATE1, unix.SYS_EPOLL_CTL, unix.SYS_EPOLL_PWAIT, unix.SYS_EPOLL_PWAIT2, unix.SYS_EVENTFD2, unix.SYS_PIPE2,
	unix.SYS_GETRANDOM, unix.SYS_SET_ROBUST_LIST, unix.SYS_RSEQ, unix.SYS_GETRLIMIT, unix.SYS_UNAME,
}, archAllowed...)

const writeFlags = unix.O_WRONLY | unix.O_RDWR | unix.O_CREAT | unix.O_TRUNC | unix.O_APPEND

func confine() error {
	cpu := uint64(600)
	if v, err := strconv.ParseUint(os.Getenv("LABREA_SANDBOX_CPU"), 10, 64); err == nil && v > 0 { // tests only; the parent sets the child's whole environment
		cpu = v
	}
	for _, l := range []struct {
		res int
		v   uint64
	}{
		{unix.RLIMIT_AS, 2 << 30}, // address space; Go reserves more than it uses
		{unix.RLIMIT_CPU, cpu},    // cumulative seconds; past it the child dies and is replaced
		{unix.RLIMIT_FSIZE, 0},
		{unix.RLIMIT_NOFILE, 64},
		{unix.RLIMIT_CORE, 0},
	} {
		if err := unix.Setrlimit(l.res, &unix.Rlimit{Cur: l.v, Max: l.v}); err != nil {
			return fmt.Errorf("setrlimit %d: %w", l.res, err)
		}
	}
	debug.SetMemoryLimit(256 << 20)

	// A small assembler: jumps name their target instruction, resolved once the program is laid out.
	type ins struct {
		f      unix.SockFilter
		jt, jf string
		label  string
	}
	ld := func(k uint32) ins {
		return ins{f: unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: k}}
	}
	jeq := func(k uint32, jt, jf string) ins {
		return ins{f: unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: k}, jt: jt, jf: jf}
	}
	jset := func(k uint32, jt, jf string) ins {
		return ins{f: unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, K: k}, jt: jt, jf: jf}
	}
	ret := func(k uint32, label string) ins {
		return ins{f: unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: k}, label: label}
	}
	prog := []ins{ld(4), jeq(auditArch, "", "kill"), ld(0)} // seccomp_data.arch, then .nr
	for _, nr := range allowed {
		prog = append(prog, jeq(uint32(nr), "allow", ""))
	}
	prog = append(prog, jeq(unix.SYS_OPENAT, "openat", ""), jeq(unix.SYS_CLONE, "clone", ""), jeq(unix.SYS_CLONE3, "enosys", "eperm"))
	o := ld(32) // args[2] (flags), low word
	o.label = "openat"
	c := ld(16) // args[0] (flags), low word
	c.label = "clone"
	prog = append(prog, o, jset(writeFlags, "eperm", "allow"), c, jset(unix.CLONE_THREAD, "allow", "eperm"),
		ret(retErrno|uint32(unix.EPERM), "eperm"), // BPF jumps only forward: the verdicts come last
		ret(retAllow, "allow"),
		ret(retKill, "kill"),
		ret(retErrno|uint32(unix.ENOSYS), "enosys"))
	at := map[string]int{}
	for i, p := range prog {
		if p.label != "" {
			at[p.label] = i
		}
	}
	f := make([]unix.SockFilter, len(prog))
	for i, p := range prog {
		f[i] = p.f
		for _, j := range []struct {
			to  string
			dst *uint8
		}{{p.jt, &f[i].Jt}, {p.jf, &f[i].Jf}} {
			if j.to != "" {
				d := at[j.to] - i - 1
				if d < 0 || d > 255 {
					return fmt.Errorf("seccomp: jump to %s out of range", j.to)
				}
				*j.dst = uint8(d)
			}
		}
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	fp := unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]}
	// TSYNC applies the filter to every thread the Go runtime has started, not just this one.
	r, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&fp)))
	if errno != 0 {
		return fmt.Errorf("seccomp: %w", errno)
	}
	if r != 0 {
		return fmt.Errorf("seccomp: thread %d could not be synchronised", r)
	}
	return nil
}
