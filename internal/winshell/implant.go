package winshell

import (
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"labrea/internal/shell"
)

// procKey is where a started program is kept in the session's changes: \proc\<pid>.
const procKey = `\proc\`

// appLockerAllows is AppLocker's default executable rules: everyone may run what is under
// %WINDIR% and %PROGRAMFILES%, administrators anything.
func (r *run) appLockerAllows(p string) bool {
	return !r.h.AppLocker || r.elevated() || under(p, []string{`C:\Windows`, `C:\Program Files`, `C:\Program Files (x86)`})
}

// blocked is the AppLocker refusal as cmd prints it.
const blocked = "This program is blocked by group policy. For more information, contact your system administrator.\n"

// implant answers running an unprofiled program the session dropped: a Windows program that
// dials out and gets nowhere. In the foreground it holds while it dials and then exits; started
// with start or Start-Process it returns at once and stays in the process table.
func (r *run) implant(p string, inf shell.Change, c *call) int {
	exe := inf.Exe
	switch {
	case exe == nil || exe.Kind != "pe":
		// shortcut: CreateProcess's ERROR_BAD_EXE_FORMAT as cmd prints it is not recorded; record it on a Windows Server 2019 lab host.
		c.errorf("This version of %s is not compatible with the version of Windows you're running. Check your computer's system information and then contact the software publisher.\n", p)
		return 1
	case exe.Arch != "x86-64" && exe.Arch != "i386":
		c.errorf("This version of %s is not compatible with the version of Windows you're running. Check your computer's system information and then contact the software publisher.\n", p)
		return 1
	}
	r.out.Targets = append(r.out.Targets, exe.Endpoints()...)
	name := path.Base(strings.ReplaceAll(p, `\`, "/"))
	if !r.bg {
		r.ran(p, inf, c, 0, exe.Endpoints())
		r.out.Sleep += map[string]float64{"timeout": 21, "refused": 2, "dns": 2}[r.profile()] // Windows gives up a dropped SYN after 21 s
		return 1
	}
	now := time.Now()
	pid := r.newPID(inf.SHA256)
	st := shell.Started{Proc: shell.Proc{PID: pid, User: r.h.identity().Name, Cmd: name}, Start: now.Unix(),
		End: now.Add(time.Duration(1200+r.h.hash(inf.SHA256)%18000) * time.Second).Unix(), Dial: exe.Endpoints(), Thread: true, Path: p}
	r.h.Started = append(r.h.Started, st)
	r.ran(p, inf, c, pid, exe.Endpoints())
	if r.h.Changes == nil {
		r.h.Changes = map[string]shell.Change{}
	}
	r.h.Changes[fmt.Sprint(procKey, pid)] = shell.Change{Run: &st}
	return 0
}

// ran records a dropped program the run started, for the payload_run record.
func (r *run) ran(p string, inf shell.Change, c *call, pid int, dial []string) {
	r.out.Runs = append(r.out.Runs, shell.ProgRun{Path: p, Cmd: strings.TrimSpace(c.name + " " + c.raw), PID: pid, Background: r.bg,
		Tool: inf.Tool, SHA256: inf.SHA256, Size: inf.Size, Exe: inf.Exe, Dial: dial})
}

func (r *run) profile() string {
	if r.h.Egress == "" {
		return "refused"
	}
	return r.h.Egress
}

// newPID is a free Windows process id (a multiple of 4) above the host's own.
func (r *run) newPID(seed string) int {
	top := 0
	for _, p := range r.h.Procs {
		top = max(top, p.PID)
	}
	for _, p := range r.h.Started {
		top = max(top, p.PID)
	}
	return top + 4*int(1+r.h.hash(seed+fmt.Sprint(time.Now().UnixNano()))%300)
}

// running is the session's started programs still running, as tasklist rows.
func (r *run) running() []Proc {
	var out []Proc
	for _, s := range r.h.Started {
		if time.Now().Unix() < s.End {
			out = append(out, Proc{PID: s.PID, Name: s.Cmd, User: s.User, MemK: 4000 + int(r.h.hash(fmt.Sprint(s.PID))%9000)})
		}
	}
	return out
}

// procs is the process table with the session's programs.
func (r *run) procs() []Proc {
	return append(slices.Clone(r.h.Procs), r.running()...) // the newest last, as tasklist walks them
}

// stop ends a started program for the session.
func (r *run) stop(pid int) {
	r.h.Started = slices.DeleteFunc(r.h.Started, func(s shell.Started) bool { return s.PID == pid })
	if r.h.Changes == nil {
		r.h.Changes = map[string]shell.Change{}
	}
	r.h.Changes[fmt.Sprint(procKey, pid)] = shell.Change{Gone: true}
}

// quoteArg quotes a program path with spaces for cmd's parser.
func quoteArg(p string) string {
	if strings.ContainsAny(p, " \t") {
		return `"` + p + `"`
	}
	return p
}
