package world

import "strings"

// MazeSite is the internal tool a generated copy of the persona's web server runs: a diagnostics
// page whose parameter goes into a command line unescaped. Path, parameter and command differ per
// host; ok is false for any other host.
type MazeSite struct {
	Title, Path, Param, Command string // Command takes the parameter at the end, e.g. "ping -n 1 "
}

func (w *World) MazeSite(host string) (MazeSite, bool) {
	k, _, ok := w.mazeParse(host)
	if !ok || !strings.EqualFold(k.win.Hostname, w.Web.Host) {
		return MazeSite{}, false
	}
	name := strings.ToLower(strings.Split(host, ".")[0])
	x := w.mazeHash(name, "site")
	tools := []MazeSite{{"Network check", "ping.aspx", "", "ping -n 1 "}, {"DNS lookup", "lookup.aspx", "", "nslookup "}}
	s := tools[x%2]
	s.Path = []string{"/tools/", "/it/", "/support/", "/ops/diag/"}[x>>4%4] + s.Path
	s.Param = []string{"host", "target", "addr", "ip", "q"}[x>>8%5]
	return s, true
}

// mazeSiteCrumb is a Windows host's file that gives away a next host's internal tool (mazecrumbs.go has the Linux ones).
func (w *World) mazeSiteCrumb(x uint64, next string) (string, string) {
	s, _ := w.MazeSite(next)
	low := strings.ToLower(next)
	url := "http://" + low + s.Path
	if x%2 == 0 {
		return `C:\Users\Public\Desktop\` + s.Title + ` (` + low + `).url`, "[InternetShortcut]\r\nURL=" + url + "\r\n"
	}
	return `C:\Users\Public\Documents\it-tools-` + low + `.txt`, "Internal tools (no login, IT subnet only):\r\n  " + s.Title + ": " + url + "?" + s.Param + "=<host>\r\n"
}
