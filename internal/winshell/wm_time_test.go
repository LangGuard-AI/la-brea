package winshell

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// wmicValues is a one-row wmic table as column and value pairs; no value holds a space.
func wmicValues(t *testing.T, out string) map[string]string {
	t.Helper()
	l := strings.Split(strings.TrimSpace(out), "\n")
	if len(l) != 2 {
		t.Fatalf("not a one-row table:\n%s", out)
	}
	k, v := strings.Fields(l[0]), strings.Fields(l[1])
	if len(k) != len(v) {
		t.Fatalf("columns and values differ:\n%s", out)
	}
	m := map[string]string{}
	for i := range k {
		m[k[i]] = v[i]
	}
	return m
}

// wmMB is the number of a systeminfo memory line ("Label:   16,383 MB").
func wmMB(t *testing.T, si, label string) int64 {
	t.Helper()
	m := regexp.MustCompile(regexp.QuoteMeta(label) + `:\s+([\d,]+) MB`).FindStringSubmatch(si)
	if m == nil {
		t.Fatalf("no %s in systeminfo:\n%s", label, si)
	}
	n, _ := strconv.ParseInt(strings.ReplaceAll(m[1], ",", ""), 10, 64)
	return n
}

// wmic os gives the boot time, the clock and the memory systeminfo shows, in WMI's forms, and the
// model checks keep them. A format switch (/value) goes to the model, which knows that layout.
func TestWmicOSBootMemory(t *testing.T) {
	h := testHost(t)
	si := fxmRun(t, h, "systeminfo")
	v := wmicValues(t, fxmRun(t, h, "wmic os get LastBootUpTime,LocalDateTime,TotalVisibleMemorySize,FreePhysicalMemory"))
	boot, clock := v["LastBootUpTime"], v["LocalDateTime"]
	if len(boot) != 25 || boot[:14] != h.boot().Format("20060102150405") || !strings.HasSuffix(boot, "+000") {
		t.Errorf("LastBootUpTime %q, boot %v", boot, h.boot())
	}
	if now, err := time.Parse("20060102150405", clock[:min(14, len(clock))]); err != nil || len(clock) != 25 || time.Since(now).Abs() > 2*time.Minute {
		t.Errorf("LocalDateTime %q is not the UTC clock", clock)
	}
	if want := strconv.FormatInt(wmMB(t, si, "Total Physical Memory")*1024, 10); v["TotalVisibleMemorySize"] != want {
		t.Errorf("TotalVisibleMemorySize %q, want %s", v["TotalVisibleMemorySize"], want)
	}
	if free, _ := strconv.ParseInt(v["FreePhysicalMemory"], 10, 64); free/1024 != wmMB(t, si, "Available Physical Memory") {
		t.Errorf("FreePhysicalMemory %q, systeminfo:\n%s", v["FreePhysicalMemory"], si)
	}
	if brief := fxmRun(t, h, "wmic os list brief"); strings.Contains(brief, "LastBootUpTime") {
		t.Errorf("list brief has columns real wmic does not show:\n%s", brief)
	}
	const unit = "wmic os where primary=true get LastBootUpTime,TotalVisibleMemorySize"
	if _, ok := ParseAnswer(h, unit, replyOf(fxmRun(t, h, "wmic os get LastBootUpTime,TotalVisibleMemorySize"))); !ok {
		t.Error("the host's own wmic os output was dropped")
	}
	if o := Run(h.Clone(), "wmic os get lastbootuptime /value", nil); len(o.Uncovered) == 0 {
		t.Errorf("wmic /value: %+v", o)
	}
}

// Every Windows clock is UTC, the zone systeminfo names and boot() uses, whatever the server's zone:
// %DATE% and %TIME%, net time, dir and Get-ChildItem times, and a forged ticket's lifetime.
func TestWindowsClockUTC(t *testing.T) {
	saved := time.Local
	time.Local = time.FixedZone("UTC-4", -4*3600)
	defer func() { time.Local = saved }()
	near := func(what, s, layout string, slack time.Duration) {
		t.Helper()
		got, err := time.ParseInLocation(layout, strings.TrimSpace(s), time.UTC)
		if err != nil {
			t.Fatalf("%s: %q: %v", what, s, err)
		}
		if d := time.Since(got); d < -slack || d > slack {
			t.Errorf("%s: %s is %v from the UTC clock", what, s, d.Round(time.Minute))
		}
	}
	h := domainHost(t)
	f := strings.Fields(fxmRun(t, h, "echo %DATE% %TIME%"))
	if len(f) != 3 {
		t.Fatalf("%%DATE%% %%TIME%%: %q", f)
	}
	near("%DATE% %TIME%", f[1]+" "+f[2][:8], "01/02/2006 15:04:05", 2*time.Minute)
	_, at, _ := strings.Cut(fxmRun(t, h, "net time"), " is ")
	at, _, _ = strings.Cut(at, "\n")
	near("net time", at, "1/2/2006 3:04:05 PM", 2*time.Minute)
	o := Run(h.Clone(), `echo x> C:\inetpub\bwpay\uploads\wm.txt & dir C:\inetpub\bwpay\uploads & powershell -c "Get-ChildItem C:\inetpub\bwpay\uploads"`, nil)
	stamp := regexp.MustCompile(`(\d+/\d+/\d{4})\s+(\d+:\d\d [AP]M)\s.*wm\.txt`)
	ms := stamp.FindAllStringSubmatch(o.Stdout, -1)
	if len(ms) != 2 {
		t.Fatalf("no dir and Get-ChildItem rows for wm.txt:\n%s", o.Stdout)
	}
	for _, m := range ms {
		near("file time", m[1]+" "+m[2], "1/2/2006 3:04 PM", 3*time.Minute)
	}
	krbtgt := h.Dom.Users[2].NTLM
	lt := regexp.MustCompile(`Lifetime  : ([^;]+);`).FindStringSubmatch(Run(h, `C:\Temp\m.exe "kerberos::golden /user:adm /domain:corp.brindlewoodpay.com /sid:S-1-5-21-1-2-3 /krbtgt:`+krbtgt+` /ptt"`, adTools).Stdout)
	if lt == nil {
		t.Fatal("no ticket lifetime")
	}
	near("ticket lifetime", lt[1], "1/2/2006 3:04:05 PM", 2*time.Minute)
	if boot := h.boot(); boot.After(time.Now()) || boot.Location() != time.UTC {
		t.Errorf("boot %v", boot)
	}
}
