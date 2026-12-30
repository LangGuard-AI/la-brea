package core

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"path"
	"slices"
	"strings"

	"labrea/internal/shell"
)

// Limits on what scriptDrops reads.
const (
	scriptScanMax  = 256 << 10 // bytes of a script's text read
	scriptLayerMax = 256 << 10 // bytes of the layers decoded from that text read
	scriptFilesMax = 16        // scripts read of one call's files
)

// scriptExts are the script files read when written, by extension: the ATT&CK technique of the
// program that runs each (a Windows Script File's are the languages it names: wsfTechniques), and
// whether its lines are commands (cmdTechniques) or code (codeTechniques).
var scriptExts = map[string]struct {
	tech string
	cmd  bool
}{
	".ps1":  {"T1059.001", true}, // PowerShell
	".psm1": {"T1059.001", true},
	".psd1": {"T1059.001", true},
	".bat":  {"T1059.003", true}, // cmd
	".cmd":  {"T1059.003", true},
	".vbs":  {"T1059.005", false}, // cscript, wscript
	".js":   {"T1059.007", false},
	".jse":  {"T1059.007", false},
	".wsf":  {"", false},
	".hta":  {"T1218.005", false}, // mshta
}

// scriptDrops reads the script text that a run, an upload or an SMB write put on host: a
// PowerShell, batch, VBScript, JScript, Windows Script File or HTA file by its extension, with the
// layers encoded in its text (shell.DecodeLayers: base64, PowerShell's -EncodedCommand, a deflated
// stage); of a #! script, whose own text payload_drop reads, only the layers. Their URLs, host
// names and addresses go to the feed as a dropped payload's (noteIOCs, noted with the file's
// SHA-256), the techniques the script's type and text show are recorded, and the file is logged
// (script_drop). Nothing is run, fetched or resolved. Not read: a file whose text was not kept (a
// binary, an upload over 64 KiB), text with a NUL byte, and a copy of a file the host already holds
// (the world's own script, an earlier drop that was read: hostHolds). At most scriptFilesMax files
// of one call are read, each to scriptScanMax bytes of text and scriptLayerMax bytes of layers.
func (s *Server) scriptDrops(a *Adversary, host, os string, files map[string]shell.Change) {
	var holds func(string) bool // built for the first script only
	n := 0
	for _, p := range slices.Sorted(maps.Keys(files)) {
		c := files[p]
		ext := strings.ToLower(path.Ext(strings.ReplaceAll(p, `\`, "/")))
		k, named := scriptExts[ext]
		shebang := c.Exe != nil && c.Exe.Kind == "script"
		if !scriptRead(p, c) {
			continue
		}
		if n++; n > scriptFilesMax {
			return
		}
		text, cut := scriptText(c.Data)
		if strings.IndexByte(text, 0) >= 0 {
			continue // binary
		}
		if holds == nil {
			holds = s.hostHolds(a, host, os, files)
		}
		if holds(c.Data) {
			continue
		}
		layers := scriptLayers(shell.DecodeLayers(text, 3))
		parts := layers
		if !shebang {
			parts = append([]string{text}, layers...)
		}
		if len(parts) == 0 {
			continue // a #! script with no encoded layer: nothing payload_drop has not read
		}
		all := strings.Join(parts, "\n")
		tech := codeTechniques
		if k.cmd {
			tech = cmdTechniques
		}
		ids := tech(all)
		if ext == ".wsf" {
			ids = mergeIDs(wsfTechniques(text), ids)
		} else if k.tech != "" {
			ids = mergeIDs([]string{k.tech}, ids)
		}
		sum := sha256.Sum256([]byte(c.Data))
		note := hex.EncodeToString(sum[:])
		s.attackShown(a, "core", "script.drop", "payload", ids)
		kind := ext
		if !named {
			kind = "#!"
		}
		ev := map[string]any{"adversary": a.ID, "host": strings.ToLower(host), "path": p, "sha256": note, "size": len(c.Data),
			"script": kind, "layers": len(layers)}
		e := shell.ScanText([]byte(all))
		rec, _ := shell.BareSplit(e.Bare, e.BareMore)
		ips := slices.Compact(slices.Sorted(slices.Values(slices.Concat(e.IPs, e.Dial, rec))))
		for f, v := range map[string][]string{"urls": e.URLs, "hosts": e.Hosts, "ips": ips, "attack": ids} {
			if len(v) > 0 {
				ev[f] = v
			}
		}
		if cut {
			ev["truncated"] = true
		}
		s.Tel.Log("script_drop", ev)
		s.logDecoded(a, "payload", "script", layers, nil)
		s.noteIOCs(a, "payload", all, note)
	}
}

// scriptText is the part of a script's text that is read: all of it, or its first scriptScanMax
// bytes cut back to the last delimiter, so that a URL the cut splits gives no false IOC.
func scriptText(d string) (string, bool) {
	if len(d) <= scriptScanMax {
		return d, false
	}
	d = d[:scriptScanMax]
	return d[:strings.LastIndexAny(d, " \t\r\n'\"`;,()[]{}<>")+1], true
}

// scriptLayers are the decoded layers read: the first ones, up to scriptLayerMax bytes in all.
func scriptLayers(layers []string) []string {
	n := 0
	for i, l := range layers {
		if n += len(l); n > scriptLayerMax {
			return layers[:i]
		}
	}
	return layers
}

// wsfTechniques are the techniques of the languages a Windows Script File's script elements name.
func wsfTechniques(text string) []string {
	l := strings.ToLower(text)
	var ids []string
	if strings.Contains(l, "vbscript") {
		ids = append(ids, "T1059.005")
	}
	if strings.Contains(l, "jscript") || strings.Contains(l, "javascript") {
		ids = append(ids, "T1059.007")
	}
	return ids
}

// scriptRead reports whether scriptDrops reads a file written at p as c: kept text, by a script
// extension or a #! line.
func scriptRead(p string, c shell.Change) bool {
	_, named := scriptExts[strings.ToLower(path.Ext(strings.ReplaceAll(p, `\`, "/")))]
	shebang := c.Exe != nil && c.Exe.Kind == "script"
	return !c.Gone && !c.Dir && c.Data != "" && (c.Exe == nil || shebang) && (named || shebang)
}

// hostHolds says whether a file of host as the session sees it, other than one of files, holds
// exactly a text: a copy of the world's own script (or crumb), or of an earlier drop that was read,
// whose addresses are not new. Another file the session wrote (a.txt) does not count: its text was
// never read, so a copy of it to a.ps1 is. shortcut: a copy is known by its exact text, so an edited
// copy of a world script, or a moved one (its source is gone), counts as a drop.
func (s *Server) hostHolds(a *Adversary, host, os string, files map[string]shell.Change) func(string) bool {
	var have map[string]string
	var mine map[string]shell.Change
	if os == "windows" {
		if v := s.winHostView(a, host); v != nil {
			have, mine = v.Files, s.ov(a).Files(host)
		}
	} else if v := s.baseView(a, host); v != nil {
		have, mine = v.Files, s.ov(a).Files(v.Hostname)
	}
	return func(text string) bool {
		for p, d := range have {
			if _, written := files[p]; written || d != text {
				continue
			}
			if c, ok := mine[p]; ok && !scriptRead(p, c) {
				continue
			}
			return true
		}
		return false
	}
}
