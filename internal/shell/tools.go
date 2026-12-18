package shell

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
)

// Tool is a profile for a known offensive program, from plug-in data: how to recognise a dropped
// copy and what running it prints. Nothing dropped ever runs; an engine named here (core code)
// answers what depends on the world.
type Tool struct {
	Name    string     `yaml:"name" json:"name"`
	OS      string     `yaml:"os" json:"os,omitempty"` // windows (the default) or linux
	Names   []string   `yaml:"names" json:"names"`     // file names without extension, case ignored
	Markers []string   `yaml:"markers" json:"markers"` // byte strings found in the program
	SHA256  []string   `yaml:"sha256" json:"sha256"`
	Detect  string     `yaml:"detect" json:"detect"` // antivirus threat name: running it fails and the file is quarantined
	Class   string     `yaml:"class" json:"class"`   // discover | lateral
	Banner  string     `yaml:"banner" json:"banner"`
	Args    []ToolArgs `yaml:"args" json:"args"` // first match wins
	Default string     `yaml:"default" json:"default"`
	Exit    int        `yaml:"exit" json:"exit"`
	Engine  string     `yaml:"engine" json:"engine"`       // the core engine that answers what it covers, by name
	Hold    float64    `yaml:"hold" json:"hold"`           // seconds the program runs before its output ends (the core caps the reply)
	Listen  string     `yaml:"listen" json:"listen"`       // a server mode: a regexp on the arguments; its "port" group is the port
	Port    int        `yaml:"port" json:"port"`           // the server mode's default port
	Steps   []ToolStep `yaml:"steps" json:"steps"`         // what an enumeration script prints, step by step
	Kind    string     `yaml:"kind" json:"kind,omitempty"` // script or elf: the file kind its names match (markers and hashes match any)
	Runs    string     `yaml:"runs" json:"runs,omitempty"` // when it keeps running after its output: always, or an egress condition
}

// ToolStep is one thing an enumeration script prints: Out, with ${out} the output of Cmd, an
// emulated command as the script would run it. A step whose Cmd prints nothing prints nothing.
type ToolStep struct {
	Cmd    string `yaml:"cmd" json:"cmd"`
	Out    string `yaml:"out" json:"out"`
	Stderr bool   `yaml:"stderr" json:"stderr"`
}

type ToolArgs struct {
	Match string `yaml:"match" json:"match"` // regular expression on one argument, case ignored; ${arg} in Out is that argument
	Out   string `yaml:"out" json:"out"`
	Exit  int    `yaml:"exit" json:"exit"`
	Pos   int    `yaml:"pos" json:"pos,omitempty"`   // only the argument at this position (1 is the first, "" when there is none), 0 any
	Runs  string `yaml:"runs" json:"runs,omitempty"` // as Tool.Runs, for this mode
}

// Check reports a profile's data errors at load time.
func (t Tool) Check() error {
	for _, a := range t.Args {
		if _, err := regexp.Compile("(?i)" + a.Match); err != nil {
			return err
		}
	}
	for _, st := range t.Steps { // the attacker's file name and arguments never reach an emulated command unquoted
		for _, v := range []string{"${path}", "${args}", "${prog}"} {
			if strings.Contains(st.Cmd, v) {
				return fmt.Errorf("step command uses %s; use ${qpath}", v)
			}
		}
	}
	if t.Listen != "" {
		if _, err := regexp.Compile(t.Listen); err != nil {
			return err
		}
	}
	return nil
}

// MatchTool names the profile for os that a program matches: by hash, then a marker in its bytes,
// then its file name, when the file is of the profile's kind (a script named like a binary tool
// is not that tool).
func MatchTool(tools []Tool, os, name string, data []byte, sum string) string {
	kind := ""
	switch {
	case bytes.HasPrefix(data, []byte("\x7fELF")):
		kind = "elf"
	case bytes.HasPrefix(data, []byte("MZ")):
		kind = "pe"
	}
	stem := strings.ToLower(name)
	if i := strings.LastIndexByte(stem, '.'); i > 0 {
		stem = stem[:i]
	}
	ok := func(t Tool) bool { return t.OS == os || os == "windows" && t.OS == "" }
	for _, t := range tools {
		for _, h := range t.SHA256 {
			if ok(t) && strings.EqualFold(h, sum) {
				return t.Name
			}
		}
	}
	for _, t := range tools {
		for _, m := range t.Markers {
			if ok(t) && m != "" && bytes.Contains(data, []byte(m)) {
				return t.Name
			}
		}
	}
	for _, t := range tools {
		for _, n := range t.Names {
			if ok(t) && strings.EqualFold(n, stem) && (t.Kind == "" || t.Kind == kind || t.Kind == "script" && kind == "") {
				return t.Name
			}
		}
	}
	return ""
}
