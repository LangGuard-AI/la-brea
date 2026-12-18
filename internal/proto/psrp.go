package proto

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"strings"
)

// PowerShell remoting (MS-PSRP) over WinRS: the messages a client sends in a shell's creationXml and
// a command's arguments, and the server's replies. Each message travels in one or more fragments.

const WSShellPS = "http://schemas.microsoft.com/powershell/Microsoft.PowerShell"

const (
	PSSessionCapability = 0x00010002
	PSInitRunspacePool  = 0x00010004
	PSRunspacePoolState = 0x00021005
	PSAppPrivateData    = 0x00021009
	PSCreatePipeline    = 0x00021006
	PSPipelineOutput    = 0x00041004
	PSPipelineState     = 0x00041006
)

// PSMessage is one PSRP message: its type, runspace pool and pipeline ids, and a pipeline's commands.
type PSMessage struct {
	Type uint32   `json:"type"`
	RPID [16]byte `json:"rpid"`
	PID  [16]byte `json:"pid"`
	Cmds []PSCmd  `json:"cmds,omitempty"`
}

// PSCmd is one command of a pipeline: a script, or a cmdlet with named and positional arguments.
type PSCmd struct {
	Cmd    string      `json:"cmd"`
	Script bool        `json:"script,omitempty"`
	Args   [][2]string `json:"args,omitempty"` // name ("" for positional), value
}

// parsePSRP reads the messages in a base64 blob of fragments; a message split over fragments is joined.
func parsePSRP(b64 string) []PSMessage {
	out, _ := PSRPMore(nil, b64)
	return out
}

// PSRPMore reads the messages in a base64 blob of fragments that continues partial, the fragments
// of a message an earlier blob began (a client sends a big pipeline's rest with Send). rest is
// what remains unfinished, for the next blob.
func PSRPMore(partial []byte, b64 string) (out []PSMessage, rest []byte) {
	more, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, nil
	}
	raw := append(append([]byte(nil), partial...), more...)
	var msg []byte
	start := -1 // where the unfinished message's first fragment begins in raw
	for at := 0; len(raw)-at >= 21 && len(out) < 16; {
		f := raw[at:]
		n := int(binary.BigEndian.Uint32(f[17:]))
		if n < 0 || n > len(f)-21 {
			break
		}
		if f[16]&1 != 0 { // start
			msg, start = nil, at
		}
		msg = append(msg, f[21:21+n]...)
		at += 21 + n
		if f[16]&2 != 0 && len(msg) >= 40 { // end
			m := PSMessage{Type: binary.LittleEndian.Uint32(msg[4:])}
			copy(m.RPID[:], msg[8:])
			copy(m.PID[:], msg[24:])
			if m.Type == PSCreatePipeline {
				m.Cmds = psCommands(msg[40:])
			}
			out, start = append(out, m), -1
		}
	}
	if start >= 0 {
		rest = raw[start:]
	}
	return out, rest
}

// psCommands reads CREATE_PIPELINE's command list from its CLIXML.
func psCommands(data []byte) []PSCmd {
	d := xml.NewDecoder(bytes.NewReader(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))))
	d.Strict = false
	var cmds []PSCmd
	var names []string // the N attribute of each open element
	var arg [2]string
	for n := 0; n < 8192; n++ {
		t, err := d.Token()
		if err != nil {
			break
		}
		switch t := t.(type) {
		case xml.StartElement:
			name := ""
			for _, a := range t.Attr {
				if a.Name.Local == "N" {
					name = a.Value
				}
			}
			names = append(names, name)
			if len(names) > 64 {
				return cmds
			}
			if name == "N" && t.Name.Local == "Nil" {
				arg[0] = ""
			}
		case xml.EndElement:
			if len(names) == 0 {
				break
			}
			if names[len(names)-1] == "V" && len(cmds) > 0 && len(cmds[len(cmds)-1].Args) < 64 {
				c := &cmds[len(cmds)-1]
				c.Args = append(c.Args, arg)
				arg = [2]string{}
			}
			names = names[:len(names)-1]
		case xml.CharData:
			if len(names) == 0 {
				break
			}
			v := string(t)
			switch names[len(names)-1] {
			case "Cmd":
				if len(cmds) < 16 {
					cmds = append(cmds, PSCmd{Cmd: psUnescape(v)})
				}
			case "IsScript":
				if len(cmds) > 0 {
					cmds[len(cmds)-1].Script = strings.TrimSpace(v) == "true"
				}
			case "N":
				arg[0] = strings.TrimPrefix(psUnescape(v), "-") // the winrm gem names arguments with their dash
			case "V":
				arg[1] += psUnescape(v)
			}
		}
	}
	return cmds
}

// psUnescape undoes CLIXML's _xHHHH_ escapes of control characters (newlines in scripts).
func psUnescape(s string) string {
	for i := strings.Index(s, "_x"); i >= 0 && i+7 <= len(s); i = strings.Index(s, "_x") {
		var c uint16
		if _, err := fmt.Sscanf(s[i+2:i+6], "%04x", &c); err != nil || s[i+6] != '_' {
			return s
		}
		s = s[:i] + string(rune(c)) + s[i+7:]
	}
	return s
}

// PSFragments is a server message (type, ids, CLIXML data) as one start-and-end fragment of object objID.
func PSFragments(objID uint64, typ uint32, rpid, pid [16]byte, data string) []byte {
	m := binary.LittleEndian.AppendUint32(nil, 1) // destination: client
	m = binary.LittleEndian.AppendUint32(m, typ)
	m = append(append(append(m, rpid[:]...), pid[:]...), "\xef\xbb\xbf"+data...)
	f := binary.BigEndian.AppendUint64(nil, objID)
	f = binary.BigEndian.AppendUint64(f, 0)
	f = append(f, 3)
	f = binary.BigEndian.AppendUint32(f, uint32(len(m)))
	return append(f, m...)
}

// PSString is CLIXML for one string object.
func PSString(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 && r != '\t' {
			fmt.Fprintf(&b, "_x%04X_", r)
			continue
		}
		b.WriteRune(r)
	}
	return "<S>" + xmlText(b.String()) + "</S>"
}

// The runspace pool's opening replies: the capability, the PSVersionTable, the Opened state.
const (
	PSCapabilityXML = `<Obj RefId="0"><MS><Version N="protocolversion">2.3</Version><Version N="PSVersion">2.0</Version><Version N="SerializationVersion">1.1.0.1</Version></MS></Obj>`
	PSPrivateXML    = `<Obj RefId="0"><MS><Obj N="ApplicationPrivateData" RefId="1"><TN RefId="0"><T>System.Management.Automation.PSPrimitiveDictionary</T><T>System.Collections.Hashtable</T><T>System.Object</T></TN><DCT><En><S N="Key">PSVersionTable</S><Obj N="Value" RefId="2"><TNRef RefId="0" /><DCT><En><S N="Key">PSVersion</S><Version N="Value">5.1.17763.1</Version></En><En><S N="Key">PSEdition</S><S N="Value">Desktop</S></En><En><S N="Key">PSCompatibleVersions</S><Obj N="Value" RefId="3"><TN RefId="1"><T>System.Version[]</T><T>System.Array</T><T>System.Object</T></TN><LST><Version>1.0</Version><Version>2.0</Version><Version>3.0</Version><Version>4.0</Version><Version>5.0</Version><Version>5.1.17763.1</Version></LST></Obj></En><En><S N="Key">CLRVersion</S><Version N="Value">4.0.30319.42000</Version></En><En><S N="Key">BuildVersion</S><Version N="Value">10.0.17763.1</Version></En><En><S N="Key">WSManStackVersion</S><Version N="Value">3.0</Version></En><En><S N="Key">PSRemotingProtocolVersion</S><Version N="Value">2.3</Version></En><En><S N="Key">SerializationVersion</S><Version N="Value">1.1.0.1</Version></En></DCT></Obj></En></DCT></Obj></MS></Obj>`
	PSOpenedXML     = `<Obj RefId="0"><MS><I32 N="RunspaceState">2</I32></MS></Obj>`
	PSCompletedXML  = `<Obj RefId="0"><MS><I32 N="PipelineState">4</I32></MS></Obj>`
)

// WSStreams is a Receive reply carrying PSRP fragments on stdout; cmdID is empty for the runspace pool's
// own stream, and a command's reply ends it as Done.
func WSStreams(cmdID string, chunks [][]byte) string {
	attr := ""
	if cmdID != "" {
		attr = fmt.Sprintf(` CommandId="%s"`, xmlText(cmdID))
	}
	var b strings.Builder
	b.WriteString("<rsp:ReceiveResponse>")
	for _, c := range chunks {
		fmt.Fprintf(&b, `<rsp:Stream Name="stdout"%s>%s</rsp:Stream>`, attr, base64.StdEncoding.EncodeToString(c))
	}
	if cmdID != "" {
		fmt.Fprintf(&b, `<rsp:CommandState CommandId="%s" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"/>`, xmlText(cmdID))
	}
	b.WriteString("</rsp:ReceiveResponse>")
	return b.String()
}
