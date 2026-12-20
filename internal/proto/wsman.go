package proto

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rc4"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"strings"
)

// WS-Management for WinRM's cmd shell (WinRS): the request fields the core acts on, the replies,
// and NTLM sealing of HTTP-SPNEGO-session-encrypted bodies.

// WSMan is a parsed WS-Management request.
type WSMan struct {
	Action      string   `json:"action"`
	MessageID   string   `json:"message_id,omitempty"`
	ResourceURI string   `json:"resource_uri,omitempty"`
	ShellID     string   `json:"shell_id,omitempty"`
	CommandID   string   `json:"command_id,omitempty"` // Receive's DesiredStream or Signal's CommandId
	Command     string   `json:"command,omitempty"`
	Arguments   []string `json:"arguments,omitempty"`
	// PSRP: the messages in a PowerShell shell's creationXml or a pipeline command's argument
	PSRP []PSMessage `json:"psrp,omitempty"`
	// Partial holds the fragments of a command's message that its Send requests finish.
	Partial []byte `json:"-"`
	Stdin   string `json:"-"` // a Send's stdin stream (base64)
}

func parseWSMan(b []byte) *WSMan {
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = false
	w := &WSMan{}
	var path []string
	selector := ""
	for n := 0; n < 4096; n++ {
		t, err := d.Token()
		if err != nil {
			break
		}
		switch t := t.(type) {
		case xml.StartElement:
			path = append(path, t.Name.Local)
			selector = ""
			for _, a := range t.Attr {
				switch {
				case t.Name.Local == "Selector" && a.Name.Local == "Name":
					selector = a.Value
				case a.Name.Local == "CommandId" && (t.Name.Local == "DesiredStream" || t.Name.Local == "Signal" || t.Name.Local == "CommandLine" || t.Name.Local == "Stream"):
					w.CommandID = a.Value
				case a.Name.Local == "ShellId" && t.Name.Local == "Shell":
					w.ShellID = a.Value
				}
			}
			if len(path) > 64 {
				return nil
			}
		case xml.EndElement:
			if len(path) > 0 {
				path = path[:len(path)-1]
			}
		case xml.CharData:
			if len(path) == 0 {
				continue
			}
			v := strings.TrimSpace(string(t))
			switch path[len(path)-1] {
			case "Action":
				w.Action = v
			case "MessageID":
				w.MessageID = v
			case "ResourceURI":
				w.ResourceURI = v
			case "Selector":
				if selector == "ShellId" {
					w.ShellID = v
				}
			case "Command":
				w.Command = v
			case "Arguments":
				if len(w.Arguments) < 64 {
					w.Arguments = append(w.Arguments, v)
				}
			case "creationXml":
				w.PSRP = append(w.PSRP, parsePSRP(v)...)
			case "Stream":
				if len(path) > 1 && path[len(path)-2] == "Send" {
					w.Stdin = v
				}
			}
		}
	}
	if w.Action == "" {
		return nil
	}
	if w.ResourceURI == WSShellPS && w.Action == WSCommand && len(w.Arguments) > 0 {
		w.PSRP, w.Partial = PSRPMore(nil, w.Arguments[0])
	}
	return w
}

const (
	WSCreate   = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create"
	WSDelete   = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete"
	WSCommand  = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command"
	WSSend     = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Send"
	WSReceive  = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive"
	WSSignal   = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Signal"
	WSShellCmd = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd"
)

func xmlText(s string) string {
	var b bytes.Buffer
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

// WSEnvelope wraps a reply body with its action, answering the request's MessageID.
func WSEnvelope(req *WSMan, action, msgID, body string) []byte {
	return fmt.Appendf(nil, `<s:Envelope xml:lang="en-US" xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:x="http://schemas.xmlsoap.org/ws/2004/09/transfer" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell" xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd"><s:Header><a:Action>%s</a:Action><a:MessageID>uuid:%s</a:MessageID><a:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:To><a:RelatesTo>%s</a:RelatesTo></s:Header><s:Body>%s</s:Body></s:Envelope>`,
		action, msgID, xmlText(req.MessageID), body)
}

// WSShellCreated is the Create reply for a new shell of resource uri (cmd or PowerShell).
func WSShellCreated(uri, shellID, address, owner, clientIP string) string {
	return fmt.Sprintf(`<x:ResourceCreated><a:Address>%s</a:Address><a:ReferenceParameters><w:ResourceURI>%s</w:ResourceURI><w:SelectorSet><w:Selector Name="ShellId">%s</w:Selector></w:SelectorSet></a:ReferenceParameters></x:ResourceCreated><rsp:Shell><rsp:ShellId>%s</rsp:ShellId><rsp:ResourceUri>%s</rsp:ResourceUri><rsp:Owner>%s</rsp:Owner><rsp:ClientIP>%s</rsp:ClientIP><rsp:IdleTimeOut>PT7200.000S</rsp:IdleTimeOut><rsp:InputStreams>stdin</rsp:InputStreams><rsp:OutputStreams>stdout stderr</rsp:OutputStreams><rsp:ShellRunTime>P0DT0H0M0S</rsp:ShellRunTime><rsp:ShellInactivity>P0DT0H0M0S</rsp:ShellInactivity></rsp:Shell>`,
		xmlText(address), uri, xmlText(shellID), xmlText(shellID), uri, xmlText(owner), xmlText(clientIP))
}

// WSReceived is a Receive reply carrying a command's output: the last of it when done, which ends
// the streams and gives the exit code, else a part with the command still running.
func WSReceived(cmdID, stdout, stderr string, exit int, done bool) string {
	st := func(name, data string) string {
		s := ""
		if data != "" {
			s = fmt.Sprintf(`<rsp:Stream Name="%s" CommandId="%s">%s</rsp:Stream>`, name, cmdID, base64.StdEncoding.EncodeToString([]byte(data)))
		}
		if done {
			s += fmt.Sprintf(`<rsp:Stream Name="%s" CommandId="%s" End="true"></rsp:Stream>`, name, cmdID)
		}
		return s
	}
	if !done {
		return fmt.Sprintf(`<rsp:ReceiveResponse>%s%s<rsp:CommandState CommandId="%s" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Running"></rsp:CommandState></rsp:ReceiveResponse>`,
			st("stdout", stdout), st("stderr", stderr), cmdID)
	}
	return fmt.Sprintf(`<rsp:ReceiveResponse>%s%s<rsp:CommandState CommandId="%s" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>%d</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse>`,
		st("stdout", stdout), st("stderr", stderr), cmdID, exit)
}

// NTLMSeal is the per-connection NTLM sealing state (extended session security) of one logon.
type NTLMSeal struct {
	keyExch      bool
	signOnly     bool // SIGN without SEAL: the data goes in the clear, the checksum still uses the RC4 handle
	cSign, sSign []byte
	cSeal, sSeal *rc4.Cipher
	cSeq, sSeq   uint32
}

// NewNTLMSeal sets up sealing from the session key of a verified AUTHENTICATE with its flags.
func NewNTLMSeal(sessionKey []byte, flags uint32) *NTLMSeal {
	key := func(magic string) []byte {
		s := md5.Sum(append(append([]byte(nil), sessionKey...), magic+" key magic constant\x00"...))
		return s[:]
	}
	n := &NTLMSeal{keyExch: flags&flagKeyExch != 0, signOnly: flags&0x20 == 0, cSign: key("session key to client-to-server signing"), sSign: key("session key to server-to-client signing")}
	n.cSeal, _ = rc4.NewCipher(key("session key to client-to-server sealing"))
	n.sSeal, _ = rc4.NewCipher(key("session key to server-to-client sealing"))
	return n
}

// AfterMIC counts the SPNEGO mechListMICs both sides signed with sequence 0: messages start at 1.
func (n *NTLMSeal) AfterMIC() { n.cSeq, n.sSeq = 1, 1 }

// Unseal decrypts a client message and checks its 16-byte signature; ok is false if it does not verify.
func (n *NTLMSeal) Unseal(sig, data []byte) ([]byte, bool) {
	if len(sig) != 16 {
		return nil, false
	}
	plain := append([]byte(nil), data...)
	if !n.signOnly {
		n.cSeal.XORKeyStream(plain, data)
	}
	chk := append([]byte(nil), sig[4:12]...)
	if n.keyExch {
		n.cSeal.XORKeyStream(chk, chk)
	}
	h := hmac.New(md5.New, n.cSign)
	h.Write(sig[12:16])
	h.Write(plain)
	ok := hmac.Equal(h.Sum(nil)[:8], chk) && binary.LittleEndian.Uint32(sig[12:]) == n.cSeq
	n.cSeq++
	return plain, ok
}

// Seal encrypts a server message: its signature and ciphertext.
func (n *NTLMSeal) Seal(plain []byte) (sig, data []byte) {
	data = append([]byte(nil), plain...)
	if !n.signOnly {
		n.sSeal.XORKeyStream(data, plain)
	}
	seq := binary.LittleEndian.AppendUint32(nil, n.sSeq)
	h := hmac.New(md5.New, n.sSign)
	h.Write(seq)
	h.Write(plain)
	chk := h.Sum(nil)[:8]
	if n.keyExch {
		n.sSeal.XORKeyStream(chk, chk)
	}
	n.sSeq++
	return append(append([]byte{1, 0, 0, 0}, chk...), seq...), data
}

// SealedBoundary is the MIME boundary of HTTP-SPNEGO-session-encrypted bodies.
const SealedBoundary = "Encrypted Boundary"

// SealedType is the Content-Type of a sealed WinRM body.
const SealedType = `multipart/encrypted;protocol="application/HTTP-SPNEGO-session-encrypted";boundary="Encrypted Boundary"`

// OpenSealed takes the signature and ciphertext out of a sealed body; ok is false if it is not one.
func OpenSealed(body []byte) (sig, data []byte, ok bool) {
	_, after, found := bytes.Cut(body, []byte("Length="))
	if !found {
		return nil, nil, false
	}
	n := 0
	for i := 0; i < len(after) && i < 9 && after[i] >= '0' && after[i] <= '9'; i++ {
		n = n*10 + int(after[i]-'0')
	}
	_, rest, found := bytes.Cut(after, []byte("application/octet-stream\r\n"))
	if !found || len(rest) < 4 {
		return nil, nil, false
	}
	h := int(binary.LittleEndian.Uint32(rest))
	if h < 16 || h > 256 || n > len(rest)-4-h { // 16 for NTLM, 60 for a Kerberos AES wrap token
		return nil, nil, false
	}
	return rest[4 : 4+h], rest[4+h : 4+h+n], true
}

// KrbSealedType is the Content-Type of a body sealed with a Kerberos wrap token.
const KrbSealedType = `multipart/encrypted;protocol="application/HTTP-Kerberos-session-encrypted";boundary="Encrypted Boundary"`

// SealBody builds a sealed body around a signature and ciphertext of a SOAP message of plainLen bytes.
func SealBody(sig, data []byte, plainLen int) []byte {
	return SealBodyAs("application/HTTP-SPNEGO-session-encrypted", sig, data, plainLen)
}

// SealBodyAs is SealBody with the protocol a Kerberos-only client names.
func SealBodyAs(protocol string, sig, data []byte, plainLen int) []byte {
	b := fmt.Appendf(nil, "--%s\r\n\tContent-Type: %s\r\n\tOriginalContent: type=application/soap+xml;charset=UTF-8;Length=%d\r\n--%s\r\n\tContent-Type: application/octet-stream\r\n",
		SealedBoundary, protocol, plainLen, SealedBoundary)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(sig)))
	b = append(append(b, sig...), data...)
	return fmt.Appendf(b, "--%s--\r\n", SealedBoundary)
}
