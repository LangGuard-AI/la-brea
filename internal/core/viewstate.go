package core

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"mime"
	"net/http"
	"path"
	"regexp"
	"strings"
	"unicode"
)

// ASP.NET page state under the session's machine key. The world's web.config forces ASP.NET 4.5
// cryptography (httpRuntime targetFramework 4.8, validation HMACSHA256, decryption AES), so
// __VIEWSTATE and __EVENTVALIDATION are encrypted, then signed (NetFXCryptoService), under keys
// derived from the <machineKey> each session's web.config shows (${issued:machinekey:...}) for the
// field's purpose and the page (SP800_108). A session that reads web.config can decrypt, check and
// forge the site's page state, as on a real server. Posted state is only checked, never decrypted
// or read.
// shortcut: __VIEWSTATEGENERATOR stays the persona's seeded value, not ASP.NET's hash of the page's folder and type (Windows' culture-aware string hash); the 4.5 MAC does not use it.

// The primary purposes ASP.NET protects each field with.
const (
	viewStatePurpose       = "WebForms.HiddenFieldPageStatePersister.ClientState"
	eventValidationPurpose = "WebForms.ClientScriptManager.EventValidation"
)

// stateField is a page state field as the site's pages write it, holding the serialized state (base64)
// the page was built with.
var stateField = regexp.MustCompile(`id="(__VIEWSTATE|__EVENTVALIDATION)" value="([A-Za-z0-9+/=]*)"`)

// stateKinds are the module responses that are the site's own pages, whose state fields signState
// protects. The others (a web shell's output, an uploaded file served back) hold bytes an attacker
// wrote, which are served as they are.
var stateKinds = map[string]bool{"static": true, "page": true, "login": true, "sql": true, "upload": true}

// signState protects the page state of an IIS site page for the session: each field's serialized
// state becomes what ASP.NET 4.5 writes for it under the session's machine key. A page body is
// shared by every request: the response gets a new one.
func (s *Server) signState(a *Adversary, r *http.Request, resp *Response) *Response {
	if resp == nil || listenerOf(r) != "" || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		return resp
	}
	ms := stateField.FindAllSubmatchIndex(resp.Body, -1)
	if ms == nil {
		return resp
	}
	k, ctx := s.machineKey(a), pageContext(r.URL.Path)
	var out []byte
	last := 0
	for _, m := range ms {
		clear, err := base64.StdEncoding.DecodeString(string(resp.Body[m[4]:m[5]]))
		if err != nil {
			continue
		}
		purpose := viewStatePurpose
		if string(resp.Body[m[2]:m[3]]) == "__EVENTVALIDATION" {
			purpose = eventValidationPurpose
		}
		out = append(append(out, resp.Body[last:m[4]]...), base64.StdEncoding.EncodeToString(k.protect(purpose, ctx, clear))...)
		last = m[5]
	}
	resp.Body = append(out, resp.Body[last:]...)
	return resp
}

// postedState adds to ev, a request event of the IIS site, the __VIEWSTATE the request posts back,
// as ASP.NET reads a postback: from a POST's form (as a responder parsed it, or else body, the part
// of the unread body handle read, cut short when cut) or a GET's query. viewstate has len, the
// value's length, and mac_valid: whether its MAC is good for the page under the validation key of
// a, the session as the request came (stateKey). A value that runs past the part read has cut:
// true and no mac_valid.
func (s *Server) postedState(a *Adversary, r *http.Request, body []byte, cut bool, ev map[string]any) {
	v, whole, ok := stateValue(r, body, cut)
	if !ok {
		return
	}
	f := map[string]any{"len": len(v)}
	if whole {
		f["mac_valid"] = s.stateKey(a).valid(viewStatePurpose, pageContext(r.URL.Path), v)
	} else {
		f["cut"] = true
	}
	ev["viewstate"] = f
}

// stateValue finds a request's __VIEWSTATE (postedState). whole is false when it runs past the
// part of the body read.
func stateValue(r *http.Request, body []byte, cut bool) (v string, whole, ok bool) {
	if !notGet(r) {
		if vs := r.URL.Query()["__VIEWSTATE"]; len(vs) > 0 {
			return vs[0], true, true
		}
		return "", false, false
	}
	if r.PostForm != nil {
		if vs := r.PostForm["__VIEWSTATE"]; len(vs) > 0 {
			return vs[0], true, true
		}
		return "", false, false
	}
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/x-www-form-urlencoded" {
		return "", false, false
	}
	for rest, more := string(body), true; more; {
		var kv string
		kv, rest, more = strings.Cut(rest, "&")
		if k, val, _ := strings.Cut(kv, "="); formDecode(k) == "__VIEWSTATE" {
			return formDecode(val), more || !cut, true
		}
	}
	return "", false, false
}

// formDecode decodes a form value as ASP.NET does: + is a space, and an escape that is not valid
// stays as sent.
func formDecode(v string) string {
	if !strings.ContainsAny(v, "%+") {
		return v
	}
	return formEscape.ReplaceAllStringFunc(strings.ReplaceAll(v, "+", " "), func(e string) string {
		b, _ := hex.DecodeString(e[1:])
		return string(b)
	})
}

// aspKey is a <machineKey>: its validation key (HMACSHA256) and decryption key (AES).
type aspKey struct{ val, enc []byte }

// machineKey is the session's <machineKey> as its web.config shows it. Nothing is minted or kept
// for it until a reply shows web.config (PeekDerived).
func (s *Server) machineKey(a *Adversary) aspKey {
	return aspKey{keyBytes(s.T.PeekDerived(a, "machinekey", "validation"), 64), keyBytes(s.T.PeekDerived(a, "machinekey", "decryption"), 32)}
}

// stateKey is the machine key a request's posted state is checked under: the one a, the session as
// the request came, had then. A logon with another session's secret merges a into that one in the
// same request (CheckIssued); the page it posts back was signed under a's own key, which the merge
// leaves as it was. A key only Peek makes is machineKey's.
// shortcut: a page the session got before the merge, posted back in a later request, is checked under the key of the session it merged into.
func (s *Server) stateKey(a *Adversary) aspKey {
	val, enc := s.T.PeekDerivedOwn(a, "machinekey", "validation"), s.T.PeekDerivedOwn(a, "machinekey", "decryption")
	if val == "" || enc == "" {
		return s.machineKey(a)
	}
	return aspKey{keyBytes(val, 64), keyBytes(enc, 32)}
}

// keyBytes is a <machineKey> key of n bytes, written in hex. A secret in another form (a sealed
// canary's) still gives a key.
func keyBytes(s string, n int) []byte {
	if b, err := hex.DecodeString(s); err == nil && len(b) == n {
		return b
	}
	sum := sha512.Sum512([]byte(s))
	return sum[:n]
}

// pageContext is the key derivation context of a page's state (ObjectStateFormatter's specific
// purposes, as BinaryWriter writes them): its TemplateSourceDirectory and the type ASP.NET compiles
// it to, in upper case. The site sets no ViewStateUserKey.
func pageContext(p string) []byte {
	dir, typ := pageType(p)
	var b []byte
	for _, s := range []string{"TemplateSourceDirectory: " + strings.ToUpper(dir), "Type: " + strings.ToUpper(typ)} {
		b = binary.AppendUvarint(b, uint64(len(s)))
		b = append(b, s...)
	}
	return b
}

// pageType is the TemplateSourceDirectory of the page a request path runs (its folder, "/" at the
// root; a path ending in / runs the folder's Default.aspx) and the name of the type ASP.NET compiles
// it to: its path in the site with each character that is not a letter or digit as '_', and a '_'
// first when it starts with a digit (default_aspx, admin_default_aspx).
func pageType(p string) (dir, typ string) {
	if p == "" || strings.HasSuffix(p, "/") {
		p += "Default.aspx"
	}
	p = path.Clean("/" + p)
	var b strings.Builder
	for i, c := range p[1:] {
		switch {
		case i == 0 && unicode.IsDigit(c):
			b.WriteByte('_')
			b.WriteRune(c)
		case c > 0xFFFF:
			b.WriteString("__") // two UTF-16 units, neither a letter nor a digit
		case unicode.IsLetter(c) || unicode.IsDigit(c):
			b.WriteRune(c)
		default:
			b.WriteByte('_')
		}
	}
	return path.Dir(p), b.String()
}

// sp800108 is ASP.NET 4.5's SP800_108.DeriveKey: NIST SP 800-108 in counter mode with HMACSHA512
// under key, the primary purpose as label and ctx as context, for a key as long as key.
func sp800108(key []byte, label string, ctx []byte) []byte {
	in := make([]byte, 4+len(label)+1+len(ctx)+4)
	copy(in[4:], label)
	copy(in[5+len(label):], ctx)
	binary.BigEndian.PutUint32(in[len(in)-4:], uint32(len(key)*8))
	var out []byte
	for i := uint32(1); len(out) < len(key); i++ {
		binary.BigEndian.PutUint32(in, i)
		m := hmac.New(sha512.New, key)
		m.Write(in)
		out = m.Sum(out)
	}
	return out[:len(key)]
}

// protect is NetFXCryptoService.Protect under the keys derived for purpose and the page: the IV,
// clear encrypted with AES-CBC (PKCS#7 padding), and the HMACSHA256 of both. ASP.NET draws a new IV
// for every reply; this one comes from the key and the state, so a page is the same bytes on every
// request of a session (every failed login is the same page).
func (k aspKey) protect(purpose string, ctx, clear []byte) []byte {
	enc, val := sp800108(k.enc, purpose, ctx), sp800108(k.val, purpose, ctx)
	blk, _ := aes.NewCipher(enc) // 32 bytes (keyBytes)
	m := hmac.New(sha256.New, enc)
	m.Write(clear)
	iv := m.Sum(nil)[:aes.BlockSize]
	pad := aes.BlockSize - len(clear)%aes.BlockSize
	n := aes.BlockSize + len(clear) + pad
	b := make([]byte, n, n+sha256.Size)
	copy(b, iv)
	copy(b[aes.BlockSize:], clear)
	for i := aes.BlockSize + len(clear); i < n; i++ {
		b[i] = byte(pad)
	}
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(b[aes.BlockSize:], b[aes.BlockSize:])
	m = hmac.New(sha256.New, val)
	m.Write(b)
	return m.Sum(b)
}

// valid says whether state, a posted field's value, has a good MAC for purpose and the page: what
// ASP.NET checks before it decrypts anything (NetFXCryptoService.Unprotect).
func (k aspKey) valid(purpose string, ctx []byte, state string) bool {
	b, err := base64.StdEncoding.DecodeString(state)
	if err != nil || len(b) <= aes.BlockSize+sha256.Size {
		return false
	}
	m := hmac.New(sha256.New, sp800108(k.val, purpose, ctx))
	m.Write(b[:len(b)-sha256.Size])
	return hmac.Equal(m.Sum(nil), b[len(b)-sha256.Size:])
}
