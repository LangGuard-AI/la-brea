package winshell

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"labrea/internal/shell"
)

// AppDomain is the site's application domain as the core keeps it for one session: what w3wp.exe
// holds in memory until the app pool recycles (an idle timeout, a restart). The built App_Web
// assemblies are files and outlive it.
type AppDomain struct {
	Cache  map[string]CacheItem `json:"cache,omitempty"`  // HttpRuntime.Cache: key (case-sensitive, as .NET's) -> value
	Inited []string             `json:"inited,omitempty"` // build IDs of the pages whose type initialiser has run, oldest first
	Out    string               `json:"out,omitempty"`    // the cache key of the StringWriter Console.SetOut gave; "" for none
}

// AppChange is what one request changed in its app domain. The core lays it over the session's
// own (Apply), so two requests at once lose neither's writes.
type AppChange struct {
	Put    map[string]CacheItem `json:"put,omitempty"`
	Remove []string             `json:"remove,omitempty"`
	Inited []string             `json:"inited,omitempty"`
	Out    *string              `json:"out,omitempty"`
}

// CacheItem is one value in HttpRuntime.Cache. Bytes keep only their hash, size and the sandbox's
// inspection, never the bytes; objects keep the fields the emulation reads.
type CacheItem struct {
	Kind     string     `json:"kind"`           // string, bytes, or an object: psi, process, proc, asm, type, method, instance, writer, identity
	Text     string     `json:"text,omitempty"` // string: the value; type, method, instance: the name
	File     string     `json:"file,omitempty"` // psi, process: StartInfo
	Args     string     `json:"args,omitempty"`
	Dir      string     `json:"dir,omitempty"`
	Shell    bool       `json:"shell,omitempty"`
	RedirIn  bool       `json:"redir_in,omitempty"`
	RedirOut bool       `json:"redir_out,omitempty"`
	RedirErr bool       `json:"redir_err,omitempty"`
	Ran      bool       `json:"ran,omitempty"`
	Out      string     `json:"out,omitempty"` // proc, process: standard output; writer: what was written to it
	ErrOut   string     `json:"err_out,omitempty"`
	SHA256   string     `json:"sha256,omitempty"` // bytes, asm and what came from an asm: the bytes' hash
	Size     int        `json:"size,omitempty"`
	Exe      *shell.Exe `json:"exe,omitempty"`  // bytes, asm: the sandbox's inspection
	Body     bool       `json:"body,omitempty"` // bytes: the request body of the request that stored them
	Seq      int64      `json:"seq,omitempty"`  // insertion order: the oldest goes first
}

// Input is one request value the code read: Source is header, query, form or cookie; Name is as
// the code wrote it.
type Input struct {
	Source string `json:"source"`
	Name   string `json:"name"`
}

// Invoke is a call the code made on a loaded assembly or on what it made: nothing runs.
type Invoke struct {
	Call   string `json:"call"`
	SHA256 string `json:"sha256,omitempty"` // the assembly's, when known
}

// Bounds on what one session's app domain holds and one request reports. The real cache drops items
// under memory pressure, so a value past them is dropped as its scavenger would drop it.
const (
	AppCacheItems = 64        // items one app domain's cache holds; past it the oldest go
	AppCacheBytes = 128 << 10 // what its items hold in all (cost)
	InputsMax     = 32        // request values reported a request
	InvokesMax    = 8         // calls on loaded assemblies reported a request
	cacheTextMax  = 64 << 10  // a longer string is not kept
	cacheKeyMax   = 1 << 10   // a longer key is not kept
	appInitedMax  = 256       // pages remembered as initialised, as compile keeps 256 built assemblies
	writerMax     = 64 << 10  // what a StringWriter holds; later writes are lost
	removesMax    = 256       // removals one request reports
	blobsMax      = 64        // cache bytes read as values a request
	reflectDepth  = 16        // object expressions read inside one another (CType(CType(...)))
	shellProcsMax = 64        // started programs in the session's process table a Shell call adds to (session state)
)

// cost is what an item counts against AppCacheBytes.
func (c CacheItem) cost() int {
	n := 64 + len(c.Text) + len(c.File) + len(c.Args) + len(c.Dir) + len(c.Out) + len(c.ErrOut) + len(c.SHA256)
	if x := c.Exe; x != nil {
		n += len(x.Interp) + len(x.Arch)
		for _, l := range [][]string{x.Needed, x.IPs, x.Hosts, x.URLs} {
			for _, s := range l {
				n += len(s) + 8
			}
		}
	}
	return n
}

func (d *AppDomain) size() int {
	n := 0
	for k, c := range d.Cache {
		n += len(k) + c.cost()
	}
	return n
}

// put stores c under k as the newest item; the oldest others go while the cache is past its
// bounds. A value too large for them replaces the old one and is not kept. dropped are the keys
// that are no longer there: k when it is not kept, and the items that went.
func (d *AppDomain) put(k string, c CacheItem) (dropped []string) {
	if len(k) > cacheKeyMax || c.Kind == "string" && len(c.Text) > cacheTextMax || len(k)+c.cost() > AppCacheBytes {
		delete(d.Cache, k)
		return []string{k}
	}
	if d.Cache == nil {
		d.Cache = map[string]CacheItem{}
	}
	c.Seq = 1
	for x, o := range d.Cache {
		if x != k {
			c.Seq = max(c.Seq, o.Seq+1)
		}
	}
	d.Cache[k] = c
	for len(d.Cache) > AppCacheItems || d.size() > AppCacheBytes {
		old := ""
		for x, o := range d.Cache {
			if x != k && (old == "" || o.Seq < d.Cache[old].Seq) {
				old = x
			}
		}
		if old == "" {
			break
		}
		delete(d.Cache, old)
		dropped = append(dropped, old)
	}
	return dropped
}

// init records that page build id's type initialiser has run.
func (d *AppDomain) init(id string) {
	if slices.Contains(d.Inited, id) {
		return
	}
	if d.Inited = append(d.Inited, id); len(d.Inited) > appInitedMax {
		d.Inited = slices.Clone(d.Inited[len(d.Inited)-appInitedMax:])
	}
}

// Apply lays a request's changes over d: removals, then the items it stored, oldest first.
func (d *AppDomain) Apply(c *AppChange) {
	if c == nil {
		return
	}
	for _, k := range c.Remove {
		delete(d.Cache, k)
	}
	keys := slices.Collect(maps.Keys(c.Put))
	slices.SortFunc(keys, func(a, b string) int { return cmp.Or(cmp.Compare(c.Put[a].Seq, c.Put[b].Seq), strings.Compare(a, b)) })
	for _, k := range keys {
		d.put(k, c.Put[k])
	}
	for _, id := range c.Inited {
		d.init(id)
	}
	if c.Out != nil {
		d.Out = *c.Out
		if len(d.Out) > cacheKeyMax { // never a cache key, so it refers to nothing
			d.Out = ""
		}
	}
}

// Clone is a deep copy of d, which a request reads and changes.
func (d *AppDomain) Clone() *AppDomain {
	if d == nil {
		return &AppDomain{}
	}
	return &AppDomain{Cache: maps.Clone(d.Cache), Inited: slices.Clone(d.Inited), Out: d.Out}
}

func (c *AppChange) empty() bool {
	return len(c.Put) == 0 && len(c.Remove) == 0 && len(c.Inited) == 0 && c.Out == nil
}

// blobMark starts the stand-in for bytes read from the cache, whose bytes the engine never holds:
// blobMark, the index in vbEval.blobs, and the end of bodyRef. Like bodyRef, only a load, a cache
// write, a variable and an Items slot take it.
const blobMark = bodyMark + "blob:"

// blob is the stand-in for the bytes item c holds. Past blobsMax a stand-in stands for nothing, so
// a load of it is not read.
func (e *vbEval) blob(c CacheItem) string {
	if len(e.blobs) >= blobsMax {
		return blobMark + "-\x00\x00"
	}
	e.blobs = append(e.blobs, c)
	return blobMark + strconv.Itoa(len(e.blobs)-1) + "\x00\x00"
}

// blobOf is the item a stand-in stands for.
func (e *vbEval) blobOf(v string) (CacheItem, bool) {
	i, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(v, blobMark), "\x00\x00"))
	if !strings.HasPrefix(v, blobMark) || err != nil || i < 0 || i >= len(e.blobs) {
		return CacheItem{}, false
	}
	return e.blobs[i], true
}

// cacheOp is the Cache member a callee names (item for Cache(k) itself), or "" for another call:
// HttpRuntime.Cache, HttpContext.Current.Cache and a variable holding the context or the cache are
// one cache.
func cacheOp(c string) string {
	c = strings.TrimPrefix(c, "httpruntime.")
	if c == "cache" {
		return "item"
	}
	if op, ok := strings.CutPrefix(c, "cache."); ok && !strings.Contains(op, ".") {
		return op
	}
	return ""
}

// cacheGet reads key k: Nothing when it is not there (ref says which key, see loadOnce), a string,
// bytes (their hash and size), or the object stored, which refers to the item, so a change to it
// shows in the cache.
func (e *vbEval) cacheGet(k string) vbObj {
	c, ok := e.app.Cache[k]
	switch {
	case !ok:
		return vbObj{kind: "nothing", ref: k}
	case c.Kind == "string":
		return vbObj{kind: "string", out: c.Text, ref: k}
	}
	return c.obj(k)
}

// cachePut stores c under k in the request's view and in its changes. What the bounds drop leaves
// the changes too and is removed from the session's app domain (Apply), so the changes stay within
// the bounds and Apply gives the view the request had.
func (e *vbEval) cachePut(k string, c CacheItem) {
	for _, x := range e.app.put(k, c) {
		delete(e.chg.Put, x)
		e.removed(x)
	}
	if v, ok := e.app.Cache[k]; ok {
		if e.chg.Put == nil {
			e.chg.Put = map[string]CacheItem{}
		}
		e.chg.Put[k] = v
	}
}

func (e *vbEval) cacheRemove(k string) {
	delete(e.app.Cache, k)
	delete(e.chg.Put, k)
	e.removed(k)
}

// removed adds k to the request's removals. A key over cacheKeyMax is never kept, so its removal
// changes nothing.
func (e *vbEval) removed(k string) {
	if len(k) <= cacheKeyMax && !slices.Contains(e.chg.Remove, k) && len(e.chg.Remove) < removesMax {
		e.chg.Remove = append(e.chg.Remove, k)
	}
}

// cacheSet stores what rhs gives under the key kExpr gives: Cache(k) = v, Cache.Insert(k, v).
// An object variable stored refers to the item from then on.
func (e *vbEval) cacheSet(kExpr, rhs string) bool {
	k, ok := e.expr(kExpr)
	if !ok {
		return false
	}
	c, ok := e.cacheValue(rhs)
	if !ok {
		return false
	}
	e.cachePut(k, c)
	if _, kept := e.app.Cache[k]; !kept { // the bounds dropped it (a key over cacheKeyMax): nothing refers to it
		return true
	}
	if name := strings.ToLower(strings.TrimSpace(rhs)); reIdent.MatchString(name) {
		if o, ok := e.objs[name]; ok && o.kind != "nothing" {
			o.ref = k
			e.objs[name] = o
		}
	}
	return true
}

// cacheValue is the item rhs gives. The cache refuses Nothing (ArgumentNullException).
// shortcut: a request value that is not there reads as "", not Nothing, so storing one works.
func (e *vbEval) cacheValue(rhs string) (CacheItem, bool) {
	if o, ok := e.object(rhs); ok {
		switch o.kind {
		case "nothing":
			e.raise("ArgumentNullException", "Value cannot be null.\r\nParameter name: value")
			return CacheItem{}, false
		case "string":
			return CacheItem{Kind: "string", Text: o.out}, true
		}
		return o.item(), true
	} else if e.exc != "" {
		return CacheItem{}, false
	}
	v, ok := e.value(rhs)
	if !ok {
		return CacheItem{}, false
	}
	return e.itemOf(v)
}

// itemOf is the item a value is: the request body, bytes read from the cache, bytes that are not
// text (or are a program), or a string.
func (e *vbEval) itemOf(v string) (CacheItem, bool) {
	switch b := e.req.Body; {
	case v == bodyNone:
		return CacheItem{Kind: "bytes", Body: true}, true
	case v == bodyRef:
		c := CacheItem{Kind: "bytes", Body: true}
		if b != nil {
			c.Size, c.SHA256, c.Exe = b.Read, b.SHA256, b.Exe
		}
		return c, true
	case strings.HasPrefix(v, blobMark):
		return e.blobOf(v)
	case strings.Contains(v, bodyMark):
		return CacheItem{}, false
	}
	if exe := shell.Inspect([]byte(v)); exe != nil || !utf8.ValidString(v) || strings.IndexByte(v, 0) >= 0 {
		sum := sha256.Sum256([]byte(v))
		return CacheItem{Kind: "bytes", SHA256: hex.EncodeToString(sum[:]), Size: len(v), Exe: exe}, true
	}
	return CacheItem{Kind: "string", Text: v}, true
}

// cacheCall answers the Cache methods a statement calls: Insert, Add (which keeps a value already
// there) and Remove. Expiry, dependencies and priorities change nothing.
// shortcut: items never expire; only the bounds and a recycle drop them.
func (e *vbEval) cacheCall(op string, args []string) bool {
	switch op {
	case "insert", "add":
		if len(args) < 2 {
			return false
		}
		if op == "add" {
			k, ok := e.expr(args[0])
			if !ok {
				return false
			}
			if _, has := e.app.Cache[k]; has {
				return true
			}
		}
		return e.cacheSet(args[0], args[1])
	case "remove":
		if len(args) != 1 {
			return false
		}
		k, ok := e.expr(args[0])
		if ok {
			e.cacheRemove(k)
		}
		return ok
	}
	return false
}

// item is what the cache keeps of an object.
func (o vbObj) item() CacheItem {
	return CacheItem{Kind: o.kind, Text: o.name, File: o.file, Args: o.args, Dir: o.dir, Shell: o.shell, RedirIn: o.redirIn,
		RedirOut: o.redirOut, RedirErr: o.redirErr, Ran: o.ran, Out: o.out, ErrOut: o.errOut, SHA256: o.sum, Size: o.size, Exe: o.exe, Body: o.body}
}

// obj is the object an item held under k gives back.
func (c CacheItem) obj(k string) vbObj {
	return vbObj{kind: c.Kind, name: c.Text, file: c.File, args: c.Args, dir: c.Dir, shell: c.Shell, redirIn: c.RedirIn,
		redirOut: c.RedirOut, redirErr: c.RedirErr, ran: c.Ran, out: c.Out, errOut: c.ErrOut, sum: c.SHA256, size: c.Size, exe: c.Exe,
		body: c.Body, ref: k}
}

// through shows a change to an object held in the cache there too.
// shortcut: the item becomes the newest, which only changes which item the bounds drop first.
func (e *vbEval) through(o vbObj) {
	if c, ok := e.app.Cache[o.ref]; o.ref != "" && ok && c.Kind == o.kind {
		e.cachePut(o.ref, o.item())
	}
}

// objVar is the object variable name holds. One that refers to a cache item reads the item, so a
// change made through the cache (or by Console.Write) shows in it.
// shortcut: an item is the same object when its key and kind match.
func (e *vbEval) objVar(name string) (vbObj, bool) {
	o, ok := e.objs[name]
	if c, in := e.app.Cache[o.ref]; ok && o.ref != "" && in && c.Kind == o.kind {
		o = c.obj(o.ref)
	}
	return o, ok
}

// reNewWriter is New StringWriter(): a StringWriter over a new StringBuilder.
var reNewWriter = regexp.MustCompile(`(?i)^New\s+(?:System\s*\.\s*)?(?:IO\s*\.\s*)?StringWriter\s*(?:\(\s*\))?$`)

// netNames are the .NET classes of the objects, short (as VB's conversion errors name them) and full
// (as ToString gives them).
var netNames = map[string][2]string{"psi": {"ProcessStartInfo", "System.Diagnostics.ProcessStartInfo"},
	"process": {"Process", "System.Diagnostics.Process"}, "proc": {"Process", "System.Diagnostics.Process"},
	"self": {"Process", "System.Diagnostics.Process (w3wp)"}, "asm": {"RuntimeAssembly", ""}, "type": {"RuntimeType", ""},
	"types": {"Type()", "System.Type[]"}, "method": {"RuntimeMethodInfo", ""}, "writer": {"StringWriter", ""},
	"identity": {"WindowsIdentity", "System.Security.Principal.WindowsIdentity"}, "bytes": {"Byte()", "System.Byte[]"},
	"response": {"HttpResponse", "System.Web.HttpResponse"}, "request": {"HttpRequest", "System.Web.HttpRequest"},
	"context": {"HttpContext", "System.Web.HttpContext"}, "sid": {"SecurityIdentifier", ""}, "module": {"ProcessModule", ""},
	"cache": {"Cache", "System.Web.Caching.Cache"}}

// str is the object's ToString, as Response.Write and a writer's Write give it.
func (o vbObj) str() (string, bool) {
	switch o.kind {
	case "string", "writer", "sid":
		return o.out, true
	case "nothing":
		return "", true
	case "instance", "type":
		return o.name, o.name != ""
	}
	n := netNames[o.kind][1]
	return n, n != ""
}

// short is the class VB's conversion errors name.
func (o vbObj) short() string {
	if o.kind == "instance" && o.name != "" {
		return o.name[strings.LastIndexByte(o.name, '.')+1:]
	}
	return cmp.Or(netNames[o.kind][0], "Object")
}

// fits reports whether the object is of class t (lower case, no namespace) or derives from it.
func (o vbObj) fits(t string) bool {
	switch {
	case t == "object" || strings.EqualFold(o.short(), t):
		return true
	case o.kind == "writer":
		return t == "textwriter" || t == "marshalbyrefobject"
	case o.kind == "asm":
		return t == "assembly"
	case o.kind == "type":
		return t == "type" || t == "memberinfo"
	case o.kind == "method":
		return t == "methodinfo" || t == "methodbase" || t == "memberinfo"
	case o.kind == "process" || o.kind == "proc" || o.kind == "self":
		return t == "process" || t == "component"
	}
	return false
}

// vbMember is one step of a member chain: .Name, .Name(args), or (args) on what came before.
type vbMember struct {
	name string // "" for an index
	args string
	call bool // it has an argument list
}

// members splits s into its chain: a(b).c.d(e)(f) is a(b), c, d(e), (f). ok is false for anything
// else (an operator, a literal, New, an unclosed string or parenthesis).
func members(s string) ([]vbMember, bool) {
	var out []vbMember
	s = strings.TrimSpace(s)
	space := func(i int) int {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		return i
	}
	ident := func(i int) int {
		j := i
		for j < len(s) && (s[j] == '_' || s[j] >= 'a' && s[j] <= 'z' || s[j] >= 'A' && s[j] <= 'Z' || j > i && s[j] >= '0' && s[j] <= '9') {
			j++
		}
		return j
	}
	for i := 0; i < len(s); {
		var m vbMember
		switch {
		case len(out) > 0 && s[i] == '(':
		case len(out) > 0 && s[i] == '.':
			i = space(i + 1)
			fallthrough
		case len(out) == 0:
			j := ident(i)
			if j == i {
				return nil, false
			}
			m.name, i = s[i:j], space(j)
		default:
			return nil, false
		}
		if i < len(s) && s[i] == '(' {
			j := closing(s, i)
			if j < 0 {
				return nil, false
			}
			m.args, m.call, i = s[i+1:j], true, j+1
		}
		if m.name == "" && !m.call {
			return nil, false
		}
		out = append(out, m)
		i = space(i)
	}
	return out, len(out) > 0
}

// closing is the index of the parenthesis that closes the one at open, outside strings; -1 if none.
func closing(s string, open int) int {
	depth, inStr := 0, false
	for i := open; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"':
			inStr = !inStr
		case inStr:
		case c == '(':
			depth++
		case c == ')':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}

// reNoCall is an argument list holding no call: literals, names, New Object(){...}.
var reNoCall = regexp.MustCompile(`^(?:"[^"]*"|[^()"]|\(\s*\))*$`)

// noCalls reports whether no member of a chain calls something in its arguments: only such a
// chain is read.
func noCalls(ms []vbMember) bool {
	return !slices.ContainsFunc(ms, func(m vbMember) bool { return !reNoCall.MatchString(m.args) })
}

// reflected are the kinds of object whose members reflect reads on a variable holding one.
var reflected = map[string]bool{"asm": true, "types": true, "type": true, "method": true, "instance": true, "writer": true,
	"identity": true, "self": true, "sid": true, "module": true, "nothing": true, "bytes": true}

// reflect reads an expression that gives an object, or a value read from one: an HttpRuntime.Cache
// read, Assembly.Load, CType, DirectCast, TryCast, CStr, CallByName, WindowsIdentity.GetCurrent,
// Process.GetCurrentProcess, or a variable holding an assembly, a type, a StringWriter and the like,
// each followed by members (.CreateInstance("T"), .GetType("T").GetMethod("M").Invoke(...),
// .EntryPoint, (0), .Name, .Length, .ToString()). Members' arguments hold no call. Nothing an
// assembly holds runs: a method's Invoke, and any call on an instance, gives Nothing. done is false
// for an expression of another form; then nothing was evaluated.
func (e *vbEval) reflect(s string) (o vbObj, ok, done bool) {
	ms, ok := members(s)
	if !ok {
		return vbObj{}, false, false
	}
	if e.rdepth >= reflectDepth || e.failed[s] { // nested deeper (CType(CType(...))), or read and failed in this statement
		return vbObj{}, false, true
	}
	e.rdepth++
	defer func() {
		if e.rdepth--; done && !ok { // a caller that tries another reading does not read it again
			if e.failed == nil {
				e.failed = map[string]bool{}
			}
			e.failed[s] = true
		}
	}()
	head := strings.ToLower(ms[0].name)
	if !ms[0].call && len(ms) > 1 && noCalls(ms[1:]) {
		if o, ok := e.objVar(head); ok && reflected[o.kind] {
			return e.chain(o, ms[1:])
		}
		if v, ok := e.vars[head]; ok && len(ms) == 2 && strings.EqualFold(ms[1].name, "length") && !ms[1].call {
			switch b := e.req.Body; {
			case v == bodyRef && b != nil:
				return e.chain(vbObj{kind: "bytes", size: b.Read}, ms[1:])
			case v == bodyRef || v == bodyNone:
				return e.chain(vbObj{kind: "bytes"}, ms[1:])
			}
			if c, ok := e.blobOf(v); ok {
				return e.chain(c.obj(""), ms[1:])
			}
			if !strings.Contains(v, bodyMark) {
				return e.chain(vbObj{kind: "string", out: v}, ms[1:])
			}
		}
	}
	f := slices.IndexFunc(ms, func(m vbMember) bool { return m.call })
	if f < 0 || !noCalls(ms[f+1:]) || slices.ContainsFunc(ms[:f], func(m vbMember) bool { return m.name == "" }) {
		return vbObj{}, false, false
	}
	names := make([]string, f+1)
	for i, m := range ms[:f+1] {
		names[i] = m.name
	}
	name, args, tail := e.callee(strings.Join(names, ".")), splitArgs(ms[f].args), ms[f+1:]
	switch op := cacheOp(name); {
	case op == "item" || op == "get":
		if len(args) != 1 {
			return vbObj{}, false, true
		}
		k, ok := e.expr(args[0])
		if !ok {
			return vbObj{}, false, true
		}
		o = e.cacheGet(k)
	case loaders[name]: // the load is recorded whatever the tail; a member not emulated leaves the statement unparsed
		if o, ok = e.loadAsm(ms[f].args); !ok {
			return vbObj{}, false, true
		}
	case name == "ctype" || name == "directcast" || name == "trycast" || name == "cstr":
		if want := map[bool]int{true: 1, false: 2}[name == "cstr"]; len(args) != want {
			return vbObj{}, false, true
		}
		t := "string"
		if len(args) == 2 {
			t = strings.ToLower(strings.TrimSpace(args[1]))
			t = t[strings.LastIndexByte(t, '.')+1:]
		}
		if o, ok = e.convert(args[0], t, name, strings.TrimSpace(args[len(args)-1])); !ok {
			return vbObj{}, false, true
		}
	case name == "callbyname":
		if o, ok = e.callByName(args); !ok {
			return vbObj{}, false, true
		}
	case name == "activator.createinstance" && len(args) >= 1: // Activator.CreateInstance(type): its constructor does not run
		t, ok := e.object(args[0])
		if !ok || t.kind != "type" {
			return vbObj{}, false, true
		}
		e.invoke("Activator.CreateInstance("+t.name+")", t.sum)
		o = vbObj{kind: "instance", name: t.name, sum: t.sum, size: t.size, exe: t.exe}
	case name == "windowsidentity.getcurrent" && len(args) == 0:
		o = vbObj{kind: "identity"}
	case name == "process.getcurrentprocess" && len(args) == 0:
		o = vbObj{kind: "self"}
	default:
		return vbObj{}, false, false
	}
	return e.chain(o, tail)
}

func (e *vbEval) chain(o vbObj, ms []vbMember) (vbObj, bool, bool) {
	for _, m := range ms {
		var ok bool
		if o, ok = e.member(o, m); !ok {
			return vbObj{}, false, true
		}
	}
	return o, true, true
}

// arg is the i-th argument of a list, evaluated.
func (e *vbEval) arg(args string, i int) (string, bool) {
	a := splitArgs(args)
	if i >= len(a) {
		return "", false
	}
	return e.expr(a[i])
}

// member is what member m of o gives. A loaded assembly's code never runs.
func (e *vbEval) member(o vbObj, m vbMember) (vbObj, bool) {
	n := strings.ToLower(m.name)
	if o.kind == "nothing" {
		e.raise("NullReferenceException", "Object reference not set to an instance of an object.")
		return vbObj{}, false
	}
	if n == "tostring" && strings.TrimSpace(m.args) == "" && o.kind != "instance" {
		v, ok := o.str()
		return vbObj{kind: "string", out: v}, ok
	}
	from := vbObj{sum: o.sum, size: o.size, exe: o.exe} // what an assembly makes carries its facts, for the model
	switch o.kind + "." + n {
	case "asm.createinstance":
		t, ok := e.arg(m.args, 0)
		if !ok {
			return vbObj{}, false
		}
		e.invoke("CreateInstance("+t+")", o.sum)
		from.kind, from.name = "instance", t
		return from, true
	case "asm.gettype", "instance.gettype":
		t, ok := e.arg(m.args, 0)
		if o.kind == "instance" {
			t, ok = o.name, strings.TrimSpace(m.args) == ""
		}
		from.kind, from.name = "type", t
		return from, ok
	case "asm.gettypes", "asm.getexportedtypes":
		from.kind = "types"
		return from, strings.TrimSpace(m.args) == ""
	case "types.":
		from.kind = "type"
		return from, true
	case "asm.entrypoint":
		from.kind, from.name = "method", "EntryPoint"
		return from, !m.call
	case "type.getmethod":
		t, ok := e.arg(m.args, 0)
		from.kind, from.name = "method", strings.TrimPrefix(o.name+"."+t, ".")
		return from, ok
	case "type.invokemember": // InvokeMember(name, flags, binder, target, args)
		t, ok := e.arg(m.args, 0)
		if !ok {
			return vbObj{}, false
		}
		call := strings.TrimPrefix(o.name+"."+t, ".")
		e.invoke(call+".InvokeMember", o.sum)
		return e.instanceCall(o, call, paramArgs(m.args, 4))
	case "type.name", "type.fullname", "method.name":
		v := o.name
		if n == "name" {
			v = v[strings.LastIndexByte(v, '.')+1:]
		}
		return vbObj{kind: "string", out: v}, v != "" && !m.call
	case "method.invoke": // Invoke(target, args)
		e.invoke(o.name+".Invoke", o.sum)
		return e.instanceCall(o, o.name, paramArgs(m.args, 1))
	case "instance.tostring":
		return vbObj{kind: "string", out: o.name}, o.name != ""
	case "writer.getstringbuilder", "writer.flush", "writer.close", "writer.dispose":
		return o, strings.TrimSpace(m.args) == ""
	case "identity.name":
		return vbObj{kind: "string", out: `IIS APPPOOL\` + e.h.poolName()}, !m.call
	case "identity.user":
		return vbObj{kind: "sid", out: e.h.identity().SID}, !m.call
	case "identity.isauthenticated":
		return vbObj{kind: "string", out: "True"}, !m.call
	case "identity.issystem", "identity.isanonymous", "identity.isguest":
		return vbObj{kind: "string", out: "False"}, !m.call
	case "sid.value":
		return vbObj{kind: "string", out: o.out}, !m.call
	case "self.id":
		return vbObj{kind: "string", out: strconv.Itoa(e.h.workerPID())}, !m.call
	case "self.processname":
		return vbObj{kind: "string", out: "w3wp"}, !m.call
	case "self.sessionid":
		return vbObj{kind: "string", out: "0"}, !m.call
	case "self.mainmodule":
		return vbObj{kind: "module"}, !m.call
	case "module.filename":
		return vbObj{kind: "string", out: `C:\Windows\System32\inetsrv\w3wp.exe`}, !m.call
	case "string.length":
		return vbObj{kind: "string", out: strconv.Itoa(utf16Len(o.out))}, !m.call
	case "bytes.length":
		return vbObj{kind: "string", out: strconv.Itoa(o.size)}, !m.call
	}
	if o.kind == "instance" && n != "" { // a late-bound call on what CreateInstance made: its code does not run
		call := strings.TrimPrefix(o.name+"."+m.name, ".")
		e.invoke(call, o.sum)
		var args []string
		if m.call {
			args = splitArgs(m.args)
		}
		return e.instanceCall(o, call, args)
	}
	return vbObj{}, false
}

// vbArrayLit reads an array literal, New Object() {...} or New String() {...}: its element type
// ("Object" or "String") and its elements' source text.
var vbArrayLit = regexp.MustCompile(`(?is)^New\s+(?:System\.)?(Object|String)\s*\(\s*\)\s*\{(.*)\}$`)

func vbArray(s string) (typ string, elems []string, ok bool) {
	m := vbArrayLit.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return "", nil, false
	}
	return map[bool]string{true: "Object", false: "String"}[strings.EqualFold(m[1], "object")], splitArgs(m[2]), true
}

// paramArgs is the arguments a reflection call (MethodInfo.Invoke, Type.InvokeMember) passes in
// its argument i, an Object array: the array's elements; none for Nothing or no argument; the
// argument itself for anything else (a variable holding an array).
func paramArgs(args string, i int) []string {
	a := splitArgs(args)
	if i >= len(a) || strings.EqualFold(strings.TrimSpace(a[i]), "nothing") {
		return nil
	}
	if _, el, ok := vbArray(a[i]); ok {
		return el
	}
	return a[i : i+1]
}

func init() {
	// A method that throws inside a late-bound call surfaces as TargetInvocationException.
	vbExcBase["TargetInvocationException"] = "ApplicationException"
	vbExcBase["ApplicationException"] = "Exception"
}

// instanceCall answers a call into an uploaded assembly: a late-bound call on an object it made, or
// a method's Invoke and a type's InvokeMember. Its code never runs: the model's answer for the call,
// cached in the session, is the return value as a string (Nothing for none), or says the call threw
// (TargetInvocationException, which the page does not catch gives the error page), and the files
// the call wrote, written each time. With no answer
// the call gives Nothing, as before, and goes to the model as an uncovered unit that names the
// assembly's facts and the call with its arguments (source text), evaluated.
func (e *vbEval) instanceCall(o vbObj, call string, args []string) (vbObj, bool) {
	tool := ""
	if o.sum != "" {
		tool = shell.MatchTool(e.req.Tools, "windows", "", nil, o.sum)
	}
	u := binOf(o.sum, int64(o.size), o.exe, tool)
	u.Call = cutUTF8(call, unitArgMax)
	for _, a := range args {
		if len(u.CallArgs) > unitCallArgs { // text cuts the list to unitCallArgs and says so
			break
		}
		if strings.TrimSpace(a) != "" {
			u.CallArgs = append(u.CallArgs, e.argText(a))
		}
	}
	unit := u.text(unitAssembly)
	if a, ok := e.h.Answers[unit]; ok {
		e.h.answerWrites(a) // the files the call wrote, also when it then threw
		switch {
		case a.Exit != 0:
			e.raise("TargetInvocationException", "Exception has been thrown by the target of an invocation.")
			return vbObj{}, false
		case a.Stdout == "": // a Sub, or a function that returned Nothing
			return vbObj{kind: "nothing"}, true
		}
		return vbObj{kind: "string", out: crlf(a.Stdout)}, true
	}
	if unitCount(e.resp.Uncovered, unitAssembly) < binUnitsMax && !slices.Contains(e.resp.Uncovered, unit) {
		e.resp.Uncovered = append(e.resp.Uncovered, unit)
	}
	return vbObj{kind: "nothing"}, true
}

// argText is a call argument as the model is told it, cut to unitArgMax: its value; bytes as their
// size and kind, never the bytes; an array literal as its type and its elements' values; the source
// text when the engine cannot evaluate it. An exception the evaluation raises is not the call's.
// An argument inside argEvalDepth others (o.M(o.M(o.M(...)))) is its source text, not evaluated,
// so the work stays linear in the code's length whatever the nesting.
func (e *vbEval) argText(a string) string {
	if e.adepth >= argEvalDepth {
		return cutUTF8(strings.TrimSpace(a), unitArgMax)
	}
	e.adepth++
	defer func() { e.adepth-- }()
	return cutUTF8(e.argValue(a, 0), unitArgMax)
}

// Bounds on a call argument: the arguments evaluated inside one another, an array literal's
// nesting and the elements evaluated.
const (
	argEvalDepth  = 4
	argArrayDepth = 2
	argArrayElems = 8
)

func (e *vbEval) argValue(a string, depth int) string {
	if typ, el, ok := vbArray(a); ok && depth < argArrayDepth {
		parts := make([]string, 0, min(len(el), argArrayElems+1))
		for i, x := range el {
			if i == argArrayElems {
				parts = append(parts, "...")
				break
			}
			v := cutUTF8(e.argValue(x, depth+1), unitArgMax)
			if _, _, nested := vbArray(x); !nested || depth+1 == argArrayDepth {
				v = quoteJSON(v)
			}
			parts = append(parts, v)
		}
		return typ + "[] {" + strings.Join(parts, ", ") + "}"
	}
	exc, typ := e.exc, e.excType
	v, ok := e.value(a)
	if e.exc != exc {
		e.exc, e.excType, ok = exc, typ, false
	}
	// itemOf copies a value to inspect and hash it: past unitArgMax the copy counts against vbBuilt,
	// and once that is spent the argument is its source text.
	if !ok || len(v) > unitArgMax && !strings.Contains(v, bodyMark) && !e.grow(len(v)) {
		return strings.TrimSpace(a)
	}
	c, item := e.itemOf(v)
	switch {
	case !item: // the body inside other text
		return "Byte[]"
	case c.Kind != "bytes":
		return v
	}
	s := fmt.Sprintf("Byte[] of %d bytes", c.Size)
	if x := c.Exe; x != nil && x.Kind == "pe" {
		s += " (a Windows PE " + x.Arch + map[bool]string{true: " .NET assembly)", false: " program)"}[x.DotNet]
	}
	return s
}

// invoke records a call on a loaded assembly or on what it made; nothing runs.
func (e *vbEval) invoke(call, sum string) {
	if len(e.resp.Invokes) < InvokesMax {
		e.resp.Invokes = append(e.resp.Invokes, Invoke{Call: call[:min(len(call), 256)], SHA256: sum})
	}
}

// utf16Len is String.Length: UTF-16 code units. shortcut: bytes that are not UTF-8 count one each.
func utf16Len(s string) int {
	if !utf8.ValidString(s) {
		return len(s)
	}
	n := 0
	for _, r := range s {
		n += 1 + map[bool]int{true: 1}[r > 0xffff]
	}
	return n
}

// convert is CType(x, t) and its kin (how): an object of class t (or one it derives from) as it
// is; Nothing as it is; a string to String. Anything else raises InvalidCastException, but
// TryCast gives Nothing. tname is t as the code wrote it.
func (e *vbEval) convert(x, t, how, tname string) (vbObj, bool) {
	in, ok := e.object(x)
	if !ok {
		if e.exc != "" || t != "string" && t != "object" {
			return vbObj{}, false
		}
		v, ok := e.expr(x)
		return vbObj{kind: "string", out: v}, ok
	}
	switch {
	case in.kind == "nothing", in.kind == "string" && (t == "string" || t == "object"), in.kind != "string" && in.fits(t):
		return in, true
	case how == "trycast":
		return vbObj{kind: "nothing"}, true
	case t == "string" && (how == "ctype" || how == "cstr"):
		e.raise("InvalidCastException", "Conversion from type '"+in.short()+"' to type 'String' is not valid.")
	default:
		full, _ := in.str()
		e.raise("InvalidCastException", "Unable to cast object of type '"+cmp.Or(full, in.short())+"' to type '"+tname+"'.")
	}
	return vbObj{}, false
}

// callByName is CallByName(object, name, CallType[, args]): the member as reflect reads it.
func (e *vbEval) callByName(args []string) (vbObj, bool) {
	if len(args) < 3 {
		return vbObj{}, false
	}
	in, ok := e.object(args[0])
	if !ok {
		return vbObj{}, false
	}
	name, ok1 := e.expr(args[1])
	typ, ok2 := e.expr(args[2])
	if !ok1 || !ok2 {
		return vbObj{}, false
	}
	if in.kind == "nothing" {
		e.raise("NullReferenceException", "Object variable or With block variable not set.")
		return vbObj{}, false
	}
	rest := args[3:]
	if len(rest) == 1 { // the ParamArray given one Object array takes its elements as the arguments
		if t, el, ok := vbArray(rest[0]); ok && t == "Object" {
			rest = el
		}
	}
	return e.member(in, vbMember{name: name, args: strings.Join(rest, ","), call: typ == "1"})
}

// loadAsm answers Assembly.Load(args) (see load) and gives the assembly. The bytes are the request
// body, bytes the code decoded, or bytes it stored in the cache; Nothing raises
// ArgumentNullException, but a cache key that is not there is unparsed.
func (e *vbEval) loadAsm(args string) (vbObj, bool) {
	a := splitArgs(args)
	if len(a) != 1 || len(e.resp.Loads) >= LoadsMax {
		return vbObj{}, false
	}
	if m, ok := e.memo[args]; ok { // the same call read twice in one statement loads once
		return m.o, m.ok
	}
	o, ok := e.loadOnce(a[0])
	if e.memo == nil {
		e.memo = map[string]memoLoad{}
	}
	e.memo[args] = memoLoad{o, ok}
	return o, ok
}

type memoLoad struct {
	o  vbObj
	ok bool
}

func (e *vbEval) loadOnce(arg string) (vbObj, bool) {
	from := func(c CacheItem, key string) Load {
		return Load{Source: map[bool]string{true: "body", false: "code"}[c.Body], Size: c.Size, SHA256: c.SHA256, Exe: c.Exe, Cache: key}
	}
	var l Load
	v, in, ok := "", vbObj{}, false
	if in, ok = e.object(arg); !ok && e.exc != "" {
		return vbObj{}, false
	}
	switch {
	case ok && in.kind == "nothing" && in.ref != "":
		// shortcut: a cache key that is not there is logged as unparsed, not ArgumentNullException:
		// the store may be one the emulation did not read or kept no room for, so the lines after it
		// (a tool's ack) still run.
		return vbObj{}, false
	case ok && in.kind == "nothing":
		e.raise("ArgumentNullException", "Value cannot be null.\r\nParameter name: rawAssembly")
		return vbObj{}, false
	case ok && in.kind == "bytes":
		l = from(in.item(), in.ref)
	case ok && in.kind == "string": // a string from the cache: VB converts it to the bytes it holds
		v, l = in.out, Load{Source: "code", Cache: in.ref}
	case ok:
		e.raise("InvalidCastException", "Unable to cast object of type '"+in.short()+"' to type 'System.Byte[]'.")
		return vbObj{}, false
	default:
		if v, ok = e.value(arg); !ok {
			return vbObj{}, false
		}
		l = Load{Source: "code"}
		if c, ok := e.blobOf(v); ok {
			v, l = "", from(c, "")
		}
	}
	switch b := e.req.Body; {
	case l.SHA256 != "" || l.Source == "body":
	case v == bodyNone:
		l.Source = "body"
	case v == bodyRef:
		l.Source = "body"
		if b != nil {
			l.Size = b.Read
		}
	case strings.Contains(v, bodyMark):
		return vbObj{}, false
	case v != "":
		sum := sha256.Sum256([]byte(v))
		l.Size, l.SHA256, l.Exe = len(v), hex.EncodeToString(sum[:]), shell.Inspect([]byte(v))
	}
	l.OK = l.Exe != nil && l.Exe.Kind == "pe" && l.Exe.DotNet
	if l.Source == "body" && l.SHA256 == "" && l.Cache == "" {
		if b := e.req.Body; b != nil && b.Read > 0 {
			l.OK = b.Kind == "dotnet"
		}
	}
	e.resp.Loads = append(e.resp.Loads, l)
	if e.resp.Class == "" && !e.ran { // after a command, the command's outcome stays; Loads still has the load
		e.resp.Class = "loader"
	}
	if !l.OK {
		e.raise("BadImageFormatException", "Could not load file or assembly '"+strconv.Itoa(l.Size)+" bytes loaded from "+e.asm+
			"' or one of its dependencies. An attempt was made to load a program with an incorrect format.")
		return vbObj{}, false
	}
	o := vbObj{kind: "asm", sum: l.SHA256, size: l.Size, exe: l.Exe}
	if l.Source == "body" && o.sum == "" {
		if b := e.req.Body; b != nil {
			o.sum, o.exe = b.SHA256, b.Exe
		}
	}
	return o, true
}

// poolName is the app pool the site runs in: the service identity's name after IIS APPPOOL\.
func (h *Host) poolName() string {
	u := h.identity().Name
	return u[strings.LastIndexByte(u, '\\')+1:]
}

// workerPID is the site's worker process (w3wp.exe) in the host's process table.
func (h *Host) workerPID() int {
	for _, p := range h.Procs {
		if strings.EqualFold(p.Name, "w3wp.exe") {
			return p.PID
		}
	}
	return 4 * int(1000+h.hash("w3wp")%2000) // a table without it
}

// setOut is Console.SetOut(w): Console.Out is the app domain's, so a writer held in the cache keeps
// what later requests write to the console; a local one only this request's.
func (e *vbEval) setOut(arg string) bool {
	o, ok := e.object(arg)
	if !ok || o.kind != "writer" {
		return false
	}
	e.outVar = ""
	if len(o.ref) > cacheKeyMax { // never a cache key: the writer is this request's only
		o.ref = ""
	}
	if name := strings.ToLower(strings.TrimSpace(arg)); o.ref == "" && reIdent.MatchString(name) {
		e.outVar = name
	}
	e.app.Out = o.ref
	e.chg.Out = &o.ref
	return true
}

// consoleWrite is Console.Write and WriteLine: into the writer Console.SetOut gave, else nowhere (a
// worker process has no console).
func (e *vbEval) consoleWrite(args []string, line bool) bool {
	v := ""
	if len(args) == 1 {
		var ok bool
		if v, ok = e.text(args[0]); !ok {
			return false
		}
	}
	if len(v) > writerMax { // more than a writer holds: lost, as below, with no copy
		return true
	}
	if line {
		v += "\r\n"
	}
	if o, ok := e.objs[e.outVar]; e.outVar != "" && ok && o.kind == "writer" {
		e.appendTo(e.outVar, o, v)
	} else if c, ok := e.app.Cache[e.app.Out]; e.app.Out != "" && ok && c.Kind == "writer" {
		if len(c.Out)+len(v) <= writerMax {
			c.Out += v
			e.cachePut(e.app.Out, c)
		}
	}
	return true
}

// appendTo writes v into writer o, held in variable name.
func (e *vbEval) appendTo(name string, o vbObj, v string) {
	if len(o.out)+len(v) > writerMax {
		return
	}
	o.out += v
	e.objs[name] = o
	e.through(o)
}

// text is what Response.Write, Console.Write and a writer's Write give arg: a string as it is, an
// object as its ToString. The object is read first, so its calls are read once.
func (e *vbEval) text(arg string) (string, bool) {
	if o, ok := e.object(arg); ok {
		return o.str()
	} else if e.exc != "" {
		return "", false
	}
	return e.expr(arg)
}

// input records a request value the code read.
func (e *vbEval) input(src, name string) {
	if len(e.resp.Inputs) >= InputsMax || len(name) > 256 || slices.ContainsFunc(e.resp.Inputs, func(i Input) bool {
		return i.Source == src && strings.EqualFold(i.Name, name)
	}) {
		return
	}
	e.resp.Inputs = append(e.resp.Inputs, Input{Source: src, Name: name})
}

// vbShell answers VB's Shell(PathName[, Style[, Wait[, Timeout]]]): the program starts and Shell
// gives its process ID at once, so the reply does not wait for it; with Wait True it gives 0 once
// the program has ended. The program stays in the process table until it would have ended.
// shortcut: past shellProcsMax started programs in the session, a Shell program is not added to the
// process table (it still runs and is logged).
func (e *vbEval) vbShell(vals []string) string {
	wait := len(vals) >= 3 && vbTrue(vals[2])
	sleep := e.resp.Sleep
	e.exec(vals[0])
	took := e.resp.Sleep - sleep
	if wait {
		return "0"
	}
	e.resp.Sleep = sleep
	pid := (&run{h: e.h}).newPID(vals[0])
	if len(e.h.Started) >= shellProcsMax {
		return strconv.Itoa(pid)
	}
	now := time.Now()
	st := shell.Started{Proc: shell.Proc{PID: pid, User: e.h.identity().Name, Cmd: imageName(vals[0])}, Start: now.Unix(),
		End: now.Add(time.Duration(max(2, took) * float64(time.Second))).Unix()}
	e.h.Started = append(e.h.Started, st)
	if e.h.Changes == nil {
		e.h.Changes = map[string]shell.Change{}
	}
	e.h.Changes[fmt.Sprint(procKey, pid)] = shell.Change{Run: &st}
	return strconv.Itoa(pid)
}

// imageName is the program file a command line starts, as tasklist names it.
func imageName(line string) string {
	line = strings.TrimSpace(line)
	tok := ""
	if q, ok := strings.CutPrefix(line, `"`); ok {
		tok, _, _ = strings.Cut(q, `"`)
	} else if f := strings.Fields(line); len(f) > 0 {
		tok = f[0]
	}
	tok = strings.ToLower(tok[strings.LastIndexAny(tok, `\/`)+1:])
	if tok == "" {
		return "cmd.exe"
	}
	if !strings.Contains(tok, ".") {
		tok += ".exe"
	}
	return tok
}

// vbTrue is VB's conversion to Boolean of a value: True, False, or a number (0 is False).
func vbTrue(v string) bool {
	b, _ := vbBool(v)
	return b
}

func vbBool(v string) (bool, bool) {
	v = strings.TrimSpace(v)
	switch {
	case strings.EqualFold(v, "true"):
		return true, true
	case strings.EqualFold(v, "false"):
		return false, true
	}
	n, err := strconv.ParseFloat(v, 64)
	return n != 0, err == nil
}

// splitIf splits a single-line If: If cond Then body [Else other]. ok is false for anything else,
// a block If (nothing after Then) included.
// shortcut: an Else is the first one outside strings, so a nested single-line If's Else goes to
// the outer one.
func splitIf(st string) (cond, body, other string, ok bool) {
	if len(st) < 3 || !strings.EqualFold(st[:2], "if") || st[2] != ' ' && st[2] != '\t' && st[2] != '(' {
		return "", "", "", false
	}
	t := wordAt(st, "Then", 2)
	if t < 0 {
		return "", "", "", false
	}
	cond, body = strings.TrimSpace(st[2:t]), strings.TrimSpace(st[t+4:])
	if body == "" || strings.HasPrefix(body, "'") || cond == "" {
		return "", "", "", false
	}
	if x := wordAt(body, "Else", 0); x >= 0 {
		body, other = strings.TrimSpace(body[:x]), strings.TrimSpace(body[x+4:])
	}
	return cond, body, other, true
}

func wordByte(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// wordAt is the index of keyword w in s from from on, outside strings and parentheses; -1 if none.
func wordAt(s, w string, from int) int {
	depth, inStr := 0, false
	for i := from; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"':
			inStr = !inStr
		case inStr:
		case c == '(':
			depth++
		case c == ')':
			depth--
		case depth == 0 && i+len(w) <= len(s) && strings.EqualFold(s[i:i+len(w)], w) && (i == 0 || !wordByte(s[i-1])) &&
			(i+len(w) == len(s) || !wordByte(s[i+len(w)])):
			return i
		}
	}
	return -1
}

// opAt is the index of operator op in s, outside strings and parentheses; = is not part of <=,
// >= or <>. -1 if none.
func opAt(s, op string) int {
	depth, inStr := 0, false
	for i := 0; i+len(op) <= len(s); i++ {
		switch c := s[i]; {
		case c == '"':
			inStr = !inStr
		case inStr:
		case c == '(':
			depth++
		case c == ')':
			depth--
		case depth == 0 && s[i:i+len(op)] == op:
			if op == "=" && (i > 0 && strings.ContainsRune("<>", rune(s[i-1])) || i+1 < len(s) && s[i+1] == '>') {
				continue
			}
			return i
		}
	}
	return -1
}

// cond evaluates an If's condition: OrElse, AndAlso, Or, And, Not, parentheses, Is Nothing and
// IsNot Nothing, = and <> on strings, File.Exists, Directory.Exists, String.IsNullOrEmpty, and a
// Boolean value (a number is False only when 0).
func (e *vbEval) cond(s string) (bool, bool) { return e.condAt(s, 0) }

// condDepth bounds the operators and parentheses one condition nests.
const condDepth = 16

func (e *vbEval) condAt(s string, d int) (bool, bool) {
	s = strings.TrimSpace(s)
	if d > condDepth {
		return false, false
	}
	for _, op := range []string{"OrElse", "Or", "AndAlso", "And"} {
		if i := wordAt(s, op, 0); i > 0 {
			l, ok := e.condAt(s[:i], d+1)
			if !ok {
				return false, false
			}
			or := strings.HasPrefix(op, "Or")
			if strings.HasSuffix(op, "Else") && l || op == "AndAlso" && !l { // short-circuit
				return l, true
			}
			r, ok := e.condAt(s[i+len(op):], d+1)
			if or {
				return l || r, ok
			}
			return l && r, ok
		}
	}
	if len(s) > 4 && strings.EqualFold(s[:4], "not ") {
		v, ok := e.condAt(s[4:], d+1)
		return !v, ok
	}
	if strings.HasPrefix(s, "(") && closing(s, 0) == len(s)-1 {
		return e.condAt(s[1:len(s)-1], d+1)
	}
	for _, op := range []string{"IsNot", "Is"} {
		if i := wordAt(s, op, 0); i > 0 && strings.EqualFold(strings.TrimSpace(s[i+len(op):]), "Nothing") {
			null, ok := e.isNothing(s[:i])
			return null == (op == "Is"), ok
		}
	}
	for _, op := range []string{"<>", "<=", ">=", "=", "<", ">"} {
		if i := opAt(s, op); i > 0 {
			l, ok1 := e.expr(s[:i])
			r, ok2 := e.expr(s[i+len(op):])
			c := strings.Compare(l, r)
			if x, err1 := strconv.ParseFloat(l, 64); err1 == nil {
				if y, err2 := strconv.ParseFloat(r, 64); err2 == nil {
					c = cmp.Compare(x, y)
				}
			}
			v := map[string]bool{"<>": c != 0, "<=": c <= 0, ">=": c >= 0, "=": c == 0, "<": c < 0, ">": c > 0}[op]
			return v, ok1 && ok2
		}
	}
	if m := parseCall(s); m != nil && strings.TrimSpace(m[3]) == "" {
		args := splitArgs(m[2])
		switch c := e.callee(m[1]); {
		case len(args) == 1 && (c == "file.exists" || c == "directory.exists"):
			p, ok := e.expr(args[0])
			if longPath(p) { // .NET's Exists gives False for a path it cannot take
				return false, ok
			}
			canon, dir, found := e.h.Stat(p)
			if c == "directory.exists" {
				return found && dir, ok
			}
			return found && !dir && e.h.canRead(canon), ok // File.Exists is False for what it cannot read
		case len(args) == 1 && (c == "string.isnullorempty" || c == "string.isnullorwhitespace"):
			v, ok := e.expr(args[0])
			if c == "string.isnullorwhitespace" {
				v = strings.TrimSpace(v)
			}
			return v == "", ok
		}
	}
	v, ok := e.expr(s)
	if !ok {
		return false, false
	}
	return vbBool(v)
}

// isNothing reports whether x is Nothing: a variable or cache read that holds Nothing.
// shortcut: an empty string reads as Nothing, as an absent request value does.
func (e *vbEval) isNothing(x string) (bool, bool) {
	if o, ok := e.object(x); ok {
		return o.kind == "nothing", true
	} else if e.exc != "" {
		return false, false
	}
	v, ok := e.value(x)
	return v == "", ok
}
