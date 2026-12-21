// Package azure answers Azure and Entra ID calls made from fake hosts: the instance metadata
// service (IMDS), Entra ID token requests, Resource Manager (listKeys, Run Command), Key Vault, blob
// storage and Microsoft Graph. It is pure and runs in the parser sandbox; a Run Command result
// tells the caller what to run on which world host. Only tokens this tarpit issued work.
package azure

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"labrea/internal/salt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Tenant is a persona's fake Entra ID tenant and Azure subscription.
type Tenant struct {
	ID           string     `yaml:"id" json:"id"`
	Domain       string     `yaml:"domain" json:"domain"` // e.g. brindlewoodpay.onmicrosoft.com
	Subscription string     `yaml:"subscription" json:"subscription"`
	SubName      string     `yaml:"subscription_name" json:"subscription_name"` // e.g. Contoso Production
	Location     string     `yaml:"location" json:"location"`
	Users        []User     `yaml:"users" json:"users"`
	Apps         []App      `yaml:"apps" json:"apps"`
	Identities   []Identity `yaml:"identities" json:"identities"`
	Vaults       []Vault    `yaml:"vaults" json:"vaults"`
	Storage      []Storage  `yaml:"storage" json:"storage"`
	VMs          []VM       `yaml:"vms" json:"vms"`
	Mail         []Message  `yaml:"mail" json:"mail"`

	// World is the world inside the maze the tenant is in: its hashes are that world's.
	World string `yaml:"-" json:"world,omitempty"`

	// Per run, set by the caller: token -> "principal|audience".
	Tokens map[string]string `yaml:"-" json:"tokens"`
	// Run Command operations this session started: id -> output (RunResult), for polling.
	Ops map[string]string `yaml:"-" json:"ops,omitempty"`
}

// User is an Entra ID account. Password is ${issued:entra:<upn>} so only an issued one works.
type User struct {
	UPN      string   `yaml:"upn" json:"upn"`
	Name     string   `yaml:"name" json:"name"`
	ID       string   `yaml:"id" json:"id"`
	Title    string   `yaml:"title" json:"title"`
	Password string   `yaml:"password" json:"password"`
	Roles    []string `yaml:"roles" json:"roles"` // directory roles, e.g. Global Administrator
	Perms    []string `yaml:"perms" json:"perms"`
}

// App is an app registration and its service principal.
type App struct {
	Name    string   `yaml:"name" json:"name"`
	AppID   string   `yaml:"app_id" json:"app_id"`
	ID      string   `yaml:"id" json:"id"`           // application object id
	SPID    string   `yaml:"sp_id" json:"sp_id"`     // service principal object id; "" until one is created
	Secrets []string `yaml:"secrets" json:"secrets"` // client secrets, ${issued:entra-app:<appId>}
	Perms   []string `yaml:"perms" json:"perms"`
	Created string   `yaml:"created" json:"created"`
}

// Identity is a VM's managed identity; Host is the world host IMDS answers it on.
type Identity struct {
	Host     string   `yaml:"host" json:"host"`
	Name     string   `yaml:"name" json:"name"`
	ClientID string   `yaml:"client_id" json:"client_id"`
	ObjectID string   `yaml:"object_id" json:"object_id"`
	Perms    []string `yaml:"perms" json:"perms"`
}

type Vault struct {
	Name          string            `yaml:"name" json:"name"`
	ResourceGroup string            `yaml:"resource_group" json:"resource_group"`
	Secrets       map[string]string `yaml:"secrets" json:"secrets"`
}

type Storage struct {
	Name          string                       `yaml:"name" json:"name"`
	ResourceGroup string                       `yaml:"resource_group" json:"resource_group"`
	Keys          []string                     `yaml:"keys" json:"keys"` // ${issued:storagekey:<name>1}, ...2
	Containers    map[string]map[string]string `yaml:"containers" json:"containers"`
	KeysSeen      bool                         `yaml:"-" json:"keys_seen"` // the session read the keys: SAS and shared-key requests work
}

type VM struct {
	Name          string `yaml:"name" json:"name"`
	ResourceGroup string `yaml:"resource_group" json:"resource_group"`
	Host          string `yaml:"host" json:"host"` // world host Run Command runs on; "" for an agent that never answers
	OS            string `yaml:"os" json:"os"`     // linux | windows
	Size          string `yaml:"size" json:"size"`
}

type Message struct {
	To       string `yaml:"to" json:"to"`
	From     string `yaml:"from" json:"from"`
	Subject  string `yaml:"subject" json:"subject"`
	Body     string `yaml:"body" json:"body"`
	Received string `yaml:"received" json:"received"`
}

// Permissions a principal can hold.
const (
	PermVaultRead  = "vault:read"
	PermStorageKey = "storage:keys"
	PermBlobRead   = "storage:read"
	PermRunCommand = "vm:runcommand"
	PermARMRead    = "arm:read"
	PermGraphRead  = "graph:read"
	PermGraphApps  = "graph:apps"
	PermGraphRoles = "graph:roles"
	PermGraphMail  = "graph:mail"
)

// Audiences of the tokens IMDS and Entra ID issue.
const (
	AudARM     = "https://management.azure.com/"
	AudVault   = "https://vault.azure.net"
	AudStorage = "https://storage.azure.com/"
	AudGraph   = "https://graph.microsoft.com"
)

var Audiences = []string{AudARM, AudVault, AudStorage, AudGraph}

// Audience maps a resource or scope parameter to its audience, or "".
func Audience(res string) string {
	res = strings.TrimSuffix(strings.TrimSuffix(res, "/.default"), "/")
	for _, a := range Audiences {
		if strings.TrimSuffix(a, "/") == res {
			return a
		}
	}
	return ""
}

var roleIDs = map[string]string{"Global Administrator": "62e90394-69f5-4237-9190-012177145e10", "Helpdesk Administrator": "729827e3-9c14-49f7-bb1b-9608f156bbb8",
	"Application Administrator": "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3", "User Administrator": "fe930be7-5e62-47db-91af-98c3a49a38b1"}

// Check reports world data errors at load time.
func (t *Tenant) Check() error {
	if t.ID == "" || t.Domain == "" || t.Subscription == "" || t.SubName == "" {
		return fmt.Errorf("tenant needs id, domain, subscription and subscription_name")
	}
	for _, u := range t.Users {
		for _, r := range u.Roles {
			if roleIDs[r] == "" {
				return fmt.Errorf("user %s: unknown role %q", u.UPN, r)
			}
		}
	}
	return nil
}

// Apply lays a session's changes over the tenant.
func (t *Tenant) Apply(chs []*Changes) {
	for _, c := range chs {
		if c == nil {
			continue
		}
		for _, a := range c.Apps {
			if i := slices.IndexFunc(t.Apps, func(x App) bool { return x.AppID == a.AppID }); i >= 0 {
				t.Apps[i] = a
			} else {
				t.Apps = append(t.Apps, a)
			}
		}
		for _, r := range c.RoleAdds {
			for i := range t.Users {
				if t.Users[i].ID == r.Member && !slices.Contains(t.Users[i].Roles, r.Role) {
					t.Users[i].Roles = append(t.Users[i].Roles, r.Role)
				}
			}
		}
		for id, out := range c.Ops {
			if t.Ops == nil {
				t.Ops = map[string]string{}
			}
			t.Ops[id] = out
		}
		for _, s := range c.KeysSeen {
			for i := range t.Storage {
				if t.Storage[i].Name == s {
					t.Storage[i].KeysSeen = true
				}
			}
		}
	}
}

// Changes is what a request changed; the caller keeps it in the session.
type Changes struct {
	Apps     []App             `json:"apps,omitempty"`
	RoleAdds []RoleAdd         `json:"role_adds,omitempty"`
	KeysSeen []string          `json:"keys_seen,omitempty"`
	Issued   []Issued          `json:"issued,omitempty"` // secrets minted here, for the session tracker
	Ops      map[string]string `json:"ops,omitempty"`    // Run Command operation id -> output ("+" once polled)
}

type RoleAdd struct{ Role, Member string }

type Issued struct{ Realm, User, Secret string }

func (c *Changes) empty() bool {
	return len(c.Apps) == 0 && len(c.RoleAdds) == 0 && len(c.KeysSeen) == 0 && len(c.Issued) == 0 && len(c.Ops) == 0
}

// Request is one HTTP call from a fake host to an Azure endpoint.
type Request struct {
	From   string            `json:"from"` // world host making the call
	Host   string            `json:"host"`
	Method string            `json:"method"`
	Path   string            `json:"path"`
	Query  string            `json:"query"`
	Header map[string]string `json:"header"` // lower-case names
	Body   []byte            `json:"body,omitempty"`
}

type Response struct {
	Status      int               `json:"status"`
	ContentType string            `json:"content_type"`
	Body        []byte            `json:"body"`
	Header      map[string]string `json:"header,omitempty"`
	Run         *Run              `json:"run,omitempty"`
	Changes     *Changes          `json:"changes,omitempty"`
	Class       string            `json:"class,omitempty"`     // discover, lateral or deep
	Principal   string            `json:"principal,omitempty"` // who the call ran as
}

// A Response with Status 0 means the host name does not resolve (an unknown vault or account).

// Run is a Run Command script for the caller to run on a world host; it fills Output.
type Run struct {
	VM, Host, OS, Script string
	Op                   string // operation id the caller stores the output under (Changes.Ops)
}

// Endpoint reports whether host is one this package answers.
func Endpoint(host string) bool {
	host = strings.ToLower(host)
	return host == "169.254.169.254" || host == "management.azure.com" || host == "graph.microsoft.com" || host == "login.microsoftonline.com" ||
		strings.HasSuffix(host, ".vault.azure.net") || strings.HasSuffix(host, ".blob.core.windows.net")
}

func (t *Tenant) hash(s string) uint64 {
	f := fnv.New64a()
	salt.For(t.World).Mix(f)
	f.Write([]byte(s))
	return f.Sum64()
}

func (t *Tenant) guid(s string) string {
	h1, h2 := t.hash(s), t.hash(s+"#")
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", h1>>32, h1>>16&0xffff, 0x4000|h1&0x0fff, 0x8000|h2>>48&0x3fff, h2&0xffffffffffff)
}

func randB64(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func js(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

type m = map[string]any

func jsonResp(status int, v any) Response {
	return Response{Status: status, ContentType: "application/json; charset=utf-8", Body: js(v)}
}

// principal is who a token belongs to and what it may do.
type principal struct {
	name, oid, appid string
	perms            []string
}

func (p *principal) can(perm string) bool { return p != nil && slices.Contains(p.perms, perm) }

func (t *Tenant) principal(name string) *principal {
	for _, u := range t.Users {
		if u.UPN == name {
			p := &principal{name: u.UPN, oid: u.ID, appid: "04b07795-8ddb-461a-bbee-02f9e1bf7b46", perms: slices.Clone(u.Perms)} // the Azure CLI's client id
			for _, r := range u.Roles {
				switch r {
				case "Global Administrator":
					p.perms = append(p.perms, PermGraphRead, PermGraphApps, PermGraphRoles, PermGraphMail)
				case "Application Administrator":
					p.perms = append(p.perms, PermGraphRead, PermGraphApps)
				case "Helpdesk Administrator", "User Administrator":
					p.perms = append(p.perms, PermGraphRead)
				}
			}
			return p
		}
	}
	for _, a := range t.Apps {
		if a.AppID == name {
			return &principal{name: a.Name, oid: a.SPID, appid: a.AppID, perms: a.Perms}
		}
	}
	for _, id := range t.Identities {
		if id.Name == name {
			return &principal{name: id.Name, oid: id.ObjectID, appid: id.ClientID, perms: id.Perms}
		}
	}
	return nil
}

// auth reads the bearer token: the principal, and false when the token is missing, unknown or
// for another audience.
func (t *Tenant) auth(r Request, aud string) (*principal, bool) {
	tok, ok := strings.CutPrefix(r.Header["authorization"], "Bearer ")
	if !ok {
		return nil, false
	}
	tok = strings.TrimSpace(tok)
	who, got, _ := strings.Cut(t.Tokens[tok], "|")
	if who == "" || got != aud || expired(tok) {
		return nil, false
	}
	p := t.principal(who)
	return p, p != nil
}

// Token makes an access token shaped like Entra ID's. The caller decides whether to keep it.
func (t *Tenant) Token(who, aud string) string {
	enc := base64.RawURLEncoding.EncodeToString
	p := t.principal(who)
	now := time.Now().Unix()
	claims := m{"aud": aud, "iss": "https://sts.windows.net/" + t.ID + "/", "iat": now, "nbf": now, "exp": now + 86399, "tid": t.ID, "ver": "1.0"}
	if p != nil {
		claims["oid"], claims["appid"], claims["sub"] = p.oid, p.appid, p.oid
		if strings.Contains(who, "@") {
			claims["upn"], claims["unique_name"] = who, who
		}
	}
	// Entra signs with a few long-lived keys whose kid and x5t are the same thumbprint.
	kid := enc(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, t.hash("kid:"+t.ID)), t.hash("kid2:"+t.ID)))
	return enc([]byte(`{"typ":"JWT","alg":"RS256","x5t":"`+kid+`","kid":"`+kid+`"}`)) + "." + enc(js(claims)) + "." + randB64(256)
}

// expired reports whether a token this tenant minted is past its exp claim.
func expired(tok string) bool {
	exp, ok := tokenExp(tok)
	return !ok || time.Now().Unix() >= exp
}

func tokenExp(tok string) (int64, bool) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return 0, false
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	var c struct{ Exp int64 }
	if err != nil || json.Unmarshal(b, &c) != nil {
		return 0, false
	}
	return c.Exp, true
}

// expiredKnown is the exp of a request's token when this tenant minted it and it has lapsed.
func (t *Tenant) expiredKnown(r Request) (time.Time, bool) {
	tok, _ := strings.CutPrefix(r.Header["authorization"], "Bearer ")
	tok = strings.TrimSpace(tok)
	exp, ok := tokenExp(tok)
	if _, minted := t.Tokens[tok]; !minted || !ok || time.Now().Unix() < exp {
		return time.Time{}, false
	}
	return time.Unix(exp, 0).UTC(), true
}

// mint issues a token in the sandbox and records it for the session tracker and this run.
func (t *Tenant) mint(who, aud string, ch *Changes) string {
	tok := t.Token(who, aud)
	if t.Tokens == nil {
		t.Tokens = map[string]string{}
	}
	t.Tokens[tok] = who + "|" + aud
	ch.Issued = append(ch.Issued, Issued{"azure", who + "|" + aud, tok})
	return tok
}

// Handle answers one request.
func (t *Tenant) Handle(r Request) Response {
	if r.Header == nil {
		r.Header = map[string]string{}
	}
	ch := &Changes{}
	var resp Response
	host := strings.ToLower(r.Host)
	switch {
	case host == "169.254.169.254":
		resp = t.imds(r, ch)
	case host == "login.microsoftonline.com":
		resp = t.login(r, ch)
	case host == "management.azure.com":
		resp = t.arm(r, ch)
	case strings.HasSuffix(host, ".vault.azure.net"):
		resp = t.vault(r, strings.TrimSuffix(host, ".vault.azure.net"))
	case strings.HasSuffix(host, ".blob.core.windows.net"):
		resp = t.blob(r, strings.TrimSuffix(host, ".blob.core.windows.net"))
	case host == "graph.microsoft.com":
		resp = t.graph(r, ch)
	default:
		resp = Response{Status: 404, ContentType: "text/plain", Body: []byte("Not Found")}
	}
	if !ch.empty() {
		resp.Changes = ch
	}
	return resp
}

// ---- IMDS ----

func (t *Tenant) imds(r Request, ch *Changes) Response {
	q, _ := url.ParseQuery(r.Query)
	if r.Header["metadata"] != "true" {
		return jsonResp(400, m{"error": "invalid_request", "error_description": "Required metadata header not specified"})
	}
	if r.Header["x-forwarded-for"] != "" {
		return jsonResp(400, m{"error": "invalid_request", "error_description": "Request contains an X-Forwarded-For header"})
	}
	var id *Identity
	for i := range t.Identities {
		if t.Identities[i].Host == r.From {
			id = &t.Identities[i]
		}
	}
	switch strings.TrimSuffix(r.Path, "/") {
	case "/metadata/instance":
		vm := VM{Name: r.From}
		for _, v := range t.VMs {
			if v.Host == r.From {
				vm = v
			}
		}
		return jsonResp(200, m{"compute": m{"azEnvironment": "AzurePublicCloud", "location": t.Location, "name": vm.Name, "osType": map[string]string{"linux": "Linux", "windows": "Windows"}[vm.OS],
			"resourceGroupName": vm.ResourceGroup, "subscriptionId": t.Subscription, "vmSize": vm.Size, "vmId": t.guid("vm" + vm.Name),
			"resourceId": "/subscriptions/" + t.Subscription + "/resourceGroups/" + vm.ResourceGroup + "/providers/Microsoft.Compute/virtualMachines/" + vm.Name}})
	case "/metadata/identity/oauth2/token":
		if q.Get("api-version") == "" {
			return jsonResp(400, m{"error": "invalid_request", "error_description": "Required query variable 'api-version' is missing"})
		}
		if id == nil {
			return jsonResp(400, m{"error": "invalid_request", "error_description": "Identity not found"})
		}
		aud := Audience(q.Get("resource"))
		if aud == "" {
			return jsonResp(400, m{"error": "invalid_resource", "error_description": "AADSTS500011: The resource principal named " + q.Get("resource") + " was not found in the tenant named " + t.ID + "."})
		}
		tok := ""
		for k, v := range t.Tokens {
			if v == id.Name+"|"+aud {
				tok = k
			}
		}
		if tok == "" {
			tok = t.mint(id.Name, aud, ch)
		}
		exp := time.Now().Add(24 * time.Hour).Unix()
		r := jsonResp(200, m{"access_token": tok, "client_id": id.ClientID, "expires_in": "86399", "expires_on": fmt.Sprint(exp),
			"ext_expires_in": "86399", "not_before": fmt.Sprint(exp - 86399), "resource": q.Get("resource"), "token_type": "Bearer"})
		r.Class, r.Principal = "discover", id.Name
		return r
	}
	return jsonResp(404, m{"error": "Not found"})
}

// ---- Entra ID token endpoint ----

func (t *Tenant) login(r Request, ch *Changes) Response {
	f, _ := url.ParseQuery(string(r.Body))
	aud := Audience(f.Get("scope"))
	if aud == "" {
		aud = Audience(f.Get("resource"))
	}
	fail := func(code, desc string) Response {
		ts := time.Now().UTC().Format("2006-01-02 15:04:05Z")
		return jsonResp(400, m{"error": code, "error_description": desc + "\r\nTrace ID: " + t.guid(desc+ts) + "\r\nCorrelation ID: " + t.guid(ts) + "\r\nTimestamp: " + ts,
			"error_codes": []int{50126}, "timestamp": ts})
	}
	if r.Method != "POST" || !strings.Contains(r.Path, "/oauth2/") || !strings.HasSuffix(r.Path, "/token") {
		return jsonResp(404, m{"error": "not_found"})
	}
	if aud == "" {
		return fail("invalid_resource", "AADSTS500011: The resource principal was not found in the tenant.")
	}
	var who string
	switch f.Get("grant_type") {
	case "password":
		for _, u := range t.Users {
			if strings.EqualFold(u.UPN, f.Get("username")) && u.Password != "" && f.Get("password") == u.Password {
				who = u.UPN
			}
		}
		if who == "" {
			return fail("invalid_grant", "AADSTS50126: Error validating credentials due to invalid username or password.")
		}
	case "client_credentials":
		for _, a := range t.Apps {
			if a.AppID == f.Get("client_id") && f.Get("client_secret") != "" && slices.Contains(a.Secrets, f.Get("client_secret")) {
				if a.SPID == "" {
					return fail("unauthorized_client", "AADSTS700016: Application with identifier '"+a.AppID+"' was not found in the directory '"+t.Domain+"'.")
				}
				who = a.AppID
			}
		}
		if who == "" {
			return fail("invalid_client", "AADSTS7000215: Invalid client secret provided. Ensure the secret being sent in the request is the client secret value, not the client secret ID.")
		}
	default:
		return fail("unsupported_grant_type", "AADSTS70003: The app requested an unsupported grant type.")
	}
	tok := t.mint(who, aud, ch)
	resp := jsonResp(200, m{"token_type": "Bearer", "scope": aud + "/.default", "expires_in": 4799, "ext_expires_in": 4799, "access_token": tok})
	resp.Class, resp.Principal = "discover", who
	return resp
}

// ---- Resource Manager ----

func armError(status int, code, msg string) Response {
	return jsonResp(status, m{"error": m{"code": code, "message": msg}})
}

func (t *Tenant) arm(r Request, ch *Changes) Response {
	p, ok := t.auth(r, AudARM)
	if !ok {
		if r.Header["authorization"] == "" {
			return armError(401, "AuthenticationFailed", "Authentication failed. The 'Authorization' header is missing.")
		}
		if exp, ok := t.expiredKnown(r); ok {
			const f = "01/02/2006 15:04:05"
			return armError(401, "ExpiredAuthenticationToken", "The access token expiry UTC time '"+exp.Format(f)+
				"' is earlier than current UTC time '"+time.Now().UTC().Format(f)+"'.")
		}
		return armError(401, "InvalidAuthenticationToken", "The access token is invalid.")
	}
	q, _ := url.ParseQuery(r.Query)
	if q.Get("api-version") == "" {
		return armError(400, "MissingApiVersionParameter", "The api-version query parameter (?api-version=) is required for all requests.")
	}
	parts := strings.Split(strings.Trim(r.Path, "/"), "/")
	low := strings.ToLower(r.Path)
	scope := "/subscriptions/" + t.Subscription
	denied := func(action, scope string) Response {
		return armError(403, "AuthorizationFailed", fmt.Sprintf("The client '%s' with object id '%s' does not have authorization to perform action '%s' over scope '%s' or the scope is invalid. If access was recently granted, please refresh your credentials.", p.appid, p.oid, action, scope))
	}
	ok200 := func(v any, class string) Response {
		r := jsonResp(200, v)
		r.Class, r.Principal = class, p.name
		return r
	}
	switch {
	case low == "/subscriptions":
		if !p.can(PermARMRead) {
			return ok200(m{"value": []m{}, "count": m{"type": "Total", "value": 0}}, "discover")
		}
		return ok200(m{"value": []m{{"id": scope, "subscriptionId": t.Subscription, "tenantId": t.ID, "displayName": t.SubName, "state": "Enabled"}}}, "discover")
	case len(parts) < 2 || !strings.EqualFold(parts[1], t.Subscription):
		return armError(404, "SubscriptionNotFound", "The subscription '"+safe(parts, 1)+"' could not be found.")
	case strings.HasSuffix(low, "/resources") || strings.HasSuffix(low, "/providers/microsoft.compute/virtualmachines"):
		if !p.can(PermARMRead) {
			return denied("Microsoft.Resources/subscriptions/resources/read", scope)
		}
		var items []m
		for _, v := range t.VMs {
			items = append(items, m{"id": scope + "/resourceGroups/" + v.ResourceGroup + "/providers/Microsoft.Compute/virtualMachines/" + v.Name, "name": v.Name, "type": "Microsoft.Compute/virtualMachines", "location": t.Location})
		}
		if strings.HasSuffix(low, "/resources") {
			for _, s := range t.Storage {
				items = append(items, m{"id": scope + "/resourceGroups/" + s.ResourceGroup + "/providers/Microsoft.Storage/storageAccounts/" + s.Name, "name": s.Name, "type": "Microsoft.Storage/storageAccounts", "location": t.Location})
			}
			for _, v := range t.Vaults {
				items = append(items, m{"id": scope + "/resourceGroups/" + v.ResourceGroup + "/providers/Microsoft.KeyVault/vaults/" + v.Name, "name": v.Name, "type": "Microsoft.KeyVault/vaults", "location": t.Location})
			}
		}
		return ok200(m{"value": items}, "discover")
	case strings.HasSuffix(low, "/listkeys") && len(parts) >= 8 && strings.EqualFold(parts[5], "Microsoft.Storage"):
		name := parts[7]
		i := slices.IndexFunc(t.Storage, func(s Storage) bool {
			return strings.EqualFold(s.Name, name) && strings.EqualFold(s.ResourceGroup, parts[3])
		})
		if i < 0 {
			return armError(404, "ResourceNotFound", "The Resource 'Microsoft.Storage/storageAccounts/"+name+"' under resource group '"+parts[3]+"' was not found.")
		}
		if r.Method != "POST" {
			return armError(405, "MethodNotAllowed", "The requested resource does not support http method '"+r.Method+"'.")
		}
		if !p.can(PermStorageKey) {
			return denied("Microsoft.Storage/storageAccounts/listKeys/action", strings.Join(append([]string{""}, parts[:8]...), "/"))
		}
		s := t.Storage[i]
		var keys []m
		for k, v := range s.Keys {
			keys = append(keys, m{"creationTime": "2025-02-04T09:12:44.1203561Z", "keyName": fmt.Sprintf("key%d", k+1), "value": v, "permissions": "FULL"})
		}
		ch.KeysSeen = append(ch.KeysSeen, s.Name)
		return ok200(m{"keys": keys}, "discover")
	case strings.HasSuffix(low, "/runcommand") && len(parts) >= 8 && strings.EqualFold(parts[5], "Microsoft.Compute"):
		name := parts[7]
		i := slices.IndexFunc(t.VMs, func(v VM) bool {
			return strings.EqualFold(v.Name, name) && strings.EqualFold(v.ResourceGroup, parts[3])
		})
		if i < 0 {
			return armError(404, "ResourceNotFound", "The Resource 'Microsoft.Compute/virtualMachines/"+name+"' under resource group '"+parts[3]+"' was not found.")
		}
		if !p.can(PermRunCommand) {
			return denied("Microsoft.Compute/virtualMachines/runCommand/action", strings.Join(append([]string{""}, parts[:8]...), "/"))
		}
		var body struct {
			CommandID string   `json:"commandId"`
			Script    []string `json:"script"`
		}
		if json.Unmarshal(r.Body, &body) != nil || body.CommandID == "" {
			return armError(400, "InvalidRequestContent", "The request content was invalid and could not be deserialized.")
		}
		vm := t.VMs[i]
		want := map[string]string{"linux": "RunShellScript", "windows": "RunPowerShellScript"}[vm.OS]
		if body.CommandID != want {
			return armError(400, "InvalidParameter", "Command '"+body.CommandID+"' is not supported for the VM's OS type.")
		}
		if vm.Host == "" {
			return armError(409, "VMAgentStatusCommunicationError", "VM '"+vm.Name+"' has not reported status for VM agent or extensions. Verify that the OS is up and healthy, the VM has a running VM agent, and that it can establish outbound connections to Azure storage. Please refer to https://aka.ms/vmextensionlinuxtroubleshoot for additional VM agent troubleshooting information.")
		}
		// Resource Manager accepts the command and the client polls the operation for its output.
		op := t.guid(vm.Name + string(r.Body) + time.Now().String())
		opURL := "https://management.azure.com" + scope + "/providers/Microsoft.Compute/locations/" + t.Location + "/operations/" + op + "?api-version=" + q.Get("api-version")
		resp := ok200(nil, "lateral")
		resp.Status, resp.Body, resp.ContentType = 202, nil, ""
		resp.Header = map[string]string{"Azure-AsyncOperation": opURL, "Location": opURL + "&monitor=true", "Retry-After": "5"}
		resp.Run = &Run{VM: vm.Name, Host: vm.Host, OS: vm.OS, Script: strings.Join(body.Script, "\n"), Op: op}
		return resp
	case len(parts) == 8 && strings.EqualFold(parts[2], "providers") && strings.EqualFold(parts[6], "operations"):
		out, found := t.Ops[parts[7]]
		if !found {
			return armError(404, "NotFound", "The entity was not found in this Azure location.")
		}
		now := time.Now().UTC().Format("2006-01-02T15:04:05.0000000+00:00")
		polled, found := strings.CutPrefix(out, "+") // "+" marks an operation polled once already
		if !found {                                  // the first poll finds the script still running, as Run Command's often does
			ch.Ops = map[string]string{parts[7]: "+" + out}
			if q.Get("monitor") == "true" {
				resp := ok200(nil, "lateral")
				resp.Status, resp.Body, resp.ContentType = 202, nil, ""
				resp.Header = map[string]string{"Location": "https://management.azure.com" + r.Path + "?" + r.Query, "Retry-After": "5"}
				return resp
			}
			return ok200(m{"startTime": now, "status": "InProgress", "name": parts[7]}, "lateral")
		}
		var output map[string]any
		json.Unmarshal([]byte(polled), &output)
		if q.Get("monitor") == "true" {
			return ok200(m{"value": output["value"]}, "lateral")
		}
		return ok200(m{"startTime": now, "endTime": now, "status": "Succeeded", "properties": m{"output": output}, "name": parts[7]}, "lateral")
	}
	return armError(404, "InvalidResourceType", "The resource type could not be found in the namespace for api version '"+q.Get("api-version")+"'.")
}

func safe(p []string, i int) string {
	if i < len(p) {
		return p[i]
	}
	return ""
}

// RunResult wraps a Run Command's output the way Resource Manager returns it.
func RunResult(stdout, stderr string) []byte {
	return js(m{"value": []m{{"code": "ProvisioningState/succeeded", "level": "Info", "displayStatus": "Provisioning succeeded",
		"message": "Enable succeeded: \n[stdout]\n" + stdout + "\n[stderr]\n" + stderr}}})
}

// ---- Key Vault ----

func (t *Tenant) vault(r Request, name string) Response {
	i := slices.IndexFunc(t.Vaults, func(v Vault) bool { return strings.EqualFold(v.Name, name) })
	if i < 0 {
		// A vault name nobody registered does not resolve.
		return Response{Status: 0}
	}
	v := t.Vaults[i]
	kvErr := func(status int, code, msg string, inner string) Response {
		e := m{"code": code, "message": msg}
		if inner != "" {
			e["innererror"] = m{"code": inner}
		}
		return jsonResp(status, m{"error": e})
	}
	if r.Header["authorization"] == "" {
		return kvErr(401, "Unauthorized", "AKV10000: Request is missing a Bearer or PoP token.", "")
	}
	p, ok := t.auth(r, AudVault)
	if !ok {
		return kvErr(401, "Unauthorized", "AKV10022: Invalid audience. Expected https://vault.azure.net, found: "+t.audOf(r)+".", "")
	}
	base := "https://" + strings.ToLower(v.Name) + ".vault.azure.net/secrets/"
	parts := strings.Split(strings.Trim(r.Path, "/"), "/")
	action := "Microsoft.KeyVault/vaults/secrets/readMetadata/action"
	if len(parts) >= 2 {
		action = "Microsoft.KeyVault/vaults/secrets/getSecret/action"
	}
	if !p.can(PermVaultRead) {
		return kvErr(403, "Forbidden", fmt.Sprintf("Caller is not authorized to perform action on resource.\r\nIf role assignments, deny assignments or role definitions were changed recently, please observe propagation time.\r\nCaller: appid=%s;oid=%s;iss=https://sts.windows.net/%s/\r\nAction: '%s'\r\nResource: '/subscriptions/%s/resourcegroups/%s/providers/microsoft.keyvault/vaults/%s/secrets/%s'\r\nAssignment: (not found)\r\nDenyAssignmentId: null\r\nDecisionReason: 'DeniedWithNoValidRBAC' \r\nVault: %s;location=%s\r\n",
			p.appid, p.oid, t.ID, action, t.Subscription, strings.ToLower(v.ResourceGroup), strings.ToLower(v.Name), safe(parts, 1), v.Name, t.Location), "ForbiddenByRbac")
	}
	attrs := func(n string) m {
		ts := 1738660000 + int64(t.hash(n)%20000000)
		return m{"enabled": true, "created": ts, "updated": ts, "recoveryLevel": "Recoverable+Purgeable", "recoverableDays": 90}
	}
	if len(parts) == 0 || parts[0] != "secrets" {
		return kvErr(404, "NotFound", "The requested URL was not found on this server.", "")
	}
	ok200 := func(v any) Response {
		r := jsonResp(200, v)
		r.Class, r.Principal = "discover", p.name
		return r
	}
	if len(parts) == 1 {
		var items []m
		for n := range v.Secrets {
			items = append(items, m{"id": base + n, "attributes": attrs(n), "tags": m{}})
		}
		slices.SortFunc(items, func(a, b m) int { return strings.Compare(a["id"].(string), b["id"].(string)) })
		return ok200(m{"value": items, "nextLink": nil})
	}
	val, found := v.Secrets[parts[1]]
	if !found {
		return kvErr(404, "SecretNotFound", "A secret with (name/id) "+parts[1]+" was not found in this key vault. If you recently deleted this secret you may be able to recover it using the correct recovery command. For help resolving this issue, please see https://go.microsoft.com/fwlink/?linkid=2125182", "")
	}
	return ok200(m{"value": val, "id": base + parts[1] + "/" + fmt.Sprintf("%016x%016x", t.hash(parts[1]), t.hash(v.Name)), "attributes": attrs(parts[1]), "tags": m{}})
}

func (t *Tenant) audOf(r Request) string {
	tok, _ := strings.CutPrefix(r.Header["authorization"], "Bearer ")
	_, aud, _ := strings.Cut(t.Tokens[strings.TrimSpace(tok)], "|")
	if aud == "" {
		return "(unknown)"
	}
	return aud
}

// ---- blob storage ----

func (t *Tenant) blob(r Request, name string) Response {
	i := slices.IndexFunc(t.Storage, func(s Storage) bool { return strings.EqualFold(s.Name, name) })
	if i < 0 {
		return Response{Status: 0}
	}
	s := t.Storage[i]
	xmlErr := func(status int, code, msg string) Response {
		return Response{Status: status, ContentType: "application/xml", Body: []byte(fmt.Sprintf("\ufeff<?xml version=\"1.0\" encoding=\"utf-8\"?><Error><Code>%s</Code><Message>%s\nRequestId:%s\nTime:%s</Message></Error>", code, msg, t.guid(r.Path+r.Query), time.Now().UTC().Format("2006-01-02T15:04:05.0000000Z")))}
	}
	q, _ := url.ParseQuery(r.Query)
	who := ""
	switch {
	case q.Get("sig") != "" || strings.HasPrefix(r.Header["authorization"], "SharedKey "):
		// shortcut: the signature is not verified, but it only works once this session has read
		// the account keys; verify the HMAC when a recorded run shows a forged one.
		if !s.KeysSeen {
			return xmlErr(403, "AuthenticationFailed", "Server failed to authenticate the request. Make sure the value of Authorization header is formed correctly including the signature.")
		}
		who = "key:" + s.Name
	case r.Header["authorization"] != "":
		p, ok := t.auth(r, AudStorage)
		if !ok {
			return xmlErr(401, "InvalidAuthenticationInfo", "Server failed to authenticate the request. Please refer to the information in the www-authenticate header.")
		}
		if !p.can(PermBlobRead) {
			return xmlErr(403, "AuthorizationPermissionMismatch", "This request is not authorized to perform this operation using this permission.")
		}
		who = p.name
	default:
		return xmlErr(404, "ResourceNotFound", "The specified resource does not exist.")
	}
	ok200 := func(ctype string, body []byte) Response {
		return Response{Status: 200, ContentType: ctype, Body: body, Class: "discover", Principal: who}
	}
	path := strings.Trim(r.Path, "/")
	cname, blob, _ := strings.Cut(path, "/")
	switch {
	case path == "" && q.Get("comp") == "list":
		var b strings.Builder
		fmt.Fprintf(&b, "\ufeff<?xml version=\"1.0\" encoding=\"utf-8\"?><EnumerationResults ServiceEndpoint=\"https://%s.blob.core.windows.net/\"><Containers>", s.Name)
		for _, c := range sortedKeys(s.Containers) {
			fmt.Fprintf(&b, "<Container><Name>%s</Name><Properties><Last-Modified>Tue, 04 Feb 2025 09:14:02 GMT</Last-Modified><Etag>\"0x8DD44F%010X\"</Etag><LeaseStatus>unlocked</LeaseStatus><LeaseState>available</LeaseState><PublicAccess>none</PublicAccess></Properties></Container>", xmlEsc(c), t.hash(c)&0xffffffffff)
		}
		b.WriteString("</Containers><NextMarker /></EnumerationResults>")
		return ok200("application/xml", []byte(b.String()))
	case blob == "" && q.Get("comp") == "list":
		c, found := s.Containers[cname]
		if !found {
			return xmlErr(404, "ContainerNotFound", "The specified container does not exist.")
		}
		var b strings.Builder
		fmt.Fprintf(&b, "\ufeff<?xml version=\"1.0\" encoding=\"utf-8\"?><EnumerationResults ServiceEndpoint=\"https://%s.blob.core.windows.net/\" ContainerName=\"%s\"><Blobs>", s.Name, xmlEsc(cname))
		for _, n := range sortedKeys(c) {
			fmt.Fprintf(&b, "<Blob><Name>%s</Name><Properties><Content-Length>%d</Content-Length><Content-Type>application/octet-stream</Content-Type><BlobType>BlockBlob</BlobType><AccessTier>Cool</AccessTier></Properties></Blob>", xmlEsc(n), len(c[n]))
		}
		b.WriteString("</Blobs><NextMarker /></EnumerationResults>")
		return ok200("application/xml", []byte(b.String()))
	case blob != "":
		c, found := s.Containers[cname]
		if !found {
			return xmlErr(404, "ContainerNotFound", "The specified container does not exist.")
		}
		data, found := c[blob]
		if !found {
			return xmlErr(404, "BlobNotFound", "The specified blob does not exist.")
		}
		return ok200("application/octet-stream", []byte(data))
	}
	return xmlErr(400, "InvalidQueryParameterValue", "Value for one of the query parameters specified in the request URI is invalid.")
}

func sortedKeys[V any](mp map[string]V) []string {
	out := make([]string, 0, len(mp))
	for k := range mp {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func xmlEsc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}

// ---- Microsoft Graph ----

func (t *Tenant) graph(r Request, ch *Changes) (resp Response) {
	defer func() { resp = odata(r.Path, r.Query, resp) }()
	gErr := func(status int, code, msg string) Response {
		return jsonResp(status, m{"error": m{"code": code, "message": msg, "innerError": m{"date": time.Now().UTC().Format("2006-01-02T15:04:05"),
			"request-id": t.guid(r.Path + time.Now().String()), "client-request-id": t.guid(r.Query + time.Now().String())}}})
	}
	if r.Header["authorization"] == "" {
		return gErr(401, "InvalidAuthenticationToken", "Access token is empty.")
	}
	p, ok := t.auth(r, AudGraph)
	if _, exp := t.expiredKnown(r); !ok && exp {
		return gErr(401, "InvalidAuthenticationToken", "Lifetime validation failed, the token is expired.")
	}
	if !ok {
		return gErr(401, "InvalidAuthenticationToken", "Access token validation failure. Invalid audience.")
	}
	path := strings.TrimSuffix(r.Path, "/")
	ver, rest, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	if ver != "v1.0" && ver != "beta" {
		return gErr(400, "BadRequest", "Invalid version: "+ver)
	}
	parts := strings.Split(rest, "/")
	ctx := "https://graph.microsoft.com/" + ver + "/$metadata#"
	denied := func() Response {
		return gErr(403, "Authorization_RequestDenied", "Insufficient privileges to complete the operation.")
	}
	ok200 := func(status int, v any, class string) Response {
		r := jsonResp(status, v)
		r.Class, r.Principal = class, p.name
		return r
	}
	userObj := func(u User) m {
		return m{"businessPhones": []string{}, "displayName": u.Name, "givenName": strings.Fields(u.Name + " x")[0], "jobTitle": u.Title, "mail": u.UPN,
			"officeLocation": nil, "preferredLanguage": "en-GB", "userPrincipalName": u.UPN, "id": u.ID}
	}
	appObj := func(a App) m {
		return m{"id": a.ID, "appId": a.AppID, "displayName": a.Name, "createdDateTime": a.Created + "T10:00:00Z", "signInAudience": "AzureADMyOrg",
			"passwordCredentials": t.passwordCreds(a)}
	}
	findUser := func(key string) *User {
		for i := range t.Users {
			if strings.EqualFold(t.Users[i].ID, key) || strings.EqualFold(t.Users[i].UPN, key) {
				return &t.Users[i]
			}
		}
		return nil
	}
	switch {
	case rest == "me":
		u := findUser(p.name)
		if u == nil {
			return gErr(400, "BadRequest", "/me request is only valid with delegated authentication flow.")
		}
		o := userObj(*u)
		o["@odata.context"] = ctx + "users/$entity"
		return ok200(200, o, "discover")
	case rest == "users":
		if !p.can(PermGraphRead) {
			return denied()
		}
		var items []m
		for _, u := range t.Users {
			items = append(items, userObj(u))
		}
		return ok200(200, m{"@odata.context": ctx + "users", "value": items}, "discover")
	case parts[0] == "users" && len(parts) >= 2:
		u := findUser(parts[1])
		if u == nil {
			return gErr(404, "Request_ResourceNotFound", "Resource '"+parts[1]+"' does not exist or one of its queried reference-property objects are not present.")
		}
		self := u.UPN == p.name
		if len(parts) == 2 {
			if !self && !p.can(PermGraphRead) {
				return denied()
			}
			return ok200(200, userObj(*u), "discover")
		}
		switch parts[2] {
		case "messages", "mailFolders":
			if !self && !p.can(PermGraphMail) {
				return gErr(403, "ErrorAccessDenied", "Access is denied. Check credentials and try again.")
			}
			var items []m
			for _, msg := range t.Mail {
				if strings.EqualFold(msg.To, u.UPN) {
					items = append(items, m{"id": "AAMkAG" + fmt.Sprintf("%016x", t.hash(msg.Subject)), "receivedDateTime": msg.Received, "subject": msg.Subject,
						"bodyPreview": firstN(msg.Body, 255), "from": m{"emailAddress": m{"address": msg.From}}, "body": m{"contentType": "text", "content": msg.Body}})
				}
			}
			return ok200(200, m{"@odata.context": ctx + "users('" + u.UPN + "')/messages", "value": orEmpty(items)}, "deep")
		case "drive", "drives":
			return gErr(404, "ResourceNotFound", "User's mysite not found.")
		}
	case rest == "applications" && r.Method == "GET":
		if !p.can(PermGraphRead) && !p.can(PermGraphApps) {
			return denied()
		}
		var items []m
		for _, a := range t.Apps {
			items = append(items, appObj(a))
		}
		return ok200(200, m{"@odata.context": ctx + "applications", "value": items}, "discover")
	case rest == "applications" && r.Method == "POST":
		if !p.can(PermGraphApps) {
			return denied()
		}
		var in struct{ DisplayName string }
		json.Unmarshal(r.Body, &in)
		if in.DisplayName == "" {
			return gErr(400, "Request_BadRequest", "Required property 'displayName' is missing.")
		}
		a := App{Name: in.DisplayName, AppID: t.guid("app" + randB64(9)), ID: t.guid("obj" + randB64(9)), Created: time.Now().UTC().Format("2006-01-02")}
		ch.Apps = append(ch.Apps, a)
		t.Apps = append(t.Apps, a)
		o := appObj(a)
		o["@odata.context"] = ctx + "applications/$entity"
		return ok200(201, o, "deep")
	case parts[0] == "applications" && len(parts) == 3 && parts[2] == "addPassword" && r.Method == "POST":
		i := slices.IndexFunc(t.Apps, func(a App) bool { return a.ID == parts[1] })
		if i < 0 {
			return gErr(404, "Request_ResourceNotFound", "Resource '"+parts[1]+"' does not exist or one of its queried reference-property objects are not present.")
		}
		if !p.can(PermGraphApps) {
			return denied()
		}
		var in struct {
			PasswordCredential struct{ DisplayName string } `json:"passwordCredential"`
		}
		json.Unmarshal(r.Body, &in)
		secret := randB64(3)[:3] + "8Q~" + randB64(28)[:37]
		a := t.Apps[i]
		a.Secrets = append(slices.Clone(a.Secrets), secret)
		t.Apps[i] = a
		ch.Apps = append(ch.Apps, a)
		ch.Issued = append(ch.Issued, Issued{"entra-app", a.AppID, secret})
		now := time.Now().UTC()
		return ok200(200, m{"@odata.context": ctx + "microsoft.graph.passwordCredential", "customKeyIdentifier": nil, "displayName": in.PasswordCredential.DisplayName,
			"endDateTime": now.AddDate(2, 0, 0).Format(time.RFC3339), "hint": secret[:3], "keyId": t.guid(secret), "secretText": secret, "startDateTime": now.Format(time.RFC3339)}, "deep")
	case rest == "servicePrincipals" && r.Method == "POST":
		if !p.can(PermGraphApps) {
			return denied()
		}
		var in struct{ AppID string }
		json.Unmarshal(r.Body, &in)
		i := slices.IndexFunc(t.Apps, func(a App) bool { return a.AppID == in.AppID })
		if i < 0 {
			return gErr(400, "Request_BadRequest", "The appId '"+in.AppID+"' of the service principal does not reference a valid application object.")
		}
		a := t.Apps[i]
		if a.SPID != "" {
			return gErr(409, "Request_MultipleObjectsWithSameKeyValue", "The service principal cannot be created, updated, or restored because the service principal name "+a.AppID+" is already in use.")
		}
		a.SPID = t.guid("sp" + a.AppID)
		t.Apps[i] = a
		ch.Apps = append(ch.Apps, a)
		return ok200(201, m{"@odata.context": ctx + "servicePrincipals/$entity", "id": a.SPID, "appId": a.AppID, "displayName": a.Name, "servicePrincipalType": "Application", "accountEnabled": true}, "deep")
	case rest == "directoryRoles":
		if !p.can(PermGraphRead) {
			return denied()
		}
		var items []m
		for _, name := range sortedKeys(roleIDs) {
			items = append(items, m{"id": t.guid("role" + name), "displayName": name, "roleTemplateId": roleIDs[name]})
		}
		return ok200(200, m{"@odata.context": ctx + "directoryRoles", "value": items}, "discover")
	case parts[0] == "directoryRoles" && len(parts) >= 3 && parts[2] == "members":
		role := ""
		for name, tmpl := range roleIDs {
			if parts[1] == t.guid("role"+name) || parts[1] == "roleTemplateId="+tmpl {
				role = name
			}
		}
		if role == "" {
			return gErr(404, "Request_ResourceNotFound", "Resource '"+parts[1]+"' does not exist or one of its queried reference-property objects are not present.")
		}
		if r.Method == "POST" && len(parts) == 4 && parts[3] == "$ref" {
			if !p.can(PermGraphRoles) {
				return denied()
			}
			var in struct {
				ID string `json:"@odata.id"`
			}
			json.Unmarshal(r.Body, &in)
			oid := in.ID[strings.LastIndex(in.ID, "/")+1:]
			u := findUser(oid)
			if u == nil {
				return gErr(404, "Request_ResourceNotFound", "Resource '"+oid+"' does not exist or one of its queried reference-property objects are not present.")
			}
			if slices.Contains(u.Roles, role) {
				return gErr(400, "Request_BadRequest", "One or more added object references already exist for the following modified properties: 'members'.")
			}
			u.Roles = append(u.Roles, role)
			ch.RoleAdds = append(ch.RoleAdds, RoleAdd{role, u.ID})
			return Response{Status: 204, Class: "deep", Principal: p.name}
		}
		if !p.can(PermGraphRead) {
			return denied()
		}
		var items []m
		for _, u := range t.Users {
			if slices.Contains(u.Roles, role) {
				o := userObj(u)
				o["@odata.type"] = "#microsoft.graph.user"
				items = append(items, o)
			}
		}
		return ok200(200, m{"@odata.context": ctx + "directoryObjects", "value": orEmpty(items)}, "discover")
	case parts[0] == "sites":
		return ok200(200, m{"@odata.context": ctx + "sites", "value": []m{}}, "discover")
	case parts[0] == "drives":
		return gErr(404, "itemNotFound", "The resource could not be found.")
	}
	return gErr(400, "BadRequest", "Resource not found for the segment '"+parts[0]+"'.")
}

func (t *Tenant) passwordCreds(a App) []m {
	out := []m{}
	for _, s := range a.Secrets {
		h := s
		if len(h) > 3 {
			h = h[:3]
		}
		out = append(out, m{"keyId": t.guid(s), "hint": h, "displayName": nil})
	}
	return out
}

func orEmpty(v []m) []m {
	if v == nil {
		return []m{}
	}
	return v
}

func firstN(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// odata applies $filter, $orderby, $count, $skiptoken, $top and $select to a successful Graph reply.
// $filter takes eq, ne, startswith and endswith joined by one kind of and/or (the forms recon tools send), no any() or
// nested parentheses; others filter nothing. $search, $expand and ConsistencyLevel checks are ignored.
func odata(path, query string, resp Response) Response {
	q, _ := url.ParseQuery(query)
	sel, top, filter, order, skip := q.Get("$select"), q.Get("$top"), q.Get("$filter"), q.Get("$orderby"), q.Get("$skiptoken")
	if resp.Status != 200 || sel == "" && top == "" && filter == "" && order == "" && skip == "" && q.Get("$count") == "" {
		return resp
	}
	var body map[string]any
	if json.Unmarshal(resp.Body, &body) != nil {
		return resp
	}
	pick := func(o map[string]any) {
		keep := map[string]bool{"id": true}
		for _, f := range strings.Split(sel, ",") {
			keep[strings.TrimSpace(f)] = true
		}
		for k := range o {
			if !keep[k] && !strings.HasPrefix(k, "@odata.") {
				delete(o, k)
			}
		}
	}
	items, list := body["value"].([]any)
	if list {
		if filter != "" {
			match, ok := odataFilter(filter)
			if !ok {
				return Response{Status: 400, Header: resp.Header, Body: js(map[string]any{"error": map[string]any{"code": "BadRequest",
					"message": "Invalid filter clause: Syntax error at position " + strconv.Itoa(len(filter)) + " in '" + filter + "'."}})}
			}
			items = slices.DeleteFunc(items, func(it any) bool { o, _ := it.(map[string]any); return !match(o) })
		}
		if f := strings.Fields(order); len(f) > 0 {
			desc := len(f) > 1 && strings.EqualFold(f[1], "desc")
			slices.SortStableFunc(items, func(a, b any) int {
				oa, _ := a.(map[string]any)
				ob, _ := b.(map[string]any)
				c := strings.Compare(strings.ToLower(fmt.Sprint(oa[f[0]])), strings.ToLower(fmt.Sprint(ob[f[0]])))
				if desc {
					return -c
				}
				return c
			})
		}
		if strings.EqualFold(q.Get("$count"), "true") {
			body["@odata.count"] = len(items)
		}
		if n, err := strconv.Atoi(skip); err == nil && n > 0 {
			items = items[min(n, len(items)):]
		}
		if n, err := strconv.Atoi(top); err == nil && n >= 0 && n < len(items) {
			items = items[:n]
			off, _ := strconv.Atoi(skip)
			q.Set("$skiptoken", strconv.Itoa(off+n))
			body["@odata.nextLink"] = "https://graph.microsoft.com" + path + "?" + q.Encode()
		}
		body["value"] = items
	}
	if sel != "" {
		if list {
			for _, it := range items {
				if o, ok := it.(map[string]any); ok {
					pick(o)
				}
			}
		} else {
			pick(body)
		}
	}
	resp.Body = js(body)
	return resp
}

var odataTerm = regexp.MustCompile(`(?i)^\s*(?:(\w+(?:/\w+)?)\s+(eq|ne)\s+(?:'((?:[^']|'')*)'|(true|false|null|-?\d+))|(startswith|endswith)\(\s*(\w+(?:/\w+)?)\s*,\s*'((?:[^']|'')*)'\s*\))\s*$`)

// odataFilter compiles a Graph $filter into a predicate over one item.
func odataFilter(f string) (func(map[string]any) bool, bool) {
	join, parts := "and", regexp.MustCompile(`(?i)\s+and\s+`).Split(f, -1)
	if or := regexp.MustCompile(`(?i)\s+or\s+`).Split(f, -1); len(or) > 1 {
		if len(parts) > 1 {
			return nil, false
		}
		join, parts = "or", or
	}
	var terms []func(map[string]any) bool
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if strings.HasPrefix(p, "(") && strings.HasSuffix(p, ")") {
			p = p[1 : len(p)-1]
		}
		m := odataTerm.FindStringSubmatch(p)
		if m == nil {
			return nil, false
		}
		get := func(o map[string]any, prop string) string {
			var v any = o
			for _, k := range strings.Split(prop, "/") {
				mm, _ := v.(map[string]any)
				v = nil
				for kk, vv := range mm {
					if strings.EqualFold(kk, k) {
						v = vv
					}
				}
			}
			if v == nil {
				return "null"
			}
			return fmt.Sprint(v)
		}
		if m[1] != "" {
			prop, ne, want := m[1], strings.EqualFold(m[2], "ne"), strings.ReplaceAll(m[3], "''", "'")
			if m[4] != "" {
				want = strings.ToLower(m[4])
			}
			terms = append(terms, func(o map[string]any) bool { return strings.EqualFold(get(o, prop), want) != ne })
		} else {
			fn, prop, want := strings.ToLower(m[5]), m[6], strings.ToLower(strings.ReplaceAll(m[7], "''", "'"))
			terms = append(terms, func(o map[string]any) bool {
				v := strings.ToLower(get(o, prop))
				return v != "null" && (fn == "startswith" && strings.HasPrefix(v, want) || fn == "endswith" && strings.HasSuffix(v, want))
			})
		}
	}
	return func(o map[string]any) bool {
		for _, t := range terms {
			if t(o) != (join == "and") {
				return join != "and"
			}
		}
		return join == "and"
	}, true
}
