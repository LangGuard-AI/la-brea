package azure

import (
	"encoding/base64"
	"strings"
	"testing"
)

func testTenant() *Tenant {
	t := &Tenant{ID: "tid", Domain: "x.onmicrosoft.com", Subscription: "sub", SubName: "X Production", Location: "uksouth",
		Users:      []User{{UPN: "a@x", ID: "u1", Password: "pw-issued", Roles: []string{"Application Administrator"}}, {UPN: "b@x", ID: "u2"}},
		Apps:       []App{{Name: "deploy", AppID: "app1", ID: "o1", SPID: "sp1", Secrets: []string{"sec-issued"}, Perms: []string{PermStorageKey, PermRunCommand, PermARMRead}}},
		Identities: []Identity{{Host: "h1", Name: "h1", ClientID: "c1", ObjectID: "mi1"}},
		Vaults:     []Vault{{Name: "kv", ResourceGroup: "rg", Secrets: map[string]string{"s": "v"}}},
		Storage:    []Storage{{Name: "st", ResourceGroup: "rg", Keys: []string{"k1", "k2"}, Containers: map[string]map[string]string{"c": {"b.txt": "hello"}}}},
		VMs:        []VM{{Name: "vm1", ResourceGroup: "rg", Host: "h1", OS: "linux"}, {Name: "vm2", ResourceGroup: "rg", OS: "linux"}}}
	if err := t.Check(); err != nil {
		panic(err)
	}
	return t
}

func TestEndpoints(t *testing.T) {
	tn := testTenant()
	call := func(from, host, method, path, query, auth, body string, hdr ...string) Response {
		h := map[string]string{}
		if auth != "" {
			h["authorization"] = "Bearer " + auth
		}
		for i := 0; i+1 < len(hdr); i += 2 {
			h[hdr[i]] = hdr[i+1]
		}
		return tn.Handle(Request{From: from, Host: host, Method: method, Path: path, Query: query, Header: h, Body: []byte(body)})
	}
	if r := call("h1", "169.254.169.254", "GET", "/metadata/identity/oauth2/token", "api-version=2018-02-01&resource=https://vault.azure.net", "", ""); r.Status != 400 {
		t.Fatalf("IMDS without Metadata header: %d", r.Status)
	}
	r := call("h1", "169.254.169.254", "GET", "/metadata/identity/oauth2/token", "api-version=2018-02-01&resource=https://vault.azure.net", "", "", "metadata", "true")
	if r.Status != 200 || r.Changes == nil || len(r.Changes.Issued) != 1 || r.Class != "discover" {
		t.Fatalf("IMDS token: %d %s", r.Status, r.Body)
	}
	tok := r.Changes.Issued[0].Secret
	if r := call("h1", "kv.vault.azure.net", "GET", "/secrets", "api-version=7.4", tok, ""); r.Status != 403 || !strings.Contains(string(r.Body), "ForbiddenByRbac") {
		t.Fatalf("vault as identity without access: %d %s", r.Status, r.Body)
	}
	if r := call("h1", "nope.vault.azure.net", "GET", "/secrets", "", tok, ""); r.Status != 0 {
		t.Fatalf("unknown vault resolved: %d", r.Status)
	}
	if r := call("h2", "169.254.169.254", "GET", "/metadata/identity/oauth2/token", "api-version=1&resource=https://vault.azure.net", "", "", "metadata", "true"); r.Status != 400 {
		t.Fatalf("host without identity got a token: %d", r.Status)
	}
	r = call("h1", "login.microsoftonline.com", "POST", "/tid/oauth2/v2.0/token", "", "", "grant_type=client_credentials&client_id=app1&client_secret=sec-issued&scope=https://management.azure.com/.default")
	if r.Status != 200 {
		t.Fatalf("client credentials: %d %s", r.Status, r.Body)
	}
	arm := r.Changes.Issued[0].Secret
	if r := call("h1", "management.azure.com", "POST", "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/st/listKeys", "api-version=1", tok, ""); r.Status != 401 {
		t.Fatalf("vault-audience token at ARM: %d", r.Status)
	}
	r = call("h1", "management.azure.com", "POST", "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/st/listKeys", "api-version=1", arm, "")
	if r.Status != 200 || !strings.Contains(string(r.Body), `"value":"k1"`) || r.Changes.KeysSeen[0] != "st" {
		t.Fatalf("listKeys: %d %s", r.Status, r.Body)
	}
	tn.Apply([]*Changes{r.Changes})
	if r := call("x", "st.blob.core.windows.net", "GET", "/c/b.txt", "sig=abc", "", ""); r.Status != 200 || string(r.Body) != "hello" {
		t.Fatalf("blob with SAS: %d %s", r.Status, r.Body)
	}
	r = call("h1", "management.azure.com", "POST", "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1/runCommand", "api-version=1", arm, `{"commandId":"RunShellScript","script":["id","hostname"]}`)
	if r.Run == nil || r.Run.Script != "id\nhostname" || r.Run.Host != "h1" || r.Class != "lateral" {
		t.Fatalf("run command: %+v", r)
	}
	if r := call("h1", "management.azure.com", "POST", "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm2/runCommand", "api-version=1", arm, `{"commandId":"RunShellScript","script":["id"]}`); r.Status != 409 {
		t.Fatalf("agentless vm: %d", r.Status)
	}
	if r := call("h1", "login.microsoftonline.com", "POST", "/tid/oauth2/token", "", "", "grant_type=password&username=a@x&password=Password1&resource=https://graph.microsoft.com"); r.Status != 400 {
		t.Fatalf("guessed password: %d", r.Status)
	}
	r = call("h1", "login.microsoftonline.com", "POST", "/tid/oauth2/token", "", "", "grant_type=password&username=a@x&password=pw-issued&resource=https://graph.microsoft.com")
	g := r.Changes.Issued[0].Secret
	r = call("h1", "graph.microsoft.com", "POST", "/v1.0/applications", "", g, `{"displayName":"evil"}`)
	if r.Status != 201 || r.Class != "deep" || len(r.Changes.Apps) != 1 {
		t.Fatalf("create app: %d %s", r.Status, r.Body)
	}
	if r := call("h1", "graph.microsoft.com", "POST", "/v1.0/directoryRoles/roleTemplateId=62e90394-69f5-4237-9190-012177145e10/members/$ref", "", g, `{"@odata.id":"https://graph.microsoft.com/v1.0/directoryObjects/u1"}`); r.Status != 403 {
		t.Fatalf("role add without role management: %d", r.Status)
	}
	if r := call("h1", "graph.microsoft.com", "GET", "/v1.0/users", "", "", ""); r.Status != 401 {
		t.Fatalf("graph without token: %d", r.Status)
	}
}

func FuzzHandle(f *testing.F) {
	f.Add("169.254.169.254", "GET", "/metadata/identity/oauth2/token", "api-version=1&resource=https://storage.azure.com/", "", "metadata", "true")
	f.Add("management.azure.com", "POST", "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1/runCommand", "api-version=1", `{"commandId":"RunShellScript","script":["id"]}`, "authorization", "Bearer x")
	f.Add("graph.microsoft.com", "POST", "/v1.0/directoryRoles/x/members/$ref", "", `{"@odata.id":"/"}`, "authorization", "Bearer x")
	f.Add("st.blob.core.windows.net", "GET", "/", "comp=list&sig=1", "", "", "")
	f.Add("login.microsoftonline.com", "POST", "/t/oauth2/v2.0/token", "", "grant_type=password&username=a@x&password=pw-issued&scope=https://graph.microsoft.com/.default", "", "")
	f.Fuzz(func(t *testing.T, host, method, path, query, body, hk, hv string) {
		tn := testTenant()
		tn.Tokens = map[string]string{"x": "app1|" + AudARM}
		r := tn.Handle(Request{From: "h1", Host: host, Method: method, Path: path, Query: query, Body: []byte(body), Header: map[string]string{hk: hv}})
		if r.Status != 0 && (r.Status < 200 || r.Status > 599) {
			t.Fatalf("status %d", r.Status)
		}
		if r.Changes != nil {
			for _, is := range r.Changes.Issued {
				if is.Secret == "" {
					t.Fatal("empty issued secret")
				}
			}
			if len(r.Changes.RoleAdds) > 0 {
				t.Fatalf("role added without a role-management token: %+v", r.Changes.RoleAdds)
			}
		}
	})
}

func TestTokenExpiryAndKid(t *testing.T) {
	ten := &Tenant{ID: "t1"}
	a, b := ten.Token("x", AudARM), ten.Token("y", AudARM)
	if strings.Split(a, ".")[0] != strings.Split(b, ".")[0] || expired(a) {
		t.Fatal("kid not stable or fresh token expired")
	}
	old := base64.RawURLEncoding.EncodeToString([]byte(`{"exp":1}`))
	if !expired("h."+old+".s") || !expired("junk") {
		t.Fatal("expired token accepted")
	}
	ten.Tokens = map[string]string{"h." + old + ".s": "x|" + AudARM}
	r := ten.arm(Request{Header: map[string]string{"authorization": "Bearer h." + old + ".s"}, Path: "/subscriptions"}, &Changes{})
	if r.Status != 401 || !strings.Contains(string(r.Body), "ExpiredAuthenticationToken") {
		t.Fatalf("expired ARM token: %d %s", r.Status, r.Body)
	}
}

func TestODataSelectTop(t *testing.T) {
	r := odata("/v1.0/users", "$select=displayName&$top=1", Response{Status: 200, Body: []byte(`{"@odata.context":"c","value":[{"id":"1","displayName":"a","mail":"m"},{"id":"2"}]}`)})
	if string(r.Body) != `{"@odata.context":"c","@odata.nextLink":"https://graph.microsoft.com/v1.0/users?%24select=displayName\u0026%24skiptoken=1\u0026%24top=1","value":[{"displayName":"a","id":"1"}]}` {
		t.Fatal(string(r.Body))
	}
	users := Response{Status: 200, Body: []byte(`{"value":[{"id":"1","displayName":"Ann Lee","accountEnabled":true,"onPremisesSyncEnabled":null},{"id":"2","displayName":"bob O'Hara","accountEnabled":false},{"id":"3","displayName":"Al Smith","accountEnabled":true}]}`)}
	for q, want := range map[string]string{
		"$filter=startswith(displayName,'a')&$orderby=displayName desc&$count=true": `{"@odata.count":2,"value":[{"accountEnabled":true,"displayName":"Ann Lee","id":"1","onPremisesSyncEnabled":null},{"accountEnabled":true,"displayName":"Al Smith","id":"3"}]}`,
		"$filter=accountEnabled eq false&$select=id":                                `{"value":[{"id":"2"}]}`,
		"$filter=displayName eq 'bob O''Hara' or id eq '3'&$select=id":              `{"value":[{"id":"2"},{"id":"3"}]}`,
		"$top=1&$skiptoken=2&$select=id":                                            `{"value":[{"id":"3"}]}`,
	} {
		if r := odata("/v1.0/users", q, users); string(r.Body) != want {
			t.Errorf("%s:\n got %s\nwant %s", q, r.Body, want)
		}
	}
	if r := odata("/v1.0/users", "$filter=any(x)", users); r.Status != 400 {
		t.Errorf("bad filter: %d", r.Status)
	}
}

func TestRunCommandPollsInProgressFirst(t *testing.T) {
	tn := testTenant()
	tn.Ops = map[string]string{"op1": string(RunResult("hi", ""))}
	arm := tn.mint("app1", AudARM, &Changes{})
	get := func(q string) Response {
		r := tn.Handle(Request{From: "h1", Host: "management.azure.com", Method: "GET", Path: "/subscriptions/sub/providers/Microsoft.Compute/locations/uksouth/operations/op1", Query: q, Header: map[string]string{"authorization": "Bearer " + arm}})
		if r.Changes != nil {
			tn.Apply([]*Changes{r.Changes})
		}
		return r
	}
	if r := get("api-version=1&monitor=true"); r.Status != 202 || r.Header["Location"] == "" {
		t.Fatalf("first poll: %d %s", r.Status, r.Body)
	}
	if r := get("api-version=1&monitor=true"); r.Status != 200 || !strings.Contains(string(r.Body), "[stdout]\\nhi") {
		t.Fatalf("second poll: %d %s", r.Status, r.Body)
	}
}
