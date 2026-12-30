package core

import (
	"bytes"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// The status page's tab shows the La Brea mark, the website's favicon: index.html links
// favicon.png, and the admin listener serves it before sign-in, as it serves the page itself.
func TestAdminFavicon(t *testing.T) {
	page, err := adminFiles.ReadFile("admin/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(page), `<link rel="icon" href="favicon.png" type="image/png">`) {
		t.Fatal("index.html links no favicon")
	}
	mark, err := os.ReadFile("../../site/assets/favicon.png")
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	p, err := LoadPersona("../../personas/brindlewood/persona.yaml", "../../plugins")
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	NewServer(p, NewTelemetry(&log)).Admin("admin-token-0123456789", "", &[]Listening{}).
		ServeHTTP(rec, httptest.NewRequest("GET", "/favicon.png", nil))
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "image/png" || !bytes.Equal(rec.Body.Bytes(), mark) {
		t.Fatalf("GET /favicon.png: %d %q, %d bytes, want the website's %d", rec.Code, rec.Header().Get("Content-Type"), rec.Body.Len(), len(mark))
	}
}
