package vault

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestPublicGuideAndDocsRoutes(t *testing.T) {
	webFS := fstest.MapFS{
		"guide.txt":  {Data: []byte("guide at https://vault.claimcheck.invalid/")},
		"guide.json": {Data: []byte(`{"docs":"https://vault.claimcheck.invalid/docs"}`)},
		"guide.html": {Data: []byte("<html>guide</html>")},
		"docs.txt":   {Data: []byte("docs for https://vault.claimcheck.invalid and https://relay.claimcheck.invalid")},
		"docs.json":  {Data: []byte(`{"docs":"https://vault.claimcheck.invalid/docs"}`)},
		"docs.html":  {Data: []byte("<html>docs</html>")},
		"cli.mjs":    {Data: []byte("#!/usr/bin/env node\n")},
	}
	app := &App{
		cfg: Config{
			Role:           "vault",
			VaultPublicURL: "https://claimcheck.example.test",
			ProxyPublicURL: "https://relay.example.test",
		},
		webFS: webFS,
		mux:   http.NewServeMux(),
	}
	app.registerRoutes()

	cases := []struct {
		name        string
		path        string
		accept      string
		wantType    string
		wantContain string
	}{
		{"guide root", "/guide", "text/html", "text/html", "<html>guide</html>"},
		{"guide slash", "/guide/", "", "text/plain", "https://claimcheck.example.test/"},
		{"guide json", "/guide?format=json", "", "application/json", "https://claimcheck.example.test/docs"},
		{"docs text", "/docs", "", "text/plain", "https://relay.example.test"},
		{"docs slash html", "/docs/", "text/html", "text/html", "<html>docs</html>"},
		{"docs accept json", "/docs", "application/json", "application/json", "https://claimcheck.example.test/docs"},
		{"docs json endpoint", "/v1/docs", "", "application/json", "https://claimcheck.example.test/docs"},
		{"guide json endpoint", "/v1/guide", "", "application/json", "https://claimcheck.example.test/docs"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://claimcheck.example.test"+tc.path, nil)
			if tc.accept != "" {
				req.Header.Set("Accept", tc.accept)
			}
			rec := httptest.NewRecorder()
			app.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, tc.wantType) {
				t.Fatalf("content-type = %q, want prefix %q", got, tc.wantType)
			}
			body, _ := io.ReadAll(rec.Body)
			if !strings.Contains(string(body), tc.wantContain) {
				t.Fatalf("body missing %q: %s", tc.wantContain, body)
			}
			if strings.Contains(string(body), "claimcheck.invalid") {
				t.Fatalf("placeholder URL was not replaced: %s", body)
			}
		})
	}
}
