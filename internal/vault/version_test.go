package vault

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"claimcheck/internal/version"
)

func TestHealthReportsBuildVersion(t *testing.T) {
	oldVersion, oldCommit, oldBuildDate := version.Version, version.Commit, version.BuildDate
	version.Version, version.Commit, version.BuildDate = "1.2.3", "abc123", "2026-01-01T00:00:00Z"
	t.Cleanup(func() {
		version.Version, version.Commit, version.BuildDate = oldVersion, oldCommit, oldBuildDate
	})
	app := &App{cfg: Config{
		Role:           "vault",
		VaultPublicURL: "https://claimcheck.example.test",
	}}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "https://claimcheck.example.test/health", nil)
	app.handleHealth(rec, req)
	if rec.Code != 200 {
		t.Fatalf("health status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["version"] != "1.2.3" || body["commit"] != "abc123" || body["buildDate"] != "2026-01-01T00:00:00Z" {
		t.Fatalf("health missing build metadata: %v", body)
	}
}
