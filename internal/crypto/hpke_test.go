package crypto

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"claimcheck/internal/shared"
)

// Vector generated with @hpke/core + @hpke/dhkem-x25519, suite
// DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM, base mode.
func TestHPKEInteropWithTypeScriptFixture(t *testing.T) {
	key := &VaultKey{
		ID:         "k1",
		PublicKey:  "tH-nF94peZ0raV2VTycs9odnCLLWTNnQ8ixO-Y41OkY",
		PrivateKey: "cNDkfUqgV3QsnnCm3XQLyJi0zw1RbMzYWLqdKma7XFo",
	}
	aad := shared.RecordAad(shared.RecordAadInput{
		ConnectionID: "gh", Version: 1, Service: "github", Kind: "http", Kid: "k1",
	})
	env := &SealedEnvelope{
		V: 1, Kid: "k1",
		Enc: "J8E01MynSN-ArqdKAtR6v0LtLcRjoLl_lcHLDX4iGlQ",
		Ct:  "nmbGWE25DesiNdVoBOK1np-q3ISkjEaSCaoIgP_I3SVe",
	}
	pt, err := OpenWithPrivateKey(env, key.PrivateKey, aad)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt) != `{"hello":"world"}` {
		t.Fatalf("unexpected plaintext: %s", pt)
	}
	sealed, err := SealToPublicKey([]byte("go-to-ts"), key.PublicKey, key.ID, aad)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := OpenWithPrivateKey(sealed, key.PrivateKey, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened, []byte("go-to-ts")) {
		t.Fatalf("roundtrip mismatch")
	}
	if out := os.Getenv("HPKE_DUMP_OUTPUT"); out != "" {
		b, _ := json.Marshal(map[string]any{"envelope": sealed, "privateKey": key.PrivateKey, "aad": string(aad)})
		_ = os.WriteFile(out, b, 0o600)
	}
}
