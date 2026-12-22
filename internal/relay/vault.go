package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type VaultClient struct {
	endpoint   string
	relayToken string
	client     *http.Client
}

func NewVaultClient(vaultURL, relayToken string) *VaultClient {
	return &VaultClient{
		endpoint:   strings.TrimRight(vaultURL, "/") + "/v1/relay/authorize",
		relayToken: relayToken,
		client:     &http.Client{Timeout: 10 * time.Second},
	}
}

func (v *VaultClient) Authorize(ctx context.Context, input AuthorizeInput) (*AuthorizeResult, error) {
	body, err := json.Marshal(input)
	if err != nil {
		return nil, err
	}
	// Keep the authorize call independent from a client disconnect (matching
	// the Node relay's AbortSignal.timeout(10s)).
	reqCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = ctx
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, v.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Vault-Relay-Token", v.relayToken)
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("vault authorize request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("vault authorize failed with HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("vault authorize read failed: %w", err)
	}
	var env struct {
		Allow  *bool           `json:"allow"`
		Reason string          `json:"reason"`
		Plan   json.RawMessage `json:"plan"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, errors.New("vault authorize returned invalid JSON")
	}
	if env.Allow == nil {
		return nil, errors.New("vault authorize returned an invalid response")
	}
	return &AuthorizeResult{
		Allow:  *env.Allow,
		Reason: env.Reason,
		Plan:   env.Plan,
	}, nil
}
