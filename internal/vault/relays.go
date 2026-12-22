package vault

import (
	"context"
	"net/url"
	"strings"
	"unicode/utf8"

	"claimcheck/internal/shared"
	"claimcheck/internal/store"
)

func normalizeRelayIDs(raw []string) ([]string, error) {
	out := []string{}
	for _, item := range raw {
		id := strings.ToLower(strings.TrimSpace(item))
		if !shared.UUIDRe.MatchString(id) {
			return nil, &store.Error{Message: "invalid relay id", Status: 400}
		}
		found := false
		for _, existing := range out {
			if existing == id {
				found = true
				break
			}
		}
		if !found {
			out = append(out, id)
		}
	}
	return out, nil
}

func normalizeConnectionIDs(raw []string) ([]string, error) {
	out := []string{}
	for _, item := range raw {
		id := strings.TrimSpace(item)
		if !shared.ConnectionIDRe.MatchString(id) {
			return nil, &store.Error{Message: "invalid connection id: " + id, Status: 400}
		}
		found := false
		for _, existing := range out {
			if existing == id {
				found = true
				break
			}
		}
		if !found {
			out = append(out, id)
		}
	}
	return out, nil
}

func cleanRelayName(raw any) (string, error) {
	var b strings.Builder
	for _, r := range stringValue(raw) {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
	}
	name := strings.TrimSpace(b.String())
	if name == "" || utf8.RuneCountInString(name) > 120 {
		return "", &store.Error{Message: "relay name must be 1-120 characters", Status: 400}
	}
	return name, nil
}

func normalizeRelayURL(raw any) (string, error) {
	value := strings.TrimSpace(stringValue(raw))
	if value == "" || len(value) > 500 {
		return "", &store.Error{Message: "relay URL is required", Status: 400}
	}
	if shared.ControlCharsRe.MatchString(value) {
		return "", &store.Error{Message: "relay URL contains control characters", Status: 400}
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", &store.Error{Message: "relay URL must be a valid URL", Status: 400}
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return "", &store.Error{Message: "relay URL must use https://", Status: 400}
	}
	host := strings.ToLower(parsed.Hostname())
	if parsed.Scheme == "http" && host != "localhost" && host != "127.0.0.1" && host != "::1" {
		return "", &store.Error{Message: "relay URL must use https://", Status: 400}
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", &store.Error{Message: "relay URL must be a base URL without credentials, query, or fragment", Status: 400}
	}
	if strings.HasSuffix(host, ".") {
		return "", &store.Error{Message: "relay URL host is not allowed", Status: 400}
	}
	path := strings.TrimRight(parsed.EscapedPath(), "/")
	return parsed.Scheme + "://" + parsed.Host + path, nil
}

func (a *App) validateRelaysExist(ctx context.Context, ids []string) error {
	for _, id := range ids {
		relay, err := a.store.GetRelay(ctx, id)
		if err != nil {
			return err
		}
		if relay == nil {
			return &store.Error{Message: "relay not found: " + id, Status: 404}
		}
		if relay.Status != "active" {
			return &store.Error{Message: "relay is revoked: " + id, Status: 409}
		}
	}
	return nil
}

func (a *App) validateConnectionsExist(ctx context.Context, ids []string) error {
	for _, id := range ids {
		exists, err := a.store.ConnectionExists(ctx, id)
		if err != nil {
			return err
		}
		if !exists {
			return &store.Error{Message: "connection not found: " + id, Status: 404}
		}
	}
	return nil
}

func (a *App) createRelay(ctx context.Context, actor store.IdentityLike, input map[string]any, connectionIDs []string) (*store.CreatedRelay, error) {
	name, err := cleanRelayName(input["name"])
	if err != nil {
		return nil, err
	}
	relayURL, err := normalizeRelayURL(input["url"])
	if err != nil {
		return nil, err
	}
	ids, err := normalizeConnectionIDs(connectionIDs)
	if err != nil {
		return nil, err
	}
	exists, err := a.store.RelayNameExists(ctx, name, "")
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, &store.Error{Message: "a relay with that name already exists", Status: 409}
	}
	if err := a.validateConnectionsExist(ctx, ids); err != nil {
		return nil, err
	}
	return a.store.CreateRelay(ctx, actor, name, relayURL, ids)
}

func (a *App) updateRelay(ctx context.Context, actor store.IdentityLike, relayID string, input map[string]any, connectionIDs []string) error {
	id := strings.ToLower(strings.TrimSpace(relayID))
	if !shared.UUIDRe.MatchString(id) {
		return &store.Error{Message: "invalid relay id", Status: 400}
	}
	existing, err := a.store.GetRelay(ctx, id)
	if err != nil {
		return err
	}
	if existing == nil {
		return &store.Error{Message: "relay not found", Status: 404}
	}
	if existing.Status != "active" {
		return &store.Error{Message: "revoked relays cannot be edited", Status: 409}
	}
	name, err := cleanRelayName(input["name"])
	if err != nil {
		return err
	}
	relayURL, err := normalizeRelayURL(input["url"])
	if err != nil {
		return err
	}
	ids, err := normalizeConnectionIDs(connectionIDs)
	if err != nil {
		return err
	}
	exists, err := a.store.RelayNameExists(ctx, name, id)
	if err != nil {
		return err
	}
	if exists {
		return &store.Error{Message: "a relay with that name already exists", Status: 409}
	}
	if err := a.validateConnectionsExist(ctx, ids); err != nil {
		return err
	}
	return a.store.UpdateRelay(ctx, actor, id, name, relayURL, ids)
}

func (a *App) rotateRelay(ctx context.Context, actor store.IdentityLike, relayID string) (*store.CreatedRelay, error) {
	id := strings.ToLower(strings.TrimSpace(relayID))
	if !shared.UUIDRe.MatchString(id) {
		return nil, &store.Error{Message: "invalid relay id", Status: 400}
	}
	existing, err := a.store.GetRelay(ctx, id)
	if err != nil {
		return nil, err
	}
	if existing == nil {
		return nil, &store.Error{Message: "relay not found", Status: 404}
	}
	if existing.Status != "active" {
		return nil, &store.Error{Message: "revoked relays cannot be rotated", Status: 409}
	}
	return a.store.RotateRelay(ctx, actor, existing)
}

func (a *App) revokeRelay(ctx context.Context, actor store.IdentityLike, relayID string) error {
	id := strings.ToLower(strings.TrimSpace(relayID))
	if !shared.UUIDRe.MatchString(id) {
		return &store.Error{Message: "invalid relay id", Status: 400}
	}
	existing, err := a.store.GetRelay(ctx, id)
	if err != nil {
		return err
	}
	if existing == nil {
		return &store.Error{Message: "relay not found", Status: 404}
	}
	return a.store.RevokeRelay(ctx, actor, existing)
}
