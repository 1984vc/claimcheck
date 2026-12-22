package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"claimcheck/internal/crypto"
	"claimcheck/internal/shared"
	"claimcheck/internal/store"
)

func stringValue(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case json.Number:
		return x.String()
	default:
		return fmt.Sprint(x)
	}
}

func cleanField(v any, max int) string {
	raw := stringValue(v)
	var b strings.Builder
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	runes := []rune(out)
	if len(runes) > max+1 {
		out = string(runes[:max+1])
	}
	return out
}

func cleanText(v any, max int) string {
	raw := stringValue(v)
	var b strings.Builder
	for _, r := range raw {
		if (r >= 0 && r <= 8) || r == 0x0b || r == 0x0c || (r >= 0x0e && r <= 0x1f) || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	runes := []rune(out)
	if len(runes) > max {
		out = string(runes[:max])
	}
	return out
}

type connectionIdentity struct {
	ID          string
	Name        string
	Description string
	Service     string
	Kind        string
}

func normalizeConnectionIdentity(input map[string]any) (connectionIdentity, error) {
	id := strings.ToLower(cleanField(input["id"], 100))
	if !shared.ConnectionIDRe.MatchString(id) {
		return connectionIdentity{}, &store.Error{Message: "connection id must match ^[a-z0-9][a-z0-9-]{1,62}$", Status: 400}
	}
	name := cleanField(input["name"], 120)
	if name == "" || utf8.RuneCountInString(name) > 120 {
		return connectionIdentity{}, &store.Error{Message: "name must be 1-120 characters", Status: 400}
	}
	description := cleanField(input["description"], 500)
	if utf8.RuneCountInString(description) > 500 {
		return connectionIdentity{}, &store.Error{Message: "description must be at most 500 characters", Status: 400}
	}
	service := shared.CanonicalService(cleanField(input["service"], 100))
	if !shared.ServiceRe.MatchString(service) {
		return connectionIdentity{}, &store.Error{Message: "service must match ^[a-z0-9][a-z0-9-]{1,62}$", Status: 400}
	}
	kind := strings.ToLower(cleanField(input["kind"], 20))
	if kind != "http" && kind != "postgres" {
		return connectionIdentity{}, &store.Error{Message: "connection kind must be http or postgres", Status: 400}
	}
	return connectionIdentity{ID: id, Name: name, Description: description, Service: service, Kind: kind}, nil
}

func (a *App) decryptRecordForCreate(connectionID string, version int, service, kind string, envelope any) (*shared.SealedBody, error) {
	parsed, err := crypto.ParseEnvelope(envelope)
	if err != nil {
		return nil, &store.Error{Message: err.Error(), Status: 400}
	}
	_ = parsed
	if a.keyring == nil {
		return nil, &store.Error{Message: "sealed record rejected: vault key is not configured", Status: 503}
	}
	body, err := a.keyring.DecryptRecord(envelope, connectionID, version, service, kind, a.cfg.BlockedHosts())
	if err != nil {
		var ve *shared.ValidationError
		if crypto.IsEnvelopeError(err) || asValidationError(err, &ve) {
			return nil, &store.Error{Message: "sealed record rejected: " + err.Error(), Status: 400}
		}
		return nil, err
	}
	return body, nil
}

func asValidationError(err error, target **shared.ValidationError) bool {
	if ve, ok := err.(*shared.ValidationError); ok {
		*target = ve
		return true
	}
	return false
}

func metadataFromBody(body *shared.SealedBody) store.NewVersion {
	passkey := 0
	if body.RequirePasskey {
		passkey = 1
	}
	return store.NewVersion{
		Envelope:          "",
		Capabilities:      string(shared.MustJSON(body.Capabilities)),
		MaxTtlSeconds:     body.MaxTtlSeconds,
		DefaultTtlSeconds: body.DefaultTtlSeconds,
		RequirePasskey:    passkey,
	}
}

func (a *App) createConnection(ctx context.Context, actor store.IdentityLike, input map[string]any) (*store.ConnectionRow, error) {
	identity, err := normalizeConnectionIdentity(input)
	if err != nil {
		return nil, err
	}
	exists, err := a.store.ConnectionExists(ctx, identity.ID)
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, &store.Error{Message: "a connection with that id already exists", Status: 409}
	}
	parsed, err := crypto.ParseEnvelope(input["envelope"])
	if err != nil {
		return nil, &store.Error{Message: err.Error(), Status: 400}
	}
	envelopeText := crypto.SerializeEnvelope(parsed)
	if input["envelope"] != nil {
		// Re-parse serialized JSON so validation sees the same canonical form.
		_, _ = crypto.ParseEnvelope(envelopeText)
	}
	body, err := a.decryptRecordForCreate(identity.ID, 1, identity.Service, identity.Kind, envelopeText)
	if err != nil {
		return nil, err
	}
	version := metadataFromBody(body)
	version.Envelope = envelopeText
	return a.store.CreateConnection(ctx, actor, store.NewConnection{
		ID: identity.ID, Name: identity.Name, Description: identity.Description,
		Service: identity.Service, Kind: identity.Kind, Version: version,
	})
}

func (a *App) rotateConnection(ctx context.Context, actor store.IdentityLike, connectionID string, input map[string]any) (*store.ConnectionRow, *store.VersionRow, error) {
	connection, err := a.store.GetConnection(ctx, connectionID)
	if err != nil {
		return nil, nil, err
	}
	if connection == nil {
		return nil, nil, &store.Error{Message: "connection not found", Status: 404}
	}
	name := connection.Name
	if raw, exists := input["name"]; exists {
		name = cleanField(raw, 120)
		if name == "" || utf8.RuneCountInString(name) > 120 {
			return nil, nil, &store.Error{Message: "name must be 1-120 characters", Status: 400}
		}
	}
	description := connection.Description
	if raw, exists := input["description"]; exists {
		description = cleanField(raw, 500)
		if utf8.RuneCountInString(description) > 500 {
			return nil, nil, &store.Error{Message: "description must be at most 500 characters", Status: 400}
		}
	}
	parsed, err := crypto.ParseEnvelope(input["envelope"])
	if err != nil {
		return nil, nil, &store.Error{Message: err.Error(), Status: 400}
	}
	envelopeText := crypto.SerializeEnvelope(parsed)
	version := connection.CurrentVersion + 1
	body, err := a.decryptRecordForCreate(connection.ID, version, connection.Service, connection.Kind, envelopeText)
	if err != nil {
		return nil, nil, err
	}
	meta := metadataFromBody(body)
	meta.Envelope = envelopeText
	return a.store.RotateConnection(ctx, actor, connection.ID, name, description, version, meta)
}

func (a *App) revokeConnection(ctx context.Context, actor store.IdentityLike, connectionID string) error {
	return a.store.RevokeConnection(ctx, actor, connectionID)
}

func (a *App) revokeVersion(ctx context.Context, actor store.IdentityLike, connectionID string, version int) (bool, error) {
	return a.store.RevokeVersion(ctx, actor, connectionID, version)
}

func (a *App) updateConnectionRelays(ctx context.Context, actor store.IdentityLike, connectionID string, rawRelayIDs []string) ([]string, error) {
	if !shared.ConnectionIDRe.MatchString(connectionID) {
		return nil, &store.Error{Message: "invalid connection id", Status: 400}
	}
	connection, err := a.store.GetConnection(ctx, connectionID)
	if err != nil {
		return nil, err
	}
	if connection == nil {
		return nil, &store.Error{Message: "connection not found", Status: 404}
	}
	relayIDs, err := normalizeRelayIDs(rawRelayIDs)
	if err != nil {
		return nil, err
	}
	if err := a.validateRelaysExist(ctx, relayIDs); err != nil {
		return nil, err
	}
	if err := a.store.UpdateConnectionRelays(ctx, actor, connection, relayIDs); err != nil {
		return nil, err
	}
	return relayIDs, nil
}

func (a *App) grantConnectionRelays(ctx context.Context, actor store.IdentityLike, connectionID string, rawRelayIDs []string) error {
	relayIDs, err := normalizeRelayIDs(rawRelayIDs)
	if err != nil {
		return err
	}
	if len(relayIDs) == 0 {
		return nil
	}
	if err := a.validateRelaysExist(ctx, relayIDs); err != nil {
		return err
	}
	_, err = a.store.GrantConnectionRelays(ctx, actor, connectionID, relayIDs)
	return err
}
