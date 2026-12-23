package shared

import "encoding/json"

type RelayInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	URL  string `json:"url"`
}

type CatalogConnection struct {
	ID                string        `json:"id"`
	Name              string        `json:"name"`
	Description       string        `json:"description"`
	Service           string        `json:"service"`
	Kind              string        `json:"kind"`
	Version           int           `json:"version"`
	BasePath          string        `json:"basePath,omitempty"`
	Capabilities      CapabilityMap `json:"capabilities"`
	MaxTtlSeconds     int           `json:"maxTtlSeconds"`
	DefaultTtlSeconds int           `json:"defaultTtlSeconds"`
	RequirePasskey    bool          `json:"requirePasskey"`
	Relays            []RelayInfo   `json:"relays"`
}

type RequestItemInput struct {
	Connection string `json:"connection"`
	Capability string `json:"capability"`
	TtlSeconds *int   `json:"ttlSeconds,omitempty"`
}

type RequestItem struct {
	Key             string `json:"key"`
	ConnectionID    string `json:"connectionId"`
	ConnectionName  string `json:"connectionName"`
	Service         string `json:"service"`
	Kind            string `json:"kind"`
	Capability      string `json:"capability"`
	Risk            string `json:"risk"`
	TtlSeconds      int    `json:"ttlSeconds"`
	MaxTtlSeconds   int    `json:"maxTtlSeconds"`
	RequiresPasskey bool   `json:"requiresPasskey"`
}

type Grant struct {
	ItemKey      string `json:"itemKey"`
	ConnectionID string `json:"connectionId"`
	Version      int    `json:"version"`
	Capability   string `json:"capability"`
	ExpiresAt    int64  `json:"expiresAt"`
}

type Actor struct {
	Sub   string `json:"sub"`
	Email string `json:"email"`
}

type SessionState struct {
	RequestID          string        `json:"requestId"`
	Code               string        `json:"code"`
	PollTokenHash      string        `json:"pollTokenHash"`
	Reason             string        `json:"reason"`
	AgentLabel         string        `json:"agentLabel"`
	RequesterIP        string        `json:"requesterIp"`
	RequestedByUserID  string        `json:"requestedByUserId,omitempty"`
	CreatedAt          int64         `json:"createdAt"`
	PendingExpiresAt   int64         `json:"pendingExpiresAt"`
	DeliveryExpiresAt  int64         `json:"deliveryExpiresAt"`
	DeliveryTtlSeconds int           `json:"deliveryTtlSeconds"`
	Status             string        `json:"status"`
	Items              []RequestItem `json:"items"`
	Grants             []Grant       `json:"grants"`
	ApprovedBy         *Actor        `json:"approvedBy,omitempty"`
	ApprovedAt         *int64        `json:"approvedAt,omitempty"`
	DeniedBy           *Actor        `json:"deniedBy,omitempty"`
	DeniedAt           *int64        `json:"deniedAt,omitempty"`
	RevokedAt          *int64        `json:"revokedAt,omitempty"`
	RevokedBy          string        `json:"revokedBy,omitempty"`
	TerminalAt         *int64        `json:"terminalAt,omitempty"`
	DeliveryExpired    bool          `json:"deliveryExpired,omitempty"`
	TokenHash          string        `json:"tokenHash,omitempty"`
	DeliveredAt        *int64        `json:"deliveredAt,omitempty"`
}

type PublicSessionState struct {
	RequestID         string        `json:"requestId"`
	Code              string        `json:"code"`
	Reason            string        `json:"reason"`
	AgentLabel        string        `json:"agentLabel"`
	RequesterIP       string        `json:"requesterIp"`
	RequestedByUserID string        `json:"requestedByUserId,omitempty"`
	CreatedAt         int64         `json:"createdAt"`
	PendingExpiresAt  int64         `json:"pendingExpiresAt"`
	Status            string        `json:"status"`
	Items             []RequestItem `json:"items"`
	ApprovedBy        *Actor        `json:"approvedBy,omitempty"`
	ApprovedAt        *int64        `json:"approvedAt,omitempty"`
	ExpiresAt         *int64        `json:"expiresAt,omitempty"`
}

type ApproveGrantInput struct {
	ItemKey      string  `json:"itemKey"`
	ConnectionID string  `json:"connectionId"`
	Version      int     `json:"version"`
	Capability   string  `json:"capability"`
	TtlSeconds   float64 `json:"ttlSeconds"`
}

type AuthorizeInput struct {
	SessionToken string `json:"sessionToken"`
	Connection   string `json:"connection"`
	Method       string `json:"method"`
	RawPath      string `json:"rawPath"`
	RawQuery     string `json:"rawQuery"`
	Mode         string `json:"mode,omitempty"`
}

type AuthorizeResult struct {
	Allow  bool            `json:"allow"`
	Reason string          `json:"reason,omitempty"`
	Plan   json.RawMessage `json:"plan,omitempty"`
}

type HTTPPlan struct {
	Kind                  string            `json:"kind"`
	ConnectionID          string            `json:"connectionId"`
	URL                   string            `json:"url"`
	Method                string            `json:"method"`
	Headers               map[string]string `json:"headers"`
	AllowedRequestHeaders []string          `json:"allowedRequestHeaders"`
	MaxBodyBytes          int64             `json:"maxBodyBytes"`
	TimeoutMs             int               `json:"timeoutMs"`
}

type SQLPlan struct {
	Kind         string `json:"kind"`
	ConnectionID string `json:"connectionId"`
	Host         string `json:"host"`
	Port         int    `json:"port"`
	Database     string `json:"database"`
	User         string `json:"user"`
	Password     string `json:"password"`
	SSLMode      string `json:"sslMode"`
	MaxBodyBytes int64  `json:"maxBodyBytes"`
	TimeoutMs    int    `json:"timeoutMs"`
	ExpiresAt    *int64 `json:"expiresAt,omitempty"`
}

type Identity struct {
	Sub    string `json:"sub"`
	Email  string `json:"email"`
	Name   string `json:"name"`
	Iat    int64  `json:"iat"`
	Source string `json:"source"`
}
