package shared

import (
	"fmt"
	"strings"
)

type RecordAadInput struct {
	ConnectionID string
	Version      int
	Service      string
	Kind         string
	Kid          string
}

func recordAadForDomain(domain string, input RecordAadInput) []byte {
	text := strings.Join([]string{
		domain,
		input.ConnectionID,
		fmt.Sprintf("%d", input.Version),
		input.Service,
		input.Kind,
		input.Kid,
	}, "\n")
	return []byte(text)
}

func RecordAad(input RecordAadInput) []byte {
	return recordAadForDomain("claimcheck:record:v1", input)
}

func LegacyRecordAad(input RecordAadInput) []byte {
	return recordAadForDomain("secret-vault:record:v1", input)
}
