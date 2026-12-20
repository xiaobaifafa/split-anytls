package protocol

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

// RealityModeConfig contains the server-side REALITY parameters consumed by
// transport.BuildRealityServerConfig.
type RealityModeConfig struct {
	Dest       string   `json:"dest"`
	PrivateKey string   `json:"private_key"`
	ServerNames []string `json:"server_names"`
	ShortIDs   []string `json:"short_ids"`
}

// DecodeRealityKey decodes an X25519 private key encoded as base64url (the
// format used by Xray/REALITY). Padded URL and standard base64 are accepted
// for compatibility; decoded keys must always be exactly 32 bytes.
func DecodeRealityKey(raw string) ([]byte, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return nil, fmt.Errorf("empty private key")
	}
	encodings := []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	}
	for _, enc := range encodings {
		decoded, err := enc.DecodeString(value)
		if err != nil {
			continue
		}
		if len(decoded) != 32 {
			return nil, fmt.Errorf("REALITY private key must decode to 32 bytes, got %d", len(decoded))
		}
		return decoded, nil
	}
	return nil, fmt.Errorf("invalid REALITY private key encoding")
}

// ParseShortIDHex parses a REALITY short ID. REALITY short IDs are at most
// eight bytes; shorter values are zero-padded on the right.
func ParseShortIDHex(raw string) ([8]byte, error) {
	var out [8]byte
	value := strings.TrimSpace(raw)
	if len(value) > 16 || len(value)%2 != 0 {
		return out, fmt.Errorf("REALITY short ID must contain 0 to 16 even-length hex characters")
	}
	decoded, err := hex.DecodeString(value)
	if err != nil {
		return out, fmt.Errorf("invalid REALITY short ID: %w", err)
	}
	copy(out[:], decoded)
	return out, nil
}
