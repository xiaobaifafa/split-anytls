package protocol

import (
	"bytes"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
)

//go:embed split_policy.default.json
var defaultSplitPolicyJSON []byte

var ErrInvalidSplitPolicy = errors.New("protocol: invalid split policy")

type Int64Range [2]int64

func (r Int64Range) Validate(name string) error {
	if r[0] <= 0 || r[1] < r[0] {
		return fmt.Errorf("%w: %s must satisfy min > 0 and max >= min, got [%d, %d]", ErrInvalidSplitPolicy, name, r[0], r[1])
	}
	return nil
}

func (r Int64Range) Sample() int64 {
	if r[1] <= r[0] {
		return r[0]
	}
	span := uint64(r[1]-r[0]) + 1
	n, err := rand.Int(rand.Reader, new(big.Int).SetUint64(span))
	if err != nil {
		return r[0]
	}
	return r[0] + n.Int64()
}

type IntRange [2]int

func (r IntRange) Validate(name string) error {
	if r[0] <= 0 || r[1] < r[0] {
		return fmt.Errorf("%w: %s must satisfy min > 0 and max >= min, got [%d, %d]", ErrInvalidSplitPolicy, name, r[0], r[1])
	}
	return nil
}

func (r IntRange) Sample() int {
	return int(Int64Range{int64(r[0]), int64(r[1])}.Sample())
}

type RotationPolicy struct {
	DownRotateBytesRange Int64Range `json:"down_rotate_bytes_range"`
	DownRotateSecRange   IntRange   `json:"down_rotate_sec_range"`
	UpRotateBytesRange   Int64Range `json:"up_rotate_bytes_range"`
	UpRotateSecRange     IntRange   `json:"up_rotate_sec_range"`
	IdleRotateSecRange   IntRange   `json:"idle_rotate_sec_range"`
}

type KeepalivePadPolicy struct {
	Enabled          *bool    `json:"enabled,omitempty"`
	IntervalSecRange IntRange `json:"interval_sec_range"`
	BytesRange       IntRange `json:"bytes_range"`
}

func (k KeepalivePadPolicy) IsEnabled() bool {
	return k.Enabled == nil || *k.Enabled
}

type SchedulerPolicy struct {
	RoleMode  string `json:"role_mode"`
	UDPSticky *bool  `json:"udp_sticky,omitempty"`
}

func (s SchedulerPolicy) UDPStickyEnabled() bool {
	return s.UDPSticky == nil || *s.UDPSticky
}

type SessionPolicy struct {
	IdleTTLSec   int `json:"idle_ttl_sec"`
	DownBufBytes int `json:"down_buf_bytes"`
}

type TLSModeConfig struct {
	ServerName  string `json:"server_name,omitempty"`
	Fallback    string `json:"fallback,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Insecure    *bool  `json:"insecure,omitempty"`
}

type RealityModeConfig struct {
	Dest        string   `json:"dest,omitempty"`
	ServerNames []string `json:"server_names,omitempty"`
	PrivateKey  string   `json:"private_key,omitempty"`
	PublicKey   string   `json:"public_key,omitempty"`
	ShortIDs    []string `json:"short_ids,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
}

type PeerPolicy struct {
	ID           uint8             `json:"id"`
	Addr         string            `json:"addr,omitempty"`
	SecurityMode string            `json:"security_mode,omitempty"`
	TLS          TLSModeConfig     `json:"tls,omitempty"`
	Reality      RealityModeConfig `json:"reality,omitempty"`
}

func (p PeerPolicy) NormalizedSecurityMode() string {
	m := strings.ToLower(strings.TrimSpace(p.SecurityMode))
	if m == "" {
		return "tls"
	}
	return m
}

type PeersPolicy struct {
	PeerA PeerPolicy `json:"peer_a"`
	PeerB PeerPolicy `json:"peer_b"`
}

type SplitPolicy struct {
	SchemaVersion int                `json:"schema_version"`
	Rotation      RotationPolicy     `json:"rotation"`
	KeepalivePad  KeepalivePadPolicy `json:"keepalive_pad"`
	Scheduler     SchedulerPolicy    `json:"scheduler"`
	Padding       PaddingProfile     `json:"padding"`
	Session       SessionPolicy      `json:"session"`
	Peers         PeersPolicy        `json:"peers"`
}

func DefaultSplitPolicy() *SplitPolicy {
	var p SplitPolicy
	if err := json.Unmarshal(defaultSplitPolicyJSON, &p); err != nil {
		panic(fmt.Sprintf("protocol: corrupt embedded split_policy.default.json: %v", err))
	}
	return &p
}

func (p *SplitPolicy) Clone() *SplitPolicy {
	if p == nil {
		return nil
	}
	b, _ := json.Marshal(p)
	var out SplitPolicy
	_ = json.Unmarshal(b, &out)
	return &out
}

func (p *SplitPolicy) Peer(id uint8) (*PeerPolicy, bool) {
	switch id {
	case PeerA:
		return &p.Peers.PeerA, true
	case PeerB:
		return &p.Peers.PeerB, true
	default:
		return nil, false
	}
}

func (p *SplitPolicy) Validate() error {
	if p == nil {
		return ErrInvalidSplitPolicy
	}
	if err := p.Rotation.DownRotateBytesRange.Validate("rotation.down_rotate_bytes_range"); err != nil {
		return err
	}
	if err := p.Rotation.DownRotateSecRange.Validate("rotation.down_rotate_sec_range"); err != nil {
		return err
	}
	if err := p.Rotation.UpRotateBytesRange.Validate("rotation.up_rotate_bytes_range"); err != nil {
		return err
	}
	if err := p.Rotation.UpRotateSecRange.Validate("rotation.up_rotate_sec_range"); err != nil {
		return err
	}
	if err := p.Rotation.IdleRotateSecRange.Validate("rotation.idle_rotate_sec_range"); err != nil {
		return err
	}
	if err := p.KeepalivePad.IntervalSecRange.Validate("keepalive_pad.interval_sec_range"); err != nil {
		return err
	}
	if err := p.KeepalivePad.BytesRange.Validate("keepalive_pad.bytes_range"); err != nil {
		return err
	}
	if p.KeepalivePad.BytesRange[1] > MaxPadSize {
		return fmt.Errorf("%w: keepalive_pad.bytes_range max %d exceeds MaxPadSize %d", ErrInvalidSplitPolicy, p.KeepalivePad.BytesRange[1], MaxPadSize)
	}
	if err := p.Padding.Validate(); err != nil {
		return err
	}
	if p.Session.IdleTTLSec <= 0 {
		return fmt.Errorf("%w: session.idle_ttl_sec must be > 0", ErrInvalidSplitPolicy)
	}
	if p.Session.DownBufBytes <= 0 {
		return fmt.Errorf("%w: session.down_buf_bytes must be > 0", ErrInvalidSplitPolicy)
	}
	switch strings.ToLower(strings.TrimSpace(p.Scheduler.RoleMode)) {
	case "random_alternate", "sticky_daily", "random", "fixed_a_up_b_down", "fixed_b_up_a_down":
	default:
		return fmt.Errorf("%w: unsupported scheduler.role_mode %q", ErrInvalidSplitPolicy, p.Scheduler.RoleMode)
	}
	for name, peer := range map[string]PeerPolicy{"peer_a": p.Peers.PeerA, "peer_b": p.Peers.PeerB} {
		mode := peer.NormalizedSecurityMode()
		if mode != "tls" && mode != "reality" {
			return fmt.Errorf("%w: peers.%s.security_mode must be tls or reality, got %q", ErrInvalidSplitPolicy, name, peer.SecurityMode)
		}
	}
	return nil
}

func (p *SplitPolicy) ValidatePeerServer(peerID uint8) error {
	if err := p.Validate(); err != nil {
		return err
	}
	peer, ok := p.Peer(peerID)
	if !ok {
		return fmt.Errorf("%w: invalid peer_id %d", ErrInvalidSplitPolicy, peerID)
	}
	if peer.NormalizedSecurityMode() == "reality" {
		if _, _, err := net.SplitHostPort(strings.TrimSpace(peer.Reality.Dest)); err != nil {
			return fmt.Errorf("%w: reality dest must be host:port, got %q", ErrInvalidSplitPolicy, peer.Reality.Dest)
		}
		if len(peer.Reality.ServerNames) == 0 {
			return fmt.Errorf("%w: reality server_names is required", ErrInvalidSplitPolicy)
		}
		if _, err := DecodeRealityKey(peer.Reality.PrivateKey); err != nil {
			return fmt.Errorf("%w: reality private_key: %v", ErrInvalidSplitPolicy, err)
		}
		if len(peer.Reality.ShortIDs) == 0 {
			return fmt.Errorf("%w: reality short_ids is required", ErrInvalidSplitPolicy)
		}
		for _, sid := range peer.Reality.ShortIDs {
			if _, err := ParseShortIDHex(sid); err != nil {
				return fmt.Errorf("%w: reality short_id %q: %v", ErrInvalidSplitPolicy, sid, err)
			}
		}
	}
	return nil
}

func (p *SplitPolicy) ValidateClient() error {
	if err := p.Validate(); err != nil {
		return err
	}
	for name, peer := range map[string]PeerPolicy{"peer_a": p.Peers.PeerA, "peer_b": p.Peers.PeerB} {
		if strings.TrimSpace(peer.Addr) == "" || peer.NormalizedSecurityMode() != "reality" {
			continue
		}
		if _, err := DecodeRealityKey(peer.Reality.PublicKey); err != nil {
			return fmt.Errorf("%w: peers.%s.reality.public_key: %v", ErrInvalidSplitPolicy, name, err)
		}
		if len(peer.Reality.ServerNames) == 0 {
			return fmt.Errorf("%w: peers.%s.reality.server_names is required", ErrInvalidSplitPolicy, name)
		}
		if len(peer.Reality.ShortIDs) == 0 {
			return fmt.Errorf("%w: peers.%s.reality.short_ids is required", ErrInvalidSplitPolicy, name)
		}
		for _, sid := range peer.Reality.ShortIDs {
			if _, err := ParseShortIDHex(sid); err != nil {
				return fmt.Errorf("%w: peers.%s.reality.short_id %q: %v", ErrInvalidSplitPolicy, name, sid, err)
			}
		}
	}
	return nil
}

func (p *SplitPolicy) ClientView() *SplitPolicy {
	out := p.Clone()
	for _, peer := range []*PeerPolicy{&out.Peers.PeerA, &out.Peers.PeerB} {
		peer.TLS.Fallback = ""
		peer.Reality.Dest = ""
		peer.Reality.PrivateKey = ""
	}
	return out
}

func DecodeRealityKey(s string) ([]byte, error) {
	raw := strings.TrimRight(strings.TrimSpace(s), "=")
	if raw == "" {
		return nil, errors.New("empty key")
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, err
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("expected 32 bytes, got %d", len(b))
	}
	return b, nil
}

func ParseShortIDHex(s string) ([8]byte, error) {
	var out [8]byte
	s = strings.TrimSpace(s)
	if s == "" {
		return out, nil
	}
	if len(s) > 16 || len(s)%2 != 0 {
		return out, errors.New("must be even-length hex <= 16 chars")
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return out, err
	}
	copy(out[:], b)
	return out, nil
}

func MergeSplitPolicyJSON(panelJSON, cacheJSON []byte) (*SplitPolicy, error) {
	var merged any
	if err := json.Unmarshal(defaultSplitPolicyJSON, &merged); err != nil {
		return nil, err
	}
	for _, layer := range []struct {
		name string
		data []byte
	}{
		{"cache", cacheJSON},
		{"panel", panelJSON},
	} {
		trimmed := bytes.TrimSpace(layer.data)
		if len(trimmed) == 0 {
			continue
		}
		var overlay any
		if err := json.Unmarshal(trimmed, &overlay); err != nil {
			return nil, fmt.Errorf("%w: parse %s layer: %v", ErrInvalidSplitPolicy, layer.name, err)
		}
		merged = mergeJSONValue(merged, overlay)
	}
	outBytes, err := json.Marshal(merged)
	if err != nil {
		return nil, err
	}
	var p SplitPolicy
	if err := json.Unmarshal(outBytes, &p); err != nil {
		return nil, fmt.Errorf("%w: unmarshal merged policy: %v", ErrInvalidSplitPolicy, err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

func mergeJSONValue(dst, src any) any {
	if src == nil {
		return dst
	}
	if sm, ok := src.(map[string]any); ok {
		dm, ok := dst.(map[string]any)
		if !ok || dm == nil {
			dm = make(map[string]any, len(sm))
		}
		for k, sv := range sm {
			dm[k] = mergeJSONValue(dm[k], sv)
		}
		return dm
	}
	if s, ok := src.(string); ok && s == "" {
		if dst != nil {
			return dst
		}
	}
	if arr, ok := src.([]any); ok && len(arr) == 0 {
		if dst != nil {
			return dst
		}
	}
	return src
}

func LoadSplitPolicyWithFallback(panelJSON []byte, overrideFile, cacheFile string) (*SplitPolicy, string, error) {
	var fileJSON []byte
	fileSource := "default"

	if p := strings.TrimSpace(overrideFile); p != "" {
		if b, err := os.ReadFile(p); err == nil {
			fileJSON = b
			fileSource = "override:" + p
		} else if !os.IsNotExist(err) {
			return DefaultSplitPolicy(), "default", err
		}
	}
	if len(bytes.TrimSpace(fileJSON)) == 0 {
		if p := strings.TrimSpace(cacheFile); p != "" {
			if b, err := os.ReadFile(p); err == nil {
				fileJSON = b
				fileSource = "cache:" + p
			} else if !os.IsNotExist(err) {
				return DefaultSplitPolicy(), "default", err
			}
		}
	}

	if len(bytes.TrimSpace(panelJSON)) > 0 {
		pol, err := MergeSplitPolicyJSON(panelJSON, fileJSON)
		if err == nil {
			if strings.TrimSpace(cacheFile) != "" {
				_ = writeFileAtomic(cacheFile, bytes.TrimSpace(panelJSON), 0o600)
			}
			return pol, "panel", nil
		}
		fallbackPol, fbErr := MergeSplitPolicyJSON(nil, fileJSON)
		if fbErr != nil {
			return DefaultSplitPolicy(), "default", err
		}
		return fallbackPol, fileSource, err
	}

	pol, err := MergeSplitPolicyJSON(nil, fileJSON)
	if err != nil {
		return DefaultSplitPolicy(), "default", err
	}
	return pol, fileSource, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".split_policy.*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// RequestedPeerSecurityMode inspects raw policy JSON (even if full policy
// validation failed on another field) and returns the normalized security_mode
// requested for peerID ("tls", "reality", or "" if absent/unparseable).
// Downstream servers can use this to fail-closed rather than silently
// downgrading a REALITY peer to plain TLS when policy validation fails.
func RequestedPeerSecurityMode(rawJSON []byte, peerID uint8) string {
	trimmed := bytes.TrimSpace(rawJSON)
	if len(trimmed) == 0 {
		return ""
	}
	var partial struct {
		Peers struct {
			PeerA struct {
				SecurityMode string `json:"security_mode"`
			} `json:"peer_a"`
			PeerB struct {
				SecurityMode string `json:"security_mode"`
			} `json:"peer_b"`
		} `json:"peers"`
	}
	if err := json.Unmarshal(trimmed, &partial); err != nil {
		return ""
	}
	var mode string
	switch peerID {
	case PeerA:
		mode = partial.Peers.PeerA.SecurityMode
	case PeerB:
		mode = partial.Peers.PeerB.SecurityMode
	default:
		return ""
	}
	return strings.ToLower(strings.TrimSpace(mode))
}
