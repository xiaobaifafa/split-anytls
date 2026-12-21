package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
	"github.com/xtls/reality"
)

func BuildRealityServerConfig(cfg protocol.RealityModeConfig) (*reality.Config, error) {
	dest := strings.TrimSpace(cfg.Dest)
	if _, _, err := net.SplitHostPort(dest); err != nil {
		return nil, fmt.Errorf("transport: invalid reality dest %q: %w", dest, err)
	}
	privKey, err := protocol.DecodeRealityKey(cfg.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("transport: invalid reality private_key: %w", err)
	}
	serverNames := make(map[string]bool, len(cfg.ServerNames))
	for _, sni := range cfg.ServerNames {
		sni = strings.TrimSpace(sni)
		if sni != "" {
			serverNames[sni] = true
		}
	}
	if len(serverNames) == 0 {
		return nil, fmt.Errorf("transport: reality server_names cannot be empty")
	}
	shortIDs := make(map[[8]byte]bool, len(cfg.ShortIDs))
	for _, rawSID := range cfg.ShortIDs {
		sid, err := protocol.ParseShortIDHex(rawSID)
		if err != nil {
			return nil, fmt.Errorf("transport: invalid reality short_id %q: %w", rawSID, err)
		}
		shortIDs[sid] = true
	}
	if len(shortIDs) == 0 {
		return nil, fmt.Errorf("transport: reality short_ids cannot be empty")
	}
	return &reality.Config{
		DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		Type:        "tcp",
		Dest:        dest,
		ServerNames: serverNames,
		PrivateKey:  privKey,
		ShortIds:    shortIDs,
		MaxTimeDiff: 60 * time.Second,
		SessionTicketsDisabled: true,
	}, nil
}

// AcceptRealityServer performs a REALITY server handshake using ActivityConn so
// slowloris handshakes and decoy proxy splices are bounded by idle and total
// timeouts without cutting off active decoy browsing after a fixed short timer.
// Once a legitimate REALITY client finishes the handshake, pre-auth deadlines
// are cleared immediately before returning the authenticated connection.
func AcceptRealityServer(
	ctx context.Context,
	raw net.Conn,
	cfg *reality.Config,
	idleTimeout time.Duration,
	maxProxyDuration time.Duration,
) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	wrapped := NewActivityConn(raw, idleTimeout, maxProxyDuration)
	rConn, err := reality.Server(ctx, wrapped, cfg)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	if rConn == nil {
		_ = raw.Close()
		return nil, errors.New("transport: reality server returned nil connection")
	}
	wrapped.Disable()
	return rConn, nil
}
