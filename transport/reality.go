package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
	"github.com/xtls/reality"
)

type realityGuardKey struct{}

type realityProxyGuard struct {
	idleTimeout time.Duration
	maxDuration time.Duration

	mu      sync.Mutex
	closed  bool
	targets []net.Conn
}

func newRealityProxyGuard(idleTimeout, maxDuration time.Duration) *realityProxyGuard {
	if idleTimeout <= 0 {
		idleTimeout = DefaultRealityIdleTimeout
	}
	if maxDuration <= 0 {
		maxDuration = DefaultRealityMaxProxyTimeout
	}
	return &realityProxyGuard{
		idleTimeout: idleTimeout,
		maxDuration: maxDuration,
	}
}

func (g *realityProxyGuard) track(c net.Conn) bool {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return false
	}
	g.targets = append(g.targets, c)
	g.mu.Unlock()
	return true
}

func (g *realityProxyGuard) closeAll() {
	g.mu.Lock()
	g.closed = true
	targets := g.targets
	g.targets = nil
	g.mu.Unlock()
	for _, c := range targets {
		_ = c.Close()
	}
}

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
	baseDialer := &net.Dialer{Timeout: 5 * time.Second}
	dialCtx := func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := baseDialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if guard, ok := ctx.Value(realityGuardKey{}).(*realityProxyGuard); ok && guard != nil {
			wrapped := NewActivityConn(c, guard.idleTimeout, guard.maxDuration)
			if !guard.track(wrapped) {
				_ = wrapped.Close()
				return nil, context.Canceled
			}
			return wrapped, nil
		}
		return NewActivityConn(c, DefaultRealityIdleTimeout, DefaultRealityMaxProxyTimeout), nil
	}
	return &reality.Config{
		DialContext:            dialCtx,
		Type:                   "tcp",
		Dest:                   dest,
		ServerNames:            serverNames,
		PrivateKey:             privKey,
		ShortIds:               shortIDs,
		MaxTimeDiff:            60 * time.Second,
		SessionTicketsDisabled: true,
	}, nil
}

// AcceptRealityServer performs a REALITY server handshake using ActivityConn on
// both the client socket and any decoy target socket dialed by reality.Server,
// backed by a hard maxProxyDuration timer and parent context cancellation so
// slowloris probes, stalled decoy targets, and graceful shutdowns all release
// sockets and pre-auth slots promptly. Once a legitimate REALITY client
// completes the handshake, pre-auth deadlines and cancellation hooks are
// removed immediately before returning the authenticated connection.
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
	if idleTimeout <= 0 {
		idleTimeout = DefaultRealityIdleTimeout
	}
	if maxProxyDuration <= 0 {
		maxProxyDuration = DefaultRealityMaxProxyTimeout
	}
	guard := newRealityProxyGuard(idleTimeout, maxProxyDuration)
	handCtx, handCancel := context.WithTimeout(ctx, maxProxyDuration)
	defer handCancel()
	handCtx = context.WithValue(handCtx, realityGuardKey{}, guard)

	wrapped := NewActivityConn(raw, idleTimeout, maxProxyDuration)
	cancelDone := make(chan struct{})
	stopCancel := context.AfterFunc(handCtx, func() {
		defer close(cancelDone)
		_ = raw.Close()
		guard.closeAll()
	})

	rConn, err := reality.Server(handCtx, wrapped, cfg)
	if err != nil {
		if !stopCancel() {
			<-cancelDone
		}
		guard.closeAll()
		_ = raw.Close()
		return nil, err
	}
	if rConn == nil {
		if !stopCancel() {
			<-cancelDone
		}
		guard.closeAll()
		_ = raw.Close()
		return nil, errors.New("transport: reality server returned nil connection")
	}
	if !stopCancel() {
		<-cancelDone
		_ = rConn.Close()
		if handCtx.Err() != nil {
			return nil, handCtx.Err()
		}
		return nil, context.Canceled
	}
	wrapped.Disable()
	return rConn, nil
}
