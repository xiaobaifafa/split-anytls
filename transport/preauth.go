package transport

import (
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultMaxPreAuthGlobal       = 512
	DefaultMaxPreAuthPerIP        = 16
	DefaultRealityIdleTimeout     = 15 * time.Second
	DefaultRealityMaxProxyTimeout = 3 * time.Minute
)

// PreAuthGuard bounds concurrent unauthenticated connections both globally and
// per source IP so slowloris probes or REALITY decoy-proxy connections from a
// small set of IPs cannot exhaust pre-auth slots for legitimate users.
type PreAuthGuard struct {
	mu        sync.Mutex
	maxGlobal int
	maxPerIP  int
	active    int
	perIP     map[string]int
}

func NewPreAuthGuard(maxGlobal, maxPerIP int) *PreAuthGuard {
	if maxGlobal <= 0 {
		maxGlobal = DefaultMaxPreAuthGlobal
	}
	if maxPerIP <= 0 {
		maxPerIP = DefaultMaxPreAuthPerIP
	}
	if maxPerIP > maxGlobal {
		maxPerIP = maxGlobal
	}
	return &PreAuthGuard{
		maxGlobal: maxGlobal,
		maxPerIP:  maxPerIP,
		perIP:     make(map[string]int),
	}
}

func extractRemoteIP(addr net.Addr) string {
	if addr == nil {
		return "unknown"
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil || host == "" {
		return addr.String()
	}
	return host
}

// Acquire reserves one global and one per-IP pre-auth slot. The returned
// release callback is idempotent (safe to call both explicitly after auth and
// via defer for error/panic safety).
func (g *PreAuthGuard) Acquire(remote net.Addr) (func(), bool) {
	ip := extractRemoteIP(remote)

	g.mu.Lock()
	if g.active >= g.maxGlobal || g.perIP[ip] >= g.maxPerIP {
		g.mu.Unlock()
		return nil, false
	}
	g.active++
	g.perIP[ip]++
	g.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			if g.active > 0 {
				g.active--
			}
			if cnt := g.perIP[ip] - 1; cnt <= 0 {
				delete(g.perIP, ip)
			} else {
				g.perIP[ip] = cnt
			}
			g.mu.Unlock()
		})
	}, true
}

func (g *PreAuthGuard) Stats() (activeGlobal int, activeIPs int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.active, len(g.perIP)
}

// ActivityConn enforces per-I/O idle timeout and an overall maximum duration
// while active (for example during REALITY handshake and decoy proxying).
// Calling Disable() after an authenticated handshake turns it into a zero-deadline
// pass-through so long-lived proxy sessions are unaffected.
type ActivityConn struct {
	net.Conn
	idleTimeout time.Duration
	hardAt      time.Time
	disabled    atomic.Bool
}

func NewActivityConn(c net.Conn, idleTimeout, maxDuration time.Duration) *ActivityConn {
	if idleTimeout <= 0 {
		idleTimeout = DefaultRealityIdleTimeout
	}
	if maxDuration <= 0 {
		maxDuration = DefaultRealityMaxProxyTimeout
	}
	now := time.Now()
	hardAt := now.Add(maxDuration)
	ac := &ActivityConn{
		Conn:        c,
		idleTimeout: idleTimeout,
		hardAt:      hardAt,
	}
	dl := now.Add(idleTimeout)
	if hardAt.Before(dl) {
		dl = hardAt
	}
	_ = c.SetReadDeadline(dl)
	return ac
}

func (a *ActivityConn) nextDeadline() time.Time {
	dl := time.Now().Add(a.idleTimeout)
	if a.hardAt.Before(dl) {
		dl = a.hardAt
	}
	return dl
}

func (a *ActivityConn) Read(p []byte) (int, error) {
	if !a.disabled.Load() {
		_ = a.Conn.SetReadDeadline(a.nextDeadline())
	}
	return a.Conn.Read(p)
}

func (a *ActivityConn) Write(p []byte) (int, error) {
	if !a.disabled.Load() {
		_ = a.Conn.SetWriteDeadline(a.nextDeadline())
	}
	return a.Conn.Write(p)
}

func (a *ActivityConn) CloseWrite() error {
	if cw, ok := a.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// Disable turns off pre-auth idle/total deadlines and clears any active
// deadline on the underlying connection.
func (a *ActivityConn) Disable() {
	if a.disabled.CompareAndSwap(false, true) {
		_ = a.Conn.SetDeadline(time.Time{})
	}
}
