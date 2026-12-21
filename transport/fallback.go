package transport

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
)

const (
	MaxConcurrentFallbacks   = 512
	DefaultMaxFallbackPerIP  = 16
	DefaultAuthHeaderTimeout = 2 * time.Second
	DefaultHandshakeTimeout  = 5 * time.Second
	firstReadTotalTimeout    = DefaultAuthHeaderTimeout
	DefaultFallbackHalfClose = 15 * time.Second
	DefaultFallbackIdle      = 30 * time.Second
	DefaultFallbackMaxDur    = 5 * time.Minute
)

var fallbackGuard = NewPreAuthGuard(MaxConcurrentFallbacks, DefaultMaxFallbackPerIP)

type PrefixConn struct {
	net.Conn
	prefix []byte
}

func (c *PrefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *PrefixConn) HandshakeContext(ctx context.Context) error {
	if hs, ok := c.Conn.(interface{ HandshakeContext(context.Context) error }); ok {
		return hs.HandshakeContext(ctx)
	}
	return nil
}

func (c *PrefixConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

var httpPrefixes = [][]byte{
	[]byte("GET "), []byte("POST"), []byte("HEAD"),
	[]byte("PUT "), []byte("DELE"), []byte("OPTI"),
	[]byte("PATC"), []byte("CONN"), []byte("TRAC"),
	[]byte("PRI "),
}

func looksLikeHTTP(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	for _, p := range httpPrefixes {
		if bytes.HasPrefix(b, p) {
			return true
		}
	}
	return false
}

func PeekAuthOrFallback(
	conn net.Conn,
	fallbackTarget string,
	lookupPSK func([16]byte) ([]byte, bool),
	checkReplay func([16]byte) bool,
) (*protocol.AuthHeader, error) {
	var scoped func([16]byte, [16]byte) bool
	if checkReplay != nil {
		scoped = func(_ [16]byte, nonce [16]byte) bool {
			return checkReplay(nonce)
		}
	}
	return PeekAuthOrFallbackScoped(conn, fallbackTarget, lookupPSK, scoped)
}

// completeHandshake separates TLS/REALITY negotiation from the AuthHeader read budget.
func completeHandshake(conn net.Conn) error {
	hs, ok := conn.(interface{ HandshakeContext(context.Context) error })
	if !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), DefaultHandshakeTimeout)
	defer cancel()
	return hs.HandshakeContext(ctx)
}

// PeekAuthOrFallbackScoped preserves immediate invalid-prefix fallback while
// allowing a valid v2 AuthHeader up to DefaultAuthHeaderTimeout after handshake.
func PeekAuthOrFallbackScoped(
	conn net.Conn,
	fallbackTarget string,
	lookupPSK func([16]byte) ([]byte, bool),
	checkReplay func(userHash, nonce [16]byte) bool,
) (*protocol.AuthHeader, error) {
	return PeekAuthOrFallbackScopedWithTimeout(conn, fallbackTarget, lookupPSK, checkReplay, DefaultAuthHeaderTimeout)
}

// PeekAuthOrFallbackScopedWithTimeout allows tests to inject a shorter header window.
func PeekAuthOrFallbackScopedWithTimeout(
	conn net.Conn,
	fallbackTarget string,
	lookupPSK func([16]byte) ([]byte, bool),
	checkReplay func(userHash, nonce [16]byte) bool,
	headerTimeout time.Duration,
) (*protocol.AuthHeader, error) {
	return PeekAuthOrFallbackForPeerStrictWithTimeout(conn, fallbackTarget, protocol.PeerLocal, false, lookupPSK, checkReplay, headerTimeout)
}

// PeekAuthOrFallbackForPeer verifies AuthHeader with optional peer binding
// (rejecting cross-peer replays when localPeerID != 0 and the client bound a
// different peer) and consumes any HMAC-authenticated trailing auth padding.
func PeekAuthOrFallbackForPeer(
	conn net.Conn,
	fallbackTarget string,
	localPeerID uint8,
	lookupPSK func([16]byte) ([]byte, bool),
	checkReplay func(userHash, nonce [16]byte) bool,
) (*protocol.AuthHeader, error) {
	return PeekAuthOrFallbackForPeerStrictWithTimeout(conn, fallbackTarget, localPeerID, false, lookupPSK, checkReplay, DefaultAuthHeaderTimeout)
}

// PeekAuthOrFallbackForPeerStrict verifies AuthHeader with configurable strict
// peer binding; when strictPeerBinding is true and localPeerID != 0, legacy
// unbound (TargetPeer == 0) headers are also rejected to fallback.
func PeekAuthOrFallbackForPeerStrict(
	conn net.Conn,
	fallbackTarget string,
	localPeerID uint8,
	strictPeerBinding bool,
	lookupPSK func([16]byte) ([]byte, bool),
	checkReplay func(userHash, nonce [16]byte) bool,
) (*protocol.AuthHeader, error) {
	return PeekAuthOrFallbackForPeerStrictWithTimeout(conn, fallbackTarget, localPeerID, strictPeerBinding, lookupPSK, checkReplay, DefaultAuthHeaderTimeout)
}

// PeekAuthOrFallbackForPeerWithTimeout allows tests to inject a shorter header window.
func PeekAuthOrFallbackForPeerWithTimeout(
	conn net.Conn,
	fallbackTarget string,
	localPeerID uint8,
	lookupPSK func([16]byte) ([]byte, bool),
	checkReplay func(userHash, nonce [16]byte) bool,
	headerTimeout time.Duration,
) (*protocol.AuthHeader, error) {
	return PeekAuthOrFallbackForPeerStrictWithTimeout(conn, fallbackTarget, localPeerID, false, lookupPSK, checkReplay, headerTimeout)
}

// PeekAuthOrFallbackForPeerStrictWithTimeout allows callers and tests to specify
// both strict peer binding and a custom header read timeout.
func PeekAuthOrFallbackForPeerStrictWithTimeout(
	conn net.Conn,
	fallbackTarget string,
	localPeerID uint8,
	strictPeerBinding bool,
	lookupPSK func([16]byte) ([]byte, bool),
	checkReplay func(userHash, nonce [16]byte) bool,
	headerTimeout time.Duration,
) (*protocol.AuthHeader, error) {
	if err := completeHandshake(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if headerTimeout <= 0 {
		headerTimeout = DefaultAuthHeaderTimeout
	}
	buf := make([]byte, protocol.AuthHeaderSize)
	_ = conn.SetReadDeadline(time.Now().Add(headerTimeout))

	n := 0
	var readErr error
	for n < protocol.AuthHeaderSize {
		var m int
		m, readErr = conn.Read(buf[n:])
		if m > 0 {
			n += m
			if n >= 4 && looksLikeHTTP(buf[:n]) {
				_ = conn.SetReadDeadline(time.Time{})
				go spliceFallback(&PrefixConn{Conn: conn, prefix: buf[:n]}, fallbackTarget)
				return nil, io.EOF
			}
			// Role and Version are fixed-position fields. Once both arrive,
			// an impossible v2 prefix can be handed to fallback immediately.
			if n >= 58 && (buf[56] < protocol.RoleUp || buf[56] > protocol.RoleDuplex || buf[57] != protocol.VersionV2) {
				_ = conn.SetReadDeadline(time.Time{})
				go spliceFallback(&PrefixConn{Conn: conn, prefix: buf[:n]}, fallbackTarget)
				return nil, io.EOF
			}
			if n >= 60 {
				flags := binary.BigEndian.Uint16(buf[58:60])
				tp := uint8((flags & protocol.FlagPeerMask) >> protocol.FlagPeerShift)
				ap := (flags & protocol.FlagAuthPadMask) >> protocol.FlagAuthPadShift
				if tp > protocol.PeerB || int(ap) > protocol.MaxAuthPadSize {
					_ = conn.SetReadDeadline(time.Time{})
					go spliceFallback(&PrefixConn{Conn: conn, prefix: buf[:n]}, fallbackTarget)
					return nil, io.EOF
				}
			}
		}
		if readErr != nil {
			break
		}
	}
	_ = conn.SetReadDeadline(time.Time{})

	if n == 0 && readErr != nil {
		_ = conn.Close()
		return nil, readErr
	}

	if n == protocol.AuthHeaderSize {
		if auth, err := protocol.DecodeAndVerifyAuthForPeerStrict(buf, localPeerID, strictPeerBinding, lookupPSK, checkReplay); err == nil {
			if padLen := int(auth.AuthPadLen()); padLen > 0 {
				_ = conn.SetReadDeadline(time.Now().Add(headerTimeout))
				padErr := discardExact(conn, padLen)
				_ = conn.SetReadDeadline(time.Time{})
				if padErr != nil {
					_ = conn.Close()
					return nil, padErr
				}
			}
			return auth, nil
		}
	}

	go spliceFallback(&PrefixConn{Conn: conn, prefix: buf[:n]}, fallbackTarget)
	return nil, io.EOF
}

func discardExact(r io.Reader, n int) error {
	var scratch [protocol.MaxAuthPadSize]byte
	for n > 0 {
		chunk := n
		if chunk > len(scratch) {
			chunk = len(scratch)
		}
		if _, err := io.ReadFull(r, scratch[:chunk]); err != nil {
			return err
		}
		n -= chunk
	}
	return nil
}

func dialFallback(target string) (net.Conn, error) {
	if target == "" {
		return nil, io.EOF
	}
	if strings.HasPrefix(target, "tcp://") {
		return net.DialTimeout("tcp", strings.TrimPrefix(target, "tcp://"), 500*time.Millisecond)
	}
	return net.DialTimeout("unix", strings.TrimPrefix(target, "unix://"), 500*time.Millisecond)
}

func closeWriteIfSupported(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func copyWithDeadlines(dst, src net.Conn, idle time.Duration, hardAt time.Time, drainAt *atomic.Int64) {
	buf := make([]byte, 32*1024)
	for {
		dl := time.Now().Add(idle)
		if !hardAt.IsZero() && hardAt.Before(dl) {
			dl = hardAt
		}
		if d := drainAt.Load(); d > 0 {
			if dt := time.Unix(0, d); dt.Before(dl) {
				dl = dt
			}
		}
		_ = src.SetReadDeadline(dl)
		n, readErr := src.Read(buf)
		if n > 0 {
			wdl := time.Now().Add(idle)
			if !hardAt.IsZero() && hardAt.Before(wdl) {
				wdl = hardAt
			}
			if d := drainAt.Load(); d > 0 {
				if dt := time.Unix(0, d); dt.Before(wdl) {
					wdl = dt
				}
			}
			_ = dst.SetWriteDeadline(wdl)
			if err := writeFull(dst, buf[:n]); err != nil {
				return
			}
		}
		if readErr != nil {
			return
		}
	}
}

func spliceFallback(clientConn net.Conn, target string) {
	spliceFallbackWithOptions(clientConn, target, fallbackGuard, DefaultFallbackIdle, DefaultFallbackMaxDur, DefaultFallbackHalfClose)
}

func spliceFallbackWithTimeouts(clientConn net.Conn, target string, idle, maxDur time.Duration) {
	spliceFallbackWithOptions(clientConn, target, fallbackGuard, idle, maxDur, DefaultFallbackHalfClose)
}

func spliceFallbackWithOptions(clientConn net.Conn, target string, guard *PreAuthGuard, idle, maxDur, halfCloseDrain time.Duration) {
	defer clientConn.Close()

	if guard != nil {
		release, ok := guard.Acquire(clientConn.RemoteAddr())
		if !ok {
			return
		}
		defer release()
	}

	backend, err := dialFallback(target)
	if err != nil {
		return
	}
	defer backend.Close()

	if idle <= 0 {
		idle = DefaultFallbackIdle
	}
	if maxDur <= 0 {
		maxDur = DefaultFallbackMaxDur
	}
	if halfCloseDrain <= 0 {
		halfCloseDrain = DefaultFallbackHalfClose
	}
	hardAt := time.Now().Add(maxDur)
	hardTimer := time.AfterFunc(maxDur, func() {
		now := time.Now()
		_ = clientConn.SetDeadline(now)
		_ = backend.SetDeadline(now)
	})
	defer hardTimer.Stop()

	var c2bDrain atomic.Int64
	var b2cDrain atomic.Int64
	c2bDone := make(chan struct{})
	b2cDone := make(chan struct{})

	go func() {
		defer close(c2bDone)
		copyWithDeadlines(backend, clientConn, idle, hardAt, &c2bDrain)
		closeWriteIfSupported(backend)
	}()

	go func() {
		defer close(b2cDone)
		copyWithDeadlines(clientConn, backend, idle, hardAt, &b2cDrain)
		closeWriteIfSupported(clientConn)
	}()

	select {
	case <-c2bDone:
		dl := time.Now().Add(halfCloseDrain)
		b2cDrain.Store(dl.UnixNano())
		drainTimer := time.AfterFunc(halfCloseDrain, func() {
			now := time.Now()
			_ = backend.SetDeadline(now)
			_ = clientConn.SetDeadline(now)
		})
		<-b2cDone
		drainTimer.Stop()
	case <-b2cDone:
		dl := time.Now().Add(halfCloseDrain)
		c2bDrain.Store(dl.UnixNano())
		drainTimer := time.AfterFunc(halfCloseDrain, func() {
			now := time.Now()
			_ = clientConn.SetDeadline(now)
			_ = backend.SetDeadline(now)
		})
		<-c2bDone
		drainTimer.Stop()
	}
}
