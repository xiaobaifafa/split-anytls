package transport

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
)

const (
	MaxConcurrentFallbacks = 512
	DefaultAuthHeaderTimeout = 2 * time.Second
	DefaultHandshakeTimeout  = 5 * time.Second
	firstReadTotalTimeout    = DefaultAuthHeaderTimeout
	fallbackHalfCloseDrain = 5 * time.Second
)

var fallbackSem = make(chan struct{}, MaxConcurrentFallbacks)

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
	[]byte("PATC"), []byte("PRI "),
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
		if auth, err := protocol.DecodeAndVerifyAuthScoped(buf, lookupPSK, checkReplay); err == nil {
			return auth, nil
		}
	}

	go spliceFallback(&PrefixConn{Conn: conn, prefix: buf[:n]}, fallbackTarget)
	return nil, io.EOF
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

func spliceFallback(clientConn net.Conn, target string) {
	defer clientConn.Close()

	select {
	case fallbackSem <- struct{}{}:
		defer func() { <-fallbackSem }()
	default:
		return
	}

	backend, err := dialFallback(target)
	if err != nil {
		return
	}
	defer backend.Close()

	c2bDone := make(chan struct{})
	b2cDone := make(chan struct{})

	go func() {
		defer close(c2bDone)
		_, _ = io.Copy(backend, clientConn)
		closeWriteIfSupported(backend)
	}()

	go func() {
		defer close(b2cDone)
		_, _ = io.Copy(clientConn, backend)
		closeWriteIfSupported(clientConn)
	}()

	select {
	case <-c2bDone:
		_ = backend.SetReadDeadline(time.Now().Add(fallbackHalfCloseDrain))
		<-b2cDone
	case <-b2cDone:
		_ = clientConn.SetReadDeadline(time.Now().Add(fallbackHalfCloseDrain))
		<-c2bDone
	}
}
