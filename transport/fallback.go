package transport

import (
	"bytes"
	"io"
	"net"
	"strings"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
)

const (
	MaxConcurrentFallbacks = 512
	firstReadTotalTimeout  = 3 * time.Second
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

// PeekAuthOrFallbackScoped 增量读取首包：命中 HTTP 前缀零等待回落，非 HTTP 在总超时内完整等待分段鉴权头
func PeekAuthOrFallbackScoped(
	conn net.Conn,
	fallbackTarget string,
	lookupPSK func([16]byte) ([]byte, bool),
	checkReplay func(userHash, nonce [16]byte) bool,
) (*protocol.AuthHeader, error) {
	buf := make([]byte, protocol.AuthHeaderSize)
	_ = conn.SetReadDeadline(time.Now().Add(firstReadTotalTimeout))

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
