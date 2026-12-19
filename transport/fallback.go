package transport

import (
	"bytes"
	"io"
	"net"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
)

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

// PeekAuthOrFallback 校验首包，任意异常无痕交由本机 Nginx/Caddy Unix Socket 处理
func PeekAuthOrFallback(
	conn net.Conn,
	fallbackUnixSock string,
	lookupPSK func([16]byte) ([]byte, bool),
	checkReplay func([16]byte) bool,
) (*protocol.AuthHeader, error) {
	buf := make([]byte, protocol.AuthHeaderSize)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := conn.Read(buf)
	_ = conn.SetReadDeadline(time.Time{})

	if err != nil && n == 0 {
		return nil, err
	}

	// 短包快速判定：若像 HTTP 探针，零等待立即回落
	if n < protocol.AuthHeaderSize {
		if looksLikeHTTP(buf[:n]) {
			go spliceFallback(&PrefixConn{Conn: conn, prefix: buf[:n]}, fallbackUnixSock)
			return nil, io.EOF
		}
		// 仅给 15ms 处理极端 TCP 分片
		_ = conn.SetReadDeadline(time.Now().Add(15 * time.Millisecond))
		more, _ := io.ReadFull(conn, buf[n:])
		_ = conn.SetReadDeadline(time.Time{})
		n += more
	}

	if n == protocol.AuthHeaderSize {
		if auth, err := protocol.DecodeAndVerifyAuth(buf, lookupPSK, checkReplay); err == nil {
			return auth, nil
		}
	}

	// 鉴权失败：透明回落，绝不主动发 RST
	go spliceFallback(&PrefixConn{Conn: conn, prefix: buf[:n]}, fallbackUnixSock)
	return nil, io.EOF
}

func spliceFallback(clientConn net.Conn, unixSock string) {
	defer clientConn.Close()
	backend, err := net.DialTimeout("unix", unixSock, 500*time.Millisecond)
	if err != nil {
		return
	}
	defer backend.Close()

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(backend, clientConn); done <- struct{}{} }()
	go func() { _, _ = io.Copy(clientConn, backend); done <- struct{}{} }()
	<-done
}
