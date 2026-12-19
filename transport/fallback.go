package transport

import (
"bytes"
"io"
"net"
"strings"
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

// PeekAuthOrFallback 校验首包，异常则无痕转给真实后端（支持 /path.sock、unix:///path.sock、tcp://127.0.0.1:8080）
func PeekAuthOrFallback(
conn net.Conn,
fallbackTarget string,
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

if n < protocol.AuthHeaderSize {
if looksLikeHTTP(buf[:n]) {
go spliceFallback(&PrefixConn{Conn: conn, prefix: buf[:n]}, fallbackTarget)
return nil, io.EOF
}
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

func spliceFallback(clientConn net.Conn, target string) {
defer clientConn.Close()
backend, err := dialFallback(target)
if err != nil {
return
}
defer backend.Close()

done := make(chan struct{}, 2)
go func() { _, _ = io.Copy(backend, clientConn); done <- struct{}{} }()
go func() { _, _ = io.Copy(clientConn, backend); done <- struct{}{} }()
<-done
}