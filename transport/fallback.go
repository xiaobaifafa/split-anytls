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

// PeekAuthOrFallback 兼容旧签名的首包鉴权与无痕回落入口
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

// PeekAuthOrFallbackScoped 校验首包（支持按用户隔离防重放），任意异常无痕回落至真实 Web 后端
func PeekAuthOrFallbackScoped(
conn net.Conn,
fallbackTarget string,
lookupPSK func([16]byte) ([]byte, bool),
checkReplay func(userHash, nonce [16]byte) bool,
) (*protocol.AuthHeader, error) {
buf := make([]byte, protocol.AuthHeaderSize)
_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
n, err := conn.Read(buf)
_ = conn.SetReadDeadline(time.Time{})

if err != nil && n == 0 {
_ = conn.Close()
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

// spliceFallback 双向完整转发并保留 TCP 半关闭语义，受全局并发信号量约束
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

// 等待单向结束后给另一方向留出 5 秒排空窗口，避免截断 HTTP 响应也杜绝协程泄漏
select {
case <-c2bDone:
_ = backend.SetReadDeadline(time.Now().Add(fallbackHalfCloseDrain))
<-b2cDone
case <-b2cDone:
_ = clientConn.SetReadDeadline(time.Now().Add(fallbackHalfCloseDrain))
<-c2bDone
}
}