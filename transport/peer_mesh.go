package transport

import (
"bytes"
"context"
"crypto/hmac"
"crypto/rand"
"crypto/sha256"
"encoding/binary"
"errors"
"io"
"net"
"sync"
"time"

"github.com/xiaobaifafa/split-anytls/protocol"
)

const (
meshPrefixSize       = 32 // 16B SessionID + 16B UserHash
meshHandshakeSize    = 48 // 8B Timestamp + 16B Nonce + 24B HMAC-SHA256
meshShardCount       = 4  // 4 连接分片，按 SessionID 路由防队头阻塞且保序
meshMaxIncomingConns = 32
meshIdleTimeout      = 90 * time.Second
meshFrameReadTimeout = 5 * time.Second
)

type MeshFrameHandler func(sessionID [16]byte, userHash [16]byte, f *protocol.Frame)

type meshShard struct {
mu   sync.Mutex
conn net.Conn
}

// PeerMesh 负责节点 A 与节点 B 之间经 WireGuard 内网的分片透传、认证与超时防护
type PeerMesh struct {
listenAddr string
remoteAddr string
secret     []byte
onFrame    MeshFrameHandler

ln     net.Listener
shards [meshShardCount]meshShard

inSem   chan struct{}
inMu    sync.Mutex
inConns map[net.Conn]struct{}
replay  *protocol.ReplayCache

ctx       context.Context
cancel    context.CancelFunc
closeOnce sync.Once
}

func NewPeerMesh(listenAddr, remoteAddr string, onFrame MeshFrameHandler) *PeerMesh {
return NewPeerMeshWithSecret(listenAddr, remoteAddr, nil, onFrame)
}

func NewPeerMeshWithSecret(listenAddr, remoteAddr string, secret []byte, onFrame MeshFrameHandler) *PeerMesh {
ctx, cancel := context.WithCancel(context.Background())
m := &PeerMesh{
listenAddr: listenAddr,
remoteAddr: remoteAddr,
secret:     bytes.Clone(secret),
onFrame:    onFrame,
inSem:      make(chan struct{}, meshMaxIncomingConns),
inConns:    make(map[net.Conn]struct{}),
ctx:        ctx,
cancel:     cancel,
}
if len(m.secret) > 0 {
m.replay = protocol.NewReplayCache(120*time.Second, 10000)
}
return m
}

func (m *PeerMesh) Start() error {
if m.listenAddr == "" {
return nil
}
ln, err := net.Listen("tcp", m.listenAddr)
if err != nil {
return err
}
m.ln = ln
go m.acceptLoop()
return nil
}

func (m *PeerMesh) acceptLoop() {
for {
conn, err := m.ln.Accept()
if err != nil {
select {
case <-m.ctx.Done():
return
default:
time.Sleep(50 * time.Millisecond)
continue
}
}
select {
case m.inSem <- struct{}{}:
go m.serveIncoming(conn)
default:
_ = conn.Close()
}
}
}

func (m *PeerMesh) verifyHandshake(conn net.Conn) error {
if len(m.secret) == 0 {
return nil
}
var raw [meshHandshakeSize]byte
_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
_, err := io.ReadFull(conn, raw[:])
_ = conn.SetReadDeadline(time.Time{})
if err != nil {
return err
}

ts := int64(binary.BigEndian.Uint64(raw[0:8]))
now := time.Now().Unix()
if now-ts > 60 || ts-now > 60 {
return errors.New("transport: mesh handshake timestamp skew")
}

mac := hmac.New(sha256.New, m.secret)
mac.Write(raw[0:24])
if !hmac.Equal(raw[24:48], mac.Sum(nil)[:24]) {
return errors.New("transport: mesh handshake auth failed")
}

var nonce [16]byte
copy(nonce[:], raw[8:24])
if m.replay != nil && !m.replay.CheckAndRecord(nonce) {
return errors.New("transport: mesh handshake replay")
}
return nil
}

func (m *PeerMesh) writeHandshake(conn net.Conn) error {
if len(m.secret) == 0 {
return nil
}
var raw [meshHandshakeSize]byte
binary.BigEndian.PutUint64(raw[0:8], uint64(time.Now().Unix()))
if _, err := rand.Read(raw[8:24]); err != nil {
return err
}
mac := hmac.New(sha256.New, m.secret)
mac.Write(raw[0:24])
copy(raw[24:48], mac.Sum(nil)[:24])

_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
_, err := conn.Write(raw[:])
_ = conn.SetWriteDeadline(time.Time{})
return err
}

func (m *PeerMesh) serveIncoming(conn net.Conn) {
defer func() {
m.inMu.Lock()
delete(m.inConns, conn)
m.inMu.Unlock()
_ = conn.Close()
<-m.inSem
}()

m.inMu.Lock()
if m.ctx.Err() != nil {
m.inMu.Unlock()
return
}
m.inConns[conn] = struct{}{}
m.inMu.Unlock()

if tc, ok := conn.(*net.TCPConn); ok {
_ = tc.SetNoDelay(true)
_ = tc.SetKeepAlive(true)
_ = tc.SetKeepAlivePeriod(15 * time.Second)
}

if err := m.verifyHandshake(conn); err != nil {
return
}

var prefix [meshPrefixSize]byte
for {
// 空闲等待首字节允许 90s；一旦收到首字节，剩余前缀与整帧必须在 5s 内收完，防御慢速连接占用
_ = conn.SetReadDeadline(time.Now().Add(meshIdleTimeout))
if _, err := io.ReadFull(conn, prefix[:1]); err != nil {
return
}
_ = conn.SetReadDeadline(time.Now().Add(meshFrameReadTimeout))
if _, err := io.ReadFull(conn, prefix[1:]); err != nil {
return
}
f, err := protocol.ReadFrame(conn)
if err != nil {
return
}

var sessionID, userHash [16]byte
copy(sessionID[:], prefix[0:16])
copy(userHash[:], prefix[16:32])
if m.onFrame != nil {
m.onFrame(sessionID, userHash, f)
}
}
}

// Forward 按 SessionID 分片转发至对端节点，兼顾同会话保序与跨会话并行
func (m *PeerMesh) Forward(sessionID [16]byte, userHash [16]byte, f *protocol.Frame) error {
if m.remoteAddr == "" {
return errors.New("transport: remote mesh peer not configured")
}

shard := &m.shards[int(sessionID[0])%meshShardCount]
shard.mu.Lock()
defer shard.mu.Unlock()

var prefix [meshPrefixSize]byte
copy(prefix[0:16], sessionID[:])
copy(prefix[16:32], userHash[:])

fwd := *f
fwd.PadLen = 0

for attempt := 0; attempt < 2; attempt++ {
if shard.conn == nil {
conn, err := net.DialTimeout("tcp", m.remoteAddr, 2*time.Second)
if err != nil {
return err
}
if tc, ok := conn.(*net.TCPConn); ok {
_ = tc.SetNoDelay(true)
_ = tc.SetKeepAlive(true)
_ = tc.SetKeepAlivePeriod(15 * time.Second)
}
if err := m.writeHandshake(conn); err != nil {
_ = conn.Close()
return err
}
shard.conn = conn
}

_ = shard.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
if _, err := shard.conn.Write(prefix[:]); err != nil {
_ = shard.conn.Close()
shard.conn = nil
continue
}
if err := protocol.WriteFrame(shard.conn, &fwd); err != nil {
_ = shard.conn.Close()
shard.conn = nil
continue
}
return nil
}
return errors.New("transport: failed to forward frame to mesh peer")
}

func (m *PeerMesh) Close() error {
var retErr error
m.closeOnce.Do(func() {
m.cancel()
if m.ln != nil {
retErr = m.ln.Close()
}
m.inMu.Lock()
for c := range m.inConns {
_ = c.Close()
}
m.inConns = make(map[net.Conn]struct{})
m.inMu.Unlock()

for i := range m.shards {
m.shards[i].mu.Lock()
if m.shards[i].conn != nil {
_ = m.shards[i].conn.Close()
m.shards[i].conn = nil
}
m.shards[i].mu.Unlock()
}
if m.replay != nil {
m.replay.Close()
}
})
return retErr
}