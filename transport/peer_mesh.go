package transport

import (
"context"
"errors"
"io"
"net"
"sync"
"time"

"github.com/xiaobaifafa/split-anytls/protocol"
)

const meshPrefixSize = 32 // 16B SessionID + 16B UserHash

// MeshFrameHandler 收到对端节点转发来的上行帧时的回调
type MeshFrameHandler func(sessionID [16]byte, userHash [16]byte, f *protocol.Frame)

// PeerMesh 负责节点 A 与节点 B 之间通过 WireGuard 内网的帧透传
type PeerMesh struct {
listenAddr string
remoteAddr string
onFrame    MeshFrameHandler

ln net.Listener

writeMu sync.Mutex
outConn net.Conn

ctx    context.Context
cancel context.CancelFunc
}

func NewPeerMesh(listenAddr, remoteAddr string, onFrame MeshFrameHandler) *PeerMesh {
ctx, cancel := context.WithCancel(context.Background())
return &PeerMesh{
listenAddr: listenAddr,
remoteAddr: remoteAddr,
onFrame:    onFrame,
ctx:        ctx,
cancel:     cancel,
}
}

// Start 启动内网监听（单机模式下若 listenAddr 为空则跳过）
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
go m.serveIncoming(conn)
}
}

func (m *PeerMesh) serveIncoming(conn net.Conn) {
defer conn.Close()
if tc, ok := conn.(*net.TCPConn); ok {
_ = tc.SetNoDelay(true)
_ = tc.SetKeepAlive(true)
_ = tc.SetKeepAlivePeriod(15 * time.Second)
}

var prefix [meshPrefixSize]byte
for {
if _, err := io.ReadFull(conn, prefix[:]); err != nil {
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

// Forward 将本机不落地的上行帧通过内网透传给对端节点，支持自动重连重试
func (m *PeerMesh) Forward(sessionID [16]byte, userHash [16]byte, f *protocol.Frame) error {
if m.remoteAddr == "" {
return errors.New("transport: remote mesh peer not configured")
}

m.writeMu.Lock()
defer m.writeMu.Unlock()

var prefix [meshPrefixSize]byte
copy(prefix[0:16], sessionID[:])
copy(prefix[16:32], userHash[:])

// 内网转发剥离外部填充，节省同城跨机房带宽
fwd := *f
fwd.PadLen = 0

for attempt := 0; attempt < 2; attempt++ {
if m.outConn == nil {
conn, err := net.DialTimeout("tcp", m.remoteAddr, 2*time.Second)
if err != nil {
return err
}
if tc, ok := conn.(*net.TCPConn); ok {
_ = tc.SetNoDelay(true)
_ = tc.SetKeepAlive(true)
_ = tc.SetKeepAlivePeriod(15 * time.Second)
}
m.outConn = conn
}

_ = m.outConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
if _, err := m.outConn.Write(prefix[:]); err != nil {
_ = m.outConn.Close()
m.outConn = nil
continue
}
if err := protocol.WriteFrame(m.outConn, &fwd); err != nil {
_ = m.outConn.Close()
m.outConn = nil
continue
}
return nil
}
return errors.New("transport: failed to forward frame to mesh peer")
}

func (m *PeerMesh) Close() error {
m.cancel()
m.writeMu.Lock()
if m.outConn != nil {
_ = m.outConn.Close()
m.outConn = nil
}
m.writeMu.Unlock()
if m.ln != nil {
return m.ln.Close()
}
return nil
}