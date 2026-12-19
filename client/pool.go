package client

import (
"context"
"crypto/rand"
"errors"
"io"
"net"
"strings"
"sync"
"sync/atomic"
"time"

"github.com/xiaobaifafa/split-anytls/protocol"
"github.com/xiaobaifafa/split-anytls/session"
)

type PeerEndpoint struct {
ID         PeerID
Addr       string
ServerName string
}

type ClientConfig struct {
PSK                []byte
PeerA              PeerEndpoint
PeerB              PeerEndpoint
Fingerprint        string
TLSInsecure        bool
DownRotateBytes    int64
DownRotateDuration time.Duration
UpRotateBytes      int64
Padding            protocol.PaddingProfile
}

type SplitClient struct {
cfg          ClientConfig
userHash     [16]byte
sessionID    [16]byte
sched        *PeerScheduler
nextStreamID atomic.Uint32

peers map[PeerID]*peerChannel

streamMu sync.RWMutex
streams  map[uint32]*ClientStream

ctx    context.Context
cancel context.CancelFunc
}

type peerChannel struct {
ep           PeerEndpoint
client       *SplitClient
lastRecvSeq  atomic.Uint32
lastAckedSeq atomic.Uint32

connMu     sync.Mutex
activeConn net.Conn // 当前主连接（RoleDown 或 RoleDuplex）
activeRole uint8    // 当前主连接角色

upMu      sync.Mutex
upConn    net.Conn // 双活分离模式下的独立 RoleUp 连接
upShaper  *protocol.Shaper
upBytes   int64
upCreated time.Time

duplexReady chan struct{}
}

func NewSplitClient(cfg ClientConfig) (*SplitClient, error) {
if cfg.Fingerprint == "" {
cfg.Fingerprint = FingerprintChrome
}
if _, err := ResolveClientHelloID(cfg.Fingerprint); err != nil {
return nil, err
}
if cfg.DownRotateBytes <= 0 {
cfg.DownRotateBytes = 16 * 1024 * 1024
}
if cfg.DownRotateDuration <= 0 {
cfg.DownRotateDuration = 3 * time.Minute
}
if cfg.UpRotateBytes <= 0 {
cfg.UpRotateBytes = 4 * 1024 * 1024
}
if cfg.Padding.WindowPackets == 0 {
cfg.Padding = protocol.DefaultPaddingProfile()
}

var sid, salt [16]byte
if _, err := rand.Read(sid[:]); err != nil {
return nil, err
}
_, _ = rand.Read(salt[:])

sched := &PeerScheduler{daySalt: salt}
sched.SetPeerAlive(PeerA, cfg.PeerA.Addr != "")
sched.SetPeerAlive(PeerB, cfg.PeerB.Addr != "")

ctx, cancel := context.WithCancel(context.Background())
c := &SplitClient{
cfg:       cfg,
userHash:  protocol.DeriveUserHash(cfg.PSK),
sessionID: sid,
sched:     sched,
peers:     make(map[PeerID]*peerChannel),
streams:   make(map[uint32]*ClientStream),
ctx:       ctx,
cancel:    cancel,
}

if cfg.PeerA.Addr != "" {
c.peers[PeerA] = &peerChannel{ep: cfg.PeerA, client: c, duplexReady: make(chan struct{}, 1)}
go c.downlinkLoop(c.peers[PeerA])
}
if cfg.PeerB.Addr != "" {
c.peers[PeerB] = &peerChannel{ep: cfg.PeerB, client: c, duplexReady: make(chan struct{}, 1)}
go c.downlinkLoop(c.peers[PeerB])
}
go c.ackFlushLoop()
return c, nil
}

// IsDuplexMode 返回当前客户端是否处于单机 RoleDuplex 兜底降级状态
func (c *SplitClient) IsDuplexMode() bool {
return c.sched.IsSinglePeer(PeerA) || c.sched.IsSinglePeer(PeerB)
}

func (c *SplitClient) setPeerAlive(id PeerID, alive bool) {
changed := c.sched.SetPeerAlive(id, alive)
if !changed {
return
}
// 节点上下线触发模式切换（Split <-> Duplex）：优雅刷新另一节点的连接角色
otherID := PeerB
if id == PeerB {
otherID = PeerA
}
if other, ok := c.peers[otherID]; ok && c.sched.IsAlive(otherID) {
other.triggerRoleRefresh()
}
}

func (p *peerChannel) triggerRoleRefresh() {
wantRole := protocol.RoleDown
if p.client.sched.IsSinglePeer(p.ep.ID) {
wantRole = protocol.RoleDuplex
}
p.connMu.Lock()
curConn := p.activeConn
curRole := p.activeRole
p.connMu.Unlock()

if curConn == nil || curRole == wantRole {
return
}

// 若正在退出 RoleDuplex，先发 Drain 通知对端平滑结束读循环
if curRole == protocol.RoleDuplex {
p.upMu.Lock()
_ = protocol.WriteFrame(curConn, &protocol.Frame{Cmd: protocol.CmdDrainConn})
p.upMu.Unlock()
}
_ = curConn.Close()
}

func (c *SplitClient) dialTLS(ep PeerEndpoint, role uint8, lastAckSeq uint32) (net.Conn, error) {
conn, err := DialTLSWithFingerprint(c.ctx, ep.Addr, ep.ServerName, c.cfg.Fingerprint, c.cfg.TLSInsecure)
if err != nil {
return nil, err
}

var nonce [16]byte
_, _ = rand.Read(nonce[:])
hdr := &protocol.AuthHeader{
UserHash:   c.userHash,
Timestamp:  time.Now().Unix(),
Nonce:      nonce,
SessionID:  c.sessionID,
Role:       role,
Version:    protocol.VersionV1,
LastAckSeq: lastAckSeq,
}
raw := hdr.Encode(c.cfg.PSK)
_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
if _, err := conn.Write(raw[:]); err != nil {
_ = conn.Close()
return nil, err
}
_ = conn.SetWriteDeadline(time.Time{})
return conn, nil
}

// downlinkLoop 维护到指定 Peer 的下行连接（双活走 RoleDown，单机兜底自动切 RoleDuplex）
func (c *SplitClient) downlinkLoop(p *peerChannel) {
backoff := 150 * time.Millisecond
for {
if c.ctx.Err() != nil {
return
}

role := protocol.RoleDown
if c.sched.IsSinglePeer(p.ep.ID) {
role = protocol.RoleDuplex
}
lastSeq := p.lastRecvSeq.Load()
conn, err := c.dialTLS(p.ep, role, lastSeq)
if err != nil {
c.setPeerAlive(p.ep.ID, false)
select {
case <-c.ctx.Done():
return
case <-time.After(backoff):
if backoff < time.Second {
backoff *= 2
}
continue
}
}

backoff = 150 * time.Millisecond

// 切入 RoleDuplex 时清理旧独立 RoleUp 连接并挂载双工写入句柄
p.connMu.Lock()
p.activeConn = conn
p.activeRole = role
p.connMu.Unlock()

if role == protocol.RoleDuplex {
p.upMu.Lock()
if p.upConn != nil {
_ = protocol.WriteFrame(p.upConn, &protocol.Frame{Cmd: protocol.CmdDrainConn})
_ = p.upConn.Close()
}
p.upConn = conn
p.upShaper = protocol.NewShaper(c.cfg.Padding)
p.upBytes = 0
p.upCreated = time.Now()
p.upMu.Unlock()
select {
case p.duplexReady <- struct{}{}:
default:
}
}

c.setPeerAlive(p.ep.ID, true)

connStart := time.Now()
var recvBytes int64
unackedCount := 0

for {
_ = conn.SetReadDeadline(time.Now().Add(45 * time.Second))
f, err := protocol.ReadFrame(conn)
if err != nil {
break
}

if f.Seq != 0 {
cur := p.lastRecvSeq.Load()
if cur != 0 && (f.Seq == cur || int32(f.Seq-cur) < 0) {
continue
}
p.lastRecvSeq.Store(f.Seq)
unackedCount++
}

recvBytes += int64(len(f.Payload) + protocol.FrameHeaderSize)
c.dispatchDownlinkFrame(f)

if unackedCount >= 8 {
c.sendAckForPeer(p)
unackedCount = 0
}

if recvBytes >= c.cfg.DownRotateBytes || time.Since(connStart) >= c.cfg.DownRotateDuration {
c.sendAckForPeer(p)
if role == protocol.RoleDuplex {
p.upMu.Lock()
_ = protocol.WriteFrame(conn, &protocol.Frame{Cmd: protocol.CmdDrainConn})
p.upMu.Unlock()
}
break
}
}

p.connMu.Lock()
if p.activeConn == conn {
p.activeConn = nil
p.activeRole = 0
}
p.connMu.Unlock()

if role == protocol.RoleDuplex {
p.upMu.Lock()
if p.upConn == conn {
p.upConn = nil
}
p.upMu.Unlock()
}
_ = conn.Close()
}
}

func (c *SplitClient) dispatchDownlinkFrame(f *protocol.Frame) {
c.streamMu.RLock()
st, ok := c.streams[f.StreamID]
c.streamMu.RUnlock()
if !ok {
return
}

switch f.Cmd {
case protocol.CmdData:
st.deliver(f.Payload)
case protocol.CmdWindowUpdate:
if delta, err := session.DecodeUint32(f.Payload); err == nil {
st.sendWin.Add(delta)
}
case protocol.CmdFin:
st.closeRemote(io.EOF)
case protocol.CmdRst:
st.closeRemote(io.ErrUnexpectedEOF)
}
}

func (c *SplitClient) sendUplink(uplinkID PeerID, f *protocol.Frame, noSplit bool) error {
p, ok := c.peers[uplinkID]
if !ok {
return errors.New("client: uplink peer not configured")
}

// 单机 RoleDuplex 模式下直接复用主双工连接写入，不再另开 RoleUp 连接
if c.sched.IsSinglePeer(uplinkID) {
return c.sendOnDuplex(p, f, noSplit)
}

p.upMu.Lock()
defer p.upMu.Unlock()

for attempt := 0; attempt < 2; attempt++ {
if p.upConn != nil && (p.upBytes >= c.cfg.UpRotateBytes || time.Since(p.upCreated) >= c.cfg.DownRotateDuration) {
_ = protocol.WriteFrame(p.upConn, &protocol.Frame{Cmd: protocol.CmdDrainConn})
_ = p.upConn.Close()
p.upConn = nil
}
if p.upConn == nil {
conn, err := c.dialTLS(p.ep, protocol.RoleUp, 0)
if err != nil {
c.setPeerAlive(uplinkID, false)
return err
}
c.setPeerAlive(uplinkID, true)
p.upConn = conn
p.upShaper = protocol.NewShaper(c.cfg.Padding)
p.upBytes = 0
p.upCreated = time.Now()
}

_ = p.upConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
var err error
if noSplit {
err = p.upShaper.WriteShapedPacket(p.upConn, f)
} else {
err = p.upShaper.WriteShaped(p.upConn, f)
}
if err != nil {
_ = p.upConn.Close()
p.upConn = nil
continue
}
p.upBytes += int64(len(f.Payload) + protocol.FrameHeaderSize)
return nil
}
c.setPeerAlive(uplinkID, false)
return errors.New("client: uplink write failed after retry")
}

func (c *SplitClient) sendOnDuplex(p *peerChannel, f *protocol.Frame, noSplit bool) error {
deadline := time.Now().Add(3 * time.Second)
for {
p.connMu.Lock()
isDuplex := p.activeRole == protocol.RoleDuplex && p.activeConn != nil
p.connMu.Unlock()

if isDuplex {
p.upMu.Lock()
conn := p.upConn
shaper := p.upShaper
if conn != nil && shaper != nil {
_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
var err error
if noSplit {
err = shaper.WriteShapedPacket(conn, f)
} else {
err = shaper.WriteShaped(conn, f)
}
if err == nil {
p.upBytes += int64(len(f.Payload) + protocol.FrameHeaderSize)
p.upMu.Unlock()
return nil
}
_ = conn.Close()
p.upConn = nil
}
p.upMu.Unlock()
}

if time.Now().After(deadline) || !c.sched.IsAlive(p.ep.ID) {
return errors.New("client: duplex connection unavailable")
}
select {
case <-c.ctx.Done():
return c.ctx.Err()
case <-p.duplexReady:
case <-time.After(30 * time.Millisecond):
}
}
}

func (c *SplitClient) sendAckForPeer(egress *peerChannel) {
seq := egress.lastRecvSeq.Load()
if seq == 0 || seq == egress.lastAckedSeq.Load() {
return
}
uplinkID := PeerB
if egress.ep.ID == PeerB {
uplinkID = PeerA
}
if _, exists := c.peers[uplinkID]; !exists || !c.sched.IsAlive(uplinkID) {
uplinkID = egress.ep.ID
}

err := c.sendUplink(uplinkID, &protocol.Frame{
Cmd:        protocol.CmdAckSeq,
TargetPeer: uint8(egress.ep.ID),
Payload:    session.EncodeUint32(seq),
}, true)
if err == nil {
egress.lastAckedSeq.Store(seq)
}
}

func (c *SplitClient) ackFlushLoop() {
ticker := time.NewTicker(200 * time.Millisecond)
defer ticker.Stop()
for {
select {
case <-ticker.C:
for _, p := range c.peers {
c.sendAckForPeer(p)
}
case <-c.ctx.Done():
return
}
}
}

// DialStream 依据协议类型与节点存活状态选路（TCP 主域粘性 / UDP 目标强粘性 / 单机自动降级重试）
func (c *SplitClient) DialStream(ctx context.Context, netType uint8, host string, port uint16) (*ClientStream, PeerID, PeerID, error) {
addrBytes, err := (protocol.TargetAddr{
NetType: netType,
Host:    host,
Port:    port,
}).Encode()
if err != nil {
return nil, 0, 0, err
}

var lastErr error
for attempt := 0; attempt < 2; attempt++ {
var uplink, egress PeerID
if netType == protocol.NetUDP {
uplink, egress, _ = c.sched.SelectUDPPath(host, port)
} else {
uplink, egress, _ = c.sched.SelectPath(extractRootDomain(host))
}

id := c.nextStreamID.Add(1)
st := &ClientStream{
id:      id,
netType: netType,
client:  c,
uplink:  uplink,
egress:  egress,
sendWin: session.NewSendWindow(session.DefaultStreamWindow),
readCh:  make(chan []byte, 128),
doneCh:  make(chan struct{}),
}

c.streamMu.Lock()
c.streams[id] = st
c.streamMu.Unlock()

err = c.sendUplink(uplink, &protocol.Frame{
Cmd:        protocol.CmdOpenStream,
TargetPeer: uint8(egress),
StreamID:   id,
Payload:    addrBytes,
}, true)
if err == nil {
return st, uplink, egress, nil
}

c.removeStream(id)
lastErr = err
// 上行拨号失败后若另一节点存活，立即进入第 2 次循环自动切换至存活节点 RoleDuplex
if !c.IsDuplexMode() {
break
}
}
return nil, 0, 0, lastErr
}

func (c *SplitClient) removeStream(id uint32) {
c.streamMu.Lock()
delete(c.streams, id)
c.streamMu.Unlock()
}

func (c *SplitClient) Close() {
c.cancel()
for _, p := range c.peers {
p.connMu.Lock()
if p.activeConn != nil {
_ = p.activeConn.Close()
}
p.connMu.Unlock()

p.upMu.Lock()
if p.upConn != nil {
_ = p.upConn.Close()
}
p.upMu.Unlock()
}
}

type ClientStream struct {
id      uint32
netType uint8
client  *SplitClient
uplink  PeerID
egress  PeerID
sendWin *session.SendWindow

readCh  chan []byte
pending []byte
doneCh  chan struct{}

errMu     sync.Mutex
remoteErr error
closeOnce sync.Once
}

func (s *ClientStream) deliver(data []byte) {
select {
case s.readCh <- data:
case <-s.doneCh:
}
}

func (s *ClientStream) closeRemote(err error) {
s.closeOnce.Do(func() {
s.errMu.Lock()
s.remoteErr = err
s.errMu.Unlock()
s.sendWin.Close()
close(s.doneCh)
s.client.removeStream(s.id)
})
}

func (s *ClientStream) Read(p []byte) (int, error) {
if len(s.pending) > 0 {
n := copy(p, s.pending)
s.pending = s.pending[n:]
return n, nil
}

select {
case chunk := <-s.readCh:
n := copy(p, chunk)
if n < len(chunk) && s.netType != protocol.NetUDP {
s.pending = chunk[n:]
}
return n, nil
default:
}

select {
case chunk := <-s.readCh:
n := copy(p, chunk)
if n < len(chunk) && s.netType != protocol.NetUDP {
s.pending = chunk[n:]
}
return n, nil
case <-s.doneCh:
select {
case chunk := <-s.readCh:
n := copy(p, chunk)
if n < len(chunk) && s.netType != protocol.NetUDP {
s.pending = chunk[n:]
}
return n, nil
default:
s.errMu.Lock()
err := s.remoteErr
s.errMu.Unlock()
if err == nil {
return 0, io.EOF
}
return 0, err
}
}
}

func (s *ClientStream) Write(p []byte) (int, error) {
// UDP 整包发送，严禁拆分数据报边界
if s.netType == protocol.NetUDP {
if len(p) > protocol.MaxPayloadSize {
return 0, errors.New("client: udp datagram exceeds MaxPayloadSize")
}
if err := s.sendWin.Acquire(s.client.ctx, len(p)); err != nil {
return 0, err
}
payload := make([]byte, len(p))
copy(payload, p)
err := s.client.sendUplink(s.uplink, &protocol.Frame{
Cmd:        protocol.CmdData,
TargetPeer: uint8(s.egress),
StreamID:   s.id,
Payload:    payload,
}, true)
if err != nil {
return 0, err
}
return len(p), nil
}

written := 0
for len(p) > 0 {
chunk := p
if len(chunk) > 16384 {
chunk = p[:16384]
}
if err := s.sendWin.Acquire(s.client.ctx, len(chunk)); err != nil {
return written, err
}
payload := make([]byte, len(chunk))
copy(payload, chunk)

err := s.client.sendUplink(s.uplink, &protocol.Frame{
Cmd:        protocol.CmdData,
TargetPeer: uint8(s.egress),
StreamID:   s.id,
Payload:    payload,
}, false)
if err != nil {
return written, err
}
written += len(chunk)
p = p[len(chunk):]
}
return written, nil
}

// CloseWrite 仅发送 CmdFin 执行 TCP 半关闭，仍允许继续读取对端返回的响应数据
func (s *ClientStream) CloseWrite() error {
return s.client.sendUplink(s.uplink, &protocol.Frame{
Cmd:        protocol.CmdFin,
TargetPeer: uint8(s.egress),
StreamID:   s.id,
}, true)
}

func (s *ClientStream) Close() error {
_ = s.client.sendUplink(s.uplink, &protocol.Frame{
Cmd:        protocol.CmdFin,
TargetPeer: uint8(s.egress),
StreamID:   s.id,
}, true)
s.closeRemote(io.EOF)
return nil
}

func extractRootDomain(host string) string {
host = strings.TrimSuffix(strings.ToLower(host), ".")
if net.ParseIP(host) != nil {
return host
}
parts := strings.Split(host, ".")
if len(parts) <= 2 {
return host
}
return parts[len(parts)-2] + "." + parts[len(parts)-1]
}