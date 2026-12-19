package session

import (
"context"
"io"
"net"
"strconv"
"sync"
"sync/atomic"
"time"

"github.com/xiaobaifafa/split-anytls/protocol"
"github.com/xiaobaifafa/split-anytls/transport"
)

const (
DefaultDownlinkBufBytes     = 1024 * 1024 // 单会话下行续传缓冲上限 1MB
MaxStreamUpQueueBytes       = 1024 * 1024 // 单流上行队列字节上限 1MB
DefaultSessionIdleTTL       = 90 * time.Second
DefaultDialTimeout          = 8 * time.Second
DefaultUDPIdleTimeout       = 60 * time.Second
DefaultMaxSessions          = 4096
DefaultMaxStreamsPerSession = 256
DefaultMaxStreamsPerUser    = 1024
DefaultMaxGlobalStreams     = 8192
DefaultMaxConcurrentDials   = 256
)

type TrafficCallback func(userHash [16]byte, upBytes, downBytes int64)
type AuthCallback func(auth *protocol.AuthHeader)

type ManagerConfig struct {
LocalPeerID          uint8 // 0x01=PeerA, 0x02=PeerB
Mesh                 *transport.PeerMesh
Padding              protocol.PaddingProfile
SessionIdle          time.Duration
UDPIdleTimeout       time.Duration
DownBufBytes         int
MaxSessions          int
MaxStreamsPerSession int
MaxStreamsPerUser    int
MaxGlobalStreams     int
MaxConcurrentDials   int
OnTraffic            TrafficCallback
OnAuth               AuthCallback
}

// Manager 服务端核心状态机：管理逻辑会话、流并发配额、外网落地与跨机内网缝合
type Manager struct {
cfg     ManagerConfig
mesh    atomic.Pointer[transport.PeerMesh]
dialSem chan struct{}

mu       sync.RWMutex
sessions map[[16]byte]*Session

quotaMu       sync.Mutex
globalStreams int
userStreams   map[[16]byte]int

stopCh    chan struct{}
closeOnce sync.Once
}

func NewManager(cfg ManagerConfig) *Manager {
if cfg.SessionIdle <= 0 {
cfg.SessionIdle = DefaultSessionIdleTTL
}
if cfg.UDPIdleTimeout <= 0 {
cfg.UDPIdleTimeout = DefaultUDPIdleTimeout
}
if cfg.DownBufBytes <= 0 {
cfg.DownBufBytes = DefaultDownlinkBufBytes
}
if cfg.Padding.WindowPackets == 0 {
cfg.Padding = protocol.DefaultPaddingProfile()
}
if cfg.MaxSessions <= 0 {
cfg.MaxSessions = DefaultMaxSessions
}
if cfg.MaxStreamsPerSession <= 0 {
cfg.MaxStreamsPerSession = DefaultMaxStreamsPerSession
}
if cfg.MaxStreamsPerUser <= 0 {
cfg.MaxStreamsPerUser = DefaultMaxStreamsPerUser
}
if cfg.MaxGlobalStreams <= 0 {
cfg.MaxGlobalStreams = DefaultMaxGlobalStreams
}
if cfg.MaxConcurrentDials <= 0 {
cfg.MaxConcurrentDials = DefaultMaxConcurrentDials
}

m := &Manager{
cfg:         cfg,
dialSem:     make(chan struct{}, cfg.MaxConcurrentDials),
sessions:    make(map[[16]byte]*Session),
userStreams: make(map[[16]byte]int),
stopCh:      make(chan struct{}),
}
if cfg.Mesh != nil {
m.mesh.Store(cfg.Mesh)
}
go m.reapIdleLoop()
return m
}

// SetMesh 在启动 Mesh 监听前原子绑定内网转发器，消除初始化窗口空指针风险
func (m *Manager) SetMesh(mesh *transport.PeerMesh) {
m.mesh.Store(mesh)
}

func (m *Manager) tryAcquireStreamQuota(userHash [16]byte) bool {
m.quotaMu.Lock()
defer m.quotaMu.Unlock()
if m.globalStreams >= m.cfg.MaxGlobalStreams || m.userStreams[userHash] >= m.cfg.MaxStreamsPerUser {
return false
}
m.globalStreams++
m.userStreams[userHash]++
return true
}

func (m *Manager) releaseStreamQuota(userHash [16]byte) {
m.quotaMu.Lock()
if m.globalStreams > 0 {
m.globalStreams--
}
if cnt := m.userStreams[userHash] - 1; cnt <= 0 {
delete(m.userStreams, userHash)
} else {
m.userStreams[userHash] = cnt
}
m.quotaMu.Unlock()
}

// getOrCreateSession 获取或创建会话，强制校验 UserHash 归属与全局会话数上限
func (m *Manager) getOrCreateSession(sessionID, userHash [16]byte) (*Session, bool) {
m.mu.Lock()
defer m.mu.Unlock()

if s, ok := m.sessions[sessionID]; ok {
if s.userHash != userHash {
return nil, false
}
s.touch()
return s, true
}
if len(m.sessions) >= m.cfg.MaxSessions {
return nil, false
}
s := &Session{
id:         sessionID,
userHash:   userHash,
mgr:        m,
ringBuf:    NewDownlinkRingBuffer(m.cfg.DownBufBytes),
downNotify: make(chan struct{}, 1),
streams:    make(map[uint32]*egressStream),
}
s.touch()
m.sessions[sessionID] = s
return s, true
}

func (m *Manager) HandleClientConn(conn net.Conn, auth *protocol.AuthHeader) {
if auth == nil {
_ = conn.Close()
return
}
if m.cfg.OnAuth != nil {
m.cfg.OnAuth(auth)
}
sess, ok := m.getOrCreateSession(auth.SessionID, auth.UserHash)
if !ok {
_ = conn.Close()
return
}

switch auth.Role {
case protocol.RoleUp:
defer conn.Close()
m.readUplinkLoop(conn, sess)

case protocol.RoleDown:
sess.attachDownlink(conn, auth.LastAckSeq)

case protocol.RoleDuplex:
go sess.attachDownlink(conn, auth.LastAckSeq)
defer conn.Close()
m.readUplinkLoop(conn, sess)

default:
_ = conn.Close()
}
}

func (m *Manager) HandleMeshFrame(sessionID, userHash [16]byte, f *protocol.Frame) {
sess, ok := m.getOrCreateSession(sessionID, userHash)
if !ok {
return
}
sess.processLocalUplinkFrame(f)
}

func (m *Manager) readUplinkLoop(conn net.Conn, sess *Session) {
for {
f, err := protocol.ReadFrame(conn)
if err != nil {
return
}
sess.touch()

if f.Cmd == protocol.CmdDrainConn {
return
}

if f.TargetPeer != 0 && f.TargetPeer != m.cfg.LocalPeerID {
if mesh := m.mesh.Load(); mesh != nil {
if err := mesh.Forward(sess.id, sess.userHash, f); err != nil {
if f.StreamID != 0 {
_ = sess.enqueueDownlink(&protocol.Frame{
Cmd:      protocol.CmdRst,
StreamID: f.StreamID,
})
}
}
continue
}
}

sess.processLocalUplinkFrame(f)
}
}

func (m *Manager) reapIdleLoop() {
ticker := time.NewTicker(15 * time.Second)
defer ticker.Stop()
for {
select {
case <-ticker.C:
cutoff := time.Now().Add(-m.cfg.SessionIdle).UnixNano()
var expired []*Session

m.mu.Lock()
for id, s := range m.sessions {
if s.lastActive.Load() < cutoff {
expired = append(expired, s)
delete(m.sessions, id)
}
}
m.mu.Unlock()

for _, s := range expired {
s.closeAll()
}
case <-m.stopCh:
return
}
}
}

func (m *Manager) Close() {
m.closeOnce.Do(func() {
close(m.stopCh)
m.mu.Lock()
all := make([]*Session, 0, len(m.sessions))
for _, s := range m.sessions {
all = append(all, s)
}
m.sessions = make(map[[16]byte]*Session)
m.mu.Unlock()
for _, s := range all {
s.closeAll()
}
})
}

type Session struct {
id         [16]byte
userHash   [16]byte
mgr        *Manager
lastActive atomic.Int64
closed     atomic.Bool

ringBuf    *DownlinkRingBuffer
downNotify chan struct{}

downMu     sync.Mutex
downCancel context.CancelFunc
downConn   net.Conn

streamMu sync.Mutex
streams  map[uint32]*egressStream
}

type egressStream struct {
id      uint32
netType uint8
recvWin *RecvWindow

mu        sync.Mutex
conn      net.Conn
upQueue   [][]byte
upQueuedB int
upNotify  chan struct{}
upClosed  bool
}

func (st *egressStream) sendUp(data []byte) bool {
st.mu.Lock()
if st.upClosed || st.upQueuedB+len(data) > MaxStreamUpQueueBytes {
st.mu.Unlock()
return false
}
st.upQueue = append(st.upQueue, data)
st.upQueuedB += len(data)
st.mu.Unlock()

select {
case st.upNotify <- struct{}{}:
default:
}
return true
}

func (st *egressStream) popUp() ([]byte, bool) {
for {
st.mu.Lock()
if len(st.upQueue) > 0 {
data := st.upQueue[0]
st.upQueue[0] = nil
st.upQueue = st.upQueue[1:]
st.upQueuedB -= len(data)
st.mu.Unlock()
return data, true
}
if st.upClosed {
st.mu.Unlock()
return nil, false
}
st.mu.Unlock()
<-st.upNotify
}
}

func (st *egressStream) closeUp() {
st.mu.Lock()
if !st.upClosed {
st.upClosed = true
select {
case st.upNotify <- struct{}{}:
default:
}
}
st.mu.Unlock()
}

func (st *egressStream) closeConn() {
st.mu.Lock()
c := st.conn
st.conn = nil
st.mu.Unlock()
if c != nil {
_ = c.Close()
}
}

func (s *Session) touch() {
s.lastActive.Store(time.Now().UnixNano())
}

func (s *Session) attachDownlink(conn net.Conn, lastAckSeq uint32) {
s.touch()
sentSeq := s.ringBuf.AckAndClamp(lastAckSeq)

ctx, cancel := context.WithCancel(context.Background())

s.downMu.Lock()
if s.downCancel != nil {
s.downCancel()
}
if s.downConn != nil {
_ = s.downConn.Close()
}
s.downCancel = cancel
s.downConn = conn
s.downMu.Unlock()

defer func() {
cancel()
_ = conn.Close()
}()

shaper := protocol.NewShaper(s.mgr.cfg.Padding)

for {
frames := s.ringBuf.ReplayFrom(sentSeq)
for _, f := range frames {
if ctx.Err() != nil || s.closed.Load() {
return
}
_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
if err := shaper.WriteShaped(conn, f); err != nil {
return
}
sentSeq = f.Seq
s.touch()
}

select {
case <-ctx.Done():
return
case <-s.downNotify:
}
}
}

func (s *Session) enqueueDownlink(f *protocol.Frame) error {
deadline := time.Now().Add(10 * time.Second)
for {
if s.closed.Load() {
return io.ErrClosedPipe
}
if _, err := s.ringBuf.Append(f); err == nil {
select {
case s.downNotify <- struct{}{}:
default:
}
return nil
}
if time.Now().After(deadline) {
return io.ErrShortWrite
}
time.Sleep(30 * time.Millisecond)
}
}

func (s *Session) processLocalUplinkFrame(f *protocol.Frame) {
switch f.Cmd {
case protocol.CmdAckSeq:
if ack, err := DecodeUint32(f.Payload); err == nil {
s.ringBuf.Ack(ack)
}

case protocol.CmdOpenStream:
if f.StreamID == 0 {
return
}
st := &egressStream{
id:       f.StreamID,
recvWin:  NewRecvWindow(WindowUpdateThresh),
upNotify: make(chan struct{}, 1),
}

s.streamMu.Lock()
if s.closed.Load() {
s.streamMu.Unlock()
return
}
// 严禁覆盖已有 StreamID，防止孤儿连接与错误投递
if _, exists := s.streams[f.StreamID]; exists {
s.streamMu.Unlock()
return
}
if len(s.streams) >= s.mgr.cfg.MaxStreamsPerSession || !s.mgr.tryAcquireStreamQuota(s.userHash) {
s.streamMu.Unlock()
_ = s.enqueueDownlink(&protocol.Frame{Cmd: protocol.CmdRst, StreamID: f.StreamID})
return
}
s.streams[f.StreamID] = st
s.streamMu.Unlock()

go s.openEgressStream(st, f.Payload)

case protocol.CmdData:
s.streamMu.Lock()
st, ok := s.streams[f.StreamID]
s.streamMu.Unlock()
if !ok {
_ = s.enqueueDownlink(&protocol.Frame{Cmd: protocol.CmdRst, StreamID: f.StreamID})
return
}
if len(f.Payload) == 0 {
return
}
if !st.sendUp(f.Payload) {
s.closeStreamObj(st, true)
}

case protocol.CmdFin:
s.streamMu.Lock()
st, ok := s.streams[f.StreamID]
s.streamMu.Unlock()
if ok {
st.closeUp()
}

case protocol.CmdRst:
s.closeStream(f.StreamID, false)
}
}

func (s *Session) openEgressStream(st *egressStream, rawTarget []byte) {
target, err := protocol.DecodeTargetAddr(rawTarget)
if err != nil {
s.closeStreamObj(st, true)
return
}

// 受控并发拨号信号量，防止海量慢目标连接耗尽 FD 与协程
timer := time.NewTimer(3 * time.Second)
select {
case s.mgr.dialSem <- struct{}{}:
timer.Stop()
case <-timer.C:
s.closeStreamObj(st, true)
return
}

network := "tcp"
if target.NetType == protocol.NetUDP {
network = "udp"
}
addr := net.JoinHostPort(target.Host, strconv.Itoa(int(target.Port)))
conn, err := net.DialTimeout(network, addr, DefaultDialTimeout)
<-s.mgr.dialSem
if err != nil {
s.closeStreamObj(st, true)
return
}

s.streamMu.Lock()
if cur, exists := s.streams[st.id]; !exists || cur != st || s.closed.Load() {
s.streamMu.Unlock()
_ = conn.Close()
return
}
st.netType = target.NetType
st.mu.Lock()
st.conn = conn
st.mu.Unlock()
s.streamMu.Unlock()

go func() {
for {
data, ok := st.popUp()
if !ok {
break
}
n, wErr := conn.Write(data)
if wErr != nil {
s.closeStreamObj(st, true)
return
}
if s.mgr.cfg.OnTraffic != nil {
s.mgr.cfg.OnTraffic(s.userHash, int64(n), 0)
}
if delta := st.recvWin.Consume(n); delta > 0 {
_ = s.enqueueDownlink(&protocol.Frame{
Cmd:      protocol.CmdWindowUpdate,
StreamID: st.id,
Payload:  EncodeUint32(delta),
})
}
}
if target.NetType == protocol.NetUDP {
s.closeStreamObj(st, false)
return
}
if cw, ok := conn.(interface{ CloseWrite() error }); ok {
_ = cw.CloseWrite()
}
}()

s.readTargetLoop(st, conn)
}

func (s *Session) readTargetLoop(st *egressStream, conn net.Conn) {
defer s.closeStreamObj(st, false)

if st.netType == protocol.NetUDP {
// 多分配 1 字节以检测超限 UDP 数据报，避免静默截断损坏应用层包
udpBuf := make([]byte, protocol.MaxPayloadSize+1)
for {
_ = conn.SetReadDeadline(time.Now().Add(s.mgr.cfg.UDPIdleTimeout))
n, err := conn.Read(udpBuf)
if n > 0 {
s.touch()
if n <= protocol.MaxPayloadSize {
payload := make([]byte, n)
copy(payload, udpBuf[:n])
if enqErr := s.enqueueDownlink(&protocol.Frame{
Cmd:      protocol.CmdData,
StreamID: st.id,
Payload:  payload,
}); enqErr != nil {
return
}
if s.mgr.cfg.OnTraffic != nil {
s.mgr.cfg.OnTraffic(s.userHash, 0, int64(n))
}
}
}
if err != nil {
_ = s.enqueueDownlink(&protocol.Frame{Cmd: protocol.CmdFin, StreamID: st.id})
return
}
}
}

smallBuf := make([]byte, 768)
largeBuf := make([]byte, 16384)
pktCount := 0

for {
buf := largeBuf
if pktCount < s.mgr.cfg.Padding.WindowPackets {
buf = smallBuf
}
n, err := conn.Read(buf)
if n > 0 {
pktCount++
s.touch()
payload := make([]byte, n)
copy(payload, buf[:n])

if enqErr := s.enqueueDownlink(&protocol.Frame{
Cmd:      protocol.CmdData,
StreamID: st.id,
Payload:  payload,
}); enqErr != nil {
return
}
// 确认入队成功后再计入下行流量
if s.mgr.cfg.OnTraffic != nil {
s.mgr.cfg.OnTraffic(s.userHash, 0, int64(n))
}
}
if err != nil {
if err == io.EOF {
_ = s.enqueueDownlink(&protocol.Frame{Cmd: protocol.CmdFin, StreamID: st.id})
} else {
_ = s.enqueueDownlink(&protocol.Frame{Cmd: protocol.CmdRst, StreamID: st.id})
}
return
}
}
}

func (s *Session) closeStream(streamID uint32, sendRst bool) {
s.streamMu.Lock()
st, ok := s.streams[streamID]
if ok {
delete(s.streams, streamID)
}
s.streamMu.Unlock()

if !ok {
return
}
s.mgr.releaseStreamQuota(s.userHash)
st.closeUp()
st.closeConn()
if sendRst {
_ = s.enqueueDownlink(&protocol.Frame{Cmd: protocol.CmdRst, StreamID: streamID})
}
}

func (s *Session) closeStreamObj(st *egressStream, sendRst bool) {
s.streamMu.Lock()
cur, ok := s.streams[st.id]
removed := ok && cur == st
if removed {
delete(s.streams, st.id)
}
s.streamMu.Unlock()

if removed {
s.mgr.releaseStreamQuota(s.userHash)
}
st.closeUp()
st.closeConn()
if removed && sendRst {
_ = s.enqueueDownlink(&protocol.Frame{Cmd: protocol.CmdRst, StreamID: st.id})
}
}

func (s *Session) closeAll() {
if !s.closed.CompareAndSwap(false, true) {
return
}
s.downMu.Lock()
if s.downCancel != nil {
s.downCancel()
}
if s.downConn != nil {
_ = s.downConn.Close()
}
s.downMu.Unlock()

s.streamMu.Lock()
all := make([]*egressStream, 0, len(s.streams))
for id, st := range s.streams {
all = append(all, st)
delete(s.streams, id)
}
s.streamMu.Unlock()

for _, st := range all {
s.mgr.releaseStreamQuota(s.userHash)
st.closeUp()
st.closeConn()
}
}