package session

import (
	"context"
	"io"
	"log"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
	"github.com/xiaobaifafa/split-anytls/transport"
)

const (
	DefaultDownlinkBufBytes      = 1024 * 1024 // 单会话下行续传缓冲上限 1MB
	MaxStreamUpQueueBytes        = 1024 * 1024 // 单流上行队列硬上限 1MB
	DefaultMaxGlobalUpBufBytes   = 128 << 20   // 全局上行队列总内存预算 128MB
	DefaultMaxUserUpBufBytes     = 32 << 20    // 单用户上行队列内存预算 32MB
	DefaultMaxGlobalDownBufBytes = 128 << 20   // 全局下行续传总内存预算 128MB
	DefaultSessionIdleTTL        = 90 * time.Second
	DefaultActiveStreamIdleTTL   = 2 * time.Hour
	DefaultDialTimeout           = 8 * time.Second
	DefaultUDPIdleTimeout        = 60 * time.Second
	DefaultMaxSessions           = 4096
	DefaultMaxStreamsPerSession  = 256
	DefaultMaxStreamsPerUser     = 1024
	DefaultMaxGlobalStreams      = 8192
	DefaultMaxConcurrentDials    = 256
)

type TrafficCallback func(userHash [16]byte, upBytes, downBytes int64)
type AuthCallback func(auth *protocol.AuthHeader)
type InvalidDownlinkAckCallback func(sessionID, userHash [16]byte, lastAckSeq uint32, reason string)

type ManagerConfig struct {
	LocalPeerID           uint8
	Mesh                  *transport.PeerMesh
	Padding               protocol.PaddingProfile
	SessionIdle           time.Duration
	UDPIdleTimeout        time.Duration
	DownBufBytes          int
	MaxGlobalUpBufBytes   int64
	MaxUserUpBufBytes     int64
	MaxGlobalDownBufBytes int64
	MaxSessions           int
	MaxStreamsPerSession  int
	MaxStreamsPerUser     int
	MaxGlobalStreams      int
	MaxConcurrentDials    int
	OnTraffic             TrafficCallback
	OnAuth                AuthCallback
	OnInvalidDownlinkAck  InvalidDownlinkAckCallback
}

type Manager struct {
	cfg     ManagerConfig
	mesh    atomic.Pointer[transport.PeerMesh]
	dialSem chan struct{}

	mu       sync.RWMutex
	sessions map[[16]byte]*Session

	quotaMu       sync.Mutex
	globalStreams int
	userStreams   map[[16]byte]int
	globalUpBytes int64
	userUpBytes   map[[16]byte]int64

	globalDownBytes atomic.Int64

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
	if cfg.MaxGlobalUpBufBytes <= 0 {
		cfg.MaxGlobalUpBufBytes = DefaultMaxGlobalUpBufBytes
	}
	if cfg.MaxUserUpBufBytes <= 0 {
		cfg.MaxUserUpBufBytes = DefaultMaxUserUpBufBytes
	}
	if cfg.MaxGlobalDownBufBytes <= 0 {
		cfg.MaxGlobalDownBufBytes = DefaultMaxGlobalDownBufBytes
	}
	if cfg.Padding == (protocol.PaddingProfile{}) {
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
		userUpBytes: make(map[[16]byte]int64),
		stopCh:      make(chan struct{}),
	}
	if cfg.Mesh != nil {
		m.mesh.Store(cfg.Mesh)
	}
	go m.reapIdleLoop()
	return m
}

func (m *Manager) SetMesh(mesh *transport.PeerMesh) {
	m.mesh.Store(mesh)
}

func (m *Manager) BufferUsage() (globalUpBytes, globalDownBytes int64) {
	m.quotaMu.Lock()
	up := m.globalUpBytes
	m.quotaMu.Unlock()
	return up, m.globalDownBytes.Load()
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

func (m *Manager) tryAcquireUpBuf(userHash [16]byte, n int) bool {
	delta := int64(n)
	m.quotaMu.Lock()
	defer m.quotaMu.Unlock()
	if m.globalUpBytes+delta > m.cfg.MaxGlobalUpBufBytes || m.userUpBytes[userHash]+delta > m.cfg.MaxUserUpBufBytes {
		return false
	}
	m.globalUpBytes += delta
	m.userUpBytes[userHash] += delta
	return true
}

func (m *Manager) releaseUpBuf(userHash [16]byte, n int) {
	if n <= 0 {
		return
	}
	delta := int64(n)
	m.quotaMu.Lock()
	m.globalUpBytes -= delta
	if m.globalUpBytes < 0 {
		m.globalUpBytes = 0
	}
	if rem := m.userUpBytes[userHash] - delta; rem <= 0 {
		delete(m.userUpBytes, userHash)
	} else {
		m.userUpBytes[userHash] = rem
	}
	m.quotaMu.Unlock()
}

// RevokeUsers 立即踢出所有已删除或更换 PSK 用户的活跃会话与外网连接
func (m *Manager) RevokeUsers(hashes [][16]byte) int {
	if len(hashes) == 0 {
		return 0
	}
	revokedSet := make(map[[16]byte]struct{}, len(hashes))
	for _, h := range hashes {
		revokedSet[h] = struct{}{}
	}

	var targets []*Session
	m.mu.Lock()
	for id, s := range m.sessions {
		if _, match := revokedSet[s.userHash]; match {
			targets = append(targets, s)
			delete(m.sessions, id)
		}
	}
	m.mu.Unlock()

	for _, s := range targets {
		s.closeAll()
	}
	return len(targets)
}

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
		ringBuf:    NewDownlinkRingBufferWithBudget(m.cfg.DownBufBytes, &m.globalDownBytes, m.cfg.MaxGlobalDownBufBytes),
		downNotify: make(chan struct{}, 1),
		streams:    make(map[uint32]*egressStream),
	}
	s.downWindowRem.Store(int32(m.cfg.Padding.WindowPackets))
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
		sess.attachUplink(conn)

	case protocol.RoleDown:
		sess.attachDownlink(conn, auth.LastAckSeq)

	case protocol.RoleDuplex:
		go sess.attachDownlink(conn, auth.LastAckSeq)
		sess.attachUplink(conn)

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

// attachUplink fences readers with a monotonically increasing connection generation.
func (s *Session) attachUplink(conn net.Conn) {
	s.upMu.Lock()
	if s.closed.Load() { s.upMu.Unlock(); _ = conn.Close(); return }
	gen := s.connGen.Add(1)
	old := s.upConn
	s.upConn, s.upGen = conn, gen
	s.upMu.Unlock()
	if old != nil { _ = old.Close() }
	defer func() {
		s.upMu.Lock()
		if s.upGen == gen { s.upConn = nil }
		s.upMu.Unlock()
		_ = conn.Close()
	}()
	s.mgr.readUplinkLoop(conn, s)
}

func (m *Manager) readUplinkLoop(conn net.Conn, sess *Session) {
	for {
		if sess.closed.Load() {
			return
		}
		f, err := protocol.ReadFrame(conn)
		if err != nil {
			return
		}
		if sess.closed.Load() {
			return
		}
		if f.Cmd == protocol.CmdDrainConn {
			return
		}
		if f.Cmd == protocol.CmdPaddingSync {
			sess.touch()
			if f.TargetPeer != 0 && f.TargetPeer != m.cfg.LocalPeerID {
				if mesh := m.mesh.Load(); mesh != nil {
					_ = mesh.Forward(sess.id, sess.userHash, f)
				}
			}
			continue
		}
		sess.touch()

		if f.TargetPeer != 0 && f.TargetPeer != m.cfg.LocalPeerID {
			if mesh := m.mesh.Load(); mesh != nil {
				if err := mesh.Forward(sess.id, sess.userHash, f); err != nil {
					// OPEN_STREAM delivery is confirmed end-to-end by the
					// zero-delta WINDOW_UPDATE. A local RST here could race a
					// partially delivered frame and reject a stream that the
					// remote peer has already accepted; let the client retry
					// the same StreamID instead.
					if f.StreamID != 0 && f.Cmd != protocol.CmdOpenStream {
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
			now := time.Now()
			cutoff := now.Add(-m.cfg.SessionIdle).UnixNano()
			activeIdle := m.cfg.SessionIdle
			if activeIdle < DefaultActiveStreamIdleTTL {
				activeIdle = DefaultActiveStreamIdleTTL
			}
			activeCutoff := now.Add(-activeIdle).UnixNano()
			var expired []*Session

			m.mu.Lock()
			for id, s := range m.sessions {
				limit := cutoff
				if s.hasActiveStreams() && s.hasAttachedDownlink() {
					limit = activeCutoff
				}
				if s.lastActive.Load() < limit {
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

	ringBuf       *DownlinkRingBuffer
	downNotify    chan struct{}
	downWindowRem atomic.Int32
	downWindowGen atomic.Uint64

	connGen atomic.Uint64

	upMu   sync.Mutex
	upConn net.Conn
	upGen  uint64

	downMu     sync.Mutex
	downCancel context.CancelFunc
	downConn   net.Conn
	downGen    uint64

	streamMu sync.Mutex
	streams  map[uint32]*egressStream
}

type egressStream struct {
	id      uint32
	netType uint8
	recvWin *RecvWindow

	mu         sync.Mutex
	conn       net.Conn
	recvCredit int // 服务端强制执行的单流接收信用窗口
	upQueue    [][]byte
	upQueuedB  int
	upNotify   chan struct{}
	upClosed   bool
}

// sendUp 在入队前强制校验单流接收信用窗、单流上限及单用户/全局上行缓冲预算
func (st *egressStream) sendUp(data []byte, mgr *Manager, userHash [16]byte) bool {
	st.mu.Lock()
	if st.upClosed || len(data) > st.recvCredit || st.upQueuedB+len(data) > MaxStreamUpQueueBytes {
		st.mu.Unlock()
		return false
	}
	if !mgr.tryAcquireUpBuf(userHash, len(data)) {
		st.mu.Unlock()
		return false
	}
	st.recvCredit -= len(data)
	st.upQueue = append(st.upQueue, data)
	st.upQueuedB += len(data)
	st.mu.Unlock()

	select {
	case st.upNotify <- struct{}{}:
	default:
	}
	return true
}

func (st *egressStream) addRecvCredit(delta uint32) {
	st.mu.Lock()
	st.recvCredit += int(delta)
	st.mu.Unlock()
}

// popUp transfers a queued chunk to the writer without releasing its byte
// reservation. The writer owns that reservation until Conn.Write returns.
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

// writeUpstreamChunk releases the reservation exactly once, after the write
// completes or fails. closeAndDiscardUp only releases chunks still in the queue.
func writeUpstreamChunk(conn net.Conn, data []byte, mgr *Manager, userHash [16]byte) (int, error) {
	defer mgr.releaseUpBuf(userHash, len(data))
	n, err := conn.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	return n, err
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

// closeAndDiscardUp 在流销毁时清空尚未写出的上行缓冲并精确归还全局字节预算
func (st *egressStream) closeAndDiscardUp(mgr *Manager, userHash [16]byte) {
	st.mu.Lock()
	freed := st.upQueuedB
	for i := range st.upQueue {
		st.upQueue[i] = nil
	}
	st.upQueue = nil
	st.upQueuedB = 0
	if !st.upClosed {
		st.upClosed = true
		select {
		case st.upNotify <- struct{}{}:
		default:
		}
	}
	st.mu.Unlock()

	if freed > 0 {
		mgr.releaseUpBuf(userHash, freed)
	}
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

func (s *Session) hasActiveStreams() bool {
	s.streamMu.Lock()
	n := len(s.streams)
	s.streamMu.Unlock()
	return n > 0
}

func (s *Session) hasAttachedDownlink() bool {
	s.downMu.Lock()
	attached := s.downConn != nil
	s.downMu.Unlock()
	return attached
}

func (s *Session) attachDownlink(conn net.Conn, lastAckSeq uint32) {
	if s.closed.Load() {
		_ = conn.Close()
		return
	}
	s.touch()
	ctx, cancel := context.WithCancel(context.Background())

	s.downMu.Lock()
	if s.closed.Load() {
		s.downMu.Unlock()
		cancel()
		_ = conn.Close()
		return
	}
	sentSeq, validAck, rejectReason := s.ringBuf.ValidateAndAckDetailed(lastAckSeq)
	if !validAck {
		s.downMu.Unlock()
		if s.mgr.cfg.OnInvalidDownlinkAck != nil {
			s.mgr.cfg.OnInvalidDownlinkAck(s.id, s.userHash, lastAckSeq, rejectReason)
		} else {
			log.Printf("session: rejected downlink attach session_id=%x user_hash=%x lastAckSeq=%d reason=%s", s.id, s.userHash, lastAckSeq, rejectReason)
		}
		cancel()
		_ = conn.Close()
		return
	}
	gen := s.connGen.Add(1)
	oldConn, oldCancel := s.downConn, s.downCancel
	s.downGen, s.downCancel, s.downConn = gen, cancel, conn
	// Account for already-queued frames that will be replayed through the new
	// Shaper so downWindowRem stays aligned with the new connection's window.
	pendingReplay := s.ringBuf.CountAfter(sentSeq)
	initRem := s.mgr.cfg.Padding.WindowPackets - pendingReplay
	if initRem < 0 {
		initRem = 0
	}
	s.downWindowGen.Add(1)
	s.downWindowRem.Store(int32(initRem))
	s.downMu.Unlock()
	if oldCancel != nil { oldCancel() }
	if oldConn != nil { _ = oldConn.Close() }

	defer func() {
		s.downMu.Lock()
		if s.downGen == gen { s.downConn, s.downCancel = nil, nil }
		s.downMu.Unlock()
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

// reserveDownWindow atomically reserves up to want packets from the current
// downlink shaping window so concurrent streams cannot oversubscribe it.
func (s *Session) reserveDownWindow(want int) int {
	if want <= 0 {
		return 0
	}
	for {
		cur := s.downWindowRem.Load()
		if cur <= 0 {
			return 0
		}
		take := int32(want)
		if take > cur {
			take = cur
		}
		if s.downWindowRem.CompareAndSwap(cur, cur-take) {
			return int(take)
		}
	}
}

func (s *Session) refundDownWindow(gen uint64, n int) {
	if n <= 0 || s.downWindowGen.Load() != gen {
		return
	}
	maxWin := int32(s.mgr.cfg.Padding.WindowPackets)
	for {
		if s.downWindowGen.Load() != gen {
			return
		}
		cur := s.downWindowRem.Load()
		next := cur + int32(n)
		if next > maxWin {
			next = maxWin
		}
		if next == cur || s.downWindowRem.CompareAndSwap(cur, next) {
			return
		}
	}
}

// enqueueDownlinkTCPData splits TCP downlink payloads according to the active
// PaddingProfile BEFORE RingBuffer sequence assignment and commits all resulting
// fragments atomically so each fragment receives a unique monotonic Seq without
// risking partial-write TCP truncation.
func (s *Session) enqueueDownlinkTCPData(streamID uint32, payload []byte) (int, error) {
	if len(payload) == 0 {
		return 0, nil
	}
	pad := s.mgr.cfg.Padding
	var chunks [][]byte
	if pad.MaxSplit >= protocol.MinValidSplitSize && len(payload) > pad.MaxSplit {
		if !pad.StopAfterWindow {
			chunks = protocol.SplitPayloadLimited(payload, pad, 0)
		} else if s.downWindowRem.Load() > 0 {
			gen := s.downWindowGen.Load()
			if reserved := s.reserveDownWindow(pad.WindowPackets); reserved > 0 {
				chunks = protocol.SplitPayloadLimited(payload, pad, reserved)
				if len(chunks) < reserved {
					s.refundDownWindow(gen, reserved-len(chunks))
				}
			} else {
				chunks = [][]byte{payload}
			}
		} else {
			chunks = [][]byte{payload}
		}
	} else {
		if pad.StopAfterWindow && s.downWindowRem.Load() > 0 {
			s.reserveDownWindow(1)
		}
		chunks = [][]byte{payload}
	}

	frames := make([]*protocol.Frame, len(chunks))
	for i, chunk := range chunks {
		frames[i] = &protocol.Frame{
			Cmd:      protocol.CmdData,
			StreamID: streamID,
			Payload:  chunk,
		}
	}
	if err := s.enqueueDownlinkBatch(frames); err != nil {
		return 0, err
	}
	return len(payload), nil
}

func (s *Session) enqueueDownlinkBatch(frames []*protocol.Frame) error {
	if len(frames) == 0 {
		return nil
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if s.closed.Load() {
			return io.ErrClosedPipe
		}
		if _, err := s.ringBuf.AppendBatch(frames); err == nil {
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

func (s *Session) enqueueDownlink(f *protocol.Frame) error {
	if s.mgr.cfg.Padding.StopAfterWindow && s.downWindowRem.Load() > 0 {
		s.reserveDownWindow(1)
	}
	return s.enqueueDownlinkBatch([]*protocol.Frame{f})
}

// failStreamOnDownlinkError tears down st after an unrecoverable downlink queue
// failure and guarantees the client observes either a CmdRst or a closed session
// rather than hanging indefinitely.
func (s *Session) failStreamOnDownlinkError(st *egressStream) {
	s.closeStreamObj(st, false)
	if s.closed.Load() {
		return
	}
	if _, err := s.ringBuf.Append(&protocol.Frame{
		Cmd:      protocol.CmdRst,
		StreamID: st.id,
	}); err == nil {
		select {
		case s.downNotify <- struct{}{}:
		default:
		}
		return
	}
	s.closeAll()
}

func (s *Session) processLocalUplinkFrame(f *protocol.Frame) {
	if s.closed.Load() {
		return
	}
	switch f.Cmd {
	case protocol.CmdPaddingSync:
		s.touch()

	case protocol.CmdAckSeq:
		ack, err := DecodeUint32(f.Payload)
		if err != nil {
			s.closeAll()
			return
		}
		if _, ok, reason := s.ringBuf.ValidateAndAckDetailed(ack); !ok {
			// Delayed out-of-order ACK from the slower uplink peer during a
			// downlink reconnect must not kill an otherwise healthy session.
			if reason == "ack_rollback" {
				return
			}
			s.closeAll()
			return
		}

	case protocol.CmdOpenStream:
		if f.StreamID == 0 {
			return
		}
		st := &egressStream{
			id:         f.StreamID,
			recvWin:    NewRecvWindow(WindowUpdateThresh),
			recvCredit: int(DefaultStreamWindow),
			upNotify:   make(chan struct{}, 1),
		}

		s.streamMu.Lock()
		if s.closed.Load() {
			s.streamMu.Unlock()
			return
		}
		if _, exists := s.streams[f.StreamID]; exists {
			s.streamMu.Unlock()
			// A retransmitted OPEN_STREAM uses the same StreamID. Re-ack it
			// instead of silently dropping it when the original ACK was lost.
			_ = s.enqueueDownlink(&protocol.Frame{
				Cmd:      protocol.CmdWindowUpdate,
				StreamID: f.StreamID,
				Payload:  EncodeUint32(0),
			})
			return
		}
		if len(s.streams) >= s.mgr.cfg.MaxStreamsPerSession || !s.mgr.tryAcquireStreamQuota(s.userHash) {
			s.streamMu.Unlock()
			_ = s.enqueueDownlink(&protocol.Frame{Cmd: protocol.CmdRst, StreamID: f.StreamID})
			return
		}
		s.streams[f.StreamID] = st
		s.streamMu.Unlock()

		// Zero-delta WINDOW_UPDATE is the OPEN_STREAM acceptance ACK. It is
		// queued before dialing so the client can distinguish delivery from
		// a successful local TCP write, including when the target is slow.
		if err := s.enqueueDownlink(&protocol.Frame{
			Cmd:      protocol.CmdWindowUpdate,
			StreamID: f.StreamID,
			Payload:  EncodeUint32(0),
		}); err != nil {
			s.closeStreamObj(st, true)
			return
		}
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
		if !st.sendUp(f.Payload, s.mgr, s.userHash) {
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
			n, wErr := writeUpstreamChunk(conn, data, s.mgr, s.userHash)
			if wErr != nil {
				s.closeStreamObj(st, true)
				return
			}
			if s.mgr.cfg.OnTraffic != nil {
				s.mgr.cfg.OnTraffic(s.userHash, int64(n), 0)
			}
			if delta := st.recvWin.Consume(n); delta > 0 {
				// 先归还服务端接收信用窗，再下发 WINDOW_UPDATE，杜绝正常流误杀
				st.addRecvCredit(delta)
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
						s.failStreamOnDownlinkError(st)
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

	buf := make([]byte, 16384)

	for {
		n, err := conn.Read(buf)
		if n > 0 {
			s.touch()
			payload := make([]byte, n)
			copy(payload, buf[:n])

			written, enqErr := s.enqueueDownlinkTCPData(st.id, payload)
			if written > 0 && s.mgr.cfg.OnTraffic != nil {
				s.mgr.cfg.OnTraffic(s.userHash, 0, int64(written))
			}
			if enqErr != nil {
				s.failStreamOnDownlinkError(st)
				return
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
	st.closeAndDiscardUp(s.mgr, s.userHash)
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
	st.closeAndDiscardUp(s.mgr, s.userHash)
	st.closeConn()
	if removed && sendRst {
		_ = s.enqueueDownlink(&protocol.Frame{Cmd: protocol.CmdRst, StreamID: st.id})
	}
}

func (s *Session) closeAll() {
	if !s.closed.CompareAndSwap(false, true) {
		return
	}
	s.upMu.Lock()
	if s.upConn != nil { _ = s.upConn.Close(); s.upConn = nil }
	s.upMu.Unlock()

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
		st.closeAndDiscardUp(s.mgr, s.userHash)
		st.closeConn()
	}
	s.ringBuf.Clear()
}
