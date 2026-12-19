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
	DefaultDownlinkBufBytes = 1024 * 1024 // 单会话下行续传缓冲上限 1MB
	DefaultSessionIdleTTL   = 90 * time.Second
	DefaultDialTimeout      = 8 * time.Second
)

type TrafficCallback func(userHash [16]byte, upBytes, downBytes int64)

type ManagerConfig struct {
	LocalPeerID  uint8 // 0x01=PeerA, 0x02=PeerB
	Mesh         *transport.PeerMesh
	Padding      protocol.PaddingProfile
	SessionIdle  time.Duration
	DownBufBytes int
	OnTraffic    TrafficCallback // 落地端精准计费回调（可选）
}

// Manager 服务端核心状态机：管理所有逻辑会话、外网流与跨机内网缝合
type Manager struct {
	cfg      ManagerConfig
	mu       sync.RWMutex
	sessions map[[16]byte]*Session
	stopCh   chan struct{}
}

func NewManager(cfg ManagerConfig) *Manager {
	if cfg.SessionIdle <= 0 {
		cfg.SessionIdle = DefaultSessionIdleTTL
	}
	if cfg.DownBufBytes <= 0 {
		cfg.DownBufBytes = DefaultDownlinkBufBytes
	}
	if cfg.Padding.WindowPackets == 0 {
		cfg.Padding = protocol.DefaultPaddingProfile()
	}
	m := &Manager{
		cfg:      cfg,
		sessions: make(map[[16]byte]*Session),
		stopCh:   make(chan struct{}),
	}
	go m.reapIdleLoop()
	return m
}

func (m *Manager) getOrCreateSession(sessionID, userHash [16]byte) *Session {
	m.mu.Lock()
	defer m.mu.Unlock()

	if s, ok := m.sessions[sessionID]; ok {
		s.touch()
		return s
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
	return s
}

// HandleClientConn 接管已通过 PeekAuthOrFallback 校验的物理 TLS 连接
func (m *Manager) HandleClientConn(conn net.Conn, auth *protocol.AuthHeader) {
	sess := m.getOrCreateSession(auth.SessionID, auth.UserHash)

	switch auth.Role {
	case protocol.RoleUp:
		defer conn.Close()
		m.readUplinkLoop(conn, sess)

	case protocol.RoleDown:
		// 下行连接只做单向数据泵出，支持新连接无缝接管与 LastAckSeq 续传
		sess.attachDownlink(conn, auth.LastAckSeq)

	case protocol.RoleDuplex:
		// 单机兜底双工模式：同一物理连接同时承担上行读与下行写
		go sess.attachDownlink(conn, auth.LastAckSeq)
		defer conn.Close()
		m.readUplinkLoop(conn, sess)
	}
}

// HandleMeshFrame 接收对端节点通过 WireGuard 内网转发来的上行帧
func (m *Manager) HandleMeshFrame(sessionID, userHash [16]byte, f *protocol.Frame) {
	sess := m.getOrCreateSession(sessionID, userHash)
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
			// 客户端主动触发物理连接轮换，平滑退出当前连接但不销毁逻辑会话
			return
		}

		// 若目标落地节点不是本机，直接零状态经 WireGuard 透传给对端
		if f.TargetPeer != 0 && f.TargetPeer != m.cfg.LocalPeerID && m.cfg.Mesh != nil {
			if err := m.cfg.Mesh.Forward(sess.id, sess.userHash, f); err != nil {
				if f.StreamID != 0 {
					_ = sess.enqueueDownlink(&protocol.Frame{
						Cmd:      protocol.CmdRst,
						StreamID: f.StreamID,
					})
				}
			}
			continue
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
}

// Session 单个逻辑会话（跨物理连接持久化，负责落地外网流与下行续传）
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
	recvWin *RecvWindow

	mu       sync.Mutex
	conn     net.Conn
	upCh     chan []byte
	upClosed bool
}

func (st *egressStream) sendUp(data []byte) (accepted bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.upClosed {
		return false
	}
	select {
	case st.upCh <- data:
		return true
	default:
		return false
	}
}

func (st *egressStream) closeUp() {
	st.mu.Lock()
	if !st.upClosed {
		st.upClosed = true
		close(st.upCh)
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

// attachDownlink 绑定并接管当前会话的下行物理连接（阻塞直到被新连接替换或断线）
func (s *Session) attachDownlink(conn net.Conn, lastAckSeq uint32) {
	s.touch()
	s.ringBuf.Ack(lastAckSeq)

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
	sentSeq := lastAckSeq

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

// enqueueDownlink 将下行帧压入环形重传缓冲并唤醒下行连接；若短暂拥塞则等待客户端换链/ACK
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
		// 立即注册流并挂载 upCh，解决拨号未完成时首包 CmdData 到达的异步竞态
		st := &egressStream{
			id:      f.StreamID,
			recvWin: NewRecvWindow(WindowUpdateThresh),
			upCh:    make(chan []byte, 128),
		}
		s.streamMu.Lock()
		if s.closed.Load() {
			s.streamMu.Unlock()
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
			// 超出信用窗口缓冲上限或流已关闭，强制断开防 OOM
			s.closeStream(f.StreamID, true)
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
		s.closeStream(st.id, true)
		return
	}

	network := "tcp"
	if target.NetType == protocol.NetUDP {
		network = "udp"
	}
	addr := net.JoinHostPort(target.Host, strconv.Itoa(int(target.Port)))
	conn, err := net.DialTimeout(network, addr, DefaultDialTimeout)
	if err != nil {
		s.closeStream(st.id, true)
		return
	}

	s.streamMu.Lock()
	if _, exists := s.streams[st.id]; !exists || s.closed.Load() {
		s.streamMu.Unlock()
		_ = conn.Close()
		return
	}
	st.mu.Lock()
	st.conn = conn
	st.mu.Unlock()
	s.streamMu.Unlock()

	// 独立写协程消费 upCh，避免慢目标站点阻塞同一会话下的其他并发流
	go func() {
		for data := range st.upCh {
			n, wErr := conn.Write(data)
			if wErr != nil {
				s.closeStream(st.id, true)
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
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	s.readTargetLoop(st, conn)
}

func (s *Session) readTargetLoop(st *egressStream, conn net.Conn) {
	defer s.closeStream(st.id, false)

	// 前 16 次读取使用小块，保证首窗内每帧直接 1:1 映射 Seq 并叠加动态填充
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

			if s.mgr.cfg.OnTraffic != nil {
				s.mgr.cfg.OnTraffic(s.userHash, 0, int64(n))
			}
			if enqErr := s.enqueueDownlink(&protocol.Frame{
				Cmd:      protocol.CmdData,
				StreamID: st.id,
				Payload:  payload,
			}); enqErr != nil {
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
	st.closeUp()
	st.closeConn()
	if sendRst {
		_ = s.enqueueDownlink(&protocol.Frame{Cmd: protocol.CmdRst, StreamID: streamID})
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
		st.closeUp()
		st.closeConn()
	}
}
