package client

import (
	"context"
	"crypto/rand"
	"crypto/tls"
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
	Addr       string // 例如 "127.0.0.1:18443"
	ServerName string // TLS SNI
}

type ClientConfig struct {
	PSK                []byte
	PeerA              PeerEndpoint
	PeerB              PeerEndpoint
	TLSInsecure        bool          // 仅本地自签 demo 联调时设 true，生产环境必须 false
	DownRotateBytes    int64         // 下行物理连接换链字节阈值（默认 16MB）
	DownRotateDuration time.Duration // 下行物理连接换链时间阈值（默认 3 分钟）
	UpRotateBytes      int64         // 上行物理连接换链字节阈值（默认 4MB）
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

	upMu      sync.Mutex
	upConn    net.Conn
	upShaper  *protocol.Shaper
	upBytes   int64
	upCreated time.Time
}

func NewSplitClient(cfg ClientConfig) (*SplitClient, error) {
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
	sched.peerAAlive.Store(cfg.PeerA.Addr != "")
	sched.peerBAlive.Store(cfg.PeerB.Addr != "")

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
		c.peers[PeerA] = &peerChannel{ep: cfg.PeerA, client: c}
		go c.downlinkLoop(c.peers[PeerA])
	}
	if cfg.PeerB.Addr != "" {
		c.peers[PeerB] = &peerChannel{ep: cfg.PeerB, client: c}
		go c.downlinkLoop(c.peers[PeerB])
	}
	go c.ackFlushLoop()
	return c, nil
}

func (c *SplitClient) setPeerAlive(id PeerID, alive bool) {
	if id == PeerA {
		c.sched.peerAAlive.Store(alive)
	} else if id == PeerB {
		c.sched.peerBAlive.Store(alive)
	}
}

func (c *SplitClient) dialTLS(ep PeerEndpoint, role uint8, lastAckSeq uint32) (net.Conn, error) {
	tlsCfg := &tls.Config{
		ServerName:         ep.ServerName,
		InsecureSkipVerify: c.cfg.TLSInsecure,
		MinVersion:         tls.VersionTLS13,
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", ep.Addr, tlsCfg)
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

// downlinkLoop 维护到指定 Peer 的纯下行连接，支持达阈值无缝换链与断线重放续传
func (c *SplitClient) downlinkLoop(p *peerChannel) {
	backoff := 200 * time.Millisecond
	for {
		if c.ctx.Err() != nil {
			return
		}
		lastSeq := p.lastRecvSeq.Load()
		conn, err := c.dialTLS(p.ep, protocol.RoleDown, lastSeq)
		if err != nil {
			c.setPeerAlive(p.ep.ID, false)
			select {
			case <-c.ctx.Done():
				return
			case <-time.After(backoff):
				if backoff < 3*time.Second {
					backoff *= 2
				}
				continue
			}
		}

		backoff = 200 * time.Millisecond
		c.setPeerAlive(p.ep.ID, true)

		connStart := time.Now()
		var recvBytes int64
		unackedCount := 0

		for {
			_ = conn.SetReadDeadline(time.Now().Add(45 * time.Second))
			f, err := protocol.ReadFrame(conn)
			if err != nil {
				_ = conn.Close()
				break
			}

			// 序号去重（防换链重放时重复投递）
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

			// 触发短周期换链：主动断开并用当前 lastRecvSeq 重建新 TLS 连接，服务端环形缓冲零丢包续传
			if recvBytes >= c.cfg.DownRotateBytes || time.Since(connStart) >= c.cfg.DownRotateDuration {
				c.sendAckForPeer(p)
				_ = conn.Close()
				break
			}
		}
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

// sendUplink 通过指定入口 Peer 的纯上行连接发送帧，带动态整形与自动换链
func (c *SplitClient) sendUplink(uplinkID PeerID, f *protocol.Frame) error {
	p, ok := c.peers[uplinkID]
	if !ok {
		return errors.New("client: uplink peer not configured")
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
		if err := p.upShaper.WriteShaped(p.upConn, f); err != nil {
			_ = p.upConn.Close()
			p.upConn = nil
			continue
		}
		p.upBytes += int64(len(f.Payload) + protocol.FrameHeaderSize)
		return nil
	}
	return errors.New("client: uplink write failed after retry")
}

// sendAckForPeer 通过对端上行通道把 ACK 捎带给落地机，保证下行连接 100% 纯下载
func (c *SplitClient) sendAckForPeer(egress *peerChannel) {
	seq := egress.lastRecvSeq.Load()
	if seq == 0 || seq == egress.lastAckedSeq.Load() {
		return
	}
	// 优先走另一个 Peer 的上行通道转发过去；若对端离线则退化走本 Peer 上行
	uplinkID := PeerB
	if egress.ep.ID == PeerB {
		uplinkID = PeerA
	}
	if _, exists := c.peers[uplinkID]; !exists || !c.isAlive(uplinkID) {
		uplinkID = egress.ep.ID
	}

	err := c.sendUplink(uplinkID, &protocol.Frame{
		Cmd:        protocol.CmdAckSeq,
		TargetPeer: uint8(egress.ep.ID),
		Payload:    session.EncodeUint32(seq),
	})
	if err == nil {
		egress.lastAckedSeq.Store(seq)
	}
}

func (c *SplitClient) isAlive(id PeerID) bool {
	if id == PeerA {
		return c.sched.peerAAlive.Load()
	}
	return c.sched.peerBAlive.Load()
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

// DialStream 依据主域粘性选择上行入口与落地出口，打开逻辑代理流
func (c *SplitClient) DialStream(ctx context.Context, netType uint8, host string, port uint16) (*ClientStream, PeerID, PeerID, error) {
	uplink, egress, _ := c.sched.SelectPath(extractRootDomain(host))

	addrBytes, err := (protocol.TargetAddr{
		NetType: netType,
		Host:    host,
		Port:    port,
	}).Encode()
	if err != nil {
		return nil, 0, 0, err
	}

	id := c.nextStreamID.Add(1)
	st := &ClientStream{
		id:      id,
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
	})
	if err != nil {
		c.removeStream(id)
		return nil, 0, 0, err
	}
	return st, uplink, egress, nil
}

func (c *SplitClient) removeStream(id uint32) {
	c.streamMu.Lock()
	delete(c.streams, id)
	c.streamMu.Unlock()
}

func (c *SplitClient) Close() {
	c.cancel()
	for _, p := range c.peers {
		p.upMu.Lock()
		if p.upConn != nil {
			_ = p.upConn.Close()
		}
		p.upMu.Unlock()
	}
}

// ClientStream 实现了 io.ReadWriteCloser，可直接与 SOCKS5 / TUN 桥接
type ClientStream struct {
	id      uint32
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
		if n < len(chunk) {
			s.pending = chunk[n:]
		}
		return n, nil
	default:
	}

	select {
	case chunk := <-s.readCh:
		n := copy(p, chunk)
		if n < len(chunk) {
			s.pending = chunk[n:]
		}
		return n, nil
	case <-s.doneCh:
		select {
		case chunk := <-s.readCh:
			n := copy(p, chunk)
			if n < len(chunk) {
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
		})
		if err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

func (s *ClientStream) Close() error {
	_ = s.client.sendUplink(s.uplink, &protocol.Frame{
		Cmd:        protocol.CmdFin,
		TargetPeer: uint8(s.egress),
		StreamID:   s.id,
	})
	s.closeRemote(io.EOF)
	return nil
}

// extractRootDomain 提取主域名做粘性哈希（如 api.openai.com -> openai.com）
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
