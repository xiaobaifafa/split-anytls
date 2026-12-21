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

var errModeSwitched = errors.New("client: peer mode switched during duplex wait")

const openStreamAckTimeout = 3 * time.Second

func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

// armWriteCancellation interrupts a blocked socket write when either request
// or client lifetime is cancelled, and waits for an in-flight callback on stop.
func armWriteCancellation(ctx context.Context, conn net.Conn) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetWriteDeadline(time.Now())
		close(done)
	})
	return func() {
		if !stop() {
			<-done
		}
	}
}

type PeerEndpoint struct {
	ID           PeerID
	Addr         string
	ServerName   string
	ServerNames  []string
	SecurityMode string
	Fingerprint  string
	TLSInsecure  *bool
	PublicKey    string
	ShortID      string
	ShortIDs     []string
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
	Policy             *protocol.SplitPolicy
	PeerDialer         PeerDialerFunc
}

type SplitClient struct {
	cfg          ClientConfig
	policy       *protocol.SplitPolicy
	userHash     [16]byte
	sessionMu   sync.RWMutex
	ackResetMu  sync.Mutex
	sessionEpoch atomic.Uint64
	sessionID    [16]byte
	sched        *PeerScheduler
	nextStreamID atomic.Uint32

	peers map[PeerID]*peerChannel

	streamMu sync.RWMutex
	streams  map[uint32]*ClientStream

	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	wg        sync.WaitGroup
}

type peerChannel struct {
	ep           PeerEndpoint
	client       *SplitClient
	lastRecvSeq  atomic.Uint32
	lastAckedSeq atomic.Uint32
	nextGen      atomic.Uint64

	connMu     sync.Mutex
	closed     bool
	activeConn net.Conn
	activeRole uint8
	activeGen  uint64

	upMu            sync.Mutex
	upClosed        bool
	upConn          net.Conn
	upShaper        *protocol.Shaper
	upBytes         int64
	upCreated       time.Time
	upRotateBytes   int64
	upRotateDur     time.Duration
	upIdleDur       time.Duration
	upLastData      time.Time
	upNextKeepalive time.Time
	upIsDuplex      bool
	upDraining      bool
	upGen           uint64
	duplexWaitCh    chan struct{}
}

func NewSplitClient(cfg ClientConfig) (*SplitClient, error) {
	if cfg.Fingerprint == "" {
		cfg.Fingerprint = FingerprintChrome
	}
	if _, err := ResolveClientHelloID(cfg.Fingerprint); err != nil {
		return nil, err
	}
	var policy *protocol.SplitPolicy
	if cfg.Policy != nil {
		policy = cfg.Policy.Clone()
	} else {
		// Preserve the legacy deterministic scheduler and disabled keepalive
		// when callers have not opted into an explicit SplitPolicy.
		policy = protocol.DefaultSplitPolicy()
		policy.Scheduler.RoleMode = RoleModeStickyDaily
		disabled := false
		policy.KeepalivePad.Enabled = &disabled
		policy.Rotation.IdleRotateSecRange = protocol.IntRange{45, 45}
		if cfg.DownRotateBytes > 0 {
			policy.Rotation.DownRotateBytesRange = protocol.Int64Range{cfg.DownRotateBytes, cfg.DownRotateBytes}
		}
		if cfg.DownRotateDuration > 0 {
			sec := int(cfg.DownRotateDuration / time.Second)
			if sec <= 0 {
				sec = 1
			}
			policy.Rotation.DownRotateSecRange = protocol.IntRange{sec, sec}
			policy.Rotation.UpRotateSecRange = protocol.IntRange{sec, sec}
		}
		if cfg.UpRotateBytes > 0 {
			policy.Rotation.UpRotateBytesRange = protocol.Int64Range{cfg.UpRotateBytes, cfg.UpRotateBytes}
		}
		if cfg.Padding != (protocol.PaddingProfile{}) {
			policy.Padding = cfg.Padding
		}
	}
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	cfg.Padding = policy.Padding

	var sid, salt [16]byte
	if _, err := rand.Read(sid[:]); err != nil {
		return nil, err
	}
	_, _ = rand.Read(salt[:])

	sched := NewPeerScheduler(salt, policy.Scheduler.RoleMode, policy.Scheduler.UDPStickyEnabled())
	sched.SetPeerAlive(PeerA, cfg.PeerA.Addr != "")
	sched.SetPeerAlive(PeerB, cfg.PeerB.Addr != "")

	ctx, cancel := context.WithCancel(context.Background())
	c := &SplitClient{
		cfg:       cfg,
		policy:    policy,
		userHash:  protocol.DeriveUserHash(cfg.PSK),
		sessionID: sid,
		sched:     sched,
		peers:     make(map[PeerID]*peerChannel),
		streams:   make(map[uint32]*ClientStream),
		ctx:       ctx,
		cancel:    cancel,
	}

	if cfg.PeerA.Addr != "" {
		c.peers[PeerA] = &peerChannel{ep: cfg.PeerA, client: c, duplexWaitCh: make(chan struct{})}
		c.wg.Add(1)
		go c.downlinkLoop(c.peers[PeerA])
	}
	if cfg.PeerB.Addr != "" {
		c.peers[PeerB] = &peerChannel{ep: cfg.PeerB, client: c, duplexWaitCh: make(chan struct{})}
		c.wg.Add(1)
		go c.downlinkLoop(c.peers[PeerB])
	}
	c.wg.Add(2)
	go c.ackFlushLoop()
	go c.uplinkMaintenanceLoop()
	return c, nil
}

func (c *SplitClient) sampleKeepaliveInterval() time.Duration {
	return time.Duration(c.policy.KeepalivePad.IntervalSecRange.Sample()) * time.Second
}

// initUplinkStateLocked samples all per-connection thresholds once. Caller holds upMu.
func (c *SplitClient) initUplinkStateLocked(p *peerChannel, now time.Time) {
	p.upBytes = 0
	p.upCreated = now
	p.upLastData = now
	p.upRotateBytes = c.policy.Rotation.UpRotateBytesRange.Sample()
	p.upRotateDur = time.Duration(c.policy.Rotation.UpRotateSecRange.Sample()) * time.Second
	p.upIdleDur = time.Duration(c.policy.Rotation.IdleRotateSecRange.Sample()) * time.Second
	if c.policy.KeepalivePad.IsEnabled() {
		p.upNextKeepalive = now.Add(c.sampleKeepaliveInterval())
	} else {
		p.upNextKeepalive = time.Time{}
	}
}

func jitterDelay(base time.Duration) time.Duration {
	extra := time.Duration(randIntN(int(base/3 + 1)))
	return base + extra
}

func drainAndCloseConn(ctx context.Context, conn net.Conn) {
	if conn == nil {
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	stopCancel := armWriteCancellation(ctx, conn)
	_ = protocol.WriteFrame(conn, &protocol.Frame{Cmd: protocol.CmdDrainConn})
	stopCancel()
	_ = conn.Close()
}

func (c *SplitClient) IsDuplexMode() bool {
	return c.sched.IsSinglePeer(PeerA) || c.sched.IsSinglePeer(PeerB)
}

func (c *SplitClient) setPeerAlive(id PeerID, alive bool) {
	changed := c.sched.SetPeerAlive(id, alive)
	if !changed {
		return
	}
	otherID := PeerB
	if id == PeerB {
		otherID = PeerA
	}
	if other, ok := c.peers[otherID]; ok && c.sched.IsAlive(otherID) {
		other.triggerRoleRefresh()
	}
}

// invalidateUpConnIf atomically detaches only the connection used by the
// unacknowledged OPEN_STREAM, then closes it outside the locks.
func (p *peerChannel) invalidateUpConnIf(conn net.Conn) {
	if conn == nil {
		return
	}
	p.upMu.Lock()
	if p.upConn != conn {
		p.upMu.Unlock()
		return
	}
	p.upConn = nil
	p.upShaper = nil
	p.upIsDuplex = false
	p.upDraining = false
	p.upMu.Unlock()

	p.connMu.Lock()
	if p.activeConn == conn {
		p.activeConn = nil
		p.activeRole = 0
	}
	p.connMu.Unlock()
	_ = conn.Close()
}

func (p *peerChannel) hasActiveDuplex(conn net.Conn, gen uint64) bool {
	p.upMu.Lock()
	ok := p.upConn == conn && p.upIsDuplex && p.upGen == gen && !p.upDraining && !p.upClosed
	p.upMu.Unlock()
	return ok
}

func (p *peerChannel) drainDuplexConn(conn net.Conn, gen uint64) {
	p.upMu.Lock()
	detached := p.upConn == conn && p.upIsDuplex && p.upGen == gen && !p.upDraining
	if detached {
		p.upDraining = true
		p.upConn = nil
		p.upShaper = nil
		p.upIsDuplex = false
		p.upDraining = false
	}
	p.upMu.Unlock()
	if detached {
		// Drain is best-effort and bounded; never perform socket I/O under upMu.
		drainAndCloseConn(p.client.ctx, conn)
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
	curGen := p.activeGen
	p.connMu.Unlock()

	if curConn == nil || curRole == wantRole {
		return
	}
	if curRole == protocol.RoleDuplex {
		p.drainDuplexConn(curConn, curGen)
	}
	_ = curConn.Close()
}

func (c *SplitClient) dialTLS(reqCtx context.Context, ep PeerEndpoint, role uint8, lastAckSeq uint32) (net.Conn, error) {
	conn, _, err := c.dialTLSWithEpoch(reqCtx, ep, role, lastAckSeq)
	return conn, err
}

func (c *SplitClient) dialTLSWithEpoch(reqCtx context.Context, ep PeerEndpoint, role uint8, lastAckSeq uint32) (net.Conn, uint64, error) {
	// Keep the session identity stable through the complete dial and AuthHeader write.
	c.sessionMu.RLock()
	defer c.sessionMu.RUnlock()
	epoch := c.sessionEpoch.Load()
	dialCtx := c.ctx
	if reqCtx != nil && reqCtx != c.ctx {
		var cancel context.CancelFunc
		dialCtx, cancel = context.WithCancel(c.ctx)
		stop := context.AfterFunc(reqCtx, cancel)
		defer func() {
			stop()
			cancel()
		}()
	}

	conn, err := DialPeerConn(dialCtx, ep, c.cfg.Fingerprint, c.cfg.TLSInsecure, c.cfg.PeerDialer)
	if err != nil {
		if reqCtx != nil && reqCtx.Err() != nil {
			return nil, epoch, reqCtx.Err()
		}
		return nil, epoch, err
	}
	if err := dialCtx.Err(); err != nil {
		_ = conn.Close()
		return nil, epoch, err
	}

	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	hdr := &protocol.AuthHeader{
		UserHash:   c.userHash,
		Timestamp:  time.Now().Unix(),
		Nonce:      nonce,
		SessionID:  c.sessionID,
		Role:       role,
		Version:    protocol.VersionV2,
		LastAckSeq: lastAckSeq,
	}
	if ep.ID == PeerA || ep.ID == PeerB {
		hdr.SetTargetPeer(uint8(ep.ID))
	}
	var authPadLen uint16
	if c.policy != nil && c.policy.Padding.MaxPad > 0 {
		minPad := c.policy.Padding.MinPad
		maxPad := c.policy.Padding.MaxPad
		if minPad < 0 {
			minPad = 0
		}
		if maxPad > protocol.MaxAuthPadSize {
			maxPad = protocol.MaxAuthPadSize
		}
		if minPad > maxPad {
			minPad = maxPad
		}
		if maxPad > 0 {
			authPadLen = uint16(minPad + randIntN(maxPad-minPad+1))
		}
	}
	packet, encErr := hdr.EncodeWithPadding(c.cfg.PSK, authPadLen)
	if encErr != nil {
		_ = conn.Close()
		return nil, epoch, encErr
	}
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	stopWriteCancel := armWriteCancellation(dialCtx, conn)
	authErr := writeFull(conn, packet)
	stopWriteCancel()
	if authErr != nil {
		_ = conn.Close()
		if dialCtx.Err() != nil {
			return nil, epoch, dialCtx.Err()
		}
		return nil, epoch, authErr
	}
	_ = conn.SetWriteDeadline(time.Time{})
	return conn, epoch, nil
}

const (
	staleAckFastCloseWindow = time.Second
	staleAckCloseThreshold  = 2
)

func isFastPeerClose(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	// Error text varies by operating system (for example, ECONNRESET on
	// Unix and "forcibly closed" on Windows), so classify common reset forms
	// without depending on platform-specific syscall constants.
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "connection aborted") ||
		strings.Contains(msg, "forcibly closed") ||
		strings.Contains(msg, "broken pipe")
}

// resetSessionState rotates the protocol session identity and retires all
// streams and transports tied to the server's lost in-memory session state.
func (c *SplitClient) resetSessionState(expectedEpoch uint64) bool {
	if c.ctx.Err() != nil {
		return false
	}
	var next [16]byte
	if _, err := rand.Read(next[:]); err != nil {
		return false
	}

	c.ackResetMu.Lock()
	c.sessionMu.Lock()
	if c.sessionEpoch.Load() != expectedEpoch {
		c.sessionMu.Unlock()
		c.ackResetMu.Unlock()
		return false
	}
	c.sessionID = next
	c.sessionEpoch.Add(1)
	for _, p := range c.peers {
		p.lastRecvSeq.Store(0)
		p.lastAckedSeq.Store(0)
	}
	c.sessionMu.Unlock()
	c.ackResetMu.Unlock()

	c.streamMu.Lock()
	streams := make([]*ClientStream, 0, len(c.streams))
	for id, st := range c.streams {
		streams = append(streams, st)
		delete(c.streams, id)
	}
	c.streamMu.Unlock()
	for _, st := range streams {
		st.closeRemote(net.ErrClosed)
	}

	for _, p := range c.peers {
		p.connMu.Lock()
		active := p.activeConn
		p.activeConn = nil
		p.activeRole = 0
		p.activeGen = 0
		p.connMu.Unlock()

		p.upMu.Lock()
		up := p.upConn
		p.upConn = nil
		p.upShaper = nil
		p.upIsDuplex = false
		p.upDraining = false
		p.upMu.Unlock()

		if active != nil {
			_ = active.Close()
		}
		if up != nil && up != active {
			_ = up.Close()
		}
	}
	return true
}

func (c *SplitClient) downlinkLoop(p *peerChannel) {
	defer c.wg.Done()
	backoff := 150 * time.Millisecond
	staleAckRejects := 0

	for {
		if c.ctx.Err() != nil {
			return
		}

		role := protocol.RoleDown
		if c.sched.IsSinglePeer(p.ep.ID) {
			role = protocol.RoleDuplex
		}
		lastSeq := p.lastRecvSeq.Load()
		conn, connEpoch, err := c.dialTLSWithEpoch(c.ctx, p.ep, role, lastSeq)
		if err != nil {
			if c.ctx.Err() != nil {
				return
			}
			c.setPeerAlive(p.ep.ID, false)
			select {
			case <-c.ctx.Done():
				return
			case <-time.After(jitterDelay(backoff)):
				if backoff < time.Second {
					backoff *= 2
				}
				continue
			}
		}

		backoff = 150 * time.Millisecond
		gen := p.nextGen.Add(1)

		c.sessionMu.RLock()
		if c.sessionEpoch.Load() != connEpoch {
			c.sessionMu.RUnlock()
			_ = conn.Close()
			continue
		}
		p.connMu.Lock()
		if p.closed || c.ctx.Err() != nil {
			p.connMu.Unlock()
			c.sessionMu.RUnlock()
			_ = conn.Close()
			return
		}
		p.activeConn = conn
		p.activeRole = role
		p.activeGen = gen
		p.connMu.Unlock()

		var oldUp net.Conn
		if role == protocol.RoleDuplex {
			p.upMu.Lock()
			if p.upClosed || c.ctx.Err() != nil {
				p.upMu.Unlock()
				c.sessionMu.RUnlock()
				_ = conn.Close()
				return
			}
			if p.upConn != nil && !p.upIsDuplex {
				oldUp = p.upConn
				p.upConn = nil
				p.upShaper = nil
			}
			p.upConn = conn
			p.upShaper = protocol.NewShaper(c.cfg.Padding)
			c.initUplinkStateLocked(p, time.Now())
			p.upIsDuplex = true
			p.upDraining = false
			p.upGen = gen
			close(p.duplexWaitCh)
			p.duplexWaitCh = make(chan struct{})
			p.upMu.Unlock()
		}
		c.sessionMu.RUnlock()

		if oldUp != nil {
			drainAndCloseConn(c.ctx, oldUp)
		}

		c.setPeerAlive(p.ep.ID, true)

		connStart := time.Now()
		receivedFrame := false
		sessionReset := false
		downRotateBytes := c.policy.Rotation.DownRotateBytesRange.Sample()
		downRotateDur := time.Duration(c.policy.Rotation.DownRotateSecRange.Sample()) * time.Second
		idleRotateDur := time.Duration(c.policy.Rotation.IdleRotateSecRange.Sample()) * time.Second
		var recvBytes int64
		unackedCount := 0

		for {
			remain := downRotateDur - time.Since(connStart)
			if remain <= 0 {
				if role == protocol.RoleDuplex {
					if p.hasActiveDuplex(conn, gen) {
						c.sendAckForPeer(p)
					}
					p.drainDuplexConn(conn, gen)
				} else {
					c.sendAckForPeer(p)
				}
				break
			}
			wait := idleRotateDur
			if remain < wait {
				wait = remain
			}
			_ = conn.SetReadDeadline(time.Now().Add(wait))
			f, err := protocol.ReadFrame(conn)
			if err != nil {
				_, timedOut := err.(net.Error)
				isTimeout := timedOut && err.(net.Error).Timeout()
				fastStaleAckClose := !receivedFrame && lastSeq > 0 &&
					time.Since(connStart) <= staleAckFastCloseWindow && isFastPeerClose(err)
				if c.sessionEpoch.Load() == connEpoch {
					if role == protocol.RoleDuplex {
						if p.hasActiveDuplex(conn, gen) {
							if receivedFrame || isTimeout {
								c.sendAckForPeer(p)
							}
							p.drainDuplexConn(conn, gen)
						}
					} else if isTimeout {
						c.sendAckForPeer(p)
					}

					if fastStaleAckClose {
						staleAckRejects++
						if staleAckRejects >= staleAckCloseThreshold && c.resetSessionState(connEpoch) {
							sessionReset = true
							staleAckRejects = 0
						}
					} else if !receivedFrame {
						staleAckRejects = 0
					}
				}
				break
			}

			c.sessionMu.RLock()
			if c.sessionEpoch.Load() != connEpoch {
				c.sessionMu.RUnlock()
				break
			}
			receivedFrame = true
			staleAckRejects = 0

			if f.Seq != 0 {
				cur := p.lastRecvSeq.Load()
				if cur != 0 && (f.Seq == cur || int32(f.Seq-cur) < 0) {
					c.sessionMu.RUnlock()
					continue
				}
				p.lastRecvSeq.Store(f.Seq)
				unackedCount++
			}
			c.sessionMu.RUnlock()

			recvBytes += int64(len(f.Payload) + protocol.FrameHeaderSize)
			c.dispatchDownlinkFrame(f)

			if unackedCount >= 8 {
				if role != protocol.RoleDuplex || p.hasActiveDuplex(conn, gen) {
					c.sendAckForPeer(p)
				}
				unackedCount = 0
			}

			if recvBytes >= downRotateBytes || time.Since(connStart) >= downRotateDur {
				if role == protocol.RoleDuplex {
					if p.hasActiveDuplex(conn, gen) {
						c.sendAckForPeer(p)
					}
					p.drainDuplexConn(conn, gen)
				} else {
					c.sendAckForPeer(p)
				}
				break
			}
		}

		p.connMu.Lock()
		if p.activeConn == conn && p.activeGen == gen {
			p.activeConn = nil
			p.activeRole = 0
		}
		p.connMu.Unlock()

		if role == protocol.RoleDuplex {
			p.upMu.Lock()
			if p.upConn == conn && p.upGen == gen {
				p.upConn = nil
				p.upShaper = nil
				p.upIsDuplex = false
				p.upDraining = false
			}
			p.upMu.Unlock()
		}
		_ = conn.Close()
		if sessionReset {
			continue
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
			if delta == 0 {
				st.ackOpen()
			} else {
				st.sendWin.Add(delta)
			}
		}
	case protocol.CmdFin:
		st.closeRemote(io.EOF)
	case protocol.CmdRst:
		st.closeRemote(io.ErrUnexpectedEOF)
	}
}

func (c *SplitClient) sendUplink(reqCtx context.Context, uplinkID PeerID, f *protocol.Frame, noSplit bool) (bool, error) {
	attempted, err, _ := c.sendUplinkWithConn(reqCtx, uplinkID, f, noSplit)
	return attempted, err
}

func (c *SplitClient) sendUplinkWithConn(reqCtx context.Context, uplinkID PeerID, f *protocol.Frame, noSplit bool) (bool, error, net.Conn) {
	if reqCtx == nil {
		reqCtx = c.ctx
	}
	if err := reqCtx.Err(); err != nil {
		return false, err, nil
	}
	p, ok := c.peers[uplinkID]
	if !ok {
		return false, errors.New("client: uplink peer not configured"), nil
	}

	if c.sched.IsSinglePeer(uplinkID) {
		attempted, err, conn := c.sendOnDuplexWithConn(reqCtx, p, f, noSplit)
		if !errors.Is(err, errModeSwitched) {
			return attempted, err, conn
		}
	}

	for attempt := 0; attempt < 2; attempt++ {
		if c.ctx.Err() != nil {
			return false, c.ctx.Err(), nil
		}
		if err := reqCtx.Err(); err != nil {
			return false, err, nil
		}
		if c.sched.IsSinglePeer(uplinkID) {
			return c.sendOnDuplexWithConn(reqCtx, p, f, noSplit)
		}

		p.upMu.Lock()
		if p.upClosed {
			p.upMu.Unlock()
			return false, net.ErrClosed, nil
		}
		if p.upDraining {
			p.upMu.Unlock()
			select {
			case <-reqCtx.Done():
				return false, reqCtx.Err(), nil
			case <-c.ctx.Done():
				return false, c.ctx.Err(), nil
			case <-time.After(15 * time.Millisecond):
			}
			continue
		}

		var rotateConn net.Conn
		if p.upConn != nil && !p.upIsDuplex && p.upRotateBytes > 0 &&
			(p.upBytes >= p.upRotateBytes ||
				(p.upRotateDur > 0 && time.Since(p.upCreated) >= p.upRotateDur) ||
				(p.upIdleDur > 0 && !p.upLastData.IsZero() && time.Since(p.upLastData) >= p.upIdleDur)) {
			rotateConn = p.upConn
			p.upConn = nil
			p.upShaper = nil
		}
		if rotateConn != nil {
			p.upMu.Unlock()
			drainAndCloseConn(c.ctx, rotateConn)
			continue
		}

		dialed := false
		if p.upConn == nil {
			p.upMu.Unlock()
			conn, err := c.dialTLS(reqCtx, p.ep, protocol.RoleUp, 0)
			if err != nil {
				if c.ctx.Err() == nil && reqCtx.Err() == nil {
					c.setPeerAlive(uplinkID, false)
				}
				return false, err, nil
			}
			p.upMu.Lock()
			if p.upClosed || c.ctx.Err() != nil {
				p.upMu.Unlock()
				_ = conn.Close()
				return false, net.ErrClosed, nil
			}
			if p.upConn != nil {
				p.upMu.Unlock()
				_ = conn.Close()
				continue
			}
			p.upConn = conn
			p.upShaper = protocol.NewShaper(c.cfg.Padding)
			c.initUplinkStateLocked(p, time.Now())
			p.upIsDuplex = false
			p.upDraining = false
			dialed = true
		}

		conn := p.upConn
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		stopReqCancel := armWriteCancellation(reqCtx, conn)
		stopClientCancel := armWriteCancellation(c.ctx, conn)
		var wErr error
		if noSplit {
			wErr = p.upShaper.WriteShapedPacket(conn, f)
		} else {
			wErr = p.upShaper.WriteShaped(conn, f)
		}
		stopReqCancel()
		stopClientCancel()
		if wErr != nil {
			_ = p.upConn.Close()
			p.upConn = nil
			p.upShaper = nil
			p.upIsDuplex = false
			p.upDraining = false
			p.upMu.Unlock()
			continue
		}
		p.upBytes += int64(len(f.Payload) + protocol.FrameHeaderSize)
		if f.Cmd != protocol.CmdPaddingSync {
			p.upLastData = time.Now()
		}
		p.upMu.Unlock()

		if dialed {
			c.setPeerAlive(uplinkID, true)
		}
		return true, nil, conn
	}

	if c.ctx.Err() == nil && reqCtx.Err() == nil {
		c.setPeerAlive(uplinkID, false)
	}
	return true, errors.New("client: uplink write failed after retry"), nil
}

func (c *SplitClient) sendOnDuplexWithConn(reqCtx context.Context, p *peerChannel, f *protocol.Frame, noSplit bool) (bool, error, net.Conn) {
	deadline := time.Now().Add(3 * time.Second)
	for {
		if c.ctx.Err() != nil {
			return false, c.ctx.Err(), nil
		}
		if err := reqCtx.Err(); err != nil {
			return false, err, nil
		}
		if !c.sched.IsSinglePeer(p.ep.ID) {
			return false, errModeSwitched, nil
		}

		p.upMu.Lock()
		if p.upClosed {
			p.upMu.Unlock()
			return false, net.ErrClosed, nil
		}
		if p.upConn != nil && p.upIsDuplex && !p.upDraining && p.upShaper != nil {
			conn := p.upConn
			if p.upRotateBytes > 0 &&
				(p.upBytes >= p.upRotateBytes || time.Since(p.upCreated) >= p.upRotateDur) {
				p.upConn = nil
				p.upShaper = nil
				p.upIsDuplex = false
				p.upDraining = false
				waitCh := p.duplexWaitCh
				p.upMu.Unlock()
				drainAndCloseConn(c.ctx, conn)
				select {
				case <-c.ctx.Done():
					return false, c.ctx.Err(), nil
				case <-reqCtx.Done():
					return false, reqCtx.Err(), nil
				case <-waitCh:
				case <-time.After(30 * time.Millisecond):
				}
				continue
			}
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			stopReqCancel := armWriteCancellation(reqCtx, conn)
			stopClientCancel := armWriteCancellation(c.ctx, conn)
			var err error
			if noSplit {
				err = p.upShaper.WriteShapedPacket(conn, f)
			} else {
				err = p.upShaper.WriteShaped(conn, f)
			}
			stopReqCancel()
			stopClientCancel()
			if err == nil {
				p.upBytes += int64(len(f.Payload) + protocol.FrameHeaderSize)
				p.upLastData = time.Now()
				p.upMu.Unlock()
				return true, nil, conn
			}
			p.upConn = nil
			p.upShaper = nil
			p.upIsDuplex = false
			p.upDraining = false
			waitCh := p.duplexWaitCh
			p.upMu.Unlock()
			_ = conn.Close()

			if time.Now().After(deadline) {
				return true, err, nil
			}
			select {
			case <-c.ctx.Done():
				return true, c.ctx.Err(), nil
			case <-reqCtx.Done():
				return true, reqCtx.Err(), nil
			case <-waitCh:
			case <-time.After(30 * time.Millisecond):
			}
			continue
		}
		waitCh := p.duplexWaitCh
		p.upMu.Unlock()

		if time.Now().After(deadline) || !c.sched.IsAlive(p.ep.ID) {
			return false, errors.New("client: duplex connection unavailable"), nil
		}
		select {
		case <-c.ctx.Done():
			return false, c.ctx.Err(), nil
		case <-reqCtx.Done():
			return false, reqCtx.Err(), nil
		case <-waitCh:
		case <-time.After(30 * time.Millisecond):
		}
	}
}

func (c *SplitClient) sendAckForPeer(egress *peerChannel) {
	c.ackResetMu.Lock()
	defer c.ackResetMu.Unlock()
	if c.ctx.Err() != nil {
		return
	}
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

	_, err := c.sendUplink(c.ctx, uplinkID, &protocol.Frame{
		Cmd:        protocol.CmdAckSeq,
		TargetPeer: uint8(egress.ep.ID),
		Payload:    session.EncodeUint32(seq),
	}, true)
	if err == nil {
		egress.lastAckedSeq.Store(seq)
	}
}

func (c *SplitClient) ackFlushLoop() {
	defer c.wg.Done()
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

func (c *SplitClient) uplinkMaintenanceLoop() {
	defer c.wg.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-c.ctx.Done():
			return
		case now := <-ticker.C:
			for _, p := range c.peers {
				p.upMu.Lock()
				if p.upClosed || p.upConn == nil || p.upDraining {
					p.upMu.Unlock()
					continue
				}
				conn := p.upConn
				rotate := !p.upIsDuplex && p.upRotateBytes > 0 &&
					(p.upBytes >= p.upRotateBytes ||
						(p.upRotateDur > 0 && now.Sub(p.upCreated) >= p.upRotateDur) ||
						(p.upIdleDur > 0 && !p.upLastData.IsZero() && now.Sub(p.upLastData) >= p.upIdleDur))
				if rotate {
					p.upConn = nil
					p.upShaper = nil
					p.upMu.Unlock()
					drainAndCloseConn(c.ctx, conn)
					continue
				}

				keepalive := c.policy.KeepalivePad.IsEnabled() &&
					!p.upNextKeepalive.IsZero() && !now.Before(p.upNextKeepalive)
				var padLen uint16
				if keepalive {
					padLen = uint16(c.policy.KeepalivePad.BytesRange.Sample())
					p.upNextKeepalive = now.Add(c.sampleKeepaliveInterval())
					// Reserve this connection while the probe is written so
					// normal uplink writers cannot interleave another frame.
					p.upDraining = true
				}
				p.upMu.Unlock()

				if !keepalive {
					continue
				}
				targetPeer := protocol.PeerLocal
				if c.sched != nil {
					if p.ep.ID == PeerA && c.sched.IsAlive(PeerB) {
						targetPeer = uint8(PeerB)
					} else if p.ep.ID == PeerB && c.sched.IsAlive(PeerA) {
						targetPeer = uint8(PeerA)
					}
				}
				_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
				stopCancel := armWriteCancellation(c.ctx, conn)
				err := protocol.WriteFrame(conn, &protocol.Frame{
					Cmd:        protocol.CmdPaddingSync,
					TargetPeer: targetPeer,
					PadLen:     padLen,
				})
				stopCancel()

				p.upMu.Lock()
				stillCurrent := p.upConn == conn
				if stillCurrent {
					if err != nil {
						p.upConn = nil
						p.upShaper = nil
						p.upIsDuplex = false
						p.upDraining = false
					} else {
						p.upBytes += int64(protocol.FrameHeaderSize + int(padLen))
						p.upDraining = false
					}
				}
				p.upMu.Unlock()
				if err != nil {
					_ = conn.Close()
				}
			}
		}
	}
}

// DialStream 透传单次调用 Context；ctx 取消时立即清理流且不影响全局 SplitClient
func (c *SplitClient) DialStream(ctx context.Context, netType uint8, host string, port uint16) (*ClientStream, PeerID, PeerID, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, 0, err
	}
	if c.ctx.Err() != nil {
		return nil, 0, 0, net.ErrClosed
	}
	addrBytes, err := (protocol.TargetAddr{
		NetType: netType,
		Host:    host,
		Port:    port,
	}).Encode()
	if err != nil {
		return nil, 0, 0, err
	}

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
		openAck: make(chan struct{}),
	}

	c.streamMu.Lock()
	if c.ctx.Err() != nil {
		c.streamMu.Unlock()
		return nil, 0, 0, net.ErrClosed
	}
	c.streams[id] = st
	c.streamMu.Unlock()

	openFrame := &protocol.Frame{
		Cmd:        protocol.CmdOpenStream,
		TargetPeer: uint8(egress),
		StreamID:   id,
		Payload:    addrBytes,
	}
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if openErr := st.openErr(); openErr != nil {
			st.closeRemote(openErr)
			return nil, 0, 0, openErr
		}
		select {
		case <-st.openAck:
			return st, uplink, egress, nil
		default:
		}
		if err := ctx.Err(); err != nil {
			lastErr = err
			break
		}
		if err := c.ctx.Err(); err != nil {
			lastErr = err
			break
		}

		_, sendErr, sentConn := c.sendUplinkWithConn(ctx, uplink, openFrame, true)
		if sendErr != nil {
			lastErr = sendErr
			if ctx.Err() != nil || c.ctx.Err() != nil {
				break
			}
			continue
		}

		p := c.peers[uplink]
		timer := time.NewTimer(openStreamAckTimeout)
		select {
		case <-st.openAck:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return st, uplink, egress, nil
		case <-st.doneCh:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			st.errMu.Lock()
			lastErr = st.remoteErr
			st.errMu.Unlock()
			if lastErr == nil {
				lastErr = io.ErrUnexpectedEOF
			}
			st.closeRemote(lastErr)
			return nil, 0, 0, lastErr
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			lastErr = ctx.Err()
			break
		case <-c.ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			lastErr = c.ctx.Err()
			break
		case <-timer.C:
			lastErr = errors.New("client: timed out waiting for OPEN_STREAM acknowledgement")
			p.invalidateUpConnIf(sentConn)
			continue
		}
		break
	}

	if lastErr == nil {
		lastErr = errors.New("client: OPEN_STREAM was not acknowledged")
	}
	if c.ctx.Err() == nil {
		cleanupCtx, cancel := context.WithTimeout(c.ctx, time.Second)
		_, _ = c.sendUplink(cleanupCtx, uplink, &protocol.Frame{
			Cmd:        protocol.CmdRst,
			TargetPeer: uint8(egress),
			StreamID:   id,
		}, true)
		cancel()
	}
	st.closeRemote(lastErr)
	return nil, 0, 0, lastErr
}

func (c *SplitClient) removeStream(id uint32) {
	c.streamMu.Lock()
	delete(c.streams, id)
	c.streamMu.Unlock()
}

func (c *SplitClient) Close() {
	c.closeOnce.Do(func() {
		c.cancel()

		c.streamMu.Lock()
		allStreams := make([]*ClientStream, 0, len(c.streams))
		for id, st := range c.streams {
			allStreams = append(allStreams, st)
			delete(c.streams, id)
		}
		c.streamMu.Unlock()

		for _, st := range allStreams {
			st.closeRemote(net.ErrClosed)
		}

		for _, p := range c.peers {
			p.connMu.Lock()
			p.closed = true
			ac := p.activeConn
			p.activeConn = nil
			p.activeRole = 0
			p.connMu.Unlock()
			if ac != nil {
				_ = ac.Close()
			}

			p.upMu.Lock()
			p.upClosed = true
			uc := p.upConn
			p.upConn = nil
			p.upShaper = nil
			p.upIsDuplex = false
			p.upDraining = false
			close(p.duplexWaitCh)
			p.duplexWaitCh = make(chan struct{})
			p.upMu.Unlock()
			if uc != nil && uc != ac {
				_ = uc.Close()
			}
		}

		c.wg.Wait()
	})
}

type ClientStream struct {
	id      uint32
	netType uint8
	client  *SplitClient
	uplink  PeerID
	egress  PeerID
	sendWin *session.SendWindow

	readMu  sync.Mutex
	readCh  chan []byte
	pending []byte
	doneCh  chan struct{}

	errMu        sync.Mutex
	remoteErr    error
	remoteClosed atomic.Bool
	closeOnce    sync.Once
	finOnce      sync.Once
	finErr       error
	openAck      chan struct{}
	openAckOnce  sync.Once
}

func (s *ClientStream) ackOpen() {
	if s.openAck != nil {
		s.openAckOnce.Do(func() { close(s.openAck) })
	}
}

func (s *ClientStream) openErr() error {
	if !s.remoteClosed.Load() {
		return nil
	}
	s.errMu.Lock()
	err := s.remoteErr
	s.errMu.Unlock()
	if err == nil {
		return io.ErrUnexpectedEOF
	}
	return err
}

func (s *ClientStream) deliver(data []byte) {
	select {
	case s.readCh <- data:
	case <-s.doneCh:
	}
}

func (s *ClientStream) closeRemote(err error) {
	s.closeOnce.Do(func() {
		s.remoteClosed.Store(true)
		s.errMu.Lock()
		s.remoteErr = err
		s.errMu.Unlock()
		s.sendWin.Close()
		close(s.doneCh)
		s.client.removeStream(s.id)
	})
}

func (s *ClientStream) Read(p []byte) (int, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()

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
		return s.drainOrErr(p)
	case <-s.client.ctx.Done():
		return s.drainOrErr(p)
	}
}

func (s *ClientStream) drainOrErr(p []byte) (int, error) {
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
		if err != nil {
			return 0, err
		}
		if s.client.ctx.Err() != nil {
			return 0, net.ErrClosed
		}
		return 0, io.EOF
	}
}

func (s *ClientStream) Write(p []byte) (int, error) {
	if s.netType == protocol.NetUDP {
		if len(p) > protocol.MaxPayloadSize {
			return 0, errors.New("client: udp datagram exceeds MaxPayloadSize")
		}
		if err := s.sendWin.Acquire(s.client.ctx, len(p)); err != nil {
			return 0, err
		}
		payload := make([]byte, len(p))
		copy(payload, p)
		attempted, err := s.client.sendUplink(s.client.ctx, s.uplink, &protocol.Frame{
			Cmd:        protocol.CmdData,
			TargetPeer: uint8(s.egress),
			StreamID:   s.id,
			Payload:    payload,
		}, true)
		if err != nil {
			if !attempted {
				s.sendWin.Add(uint32(len(p)))
			}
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

		attempted, err := s.client.sendUplink(s.client.ctx, s.uplink, &protocol.Frame{
			Cmd:        protocol.CmdData,
			TargetPeer: uint8(s.egress),
			StreamID:   s.id,
			Payload:    payload,
		}, false)
		if err != nil {
			if !attempted {
				s.sendWin.Add(uint32(len(chunk)))
			}
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

// CloseWrite 缓存首次 FIN 发送结果，确保重复调用返回一致错误
func (s *ClientStream) CloseWrite() error {
	s.finOnce.Do(func() {
		_, s.finErr = s.client.sendUplink(s.client.ctx, s.uplink, &protocol.Frame{
			Cmd:        protocol.CmdFin,
			TargetPeer: uint8(s.egress),
			StreamID:   s.id,
		}, true)
	})
	return s.finErr
}

func (s *ClientStream) Close() error {
	if !s.remoteClosed.Load() {
		_, _ = s.client.sendUplink(s.client.ctx, s.uplink, &protocol.Frame{
			Cmd:        protocol.CmdRst,
			TargetPeer: uint8(s.egress),
			StreamID:   s.id,
		}, true)
	}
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
