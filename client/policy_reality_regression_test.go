package client

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
	"github.com/xiaobaifafa/split-anytls/session"
)

type policyDialTestConn struct {
	mu      sync.Mutex
	writes  int
	closed  chan struct{}
	once    sync.Once
	onWrite func(int, []byte)
}

func newPolicyDialTestConn(onWrite func(int, []byte)) *policyDialTestConn {
	return &policyDialTestConn{closed: make(chan struct{}), onWrite: onWrite}
}

func (c *policyDialTestConn) Read([]byte) (int, error) {
	<-c.closed
	return 0, io.EOF
}

func (c *policyDialTestConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writes++
	n := c.writes
	cb := c.onWrite
	c.mu.Unlock()
	if cb != nil {
		cb(n, p)
	}
	return len(p), nil
}

func (c *policyDialTestConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *policyDialTestConn) LocalAddr() net.Addr                { return policyDialTestAddr("local") }
func (c *policyDialTestConn) RemoteAddr() net.Addr               { return policyDialTestAddr("remote") }
func (c *policyDialTestConn) SetDeadline(time.Time) error        { return nil }
func (c *policyDialTestConn) SetReadDeadline(time.Time) error    { return nil }
func (c *policyDialTestConn) SetWriteDeadline(time.Time) error   { return nil }
func (c *policyDialTestConn) writeCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writes
}

type policyDialTestAddr string

func (a policyDialTestAddr) Network() string { return "test" }
func (a policyDialTestAddr) String() string  { return string(a) }

func testClientPolicy() *protocol.SplitPolicy {
	p := protocol.DefaultSplitPolicy()
	p.Scheduler.RoleMode = RoleModeStickyDaily
	disabled := false
	p.KeepalivePad.Enabled = &disabled
	p.Rotation.UpRotateBytesRange = protocol.Int64Range{1, 1}
	p.Rotation.UpRotateSecRange = protocol.IntRange{60, 60}
	p.Rotation.IdleRotateSecRange = protocol.IntRange{60, 60}
	return p
}

func TestPolicyPeerDialerOpenAckHalfOpenRetryAndRotation(t *testing.T) {
	policy := testClientPolicy()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	clientCtx, clientCancel := context.WithCancel(context.Background())
	defer clientCancel()

	var client *SplitClient
	var dialCalls atomic.Int32
	var badConn *policyDialTestConn
	var ackConn *policyDialTestConn
	var drainConn *policyDialTestConn
	var dialArgsOK atomic.Bool

	dialer := PeerDialerFunc(func(ctx context.Context, ep PeerEndpoint, fingerprint string, insecure bool) (net.Conn, error) {
		if ep.SecurityMode != "reality" || ep.PublicKey != "test-public-key" ||
			ep.ServerName == "" || ep.ShortID == "" || fingerprint != FingerprintSafari || !insecure {
			return nil, io.ErrUnexpectedEOF
		}
		dialArgsOK.Store(true)
		n := dialCalls.Add(1)
		switch n {
		case 1:
			badConn = newPolicyDialTestConn(nil) // Accepts local writes but never ACKs.
			return badConn, nil
		case 2:
			ackConn = newPolicyDialTestConn(func(writeNo int, _ []byte) {
				// Write 1 is the auth header; Write 2 is CmdOpenStream.
				if writeNo == 2 {
					client.dispatchDownlinkFrame(&protocol.Frame{
						Cmd:      protocol.CmdWindowUpdate,
						StreamID: 1,
						Payload:  session.EncodeUint32(0),
					})
				}
			})
			return ackConn, nil
		default:
			drainConn = newPolicyDialTestConn(nil)
			return drainConn, nil
		}
	})

	insecure := true
	peerA := PeerEndpoint{
		ID: PeerA, Addr: "127.0.0.1:443", SecurityMode: "reality",
		ServerNames: []string{"a.example.com", "b.example.com"},
		PublicKey: "test-public-key", ShortIDs: []string{"01020304"},
		Fingerprint: FingerprintSafari, TLSInsecure: &insecure,
	}
	peerB := peerA
	peerB.ID = PeerB
	peerB.Addr = "127.0.0.2:443"

	sched := NewPeerScheduler([16]byte{1}, policy.Scheduler.RoleMode, policy.Scheduler.UDPStickyEnabled())
	sched.SetPeerAlive(PeerA, true)
	sched.SetPeerAlive(PeerB, true)
	pA := &peerChannel{ep: peerA, duplexWaitCh: make(chan struct{})}
	pB := &peerChannel{ep: peerB, duplexWaitCh: make(chan struct{})}
	client = &SplitClient{
		cfg: ClientConfig{
			PeerA: peerA, PeerB: peerB, Fingerprint: FingerprintChrome,
			Policy: policy, PeerDialer: dialer, Padding: policy.Padding,
		},
		policy: policy, sched: sched,
		peers: map[PeerID]*peerChannel{PeerA: pA, PeerB: pB},
		streams: make(map[uint32]*ClientStream),
		ctx: clientCtx, cancel: clientCancel,
	}
	defer client.Close()

	stream, uplink, _, err := client.DialStream(ctx, protocol.NetTCP, "example.com", 443)
	if err != nil {
		t.Fatalf("DialStream with policy PeerDialer: %v", err)
	}
	defer stream.closeRemote(io.EOF)

	if !dialArgsOK.Load() {
		t.Fatal("PeerDialer did not receive the resolved REALITY endpoint options")
	}
	if dialCalls.Load() < 2 {
		t.Fatalf("expected half-open connection retry, dial calls=%d", dialCalls.Load())
	}
	select {
	case <-badConn.closed:
	default:
		t.Fatal("unacknowledged half-open connection was not retired")
	}
	select {
	case <-stream.openAck:
	default:
		t.Fatal("zero-delta WINDOW_UPDATE ACK was not observed")
	}

	// The configured one-byte threshold forces a policy rotation on the next
	// uplink write. Drain must be sent and the old connection closed outside upMu.
	if _, err := client.sendUplink(ctx, uplink, &protocol.Frame{Cmd: protocol.CmdAckSeq}, true); err != nil {
		t.Fatalf("policy-triggered uplink rotation: %v", err)
	}
	select {
	case <-ackConn.closed:
	default:
		t.Fatal("rotated uplink connection was not closed")
	}
	if ackConn.writeCount() < 3 {
		t.Fatalf("expected auth + OPEN_STREAM + CmdDrainConn writes, got %d", ackConn.writeCount())
	}
	if drainConn == nil {
		t.Fatal("PeerDialer was not used for the post-rotation connection")
	}
}

func TestPolicyKeepalivePaddingRunsOutsideUplinkLock(t *testing.T) {
	policy := protocol.DefaultSplitPolicy()
	policy.KeepalivePad.Enabled = new(bool)
	*policy.KeepalivePad.Enabled = true
	policy.KeepalivePad.IntervalSecRange = protocol.IntRange{1, 1}
	policy.KeepalivePad.BytesRange = protocol.IntRange{32, 32}
	policy.Rotation.UpRotateBytesRange = protocol.Int64Range{1 << 20, 1 << 20}
	policy.Rotation.UpRotateSecRange = protocol.IntRange{60, 60}
	policy.Rotation.IdleRotateSecRange = protocol.IntRange{60, 60}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	writeStarted := make(chan struct{})
	releaseWrite := make(chan struct{})
	conn := newPolicyDialTestConn(func(writeNo int, _ []byte) {
		if writeNo == 1 {
			close(writeStarted)
			<-releaseWrite
		}
	})
	p := &peerChannel{
		upConn: conn, upShaper: protocol.NewShaper(policy.Padding),
		upCreated: time.Now(), upLastData: time.Now(),
		upRotateBytes: policy.Rotation.UpRotateBytesRange[0],
		upRotateDur: time.Minute, upIdleDur: time.Minute,
		upNextKeepalive: time.Now().Add(-time.Millisecond),
	}
	c := &SplitClient{
		cfg: ClientConfig{Policy: policy, Padding: policy.Padding},
		policy: policy, ctx: ctx,
		peers: map[PeerID]*peerChannel{PeerA: p},
	}
	done := make(chan struct{})
	c.wg.Add(1)
	go func() {
		c.uplinkMaintenanceLoop()
		close(done)
	}()

	select {
	case <-writeStarted:
	case <-time.After(2500 * time.Millisecond):
		t.Fatal("policy keepalive padding was not written")
	}
	if !p.upMu.TryLock() {
		close(releaseWrite)
		t.Fatal("uplink state mutex was held during keepalive socket write")
	}
	p.upMu.Unlock()
	p.upMu.Lock()
	reserved := p.upDraining
	p.upMu.Unlock()
	if !reserved {
		close(releaseWrite)
		t.Fatal("keepalive did not reserve the connection against concurrent writers")
	}
	close(releaseWrite)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("uplink maintenance loop did not stop after context cancellation")
	}
	_ = conn.Close()
}
