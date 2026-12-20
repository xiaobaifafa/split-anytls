package client

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
)

func TestDispatchZeroWindowUpdateAcknowledgesOpen(t *testing.T) {
	st := &ClientStream{id: 7, openAck: make(chan struct{})}
	c := &SplitClient{streams: map[uint32]*ClientStream{7: st}}

	c.dispatchDownlinkFrame(&protocol.Frame{
		Cmd:      protocol.CmdWindowUpdate,
		StreamID: 7,
		Payload:  []byte{0, 0, 0, 0},
	})

	select {
	case <-st.openAck:
	case <-time.After(time.Second):
		t.Fatal("zero-delta WINDOW_UPDATE did not acknowledge OPEN_STREAM")
	}
}

func TestInvalidateUpConnIfDetachesAndClosesMatchingConn(t *testing.T) {
	conn, peer := net.Pipe()
	defer peer.Close()
	p := &peerChannel{upConn: conn, activeConn: conn, upIsDuplex: true}

	p.invalidateUpConnIf(conn)

	p.upMu.Lock()
	up := p.upConn
	p.upMu.Unlock()
	p.connMu.Lock()
	active := p.activeConn
	p.connMu.Unlock()
	if up != nil || active != nil {
		t.Fatalf("connection was not detached: up=%v active=%v", up, active)
	}

	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("detached connection was not closed")
	}
}

func TestInvalidateUpConnIfDoesNotCloseReplacement(t *testing.T) {
	oldConn, oldPeer := net.Pipe()
	defer oldPeer.Close()
	newConn, newPeer := net.Pipe()
	defer newConn.Close()
	defer newPeer.Close()

	p := &peerChannel{upConn: newConn, activeConn: newConn}
	p.invalidateUpConnIf(oldConn)

	p.upMu.Lock()
	up := p.upConn
	p.upMu.Unlock()
	p.connMu.Lock()
	active := p.activeConn
	p.connMu.Unlock()
	if up != newConn || active != newConn {
		t.Fatal("stale-connection cleanup detached a replacement connection")
	}
}

type silentWriteConn struct {
	once   sync.Once
	closed chan struct{}
}

func newSilentWriteConn() *silentWriteConn {
	return &silentWriteConn{closed: make(chan struct{})}
}

func (c *silentWriteConn) Read([]byte) (int, error) {
	<-c.closed
	return 0, io.EOF
}
func (c *silentWriteConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *silentWriteConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}
func (c *silentWriteConn) LocalAddr() net.Addr                { return openAckTestAddr("local") }
func (c *silentWriteConn) RemoteAddr() net.Addr               { return openAckTestAddr("remote") }
func (c *silentWriteConn) SetDeadline(time.Time) error        { return nil }
func (c *silentWriteConn) SetReadDeadline(time.Time) error    { return nil }
func (c *silentWriteConn) SetWriteDeadline(time.Time) error   { return nil }

type openAckTestAddr string

func (a openAckTestAddr) Network() string { return "test" }
func (a openAckTestAddr) String() string  { return string(a) }

func TestOpenStreamSilentWriteReturnsConnForAckTimeoutRetirement(t *testing.T) {
	silent := newSilentWriteConn()
	p := &peerChannel{
		ep:       PeerEndpoint{ID: PeerA},
		upConn:   silent,
		upShaper: protocol.NewShaper(protocol.DefaultPaddingProfile()),
		upCreated: time.Now(),
	}
	sched := &PeerScheduler{}
	sched.SetPeerAlive(PeerA, true)
	sched.SetPeerAlive(PeerB, true)
	c := &SplitClient{
		ctx:    context.Background(),
		sched:  sched,
		peers:  map[PeerID]*peerChannel{PeerA: p},
		cfg: ClientConfig{
			Padding: protocol.DefaultPaddingProfile(),
			DownRotateDuration: time.Hour,
			UpRotateBytes: 1 << 30,
		},
	}

	attempted, err, usedConn := c.sendUplinkWithConn(context.Background(), PeerA, &protocol.Frame{
		Cmd:      protocol.CmdOpenStream,
		StreamID: 99,
	}, true)
	if err != nil || !attempted {
		t.Fatalf("sendUplinkWithConn() = (%v, %v), want attempted success", attempted, err)
	}
	if usedConn != silent {
		t.Fatal("sendUplinkWithConn did not return the exact connection used")
	}

	// The fake TCP peer accepts every local Write but never consumes a frame
	// or returns an OPEN_STREAM ACK, reproducing the half-open silent-drop case.
	p.invalidateUpConnIf(usedConn)
	p.upMu.Lock()
	remaining := p.upConn
	p.upMu.Unlock()
	if remaining != nil {
		t.Fatal("unacknowledged connection was not detached")
	}
	select {
	case <-silent.closed:
	default:
		t.Fatal("unacknowledged connection was not closed")
	}
}

func TestOpenStreamWaitsForReplacementAcrossDuplexDrain(t *testing.T) {
	oldConn := newSilentWriteConn()
	newConn := newSilentWriteConn()
	defer oldConn.Close()
	defer newConn.Close()

	waitCh := make(chan struct{})
	p := &peerChannel{
		ep:           PeerEndpoint{ID: PeerA},
		upConn:       oldConn,
		upShaper:     protocol.NewShaper(protocol.DefaultPaddingProfile()),
		upIsDuplex:   true,
		upGen:        1,
		duplexWaitCh: waitCh,
	}
	sched := &PeerScheduler{}
	sched.SetPeerAlive(PeerA, true)
	c := &SplitClient{
		ctx:   context.Background(),
		sched: sched,
		peers: map[PeerID]*peerChannel{PeerA: p},
		cfg:   ClientConfig{Padding: protocol.DefaultPaddingProfile()},
	}

	p.client = &SplitClient{ctx: context.Background()}
	p.drainDuplexConn(oldConn, 1)
	p.upMu.Lock()
	drainingAfterDetach := p.upDraining
	detachedAfterDrain := p.upConn == nil
	p.upMu.Unlock()
	if drainingAfterDetach || !detachedAfterDrain {
		t.Fatal("completed duplex drain left stale uplink state")
	}

	type sendResult struct {
		conn net.Conn
		err  error
	}
	result := make(chan sendResult, 1)
	go func() {
		_, err, conn := c.sendUplinkWithConn(context.Background(), PeerA, &protocol.Frame{
			Cmd:      protocol.CmdOpenStream,
			StreamID: 100,
		}, true)
		result <- sendResult{conn: conn, err: err}
	}()

	time.Sleep(25 * time.Millisecond)
	p.upMu.Lock()
	p.upConn = newConn
	p.upShaper = protocol.NewShaper(protocol.DefaultPaddingProfile())
	p.upIsDuplex = true
	p.upDraining = false
	close(p.duplexWaitCh)
	p.duplexWaitCh = make(chan struct{})
	p.upMu.Unlock()

	select {
	case got := <-result:
		if got.err != nil {
			t.Fatalf("OPEN_STREAM after duplex drain: %v", got.err)
		}
		if got.conn != newConn {
			t.Fatal("OPEN_STREAM was not sent on the replacement duplex connection")
		}
	case <-time.After(time.Second):
		t.Fatal("OPEN_STREAM did not resume after duplex replacement")
	}
}
