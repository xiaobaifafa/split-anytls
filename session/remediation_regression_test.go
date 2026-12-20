package session

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
)

type blockingWriteConn struct {
	entered chan struct{}
	unblock chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func newBlockingWriteConn() *blockingWriteConn {
	return &blockingWriteConn{
		entered: make(chan struct{}),
		unblock: make(chan struct{}),
		closed:  make(chan struct{}),
	}
}

func (c *blockingWriteConn) Read([]byte) (int, error)         { return 0, net.ErrClosed }
func (c *blockingWriteConn) Write(p []byte) (int, error) {
	c.once.Do(func() { close(c.entered) })
	select {
	case <-c.unblock:
		return len(p), nil
	case <-c.closed:
		return 0, net.ErrClosed
	}
}
func (c *blockingWriteConn) Close() error {
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	return nil
}
func (c *blockingWriteConn) LocalAddr() net.Addr                { return testAddr("local") }
func (c *blockingWriteConn) RemoteAddr() net.Addr               { return testAddr("remote") }
func (c *blockingWriteConn) SetDeadline(time.Time) error        { return nil }
func (c *blockingWriteConn) SetReadDeadline(time.Time) error   { return nil }
func (c *blockingWriteConn) SetWriteDeadline(time.Time) error  { return nil }

type testAddr string
func (a testAddr) Network() string { return string(a) }
func (a testAddr) String() string  { return string(a) }

func TestInFlightUplinkBytesRemainBudgetedUntilWriteReturns(t *testing.T) {
	for _, closeDuringWrite := range []bool{false, true} {
		name := "write completes"
		if closeDuringWrite { name = "connection closes" }
		t.Run(name, func(t *testing.T) {
			mgr := NewManager(ManagerConfig{MaxGlobalUpBufBytes: 1024, MaxUserUpBufBytes: 1024})
			defer mgr.Close()
			var user [16]byte
			data := []byte("in-flight-uplink")
			st := &egressStream{recvCredit: len(data), upNotify: make(chan struct{}, 1)}
			if !st.sendUp(data, mgr, user) { t.Fatal("sendUp rejected test chunk") }
			chunk, ok := st.popUp()
			if !ok { t.Fatal("popUp did not return queued chunk") }

			conn := newBlockingWriteConn()
			done := make(chan error, 1)
			go func() {
				_, err := writeUpstreamChunk(conn, chunk, mgr, user)
				done <- err
			}()
			<-conn.entered
			up, _ := mgr.BufferUsage()
			if up != int64(len(data)) {
				t.Fatalf("in-flight bytes = %d, want %d before Write returns", up, len(data))
			}
			if closeDuringWrite {
				_ = conn.Close()
			} else {
				close(conn.unblock)
			}
			if err := <-done; closeDuringWrite && !errors.Is(err, net.ErrClosed) {
				t.Fatalf("Write after Close error = %v, want net.ErrClosed", err)
			}
			up, _ = mgr.BufferUsage()
			if up != 0 { t.Fatalf("uplink budget after Write exit = %d, want 0", up) }
		})
	}
}

func TestEnqueueDownlinkConcurrentWithCloseDoesNotLeakBudget(t *testing.T) {
	mgr := NewManager(ManagerConfig{MaxGlobalDownBufBytes: 8 << 20})
	defer mgr.Close()
	s := &Session{
		mgr: mgr,
		ringBuf: NewDownlinkRingBufferWithBudget(8<<20, &mgr.globalDownBytes, 8<<20),
		downNotify: make(chan struct{}, 1),
		streams: make(map[uint32]*egressStream),
	}
	var wg sync.WaitGroup
	for worker := 0; worker < 32; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				f := &protocol.Frame{Cmd: protocol.CmdData, Payload: make([]byte, 32)}
				_ = s.enqueueDownlink(f)
				if got := mgr.globalDownBytes.Load(); got < 0 {
					t.Errorf("global downlink budget became negative: %d", got)
					return
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 8; i++ { s.closeAll(); s.ringBuf.Clear() }
	}()
	wg.Wait()
	if got := mgr.globalDownBytes.Load(); got != 0 {
		t.Fatalf("global downlink budget after concurrent close = %d, want 0", got)
	}
	if _, err := s.ringBuf.Append(&protocol.Frame{Cmd: protocol.CmdData}); !errors.Is(err, ErrRingBufClosed) {
		t.Fatalf("Append after Clear error = %v, want ErrRingBufClosed", err)
	}
	if got := mgr.globalDownBytes.Load(); got != 0 {
		t.Fatalf("Append after Clear changed global budget to %d", got)
	}
}
