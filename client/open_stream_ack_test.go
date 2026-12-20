package client

import (
	"net"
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
