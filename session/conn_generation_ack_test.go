package session

import (
	"testing"
	"net"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
)

func TestAckAndClampRejectsRollbackWithoutMovingRetainedFloor(t *testing.T) {
	r := NewDownlinkRingBuffer(4096)
	for i := 0; i < 4; i++ {
		if _, err := r.Append(&protocol.Frame{Cmd: protocol.CmdData, Payload: []byte{byte(i)}}); err != nil {
			t.Fatal(err)
		}
	}
	if got,ok := r.ValidateAndAck(3); !ok || got != 3 { t.Fatalf("ack = (%d,%v), want (3,true)", got,ok) }
	if _,ok := r.ValidateAndAck(2); ok { t.Fatal("rollback acknowledgement was accepted") }
	if _,ok := r.ValidateAndAck(0); ok { t.Fatal("zero acknowledgement rollback was accepted after a confirmed watermark") }
	if _,ok := r.ValidateAndAck(99); ok { t.Fatal("future acknowledgement was accepted") }
	if got := r.AckAndClamp(2); got != 3 { t.Fatalf("legacy clamp ack = %d, want 3", got) }
	frames := r.ReplayFrom(0)
	if len(frames) != 1 || frames[0].Seq != 4 {
		t.Fatalf("rollback moved retained window: replay = %+v, want only seq 4", frames)
	}
	if got := r.AckAndClamp(99); got != 3 { t.Fatalf("future ack = %d, want 3", got) }
}

func TestAckSequenceComparisonAcrossUint32Wrap(t *testing.T) {
	if !seqAfter(1, ^uint32(0)-1) {
		t.Fatal("sequence 1 should be after 0xfffffffe across wrap")
	}
	if seqAfter(^uint32(0)-1, 1) {
		t.Fatal("sequence 0xfffffffe must not be after 1 across wrap")
	}
	r := NewDownlinkRingBuffer(4096)
	r.nextSeq = ^uint32(0)-1
	for i := 0; i < 3; i++ {
		if _, err := r.Append(&protocol.Frame{Cmd: protocol.CmdData}); err != nil { t.Fatal(err) }
	}
	if got,ok := r.ValidateAndAck(1); !ok || got != 1 { t.Fatalf("wrapped ack = (%d,%v), want (1,true)", got,ok) }
	frames := r.ReplayFrom(1)
	if _, ok := r.ValidateAndAck(^uint32(0)); ok { t.Fatal("pre-wrap acknowledgement was accepted as a rollback") }
	if _, ok := r.ValidateAndAck(2); ok { t.Fatal("future post-wrap acknowledgement was accepted") }
	if len(frames) != 0 { t.Fatalf("frames after wrapped ack = %+v, want none", frames) }
}

func TestAttachDownlinkRejectsStaleLastAckSeq(t *testing.T) {
	mgr, s := newOpenAckTestSession(t)
	defer mgr.Close()
	for i:=0;i<4;i++ {
		if _,err:=s.ringBuf.Append(&protocol.Frame{Cmd:protocol.CmdData,Payload:[]byte{byte(i)}});err!=nil {t.Fatal(err)}
	}
	if got,ok:=s.ringBuf.ValidateAndAck(3);!ok||got!=3 {t.Fatalf("seed ack=(%d,%v), want (3,true)",got,ok)}
	client,server:=net.Pipe()
	defer client.Close()
	done:=make(chan struct{})
	go func(){defer close(done);s.attachDownlink(server,2)}()
	select {case <-done:case <-time.After(time.Second):t.Fatal("stale LastAckSeq did not reject downlink attach")}
	s.downMu.Lock()
	current:=s.downConn
	s.downMu.Unlock()
	if current!=nil {t.Fatal("stale LastAckSeq installed a downlink connection")}
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _,err:=client.Read(b[:]);err==nil {t.Fatal("connection was not closed after stale LastAckSeq rejection")}
}

func TestAckFrameRollbackIgnoredWhileInvalidAckClosesSession(t *testing.T) {
	mgr, s := newOpenAckTestSession(t)
	defer mgr.Close()
	for i := 0; i < 4; i++ {
		if _, err := s.ringBuf.Append(&protocol.Frame{Cmd: protocol.CmdData, Payload: []byte{byte(i)}}); err != nil {
			t.Fatal(err)
		}
	}
	if got, ok := s.ringBuf.ValidateAndAck(3); !ok || got != 3 {
		t.Fatalf("seed ack=(%d,%v), want (3,true)", got, ok)
	}
	// A delayed older ACK from an asymmetric slow uplink path must be ignored
	// without closing the session or moving the retained watermark backwards.
	s.processLocalUplinkFrame(&protocol.Frame{Cmd: protocol.CmdAckSeq, Payload: EncodeUint32(2)})
	if s.closed.Load() {
		t.Fatal("delayed older ACK frame unexpectedly closed healthy session")
	}
	frames := s.ringBuf.ReplayFrom(0)
	if len(frames) != 1 || frames[0].Seq != 4 {
		t.Fatalf("delayed ACK mutated retained window: replay=%+v, want only seq 4", frames)
	}
	// Out-of-bounds future ACK must still close the session immediately.
	s.processLocalUplinkFrame(&protocol.Frame{Cmd: protocol.CmdAckSeq, Payload: EncodeUint32(99)})
	if !s.closed.Load() {
		t.Fatal("future ACK frame did not close session")
	}
}
