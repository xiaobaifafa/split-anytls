package session

import (
	"testing"

	"github.com/xiaobaifafa/split-anytls/protocol"
)

func newOpenAckTestSession(t *testing.T) (*Manager, *Session) {
	t.Helper()
	mgr := NewManager(ManagerConfig{})
	sess, ok := mgr.getOrCreateSession([16]byte{1}, [16]byte{2})
	if !ok {
		mgr.Close()
		t.Fatal("failed to create test session")
	}
	return mgr, sess
}

func assertOpenAck(t *testing.T, frames []*protocol.Frame, streamID uint32) {
	t.Helper()
	for _, frame := range frames {
		if frame.Cmd != protocol.CmdWindowUpdate || frame.StreamID != streamID {
			continue
		}
		delta, err := DecodeUint32(frame.Payload)
		if err != nil {
			t.Fatalf("decode OPEN_STREAM acknowledgement: %v", err)
		}
		if delta != 0 {
			t.Fatalf("OPEN_STREAM acknowledgement delta = %d, want 0", delta)
		}
		return
	}
	t.Fatalf("no OPEN_STREAM acknowledgement found for stream %d", streamID)
}

func TestProcessOpenStreamQueuesAcceptanceAck(t *testing.T) {
	mgr, sess := newOpenAckTestSession(t)
	defer mgr.Close()

	sess.processLocalUplinkFrame(&protocol.Frame{
		Cmd:      protocol.CmdOpenStream,
		StreamID: 41,
		Payload:  []byte{0xff}, // Invalid target: ACK must precede asynchronous dial/validation failure.
	})

	assertOpenAck(t, sess.ringBuf.ReplayFrom(0), 41)
}

func TestDuplicateOpenStreamRequeuesAcceptanceAck(t *testing.T) {
	mgr, sess := newOpenAckTestSession(t)
	defer mgr.Close()

	sess.streamMu.Lock()
	sess.streams[42] = &egressStream{
		id:       42,
		upNotify: make(chan struct{}, 1),
	}
	sess.streamMu.Unlock()

	sess.processLocalUplinkFrame(&protocol.Frame{
		Cmd:      protocol.CmdOpenStream,
		StreamID: 42,
		Payload:  []byte{0xff},
	})

	assertOpenAck(t, sess.ringBuf.ReplayFrom(0), 42)
}
