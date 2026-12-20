package session

import (
	"testing"

	"github.com/xiaobaifafa/split-anytls/protocol"
)

func TestAckAndClampRejectsRollbackWithoutMovingRetainedFloor(t *testing.T) {
	r := NewDownlinkRingBuffer(4096)
	for i := 0; i < 4; i++ {
		if _, err := r.Append(&protocol.Frame{Cmd: protocol.CmdData, Payload: []byte{byte(i)}}); err != nil {
			t.Fatal(err)
		}
	}
	if got := r.AckAndClamp(3); got != 3 { t.Fatalf("ack = %d, want 3", got) }
	if got := r.AckAndClamp(2); got != 3 { t.Fatalf("rollback ack = %d, want clamped 3", got) }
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
	if got := r.AckAndClamp(1); got != 1 { t.Fatalf("wrapped ack = %d, want 1", got) }
	frames := r.ReplayFrom(1)
	if len(frames) != 0 { t.Fatalf("frames after wrapped ack = %+v, want none", frames) }
}
