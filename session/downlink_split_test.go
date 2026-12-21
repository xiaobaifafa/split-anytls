package session

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
)

func TestDownlinkTCPDataSplitsBeforeSeqAssignmentAndResetsOnRotation(t *testing.T) {
	pad := protocol.PaddingProfile{
		Name:            "downlink-split-test",
		WindowPackets:   4,
		MinSplit:        180,
		MaxSplit:        400,
		MinPad:          32,
		MaxPad:          64,
		StopAfterWindow: true,
	}
	mgr := NewManager(ManagerConfig{
		LocalPeerID: protocol.PeerB,
		Padding:     pad,
	})
	defer mgr.Close()

	sess, ok := mgr.getOrCreateSession([16]byte{1, 2, 3}, [16]byte{4, 5, 6})
	if !ok {
		t.Fatal("failed to create session")
	}

	payload := bytes.Repeat([]byte("D"), 3000)
	written, err := sess.enqueueDownlinkTCPData(11, payload)
	if err != nil || written != len(payload) {
		t.Fatalf("enqueueDownlinkTCPData = (%d, %v), want (%d, nil)", written, err, len(payload))
	}

	frames := sess.ringBuf.ReplayFrom(0)
	// WindowPackets=4 splits 4 leading chunks <= 400B + 1 trailing remainder = 5 frames.
	if len(frames) != 5 {
		t.Fatalf("expected 5 frames (4 split + 1 tail), got %d", len(frames))
	}
	var rebuilt []byte
	var prevSeq uint32
	for i, f := range frames {
		if f.Seq == 0 || f.Seq <= prevSeq {
			t.Fatalf("frame #%d has non-monotonic Seq=%d (prev=%d)", i, f.Seq, prevSeq)
		}
		prevSeq = f.Seq
		if i < 4 && (len(f.Payload) < pad.MinSplit || len(f.Payload) > pad.MaxSplit) {
			t.Fatalf("split frame #%d payload len=%d outside [%d,%d]", i, len(f.Payload), pad.MinSplit, pad.MaxSplit)
		}
		rebuilt = append(rebuilt, f.Payload...)
	}
	if !bytes.Equal(rebuilt, payload) {
		t.Fatal("downlink split frames did not reassemble to original payload")
	}

	// Window exhausted -> next large write passes through as 1 unsplit frame.
	_, err = sess.enqueueDownlinkTCPData(11, payload)
	if err != nil {
		t.Fatal(err)
	}
	afterWindow := sess.ringBuf.ReplayFrom(prevSeq)
	if len(afterWindow) != 1 || len(afterWindow[0].Payload) != len(payload) {
		t.Fatalf("expected 1 unsplit frame after window, got %d frame(s)", len(afterWindow))
	}
	lastSeq := afterWindow[0].Seq

	// Attach a rotated downlink connection -> downWindowRem must reset to WindowPackets (4).
	c1, s1 := net.Pipe()
	defer c1.Close()
	go sess.attachDownlink(s1, lastSeq)
	deadline := time.Now().Add(time.Second)
	for sess.downWindowRem.Load() != 4 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := sess.downWindowRem.Load(); got != 4 {
		t.Fatalf("downWindowRem after downlink attach = %d, want 4", got)
	}

	// Drain frames written to c1 while enqueuing another 3000B payload on the rotated link.
	readFrames := make(chan []*protocol.Frame, 1)
	go func() {
		var out []*protocol.Frame
		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		for len(out) < 5 {
			f, rErr := protocol.ReadFrame(c1)
			if rErr != nil {
				break
			}
			out = append(out, f)
		}
		readFrames <- out
	}()

	if _, err := sess.enqueueDownlinkTCPData(11, payload); err != nil {
		t.Fatal(err)
	}
	gotFrames := <-readFrames
	if len(gotFrames) != 5 {
		t.Fatalf("expected 5 frames on rotated downlink, got %d", len(gotFrames))
	}
	for i := 0; i < 4; i++ {
		if len(gotFrames[i].Payload) > pad.MaxSplit || gotFrames[i].PadLen < uint16(pad.MinPad) || gotFrames[i].PadLen > uint16(pad.MaxPad) {
			t.Fatalf("rotated frame #%d len=%d pad=%d not shaped", i, len(gotFrames[i].Payload), gotFrames[i].PadLen)
		}
	}
}

func TestDownlinkContinuousSplitWhenStopAfterWindowFalse(t *testing.T) {
	pad := protocol.PaddingProfile{
		Name:            "continuous-split",
		WindowPackets:   2,
		MinSplit:        200,
		MaxSplit:        500,
		StopAfterWindow: false,
	}
	mgr := NewManager(ManagerConfig{LocalPeerID: protocol.PeerB, Padding: pad})
	defer mgr.Close()
	sess, ok := mgr.getOrCreateSession([16]byte{9}, [16]byte{8})
	if !ok {
		t.Fatal("create session failed")
	}
	payload := bytes.Repeat([]byte("C"), 2500)
	if _, err := sess.enqueueDownlinkTCPData(7, payload); err != nil {
		t.Fatal(err)
	}
	frames := sess.ringBuf.ReplayFrom(0)
	if len(frames) < 5 {
		t.Fatalf("expected >= 5 continuously split frames, got %d", len(frames))
	}
	var rebuilt []byte
	for i, f := range frames {
		if len(f.Payload) > pad.MaxSplit {
			t.Fatalf("frame #%d len=%d exceeds MaxSplit=%d", i, len(f.Payload), pad.MaxSplit)
		}
		rebuilt = append(rebuilt, f.Payload...)
	}
	if !bytes.Equal(rebuilt, payload) {
		t.Fatal("continuous split reassembly mismatch")
	}
}
