package session

import (
	"bytes"
	"errors"
	"net"
	"sync"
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

func TestDownlinkConcurrentStreamsRespectWindowBudget(t *testing.T) {
	pad := protocol.PaddingProfile{
		Name:            "concurrent-window-test",
		WindowPackets:   4,
		MinSplit:        180,
		MaxSplit:        400,
		StopAfterWindow: true,
	}
	mgr := NewManager(ManagerConfig{LocalPeerID: protocol.PeerB, Padding: pad})
	defer mgr.Close()
	sess, ok := mgr.getOrCreateSession([16]byte{11}, [16]byte{12})
	if !ok {
		t.Fatal("create session failed")
	}

	const workers = 8
	payload := bytes.Repeat([]byte("M"), 3000)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(streamID uint32) {
			defer wg.Done()
			if n, err := sess.enqueueDownlinkTCPData(streamID, payload); err != nil || n != len(payload) {
				t.Errorf("stream %d enqueueDownlinkTCPData = (%d, %v)", streamID, n, err)
			}
		}(uint32(i + 1))
	}
	wg.Wait()

	frames := sess.ringBuf.ReplayFrom(0)
	splitCount := 0
	perStream := make(map[uint32]int)
	for _, f := range frames {
		perStream[f.StreamID] += len(f.Payload)
		if len(f.Payload) <= pad.MaxSplit {
			splitCount++
		}
	}
	if splitCount > pad.WindowPackets {
		t.Fatalf("concurrent streams oversubscribed downlink split window: splitCount=%d want<=%d", splitCount, pad.WindowPackets)
	}
	for i := 1; i <= workers; i++ {
		if got := perStream[uint32(i)]; got != len(payload) {
			t.Fatalf("stream %d total bytes = %d, want %d", i, got, len(payload))
		}
	}
}

func TestDownlinkControlFramesAndUnackedReplayAlignWindow(t *testing.T) {
	pad := protocol.PaddingProfile{
		Name:            "control-replay-align",
		WindowPackets:   4,
		MinSplit:        180,
		MaxSplit:        400,
		StopAfterWindow: true,
	}
	mgr := NewManager(ManagerConfig{LocalPeerID: protocol.PeerB, Padding: pad})
	defer mgr.Close()
	sess, ok := mgr.getOrCreateSession([16]byte{21}, [16]byte{22})
	if !ok {
		t.Fatal("create session failed")
	}

	// 2 control frames consume 2 packets of the 4-packet initial window.
	for i := 0; i < 2; i++ {
		if err := sess.enqueueDownlink(&protocol.Frame{
			Cmd:      protocol.CmdWindowUpdate,
			StreamID: uint32(i + 1),
			Payload:  EncodeUint32(0),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if rem := sess.downWindowRem.Load(); rem != 2 {
		t.Fatalf("downWindowRem after 2 control frames = %d, want 2", rem)
	}

	payload := bytes.Repeat([]byte("R"), 3000)
	if _, err := sess.enqueueDownlinkTCPData(99, payload); err != nil {
		t.Fatal(err)
	}
	all := sess.ringBuf.ReplayFrom(0)
	// 2 control frames + (2 split chunks + 1 tail) = 5 total frames.
	if len(all) != 5 {
		t.Fatalf("expected 5 total frames (2 control + 2 split + 1 tail), got %d", len(all))
	}

	// Leave the last 2 frames unacknowledged and attach a rotated downlink connection.
	ackSeq := all[len(all)-3].Seq
	c1, s1 := net.Pipe()
	defer c1.Close()
	go sess.attachDownlink(s1, ackSeq)

	// Drain the 2 replayed frames on c1 so attachDownlink settles cleanly.
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	for i := 0; i < 2; i++ {
		if _, err := protocol.ReadFrame(c1); err != nil {
			t.Fatalf("read replayed frame #%d: %v", i, err)
		}
	}

	// WindowPackets(4) - pendingReplay(2) must leave exactly 2 remaining split slots.
	if rem := sess.downWindowRem.Load(); rem != 2 {
		t.Fatalf("downWindowRem after rotation with 2 unacked replay frames = %d, want 2", rem)
	}
}

func TestDownlinkAppendBatchAtomicAndFailFastOnFull(t *testing.T) {
	mgr := NewManager(ManagerConfig{
		LocalPeerID:  protocol.PeerB,
		DownBufBytes: 2048,
	})
	defer mgr.Close()
	sess, ok := mgr.getOrCreateSession([16]byte{31}, [16]byte{32})
	if !ok {
		t.Fatal("create session failed")
	}

	// Batch exceeding capacity must fail atomically with zero partial commits and zero budget leak.
	batch := []*protocol.Frame{
		{Cmd: protocol.CmdData, StreamID: 5, Payload: make([]byte, 900)},
		{Cmd: protocol.CmdData, StreamID: 5, Payload: make([]byte, 900)},
		{Cmd: protocol.CmdData, StreamID: 5, Payload: make([]byte, 900)},
	}
	if _, err := sess.ringBuf.AppendBatch(batch); !errors.Is(err, ErrRingBufFull) {
		t.Fatalf("oversized AppendBatch err = %v, want ErrRingBufFull", err)
	}
	if got := len(sess.ringBuf.ReplayFrom(0)); got != 0 {
		t.Fatalf("failed AppendBatch left %d partial frame(s) in ring buffer", got)
	}
	if _, down := mgr.BufferUsage(); down != 0 {
		t.Fatalf("failed AppendBatch leaked global downlink budget: %d", down)
	}

	// When ring buffer has room for a small RST, failStreamOnDownlinkError emits CmdRst and keeps session alive.
	_ = mgr.tryAcquireStreamQuota(sess.userHash)
	st1 := &egressStream{id: 7, upNotify: make(chan struct{}, 1)}
	sess.streamMu.Lock()
	sess.streams[7] = st1
	sess.streamMu.Unlock()
	sess.failStreamOnDownlinkError(st1)
	if sess.closed.Load() {
		t.Fatal("session closed even though CmdRst fit in ring buffer")
	}
	frames := sess.ringBuf.ReplayFrom(0)
	if len(frames) != 1 || frames[0].Cmd != protocol.CmdRst || frames[0].StreamID != 7 {
		t.Fatalf("expected CmdRst for stream 7, got %+v", frames)
	}

	// Fill ring buffer with 0-byte payload frames (exact same 78B footprint as CmdRst)
	// so remaining capacity is strictly < 78B and even CmdRst cannot fit.
	for {
		if _, err := sess.ringBuf.Append(&protocol.Frame{Cmd: protocol.CmdData, StreamID: 8}); err != nil {
			break
		}
	}
	_ = mgr.tryAcquireStreamQuota(sess.userHash)
	st2 := &egressStream{id: 8, upNotify: make(chan struct{}, 1)}
	sess.streamMu.Lock()
	sess.streams[8] = st2
	sess.streamMu.Unlock()
	sess.failStreamOnDownlinkError(st2)
	if !sess.closed.Load() {
		t.Fatal("expected session fail-fast close when ring buffer cannot even accept CmdRst")
	}
}
