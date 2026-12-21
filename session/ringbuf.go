package session

import (
	"errors"
	"sync"
	"sync/atomic"

	"github.com/xiaobaifafa/split-anytls/protocol"
)

var (
	ErrRingBufFull = errors.New("session: downlink ring buffer full")
	ErrRingBufClosed = errors.New("session: downlink ring buffer closed")
)

// DownlinkRingBuffer 按单会话与全局双重字节预算约束下行续传缓冲
type DownlinkRingBuffer struct {
	mu           sync.Mutex
	maxBytes     int
	curBytes     int
	globalCur    *atomic.Int64
	globalMax    int64
	nextSeq      uint32
	lastAssigned uint32
	hasAssigned  bool
	lastAcked    uint32
	hasAcked     bool
	closed       bool
	items        []*protocol.Frame
}

func NewDownlinkRingBuffer(maxBytes int) *DownlinkRingBuffer {
	return NewDownlinkRingBufferWithBudget(maxBytes, nil, 0)
}

func NewDownlinkRingBufferWithBudget(maxBytes int, globalCur *atomic.Int64, globalMax int64) *DownlinkRingBuffer {
	if maxBytes <= 0 {
		maxBytes = 1024 * 1024
	}
	return &DownlinkRingBuffer{
		maxBytes:  maxBytes,
		globalCur: globalCur,
		globalMax: globalMax,
		nextSeq:   1,
	}
}

func seqAfter(a, b uint32) bool {
	return a != b && int32(a-b) > 0
}

func frameMemSize(f *protocol.Frame) int {
	return protocol.FrameHeaderSize + len(f.Payload) + 64
}

func (r *DownlinkRingBuffer) Append(f *protocol.Frame) (uint32, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed {
		return 0, ErrRingBufClosed
	}

	sz := frameMemSize(f)
	if r.curBytes+sz > r.maxBytes {
		return 0, ErrRingBufFull
	}
	if r.globalCur != nil && r.globalMax > 0 {
		if r.globalCur.Add(int64(sz)) > r.globalMax {
			r.globalCur.Add(-int64(sz))
			return 0, ErrRingBufFull
		}
	}

	seq := r.nextSeq
	r.nextSeq++
	if r.nextSeq == 0 {
		r.nextSeq = 1
	}

	f.Seq = seq
	r.lastAssigned = seq
	r.hasAssigned = true
	r.items = append(r.items, f)
	r.curBytes += sz
	return seq, nil
}

// AppendBatch atomically checks both per-session and global downlink budgets
// for all frames before assigning sequence numbers, preventing partial TCP
// fragment commits when the buffer is saturated.
func (r *DownlinkRingBuffer) AppendBatch(frames []*protocol.Frame) (uint32, error) {
	if len(frames) == 0 {
		return 0, nil
	}
	if len(frames) == 1 {
		return r.Append(frames[0])
	}

	totalSz := 0
	for _, f := range frames {
		totalSz += frameMemSize(f)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed {
		return 0, ErrRingBufClosed
	}
	if r.curBytes+totalSz > r.maxBytes {
		return 0, ErrRingBufFull
	}
	if r.globalCur != nil && r.globalMax > 0 {
		if r.globalCur.Add(int64(totalSz)) > r.globalMax {
			r.globalCur.Add(-int64(totalSz))
			return 0, ErrRingBufFull
		}
	}

	var lastSeq uint32
	for _, f := range frames {
		seq := r.nextSeq
		r.nextSeq++
		if r.nextSeq == 0 {
			r.nextSeq = 1
		}
		f.Seq = seq
		lastSeq = seq
		r.lastAssigned = seq
		r.hasAssigned = true
		r.items = append(r.items, f)
	}
	r.curBytes += totalSz
	return lastSeq, nil
}

func (r *DownlinkRingBuffer) Ack(ackSeq uint32) {
	_, _ = r.ValidateAndAck(ackSeq)
}

// AckAndClamp preserves the legacy API while ensuring an invalid or stale
// acknowledgement can never move the retained sequence window backwards.
func (r *DownlinkRingBuffer) AckAndClamp(ackSeq uint32) uint32 {
	seq, _ := r.ValidateAndAck(ackSeq)
	return seq
}

// ValidateAndAck rejects acknowledgements that move behind the confirmed
// watermark, point beyond the last assigned sequence, or precede the retained
// window. Sequence comparisons are wrap-safe through seqAfter.
func (r *DownlinkRingBuffer) ValidateAndAck(ackSeq uint32) (uint32, bool) {
	seq, ok, _ := r.ValidateAndAckDetailed(ackSeq)
	return seq, ok
}

// ValidateAndAckDetailed also returns a stable diagnostic reason when an ACK
// cannot be applied. The reason is empty for accepted acknowledgements.
func (r *DownlinkRingBuffer) ValidateAndAckDetailed(ackSeq uint32) (uint32, bool, string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if !r.hasAssigned {
		if ackSeq != 0 {
			return 0, false, "no_downlink_frames_assigned"
		}
		return 0, true, ""
	}
	if ackSeq == 0 {
		if r.hasAcked {
			return r.lastAcked, false, "ack_rollback_to_zero"
		}
		return 0, true, ""
	}
	if seqAfter(ackSeq, r.lastAssigned) {
		return r.lastAcked, false, "ack_beyond_last_assigned"
	}
	if r.hasAcked {
		if ackSeq == r.lastAcked {
			return r.lastAcked, true, ""
		}
		if !seqAfter(ackSeq, r.lastAcked) {
			return r.lastAcked, false, "ack_rollback"
		}
	} else if len(r.items) > 0 && seqAfter(r.items[0].Seq, ackSeq) {
		return 0, false, "ack_before_retained_window"
	}

	freed := 0
	i := 0
	for i < len(r.items) && !seqAfter(r.items[i].Seq, ackSeq) {
		freed += frameMemSize(r.items[i])
		r.items[i] = nil
		i++
	}
	if i > 0 {
		r.items = r.items[i:]
		r.curBytes -= freed
		if r.curBytes < 0 {
			r.curBytes = 0
		}
		if r.globalCur != nil && freed > 0 {
			r.globalCur.Add(-int64(freed))
		}
	}
	r.lastAcked = ackSeq
	r.hasAcked = true
	return ackSeq, true, ""
}

// Clear 释放会话关闭时残留的全部缓冲字节，防止全局下行预算泄漏
func (r *DownlinkRingBuffer) Clear() {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed {
		return
	}
	r.closed = true
	freed := r.curBytes
	for i := range r.items {
		r.items[i] = nil
	}
	r.items = nil
	r.curBytes = 0
	if r.globalCur != nil && freed > 0 {
		r.globalCur.Add(-int64(freed))
	}
}

// CountAfter returns the number of retained frames with Seq > afterSeq.
func (r *DownlinkRingBuffer) CountAfter(afterSeq uint32) int {
	r.mu.Lock()
	defer r.mu.Unlock()

	if len(r.items) == 0 {
		return 0
	}
	count := 0
	for _, f := range r.items {
		if afterSeq == 0 || seqAfter(f.Seq, afterSeq) {
			count++
		}
	}
	return count
}

func (r *DownlinkRingBuffer) ReplayFrom(afterSeq uint32) []*protocol.Frame {
	r.mu.Lock()
	defer r.mu.Unlock()

	if len(r.items) == 0 {
		return nil
	}
	out := make([]*protocol.Frame, 0, len(r.items))
	for _, f := range r.items {
		if afterSeq == 0 || seqAfter(f.Seq, afterSeq) {
			out = append(out, f)
		}
	}
	return out
}
