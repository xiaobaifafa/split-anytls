package session

import (
	"errors"
	"sync"

	"github.com/xiaobaifafa/split-anytls/protocol"
)

// DownlinkRingBuffer 按字节上限约束每会话内存，支撑无感换链与切网续传
type DownlinkRingBuffer struct {
	mu          sync.Mutex
	maxBytes    int
	curBytes    int
	nextSeq     uint32
	frames      []*protocol.Frame
}

func NewDownlinkRingBuffer(maxBytes int) *DownlinkRingBuffer {
	return &DownlinkRingBuffer{
		maxBytes: maxBytes, // 建议单会话 512KB - 1MB
		nextSeq:  1,
	}
}

func (rb *DownlinkRingBuffer) Append(f *protocol.Frame) (uint32, error) {
	rb.mu.Lock()
	defer rb.mu.Unlock()

	frameSize := len(f.Payload) + protocol.FrameHeaderSize
	if rb.curBytes+frameSize > rb.maxBytes {
		return 0, errors.New("downlink buffer overflow: client stalled")
	}
	f.Seq = rb.nextSeq
	rb.nextSeq++
	rb.frames = append(rb.frames, f)
	rb.curBytes += frameSize
	return f.Seq, nil
}

// Ack 收到客户端经上行发来的 LastAckSeq 后释放已确认内存
func (rb *DownlinkRingBuffer) Ack(lastAckSeq uint32) {
	rb.mu.Lock()
	defer rb.mu.Unlock()

	cut := 0
	for cut < len(rb.frames) && seqLessOrEqual(rb.frames[cut].Seq, lastAckSeq) {
		rb.curBytes -= len(rb.frames[cut].Payload) + protocol.FrameHeaderSize
		cut++
	}
	if cut > 0 {
		rb.frames = rb.frames[cut:]
	}
}

// ReplayFrom 新下行连接绑定后，拉取所有未确认帧顺序重放
func (rb *DownlinkRingBuffer) ReplayFrom(lastAckSeq uint32) []*protocol.Frame {
	rb.mu.Lock()
	defer rb.mu.Unlock()

	var out []*protocol.Frame
	for _, f := range rb.frames {
		if !seqLessOrEqual(f.Seq, lastAckSeq) {
			out = append(out, f)
		}
	}
	return out
}

// RFC 1982 序号安全比较，防止 uint32 回绕 bug
func seqLessOrEqual(a, b uint32) bool {
	return a == b || int32(a-b) < 0
}
