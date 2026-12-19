package session

import (
"errors"
"sync"

"github.com/xiaobaifafa/split-anytls/protocol"
)

var ErrRingBufFull = errors.New("session: downlink ring buffer full")

// DownlinkRingBuffer 按字节上限约束每会话下行缓冲，支持无感换链与严格序号边界校验
type DownlinkRingBuffer struct {
mu           sync.Mutex
maxBytes     int
curBytes     int
nextSeq      uint32
lastAssigned uint32
hasAssigned  bool
lastAcked    uint32
hasAcked     bool
items        []*protocol.Frame
}

func NewDownlinkRingBuffer(maxBytes int) *DownlinkRingBuffer {
if maxBytes <= 0 {
maxBytes = 1024 * 1024
}
return &DownlinkRingBuffer{
maxBytes: maxBytes,
nextSeq:  1,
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

sz := frameMemSize(f)
if r.curBytes+sz > r.maxBytes {
return 0, ErrRingBufFull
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

// Ack 校验序号上界与单调性后释放已确认帧，忽略越界或过期的异常 ACK
func (r *DownlinkRingBuffer) Ack(ackSeq uint32) {
_ = r.AckAndClamp(ackSeq)
}

// AckAndClamp 校验并推进确认序号，返回安全对齐后的下行发送游标
func (r *DownlinkRingBuffer) AckAndClamp(ackSeq uint32) uint32 {
r.mu.Lock()
defer r.mu.Unlock()

if !r.hasAssigned {
return 0
}
if ackSeq == 0 {
if r.hasAcked {
return r.lastAcked
}
return 0
}
// 拒绝超过当前已分配序号的未来 ACK，防止清空未确认下行缓存
if seqAfter(ackSeq, r.lastAssigned) {
if r.hasAcked {
return r.lastAcked
}
return 0
}
// 忽略已确认或乱序旧 ACK
if r.hasAcked && !seqAfter(ackSeq, r.lastAcked) {
return r.lastAcked
}
// 拒绝回绕伪造的早于队首的异常 ACK
if !r.hasAcked && len(r.items) > 0 && seqAfter(r.items[0].Seq, ackSeq) {
return 0
}

i := 0
for i < len(r.items) && !seqAfter(r.items[i].Seq, ackSeq) {
r.curBytes -= frameMemSize(r.items[i])
r.items[i] = nil
i++
}
if i > 0 {
r.items = r.items[i:]
if r.curBytes < 0 {
r.curBytes = 0
}
}

r.lastAcked = ackSeq
r.hasAcked = true
return ackSeq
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