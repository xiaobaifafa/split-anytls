package session

import (
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"
)

const (
	DefaultStreamWindow uint32 = 512 * 1024 // 单流初始上行信用窗口 512KB
	WindowUpdateThresh  uint32 = 128 * 1024 // 落地机每消费满 128KB 归还一次窗口
)

// SendWindow 发送端信用窗口（客户端发上行时调用 Acquire，收到 CmdWindowUpdate 时调用 Add）
type SendWindow struct {
	mu      sync.Mutex
	credit  int64
	notify  chan struct{}
	closed  bool
}

func NewSendWindow(initial uint32) *SendWindow {
	return &SendWindow{
		credit: int64(initial),
		notify: make(chan struct{}, 1),
	}
}

// Acquire 扣减可用信用额度；额度不足时阻塞等待对端归还，防止无节制灌满远端内存
func (w *SendWindow) Acquire(ctx context.Context, n int) error {
	need := int64(n)
	for {
		w.mu.Lock()
		if w.closed {
			w.mu.Unlock()
			return errors.New("session: send window closed")
		}
		if w.credit >= need {
			w.credit -= need
			w.mu.Unlock()
			return nil
		}
		w.mu.Unlock()

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-w.notify:
		}
	}
}

func (w *SendWindow) Add(delta uint32) {
	w.mu.Lock()
	w.credit += int64(delta)
	w.mu.Unlock()
	select {
	case w.notify <- struct{}{}:
	default:
	}
}

func (w *SendWindow) Close() {
	w.mu.Lock()
	w.closed = true
	w.mu.Unlock()
	select {
	case w.notify <- struct{}{}:
	default:
	}
}

// RecvWindow 落地机接收窗口计数，达阈值时返回需要下发的 DeltaCredit
type RecvWindow struct {
	consumed atomic.Uint32
	thresh   uint32
}

func NewRecvWindow(thresh uint32) *RecvWindow {
	if thresh == 0 {
		thresh = WindowUpdateThresh
	}
	return &RecvWindow{thresh: thresh}
}

// Consume 记录本次成功写入目标外网连接的字节数；返回非 0 表示需向客户端发送 CmdWindowUpdate
func (r *RecvWindow) Consume(n int) uint32 {
	if n <= 0 {
		return 0
	}
	total := r.consumed.Add(uint32(n))
	if total >= r.thresh {
		if r.consumed.CompareAndSwap(total, 0) {
			return total
		}
	}
	return 0
}

func EncodeUint32(v uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}

func DecodeUint32(b []byte) (uint32, error) {
	if len(b) != 4 {
		return 0, errors.New("session: invalid uint32 payload length")
	}
	return binary.BigEndian.Uint32(b), nil
}
