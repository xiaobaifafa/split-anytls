package session

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
)

func TestRecvWindowEnforcement(t *testing.T) {
	mgr := NewManager(ManagerConfig{LocalPeerID: protocol.PeerA})
	defer mgr.Close()

	sid := [16]byte{9, 9, 9, 9}
	uh := protocol.DeriveUserHash([]byte("recv-win-user"))
	sess, ok := mgr.getOrCreateSession(sid, uh)
	if !ok {
		t.Fatal("failed to create session")
	}

	// 手动挂载一条未消费的流，模拟慢目标站场景下客户端违背流控窗口超额发包
	st := &egressStream{
		id:         1,
		recvWin:    NewRecvWindow(WindowUpdateThresh),
		recvCredit: int(DefaultStreamWindow),
		upNotify:   make(chan struct{}, 1),
	}
	sess.streamMu.Lock()
	sess.streams[1] = st
	sess.streamMu.Unlock()

	chunk := bytes.Repeat([]byte("X"), 32*1024)
	for i := 0; i < int(DefaultStreamWindow)/(32*1024); i++ {
		sess.processLocalUplinkFrame(&protocol.Frame{
			Cmd:      protocol.CmdData,
			StreamID: 1,
			Payload:  chunk,
		})
	}
	if up, _ := mgr.BufferUsage(); up != int64(DefaultStreamWindow) {
		t.Fatalf("expected buffered uplink %d, got %d", DefaultStreamWindow, up)
	}

	// 超出 DefaultStreamWindow 1 字节必须立即拒绝并下发 CmdRst、释放全局缓冲
	sess.processLocalUplinkFrame(&protocol.Frame{
		Cmd:      protocol.CmdData,
		StreamID: 1,
		Payload:  []byte("overflow"),
	})

	frames := sess.ringBuf.ReplayFrom(0)
	if len(frames) == 0 || frames[len(frames)-1].Cmd != protocol.CmdRst || frames[len(frames)-1].StreamID != 1 {
		t.Fatalf("expected CmdRst on recv window violation, got %+v", frames)
	}
	if up, _ := mgr.BufferUsage(); up != 0 {
		t.Fatalf("expected uplink buffer released to 0 after RST, got %d", up)
	}
}

func TestGlobalUpDownBufferBudget(t *testing.T) {
	mgr := NewManager(ManagerConfig{
		LocalPeerID:           protocol.PeerA,
		MaxGlobalUpBufBytes:   64 * 1024,
		MaxUserUpBufBytes:     64 * 1024,
		MaxGlobalDownBufBytes: 32 * 1024,
	})
	defer mgr.Close()

	uh := protocol.DeriveUserHash([]byte("budget-user"))
	sess, ok := mgr.getOrCreateSession([16]byte{7}, uh)
	if !ok {
		t.Fatal("create session failed")
	}

	// 1. 验证全局上行预算硬封顶 64KB
	st := &egressStream{id: 1, recvWin: NewRecvWindow(WindowUpdateThresh), recvCredit: int(DefaultStreamWindow), upNotify: make(chan struct{}, 1)}
	sess.streamMu.Lock()
	sess.streams[1] = st
	sess.streamMu.Unlock()

	if !st.sendUp(make([]byte, 32*1024), mgr, uh) || !st.sendUp(make([]byte, 32*1024), mgr, uh) {
		t.Fatal("expected up to 64KB uplink buffer to succeed")
	}
	if st.sendUp(make([]byte, 1024), mgr, uh) {
		t.Fatal("uplink buffer exceeded MaxGlobalUpBufBytes")
	}

	// 2. 验证全局下行缓冲预算硬封顶 32KB
	for i := 0; i < 3; i++ {
		if _, err := sess.ringBuf.Append(&protocol.Frame{Cmd: protocol.CmdData, StreamID: 1, Payload: make([]byte, 10*1024)}); err != nil {
			t.Fatalf("downlink append #%d failed: %v", i, err)
		}
	}
	if _, err := sess.ringBuf.Append(&protocol.Frame{Cmd: protocol.CmdData, StreamID: 1, Payload: make([]byte, 10*1024)}); !errors.Is(err, ErrRingBufFull) {
		t.Fatalf("expected ErrRingBufFull when global downlink budget exhausted, got %v", err)
	}

	// 3. 关闭后全局上下行缓冲必须彻底归零
	mgr.Close()
	if up, down := mgr.BufferUsage(); up != 0 || down != 0 {
		t.Fatalf("buffer usage leaked after Close: up=%d down=%d", up, down)
	}
}

func TestRevokeUsersClosesSessions(t *testing.T) {
	mgr := NewManager(ManagerConfig{LocalPeerID: protocol.PeerA})
	defer mgr.Close()

	u1 := protocol.DeriveUserHash([]byte("revoked-user-psk"))
	sid := [16]byte{4, 5, 6}

	cConn, sConn := net.Pipe()
	defer cConn.Close()
	go mgr.HandleClientConn(sConn, &protocol.AuthHeader{
		UserHash:  u1,
		SessionID: sid,
		Role:      protocol.RoleDown,
		Version:   protocol.VersionV1,
	})
	time.Sleep(50 * time.Millisecond)

	if kicked := mgr.RevokeUsers([][16]byte{u1}); kicked != 1 {
		t.Fatalf("expected 1 revoked session, got %d", kicked)
	}

	_ = cConn.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := cConn.Read(b[:]); err == nil {
		t.Fatal("revoked user downlink connection was not closed immediately")
	}
}
