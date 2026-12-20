package session

import (
	"net"
	"testing"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
)

func TestRingBufAckBounds(t *testing.T) {
	rb := NewDownlinkRingBuffer(64 * 1024)
	for i := 0; i < 5; i++ {
		if _, err := rb.Append(&protocol.Frame{Cmd: protocol.CmdData, StreamID: 1, Payload: []byte("pkt")}); err != nil {
			t.Fatal(err)
		}
	}

	// 伪造极大未来 ACK 不得清空未确认帧
	rb.Ack(0xFFFFFFFF)
	if got := len(rb.ReplayFrom(0)); got != 5 {
		t.Fatalf("future ACK wiped ring buffer: remaining=%d want=5", got)
	}

	// 合法 ACK=3 仅清理前 3 帧
	if clamped := rb.AckAndClamp(3); clamped != 3 {
		t.Fatalf("unexpected clamped ack: %d", clamped)
	}
	if got := len(rb.ReplayFrom(3)); got != 2 {
		t.Fatalf("expected 2 remaining frames after ack=3, got %d", got)
	}
}

func TestStreamCollisionFloodAndSessionOwnership(t *testing.T) {
	// 本地保持连接不退出的目标站
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 64)
				for {
					if _, err := conn.Read(buf); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	host, portStr, _ := net.SplitHostPort(targetLn.Addr().String())
	var port uint16
	for _, ch := range portStr {
		port = port*10 + uint16(ch-'0')
	}
	addrBytes, _ := (protocol.TargetAddr{NetType: protocol.NetTCP, Host: host, Port: port}).Encode()

	mgr := NewManager(ManagerConfig{
		LocalPeerID:          protocol.PeerA,
		MaxStreamsPerSession: 2,
	})
	defer mgr.Close()

	sid := [16]byte{1, 2, 3, 4}
	u1 := protocol.DeriveUserHash([]byte("owner-user"))
	u2 := protocol.DeriveUserHash([]byte("other-user"))

	cConn, sConn := net.Pipe()
	defer cConn.Close()
	go mgr.HandleClientConn(sConn, &protocol.AuthHeader{
		UserHash:  u1,
		SessionID: sid,
		Role:      protocol.RoleDuplex,
		Version:   protocol.VersionV1,
	})

	downCh := make(chan *protocol.Frame, 16)
	go func() {
		for {
			f, err := protocol.ReadFrame(cConn)
			if err != nil {
				return
			}
			downCh <- f
		}
	}()

	// 打开 Stream 1、Stream 2，并故意重复发送 Stream 1
	_ = protocol.WriteFrame(cConn, &protocol.Frame{Cmd: protocol.CmdOpenStream, StreamID: 1, Payload: addrBytes})
	_ = protocol.WriteFrame(cConn, &protocol.Frame{Cmd: protocol.CmdOpenStream, StreamID: 1, Payload: addrBytes})
	_ = protocol.WriteFrame(cConn, &protocol.Frame{Cmd: protocol.CmdOpenStream, StreamID: 2, Payload: addrBytes})
	// 第 3 条流触发 MaxStreamsPerSession=2 限额，必须收到 CmdRst(StreamID=3)
	_ = protocol.WriteFrame(cConn, &protocol.Frame{Cmd: protocol.CmdOpenStream, StreamID: 3, Payload: addrBytes})

	deadline := time.After(2 * time.Second)
	foundStreamLimitRst := false
	for !foundStreamLimitRst {
		select {
		case f := <-downCh:
			if f.Cmd == protocol.CmdRst && f.StreamID == 3 {
				foundStreamLimitRst = true
			}
			// OPEN_STREAM acceptance ACKs for streams 1 and 2 are expected
			// before the quota rejection for stream 3.
		case <-deadline:
			t.Fatal("timed out waiting for stream limit CmdRst")
		}
	}

	// 不同 UserHash 尝试复用同一 SessionID 必须被直接关闭
	cBad, sBad := net.Pipe()
	defer cBad.Close()
	go mgr.HandleClientConn(sBad, &protocol.AuthHeader{
		UserHash:  u2,
		SessionID: sid,
		Role:      protocol.RoleDown,
		Version:   protocol.VersionV1,
	})
	_ = cBad.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := cBad.Read(b[:]); err == nil {
		t.Fatal("cross-user SessionID hijack was not closed")
	}

	// 重复调用 Manager.Close 不得 panic
	mgr.Close()
}
