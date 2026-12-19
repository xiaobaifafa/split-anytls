package transport

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
)

type shortWriter struct {
	buf   bytes.Buffer
	limit int
	calls int
}

func (w *shortWriter) Write(p []byte) (int, error) {
	w.calls++
	n := len(p)
	if n > w.limit {
		n = w.limit
	}
	w.buf.Write(p[:n])
	return n, nil
}

func TestMeshShortWrite(t *testing.T) {
	secret := bytes.Repeat([]byte("s"), 32)
	m, err := NewPeerMeshWithSecret("", "", secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	sw := &shortWriter{limit: 3}
	if err := m.writeHandshake(sw); err != nil {
		t.Fatalf("writeHandshake failed on short writer: %v", err)
	}

	sid := [16]byte{1, 2, 3, 4}
	uh := [16]byte{5, 6, 7, 8}
	payload := []byte("mesh-short-write-payload-verify")
	frame := &protocol.Frame{
		Cmd:        protocol.CmdData,
		TargetPeer: protocol.PeerB,
		StreamID:   77,
		Payload:    payload,
		PadLen:     128, // Forward 路径应自动清零外部 Padding
	}
	if err := m.writePrefixedFrame(sw, sid, uh, frame); err != nil {
		t.Fatalf("writePrefixedFrame failed on short writer: %v", err)
	}

	wantLen := meshHandshakeSize + meshPrefixSize + protocol.FrameHeaderSize + len(payload)
	if sw.buf.Len() != wantLen {
		t.Fatalf("short write produced %d bytes, want %d", sw.buf.Len(), wantLen)
	}
	if sw.calls < 20 {
		t.Fatalf("expected multiple short write calls, got %d", sw.calls)
	}

	raw := sw.buf.Bytes()
	if !bytes.Equal(raw[meshHandshakeSize:meshHandshakeSize+16], sid[:]) ||
		!bytes.Equal(raw[meshHandshakeSize+16:meshHandshakeSize+32], uh[:]) {
		t.Fatal("mesh prefix corrupted under short writes")
	}
	gotFrame, err := protocol.ReadFrame(bytes.NewReader(raw[meshHandshakeSize+meshPrefixSize:]))
	if err != nil {
		t.Fatalf("ReadFrame after short write failed: %v", err)
	}
	if gotFrame.StreamID != 77 || gotFrame.PadLen != 0 || !bytes.Equal(gotFrame.Payload, payload) {
		t.Fatalf("decoded frame mismatch: %+v", gotFrame)
	}
}

func TestMeshForwardAfterClose(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()

	m, err := NewPeerMeshWithSecret("", ln.Addr().String(), bytes.Repeat([]byte("m"), 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = m.Close()

	if err := m.Start(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed on Start after Close, got %v", err)
	}
	err = m.Forward([16]byte{1}, [16]byte{2}, &protocol.Frame{Cmd: protocol.CmdData, StreamID: 1, Payload: []byte("x")})
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed on Forward after Close, got %v", err)
	}

	time.Sleep(50 * time.Millisecond)
	if accepted.Load() != 0 {
		t.Fatalf("Forward after Close dialed remote peer %d time(s)", accepted.Load())
	}
}

func TestMeshCloseForwardRace(t *testing.T) {
	secret := bytes.Repeat([]byte("r"), 32)
	tmpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := tmpLn.Addr().String()
	_ = tmpLn.Close()

	srv, err := NewPeerMeshWithSecret(addr, "", secret, func(_ [16]byte, _ [16]byte, _ *protocol.Frame) {})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	cli, err := NewPeerMeshWithSecret("", addr, secret, nil)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id byte) {
			defer wg.Done()
			sid := [16]byte{id}
			uh := [16]byte{id}
			f := &protocol.Frame{Cmd: protocol.CmdData, StreamID: uint32(id) + 1, Payload: []byte("race-check")}
			for j := 0; j < 25; j++ {
				if err := cli.Forward(sid, uh, f); errors.Is(err, net.ErrClosed) {
					return
				}
			}
		}(byte(i))
	}

	time.Sleep(15 * time.Millisecond)
	_ = cli.Close()
	wg.Wait()

	// 验证所有分片均已标记关闭且无残留出站连接
	for i := range cli.shards {
		cli.shards[i].mu.Lock()
		closed := cli.shards[i].closed
		conn := cli.shards[i].conn
		cli.shards[i].mu.Unlock()
		if !closed || conn != nil {
			t.Fatalf("shard %d leaked connection after Close: closed=%v conn=%v", i, closed, conn)
		}
	}
}

func makeValidAuthRaw(t *testing.T, psk []byte) ([protocol.AuthHeaderSize]byte, [16]byte) {
	t.Helper()
	var nonce, sid [16]byte
	_, _ = rand.Read(nonce[:])
	_, _ = rand.Read(sid[:])
	hdr := &protocol.AuthHeader{
		UserHash:  protocol.DeriveUserHash(psk),
		Timestamp: time.Now().Unix(),
		Nonce:     nonce,
		SessionID: sid,
		Role:      protocol.RoleUp,
		Version:   protocol.VersionV1,
	}
	return hdr.Encode(psk), sid
}

func TestFallbackFragmentedAuth(t *testing.T) {
	psk := []byte("fragmented-auth-test-key-2026")
	users := protocol.NewUserStore()
	users.ReplaceAll([]protocol.User{{ID: "frag", PSK: psk}})
	rc := protocol.NewReplayCache(60*time.Second, 1000)
	defer rc.Close()

	raw, wantSID := makeValidAuthRaw(t, psk)
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	go func() {
		// 分 10 片每次 8 字节发送完整 80B AuthHeader
		for off := 0; off < len(raw); off += 8 {
			_, _ = cConn.Write(raw[off : off+8])
			time.Sleep(4 * time.Millisecond)
		}
	}()

	auth, err := PeekAuthOrFallbackScoped(sConn, "", users.LookupPSK, rc.CheckAndRecordForUser)
	if err != nil {
		t.Fatalf("fragmented valid auth failed: %v", err)
	}
	if auth.SessionID != wantSID || auth.Role != protocol.RoleUp {
		t.Fatalf("unexpected decoded auth: %+v", auth)
	}
}

func TestFallbackDelayedAuth(t *testing.T) {
	psk := []byte("delayed-auth-test-key-2026")
	users := protocol.NewUserStore()
	users.ReplaceAll([]protocol.User{{ID: "delay", PSK: psk}})
	rc := protocol.NewReplayCache(60*time.Second, 1000)
	defer rc.Close()

	raw, wantSID := makeValidAuthRaw(t, psk)
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	go func() {
		_, _ = cConn.Write(raw[:10])
		// 故意延迟 60ms（远超旧逻辑 15ms 限制），验证总超时内正常鉴权通过
		time.Sleep(60 * time.Millisecond)
		_, _ = cConn.Write(raw[10:])
	}()

	auth, err := PeekAuthOrFallbackScoped(sConn, "", users.LookupPSK, rc.CheckAndRecordForUser)
	if err != nil {
		t.Fatalf("delayed (>15ms) valid auth failed: %v", err)
	}
	if auth.SessionID != wantSID {
		t.Fatalf("session id mismatch: got %x want %x", auth.SessionID, wantSID)
	}
}

func TestFallbackHalfCloseDelayedResponse(t *testing.T) {
	body := bytes.Repeat([]byte("D"), 32*1024)
	fbLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer fbLn.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// 后端故意延迟 300ms 后再返回响应体
		time.Sleep(300 * time.Millisecond)
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
		_, _ = w.Write(body)
	})
	go func() { _ = http.Serve(fbLn, mux) }()

	frontLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer frontLn.Close()

	go func() {
		conn, err := frontLn.Accept()
		if err != nil {
			return
		}
		_, _ = PeekAuthOrFallbackScoped(conn, "tcp://"+fbLn.Addr().String(), nil, nil)
	}()

	conn, err := net.DialTimeout("tcp", frontLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"))
	_ = conn.(*net.TCPConn).CloseWrite()

	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read delayed fallback response failed: %v", err)
	}
	if !bytes.Contains(resp, body) {
		t.Fatalf("delayed fallback response truncated after half-close: got %d bytes", len(resp))
	}
}
