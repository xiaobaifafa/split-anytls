package transport

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
)

func TestFallbackHalfClosePreservesResponse(t *testing.T) {
	body := bytes.Repeat([]byte("Z"), 64*1024)
	fbLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer fbLn.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(50 * time.Millisecond)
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
		_, _ = PeekAuthOrFallback(conn, "tcp://"+fbLn.Addr().String(), nil, nil)
	}()

	conn, err := net.DialTimeout("tcp", frontLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"))
	// 写完请求立即 TCP 半关闭，验证回落后端 64KB 响应不被截断
	_ = conn.(*net.TCPConn).CloseWrite()

	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read fallback response failed: %v", err)
	}
	if !bytes.Contains(resp, body) {
		t.Fatalf("fallback response truncated after half-close: got %d bytes", len(resp))
	}
}

func TestMeshSecretAuthAndSlowlorisTimeout(t *testing.T) {
	tmpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	meshAddr := tmpLn.Addr().String()
	_ = tmpLn.Close()

	var received atomic.Int32
	srvMesh, err := NewPeerMeshWithSecret(meshAddr, "", []byte("shared-mesh-secret-key-32bytes01"), func(_ [16]byte, _ [16]byte, _ *protocol.Frame) {
		received.Add(1)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srvMesh.Start(); err != nil {
		t.Fatal(err)
	}
	defer srvMesh.Close()

	// 1. 错误秘钥不得触发回调
	badClient, err := NewPeerMeshWithSecret("", meshAddr, []byte("wrong-mesh-secret-key-32bytes-01"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer badClient.Close()
	_ = badClient.Forward([16]byte{1}, [16]byte{2}, &protocol.Frame{Cmd: protocol.CmdData, StreamID: 1, Payload: []byte("bad")})
	time.Sleep(100 * time.Millisecond)
	if received.Load() != 0 {
		t.Fatal("mesh accepted frame from unauthenticated peer")
	}

	// 2. 正确秘钥正常投递
	goodClient, err := NewPeerMeshWithSecret("", meshAddr, []byte("shared-mesh-secret-key-32bytes01"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer goodClient.Close()
	if err := goodClient.Forward([16]byte{1}, [16]byte{2}, &protocol.Frame{Cmd: protocol.CmdData, StreamID: 1, Payload: []byte("ok")}); err != nil {
		t.Fatalf("valid mesh forward failed: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && received.Load() == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if received.Load() != 1 {
		t.Fatalf("expected 1 delivered mesh frame, got %d", received.Load())
	}

	// 3. Slowloris 部分握手包必须在 3s 内被服务端主动断开
	slowConn, err := net.DialTimeout("tcp", meshAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer slowConn.Close()
	_, _ = slowConn.Write([]byte("partial-data"))
	_ = slowConn.SetReadDeadline(time.Now().Add(4 * time.Second))
	var one [1]byte
	if _, err := slowConn.Read(one[:]); err == nil {
		t.Fatal("slowloris mesh connection was not timed out")
	}
}
