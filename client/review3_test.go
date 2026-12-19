package client

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
)

func TestDialStreamContextCancelAndCloseWriteCache(t *testing.T) {
	// 1. 模拟卡死握手的黑洞节点，验证 DialStream 超时取消不影响全局 SplitClient 且零孤儿流
	stallLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stallLn.Close()
	stallDone := make(chan struct{})
	defer close(stallDone)
	go func() {
		for {
			c, err := stallLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				<-stallDone
			}(c)
		}
	}()

	scStall, err := NewSplitClient(ClientConfig{
		PSK:         []byte("dial-ctx-cancel-secret-key"),
		Fingerprint: FingerprintChrome,
		PeerA:       PeerEndpoint{ID: PeerA, Addr: stallLn.Addr().String(), ServerName: "localhost"},
		TLSInsecure: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer scStall.Close()

	reqCtx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	_, _, _, err = scStall.DialStream(reqCtx, protocol.NetTCP, "127.0.0.1", 80)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded from stalled DialStream, got %v", err)
	}
	if scStall.ctx.Err() != nil {
		t.Fatal("single DialStream cancel unexpectedly cancelled global SplitClient")
	}
	scStall.streamMu.RLock()
	orphanCount := len(scStall.streams)
	scStall.streamMu.RUnlock()
	if orphanCount != 0 {
		t.Fatalf("expected 0 orphan streams after canceled DialStream, got %d", orphanCount)
	}

	// 2. 验证 CloseWrite 首次失败后重复调用始终返回同一错误（不丢失错误返回 nil）
	psk := []byte("closewrite-cache-error-key")
	cert := testCert(t)
	addrB := freePortAddr(t)
	nodeB := newTestPeerNode(t, uint8(PeerB), addrB, "", "", psk, cert)
	defer nodeB.stop()

	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		c, err := echoLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()
	eHost, ePortStr, _ := net.SplitHostPort(echoLn.Addr().String())
	var ePort uint16
	for _, ch := range ePortStr {
		ePort = ePort*10 + uint16(ch-'0')
	}

	sc, err := NewSplitClient(ClientConfig{
		PSK:         psk,
		Fingerprint: FingerprintChrome,
		PeerB:       PeerEndpoint{ID: PeerB, Addr: addrB, ServerName: "localhost"},
		TLSInsecure: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)

	st, _, _, err := sc.DialStream(context.Background(), protocol.NetTCP, eHost, ePort)
	if err != nil {
		t.Fatal(err)
	}
	sc.Close()

	err1 := st.CloseWrite()
	err2 := st.CloseWrite()
	if err1 == nil || err2 == nil || err1.Error() != err2.Error() {
		t.Fatalf("CloseWrite did not cache error consistently: err1=%v err2=%v", err1, err2)
	}
}
