package client

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
)

func TestReadAfterClientCloseAndConcurrentRead(t *testing.T) {
	psk := []byte("client-close-wake-secret")
	cert := testCert(t)
	addrA, addrB := freePortAddr(t), freePortAddr(t)
	meshA, meshB := freePortAddr(t), freePortAddr(t)

	nodeA := newTestPeerNode(t, uint8(PeerA), addrA, meshA, meshB, psk, cert)
	nodeB := newTestPeerNode(t, uint8(PeerB), addrB, meshB, meshA, psk, cert)
	defer nodeA.stop()
	defer nodeB.stop()

	// 静默目标站（不发送任何数据，模拟阻塞读）
	silentLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silentLn.Close()
	go func() {
		for {
			c, err := silentLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()
	sHost, sPortStr, _ := net.SplitHostPort(silentLn.Addr().String())
	var sPort uint16
	for _, ch := range sPortStr {
		sPort = sPort*10 + uint16(ch-'0')
	}

	// 256KB 推送目标站（用于验证多协程并发 Read）
	const totalBytes = 256 * 1024
	pushLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pushLn.Close()
	go func() {
		c, err := pushLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write(bytes.Repeat([]byte("R"), totalBytes))
	}()
	pHost, pPortStr, _ := net.SplitHostPort(pushLn.Addr().String())
	var pPort uint16
	for _, ch := range pPortStr {
		pPort = pPort*10 + uint16(ch-'0')
	}

	sc, err := NewSplitClient(ClientConfig{
		PSK:         psk,
		Fingerprint: FingerprintChrome,
		PeerA:       PeerEndpoint{ID: PeerA, Addr: addrA, ServerName: "localhost"},
		PeerB:       PeerEndpoint{ID: PeerB, Addr: addrB, ServerName: "localhost"},
		TLSInsecure: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)

	// 1. 验证 4 个协程并发 Read 同一 Stream 无竞态且总字节精确
	stPush, _, _, err := sc.DialStream(context.Background(), protocol.NetTCP, pHost, pPort)
	if err != nil {
		t.Fatal(err)
	}
	var gotTotal atomic.Int64
	var rwg sync.WaitGroup
	for i := 0; i < 4; i++ {
		rwg.Add(1)
		go func() {
			defer rwg.Done()
			buf := make([]byte, 1024)
			for {
				n, err := stPush.Read(buf)
				gotTotal.Add(int64(n))
				if err != nil {
					return
				}
			}
		}()
	}
	rwg.Wait()
	if gotTotal.Load() != totalBytes {
		t.Fatalf("concurrent read mismatch: got %d want %d", gotTotal.Load(), totalBytes)
	}
	_ = stPush.Close()

	// 2. 验证 SplitClient.Close 立即唤醒阻塞中的 ClientStream.Read
	stSilent, _, _, err := sc.DialStream(context.Background(), protocol.NetTCP, sHost, sPort)
	if err != nil {
		t.Fatal(err)
	}
	readDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 64)
		_, err := stSilent.Read(buf)
		readDone <- err
	}()
	time.Sleep(80 * time.Millisecond)
	sc.Close()

	select {
	case err := <-readDone:
		if err == nil {
			t.Fatal("expected error from Read after SplitClient.Close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ClientStream.Read remained blocked after SplitClient.Close")
	}
}

func TestConcurrentPeerFailureNoDeadlock(t *testing.T) {
	psk := []byte("both-peers-fail-no-deadlock")
	cert := testCert(t)
	addrA, addrB := freePortAddr(t), freePortAddr(t)
	meshA, meshB := freePortAddr(t), freePortAddr(t)

	nodeA := newTestPeerNode(t, uint8(PeerA), addrA, meshA, meshB, psk, cert)
	nodeB := newTestPeerNode(t, uint8(PeerB), addrB, meshB, meshA, psk, cert)

	sc, err := NewSplitClient(ClientConfig{
		PSK:         psk,
		Fingerprint: FingerprintChrome,
		PeerA:       PeerEndpoint{ID: PeerA, Addr: addrA, ServerName: "localhost"},
		PeerB:       PeerEndpoint{ID: PeerB, Addr: addrB, ServerName: "localhost"},
		TLSInsecure: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)

	// 并发同时掐断 A 与 B，叠加 6 个并发拨号写入，检验无 AB-BA 死锁
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); nodeA.stop() }()
	go func() { defer wg.Done(); nodeB.stop() }()
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, _, _, err := sc.DialStream(context.Background(), protocol.NetTCP, "127.0.0.1", 9)
			if err == nil {
				_, _ = st.Write([]byte("probe"))
				_ = st.Close()
			}
		}()
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		sc.Close()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(6 * time.Second):
		t.Fatal("deadlock detected when both peers failed simultaneously")
	}
}

func TestConcurrentDuplexRotate(t *testing.T) {
	psk := []byte("duplex-concurrent-rotate-key")
	cert := testCert(t)
	addrB := freePortAddr(t)

	// 仅启动 Peer-B，客户端运行在纯 RoleDuplex 模式且每 256KB 强制换链
	nodeB := newTestPeerNode(t, uint8(PeerB), addrB, "", "", psk, cert)
	defer nodeB.stop()

	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	eHost, ePortStr, _ := net.SplitHostPort(echoLn.Addr().String())
	var ePort uint16
	for _, ch := range ePortStr {
		ePort = ePort*10 + uint16(ch-'0')
	}

	sc, err := NewSplitClient(ClientConfig{
		PSK:             psk,
		Fingerprint:     FingerprintChrome,
		PeerB:           PeerEndpoint{ID: PeerB, Addr: addrB, ServerName: "localhost"},
		TLSInsecure:     true,
		DownRotateBytes: 256 * 1024,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	time.Sleep(200 * time.Millisecond)

	const workers = 6
	const perWorkerBytes = 128 * 1024
	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	runCtx, cancelRun := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancelRun()
	watchdog := time.AfterFunc(25*time.Second, func() {
		sc.streamMu.RLock()
		var openIDs []uint32
		for id := range sc.streams {
			openIDs = append(openIDs, id)
		}
		sc.streamMu.RUnlock()
		t.Logf("watchdog timeout: still open streams=%v duplexConns=%d", openIDs, nodeB.duplexCount.Load())
		sc.Close()
	})
	defer watchdog.Stop()

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			st, _, _, err := sc.DialStream(runCtx, protocol.NetTCP, eHost, ePort)
			if err != nil {
				errCh <- err
				return
			}
			defer st.Close()

			want := make([]byte, perWorkerBytes)
			fillDeterministic(want, uint64(idx+1)*0x9e3779b9)

			go func() {
				_, _ = st.Write(want)
				_ = st.CloseWrite()
			}()

			got, err := io.ReadAll(st)
			if err != nil {
				errCh <- err
				return
			}
			if !bytes.Equal(got, want) {
				errCh <- io.ErrUnexpectedEOF
			}
		}(i)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("duplex concurrent rotation failed: %v", err)
	}
	if conns := nodeB.duplexCount.Load(); conns < 3 {
		t.Fatalf("expected >=3 RoleDuplex rotations, got %d", conns)
	}
	t.Logf("Concurrent Duplex Rotation PASS: workers=%d duplexConns=%d", workers, nodeB.duplexCount.Load())
}
