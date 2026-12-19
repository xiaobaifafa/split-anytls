package client

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
	"github.com/xiaobaifafa/split-anytls/session"
	"github.com/xiaobaifafa/split-anytls/transport"
)

type testPeerNode struct {
	addr        string
	peerID      uint8
	meshListen  string
	meshRemote  string
	psk         []byte
	cert        tls.Certificate
	duplexCount atomic.Int32

	mu    sync.Mutex
	ln    net.Listener
	conns map[net.Conn]struct{}
	mesh  *transport.PeerMesh
	mgr   *session.Manager
	rep   *protocol.ReplayCache
}

func newTestPeerNode(t *testing.T, peerID uint8, tlsAddr, meshListen, meshRemote string, psk []byte, cert tls.Certificate) *testPeerNode {
	t.Helper()
	n := &testPeerNode{
		addr:       tlsAddr,
		peerID:     peerID,
		meshListen: meshListen,
		meshRemote: meshRemote,
		psk:        psk,
		cert:       cert,
		conns:      make(map[net.Conn]struct{}),
	}
	n.start(t)
	return n
}

func (n *testPeerNode) start(t *testing.T) {
	t.Helper()
	users := protocol.NewUserStore()
	users.ReplaceAll([]protocol.User{{ID: "u1", PSK: n.psk}})
	n.rep = protocol.NewReplayCache(120*time.Second, 10000)

	var meshErr error
	n.mesh, meshErr = transport.NewPeerMeshWithSecret(n.meshListen, n.meshRemote, []byte("test-mesh-secret-key-32-bytes-01"), func(sid, uh [16]byte, f *protocol.Frame) {
		n.mgr.HandleMeshFrame(sid, uh, f)
	})
	if meshErr != nil {
		t.Fatalf("mesh init failed: %v", meshErr)
	}
	if err := n.mesh.Start(); err != nil {
		t.Fatalf("mesh start failed: %v", err)
	}

	n.mgr = session.NewManager(session.ManagerConfig{
		LocalPeerID: n.peerID,
		Mesh:        n.mesh,
		OnAuth: func(auth *protocol.AuthHeader) {
			if auth.Role == protocol.RoleDuplex {
				n.duplexCount.Add(1)
			}
		},
	})

	ln, err := tls.Listen("tcp", n.addr, &tls.Config{
		Certificates: []tls.Certificate{n.cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("tls listen failed on %s: %v", n.addr, err)
	}
	n.mu.Lock()
	n.ln = ln
	n.mu.Unlock()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			n.mu.Lock()
			n.conns[conn] = struct{}{}
			n.mu.Unlock()

			go func(c net.Conn) {
				defer func() {
					n.mu.Lock()
					delete(n.conns, c)
					n.mu.Unlock()
				}()
				auth, err := transport.PeekAuthOrFallback(c, "", users.LookupPSK, n.rep.CheckAndRecord)
				if err != nil {
					_ = c.Close()
					return
				}
				n.mgr.HandleClientConn(c, auth)
			}(conn)
		}
	}()
}

// stop 模拟节点宕机/IP 被封：关闭监听并切断所有现有连接
func (n *testPeerNode) stop() {
	n.mu.Lock()
	if n.ln != nil {
		_ = n.ln.Close()
		n.ln = nil
	}
	for c := range n.conns {
		_ = c.Close()
	}
	n.conns = make(map[net.Conn]struct{})
	n.mu.Unlock()

	if n.mesh != nil {
		_ = n.mesh.Close()
	}
	if n.mgr != nil {
		n.mgr.Close()
	}
	if n.rep != nil {
		n.rep.Close()
	}
}

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func freePortAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestDuplexFailoverAndRecovery(t *testing.T) {
	psk := []byte("failover-test-secret-key-2026")
	cert := testCert(t)

	addrA := freePortAddr(t)
	addrB := freePortAddr(t)
	meshA := freePortAddr(t)
	meshB := freePortAddr(t)

	nodeA := newTestPeerNode(t, uint8(PeerA), addrA, meshA, meshB, psk, cert)
	nodeB := newTestPeerNode(t, uint8(PeerB), addrB, meshB, meshA, psk, cert)
	defer nodeA.stop()
	defer nodeB.stop()

	// 本地 TCP Echo 目标站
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
	echoHost, echoPortStr, _ := net.SplitHostPort(echoLn.Addr().String())
	var echoPort uint16
	for _, ch := range echoPortStr {
		echoPort = echoPort*10 + uint16(ch-'0')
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
	defer sc.Close()
	time.Sleep(250 * time.Millisecond)

	// 1. 双活分离模式校验
	st1, up1, eg1, err := sc.DialStream(context.Background(), protocol.NetTCP, echoHost, echoPort)
	if err != nil {
		t.Fatalf("split dial failed: %v", err)
	}
	if up1 == eg1 {
		t.Fatalf("expected split path (uplink != egress), got %d == %d", up1, eg1)
	}
	msg1 := []byte("hello-split-mode")
	_, _ = st1.Write(msg1)
	buf1 := make([]byte, len(msg1))
	if _, err := io.ReadFull(st1, buf1); err != nil || !bytes.Equal(buf1, msg1) {
		t.Fatalf("split echo mismatch: %q, err=%v", buf1, err)
	}
	_ = st1.Close()

	// 2. 模拟 Peer-A 彻底宕机 -> 应自动降级至 Peer-B RoleDuplex
	nodeA.stop()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if sc.IsDuplexMode() && nodeB.duplexCount.Load() > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !sc.IsDuplexMode() || nodeB.duplexCount.Load() == 0 {
		t.Fatalf("expected Peer-B RoleDuplex failover, duplexMode=%v peerBDuplexConns=%d", sc.IsDuplexMode(), nodeB.duplexCount.Load())
	}

	// 3. 在单机 RoleDuplex 兜底模式下验证业务零中断
	st2, up2, eg2, err := sc.DialStream(context.Background(), protocol.NetTCP, echoHost, echoPort)
	if err != nil {
		t.Fatalf("duplex fallback dial failed: %v", err)
	}
	if up2 != PeerB || eg2 != PeerB {
		t.Fatalf("expected PeerB/PeerB in duplex mode, got %d/%d", up2, eg2)
	}
	msg2 := []byte("hello-duplex-failover-ok")
	_, _ = st2.Write(msg2)
	buf2 := make([]byte, len(msg2))
	if _, err := io.ReadFull(st2, buf2); err != nil || !bytes.Equal(buf2, msg2) {
		t.Fatalf("duplex echo mismatch: %q, err=%v", buf2, err)
	}
	_ = st2.Close()

	// 4. 恢复 Peer-A -> 客户端应自动退出 Duplex 恢复双活分离
	nodeA.start(t)
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if !sc.IsDuplexMode() {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if sc.IsDuplexMode() {
		t.Fatal("expected automatic recovery from duplex to split mode after Peer-A restart")
	}
	t.Logf("Failover & Recovery PASS: Peer-B accepted %d RoleDuplex conn(s), then restored split mode", nodeB.duplexCount.Load())
}

func TestUDPStickyAndLargeDatagram(t *testing.T) {
	psk := []byte("udp-sticky-test-secret-key-2026")
	cert := testCert(t)

	addrA := freePortAddr(t)
	addrB := freePortAddr(t)
	meshA := freePortAddr(t)
	meshB := freePortAddr(t)

	nodeA := newTestPeerNode(t, uint8(PeerA), addrA, meshA, meshB, psk, cert)
	nodeB := newTestPeerNode(t, uint8(PeerB), addrB, meshB, meshA, psk, cert)
	defer nodeA.stop()
	defer nodeB.stop()

	// 本地 UDP Echo 服务
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, raddr, err := udpConn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpConn.WriteTo(buf[:n], raddr)
		}
	}()
	udpHost, udpPortStr, _ := net.SplitHostPort(udpConn.LocalAddr().String())
	var udpPort uint16
	for _, ch := range udpPortStr {
		udpPort = udpPort*10 + uint16(ch-'0')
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
	defer sc.Close()
	time.Sleep(250 * time.Millisecond)

	// 连续拨号 2 次同一 UDP 目标，验证粘性路由完全固定且上下行分离
	st1, up1, eg1, err := sc.DialStream(context.Background(), protocol.NetUDP, udpHost, udpPort)
	if err != nil {
		t.Fatalf("udp dial 1 failed: %v", err)
	}
	defer st1.Close()

	st2, up2, eg2, err := sc.DialStream(context.Background(), protocol.NetUDP, udpHost, udpPort)
	if err != nil {
		t.Fatalf("udp dial 2 failed: %v", err)
	}
	defer st2.Close()

	if up1 != up2 || eg1 != eg2 || up1 == eg1 {
		t.Fatalf("expected sticky split UDP path, got (%d->%d) and (%d->%d)", up1, eg1, up2, eg2)
	}

	// 发送 10 个 1200 字节 UDP 大包（大于 768B 首窗块与 MaxSplit），验证不截断、不拆包
	recvBuf := make([]byte, 4096)
	for i := 0; i < 10; i++ {
		pkt := make([]byte, 1200)
		for j := range pkt {
			pkt[j] = byte((i + j) % 251)
		}
		if _, err := st1.Write(pkt); err != nil {
			t.Fatalf("udp write #%d failed: %v", i, err)
		}
		n, err := st1.Read(recvBuf)
		if err != nil {
			t.Fatalf("udp read #%d failed: %v", i, err)
		}
		if n != len(pkt) || !bytes.Equal(recvBuf[:n], pkt) {
			t.Fatalf("udp datagram #%d corrupted: got %d bytes, want %d bytes", i, n, len(pkt))
		}
	}
	t.Logf("UDP Sticky & 1200B Datagram PASS: uplink=Peer-%d -> egress=Peer-%d", up1, eg1)
}
