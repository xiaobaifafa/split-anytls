package transport

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
	utls "github.com/refraction-networking/utls"
	"github.com/xtls/reality"
)

func TestFallbackRecognizesConnectAndTraceImmediately(t *testing.T) {
	for _, probe := range []string{
		"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
		"TRACE / HTTP/1.1\r\nHost: example.com\r\n\r\n",
	} {
		backend, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		client, server := net.Pipe()
		result := make(chan error, 1)
		start := time.Now()
		go func() {
			_, err := PeekAuthOrFallbackForPeer(server, "tcp://"+backend.Addr().String(), protocol.PeerA, nil, nil)
			result <- err
		}()
		go func() { _, _ = client.Write([]byte(probe)) }()

		select {
		case err := <-result:
			if !errors.Is(err, io.EOF) {
				t.Fatalf("probe %q fallback err = %v, want io.EOF", probe[:7], err)
			}
			if elapsed := time.Since(start); elapsed >= 150*time.Millisecond {
				t.Fatalf("probe %q took %v, expected immediate fallback", probe[:7], elapsed)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatalf("probe %q stalled waiting for fallback", probe[:7])
		}

		_ = backend.(*net.TCPListener).SetDeadline(time.Now().Add(time.Second))
		fbConn, err := backend.Accept()
		if err != nil {
			t.Fatalf("accept fallback backend: %v", err)
		}
		got := make([]byte, len(probe))
		if _, err := io.ReadFull(fbConn, got); err != nil {
			t.Fatalf("read fallback prefix: %v", err)
		}
		if string(got) != probe {
			t.Fatalf("fallback prefix = %q, want %q", got, probe)
		}
		_ = fbConn.Close()
		_ = client.Close()
		_ = server.Close()
		_ = backend.Close()
	}
}

func TestPeekAuthConsumesAuthPaddingAndRejectsCrossPeerReplay(t *testing.T) {
	psk := []byte("padded-auth-transport-psk")
	users := protocol.NewUserStore()
	users.ReplaceAll([]protocol.User{{ID: "u1", PSK: psk}})
	replayA := protocol.NewReplayCache(120*time.Second, 1000)
	defer replayA.Close()
	replayB := protocol.NewReplayCache(120*time.Second, 1000)
	defer replayB.Close()

	var nonce, sid [16]byte
	_, _ = rand.Read(nonce[:])
	_, _ = rand.Read(sid[:])
	hdr := &protocol.AuthHeader{
		UserHash:  protocol.DeriveUserHash(psk),
		Timestamp: time.Now().Unix(),
		Nonce:     nonce,
		SessionID: sid,
		Role:      protocol.RoleUp,
		Version:   protocol.VersionV2,
	}
	hdr.SetTargetPeer(protocol.PeerA)
	packet, err := hdr.EncodeWithPadding(psk, 277)
	if err != nil {
		t.Fatal(err)
	}

	// 1. PeerA accepts padded AuthHeader, discards exact 277B pad, and reads the following frame cleanly.
	cA, sA := net.Pipe()
	defer cA.Close()
	defer sA.Close()
	go func() {
		_, _ = cA.Write(packet)
		_ = protocol.WriteFrame(cA, &protocol.Frame{Cmd: protocol.CmdData, StreamID: 9, Payload: []byte("after-auth-pad")})
	}()

	auth, err := PeekAuthOrFallbackForPeer(sA, "", protocol.PeerA, users.LookupPSK, replayA.CheckAndRecordForUser)
	if err != nil {
		t.Fatalf("PeerA padded auth failed: %v", err)
	}
	if auth.AuthPadLen() != 277 || auth.TargetPeer() != protocol.PeerA {
		t.Fatalf("unexpected auth metadata: pad=%d peer=%d", auth.AuthPadLen(), auth.TargetPeer())
	}
	f, err := protocol.ReadFrame(sA)
	if err != nil {
		t.Fatalf("ReadFrame after padded auth failed: %v", err)
	}
	if f.StreamID != 9 || !bytes.Equal(f.Payload, []byte("after-auth-pad")) {
		t.Fatalf("frame after auth padding corrupted: %+v", f)
	}

	// 2. Replaying the exact same AuthHeader against PeerB must be rejected and sent to fallback.
	cB, sB := net.Pipe()
	defer cB.Close()
	defer sB.Close()
	go func() { _, _ = cB.Write(packet) }()
	if _, err := PeekAuthOrFallbackForPeer(sB, "", protocol.PeerB, users.LookupPSK, replayB.CheckAndRecordForUser); !errors.Is(err, io.EOF) {
		t.Fatalf("PeerB cross-peer replay err = %v, want fallback io.EOF", err)
	}
}

func TestSpliceFallbackIdleTimeoutReleasesConnection(t *testing.T) {
	// Silent backend that accepts TCP connections and keeps them open forever.
	fbLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer fbLn.Close()
	doneBackend := make(chan struct{})
	defer close(doneBackend)
	go func() {
		for {
			c, err := fbLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				<-doneBackend
			}(c)
		}
	}()

	client, server := net.Pipe()
	defer client.Close()

	spliceDone := make(chan struct{})
	go func() {
		defer close(spliceDone)
		spliceFallbackWithTimeouts(server, "tcp://"+fbLn.Addr().String(), 120*time.Millisecond, 500*time.Millisecond)
	}()

	select {
	case <-spliceDone:
	case <-time.After(time.Second):
		t.Fatal("idle fallback connection did not time out and release slot")
	}
}

func TestPreAuthGuardPerIPAndGlobalLimitsAndIdempotentRelease(t *testing.T) {
	g := NewPreAuthGuard(4, 2)
	ip1 := &net.TCPAddr{IP: net.ParseIP("198.51.100.10"), Port: 10001}
	ip2 := &net.TCPAddr{IP: net.ParseIP("198.51.100.11"), Port: 10002}
	ip3 := &net.TCPAddr{IP: net.ParseIP("198.51.100.12"), Port: 10003}

	r1, ok := g.Acquire(ip1)
	if !ok {
		t.Fatal("ip1 #1 rejected")
	}
	r2, ok := g.Acquire(ip1)
	if !ok {
		t.Fatal("ip1 #2 rejected")
	}
	if _, ok := g.Acquire(ip1); ok {
		t.Fatal("ip1 exceeded per-IP limit (2)")
	}

	// Another IP can still acquire up to global limit (4).
	r3, ok := g.Acquire(ip2)
	if !ok {
		t.Fatal("ip2 #1 rejected")
	}
	r4, ok := g.Acquire(ip2)
	if !ok {
		t.Fatal("ip2 #2 rejected")
	}
	if _, ok := g.Acquire(ip3); ok {
		t.Fatal("ip3 exceeded global limit (4)")
	}

	// Calling release multiple times must be idempotent and never underflow.
	r1()
	r1()
	if active, ips := g.Stats(); active != 3 || ips != 2 {
		t.Fatalf("stats after double release = (%d, %d), want (3, 2)", active, ips)
	}

	r2()
	r3()
	r4()
	if active, ips := g.Stats(); active != 0 || ips != 0 {
		t.Fatalf("stats after full release = (%d, %d), want (0, 0)", active, ips)
	}
}

func TestAcceptRealityServerSlowlorisTimesOutCleanly(t *testing.T) {
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	targetCert := realityTestCertificate(t)
	target, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{targetCert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()

	cfg, err := BuildRealityServerConfig(protocol.RealityModeConfig{
		Dest:        target.Addr().String(),
		ServerNames: []string{"reality.test"},
		PrivateKey:  base64.RawURLEncoding.EncodeToString(serverKey.Bytes()),
		ShortIDs:    []string{"01020304"},
	})
	if err != nil {
		t.Fatal(err)
	}
	reality.DetectPostHandshakeRecordsLens(cfg)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan error, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		_, err = AcceptRealityServer(context.Background(), raw, cfg, 150*time.Millisecond, 500*time.Millisecond)
		done <- err
	}()

	// Slowloris peer connects and never sends a ClientHello.
	slow, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected slowloris REALITY handshake to fail on idle timeout")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("slowloris REALITY handshake hung indefinitely")
	}
}

type remoteAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c *remoteAddrConn) RemoteAddr() net.Addr {
	return c.remote
}

func buildFakeClientHelloRecord(t *testing.T, serverName string) []byte {
	t.Helper()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	u := utls.UClient(c1, &utls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
	}, utls.HelloChrome_Auto)
	if err := u.BuildHandshakeState(); err != nil {
		t.Fatalf("BuildHandshakeState: %v", err)
	}
	rawHello := u.HandshakeState.Hello.Raw
	rec := make([]byte, 5+len(rawHello))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	rec[3] = byte(len(rawHello) >> 8)
	rec[4] = byte(len(rawHello))
	copy(rec[5:], rawHello)
	return rec
}

func TestAcceptRealityServerStalledTargetAndContextCancel(t *testing.T) {
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Silent TCP target: accepts connections and NEVER reads, forcing target.Write to block
	// once the loopback send buffer fills.
	stallTarget, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stallTarget.Close()
	stopTarget := make(chan struct{})
	defer close(stopTarget)
	go func() {
		for {
			c, acceptErr := stallTarget.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				<-stopTarget
			}(c)
		}
	}()

	cfg, err := BuildRealityServerConfig(protocol.RealityModeConfig{
		Dest:        stallTarget.Addr().String(),
		ServerNames: []string{"reality.test"},
		PrivateKey:  base64.RawURLEncoding.EncodeToString(serverKey.Bytes()),
		ShortIDs:    []string{"01020304"},
	})
	if err != nil {
		t.Fatal(err)
	}

	helloRec := buildFakeClientHelloRecord(t, "reality.test")

	t.Run("stalled decoy target write times out", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		done := make(chan error, 1)
		go func() {
			raw, acceptErr := ln.Accept()
			if acceptErr != nil {
				done <- acceptErr
				return
			}
			_, acceptErr = AcceptRealityServer(context.Background(), raw, cfg, 150*time.Millisecond, 350*time.Millisecond)
			done <- acceptErr
		}()

		probe, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer probe.Close()

		go func() {
			_, _ = probe.Write(helloRec)
			blast := bytes.Repeat([]byte("X"), 64*1024)
			for i := 0; i < 64; i++ {
				if _, wErr := probe.Write(blast); wErr != nil {
					return
				}
			}
		}()

		select {
		case err := <-done:
			if err == nil {
				t.Fatal("expected stalled decoy proxy to terminate with error")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("AcceptRealityServer hung on stalled decoy target write")
		}
	})

	t.Run("parent context cancel terminates active decoy proxy promptly", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		srvCtx, srvCancel := context.WithCancel(context.Background())
		defer srvCancel()

		done := make(chan error, 1)
		go func() {
			raw, acceptErr := ln.Accept()
			if acceptErr != nil {
				done <- acceptErr
				return
			}
			_, acceptErr = AcceptRealityServer(srvCtx, raw, cfg, 10*time.Second, 30*time.Second)
			done <- acceptErr
		}()

		probe, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer probe.Close()
		_, _ = probe.Write(helloRec)

		time.Sleep(80 * time.Millisecond)
		srvCancel()

		select {
		case err := <-done:
			if err == nil {
				t.Fatal("expected error after server context cancellation")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("AcceptRealityServer did not exit promptly after parent context cancel")
		}
	})
}

func TestSpliceFallbackPerIPLimitAndHalfCloseDrain(t *testing.T) {
	fbLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer fbLn.Close()
	stopBackend := make(chan struct{})
	defer close(stopBackend)
	go func() {
		for {
			c, acceptErr := fbLn.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				<-stopBackend
			}(c)
		}
	}()

	// 1. Per-IP guard limits single source IP to 2 concurrent fallback splices without blocking another IP.
	guard := NewPreAuthGuard(4, 2)
	ipA1 := &net.TCPAddr{IP: net.ParseIP("198.51.100.55"), Port: 40001}
	ipA2 := &net.TCPAddr{IP: net.ParseIP("198.51.100.55"), Port: 40002}
	ipA3 := &net.TCPAddr{IP: net.ParseIP("198.51.100.55"), Port: 40003}
	ipB1 := &net.TCPAddr{IP: net.ParseIP("198.51.100.56"), Port: 40004}

	c1, s1 := net.Pipe()
	c2, s2 := net.Pipe()
	c3, s3 := net.Pipe()
	c4, s4 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	defer c3.Close()
	defer c4.Close()

	done1 := make(chan struct{})
	done2 := make(chan struct{})
	done3 := make(chan struct{})
	done4 := make(chan struct{})
	go func() {
		defer close(done1)
		spliceFallbackWithOptions(&remoteAddrConn{Conn: s1, remote: ipA1}, "tcp://"+fbLn.Addr().String(), guard, 2*time.Second, 5*time.Second, 500*time.Millisecond)
	}()
	go func() {
		defer close(done2)
		spliceFallbackWithOptions(&remoteAddrConn{Conn: s2, remote: ipA2}, "tcp://"+fbLn.Addr().String(), guard, 2*time.Second, 5*time.Second, 500*time.Millisecond)
	}()

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if active, _ := guard.Stats(); active == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if active, _ := guard.Stats(); active != 2 {
		t.Fatalf("expected 2 active fallback splices, got %d", active)
	}

	// 3rd connection from same IP must be rejected immediately.
	go func() {
		defer close(done3)
		spliceFallbackWithOptions(&remoteAddrConn{Conn: s3, remote: ipA3}, "tcp://"+fbLn.Addr().String(), guard, 2*time.Second, 5*time.Second, 500*time.Millisecond)
	}()
	select {
	case <-done3:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("3rd fallback connection from same IP bypassed per-IP limit")
	}

	// Another IP is still allowed.
	go func() {
		defer close(done4)
		spliceFallbackWithOptions(&remoteAddrConn{Conn: s4, remote: ipB1}, "tcp://"+fbLn.Addr().String(), guard, 2*time.Second, 5*time.Second, 500*time.Millisecond)
	}()
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if active, ips := guard.Stats(); active == 3 && ips == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if active, ips := guard.Stats(); active != 3 || ips != 2 {
		t.Fatalf("expected (3 active, 2 IPs), got (%d, %d)", active, ips)
	}

	// 2. Half-close drain timer cleanly interrupts silent backend within halfCloseDrain.
	start := time.Now()
	_ = c1.Close()
	_ = c2.Close()
	_ = c4.Close()
	for _, ch := range []chan struct{}{done1, done2, done4} {
		select {
		case <-ch:
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("half-close drain timer did not terminate silent fallback backend")
		}
	}
	if elapsed := time.Since(start); elapsed >= 1500*time.Millisecond {
		t.Fatalf("half-close drain took %v, expected bounded exit", elapsed)
	}
	if active, ips := guard.Stats(); active != 0 || ips != 0 {
		t.Fatalf("fallback guard leaked slots after exit: active=%d ips=%d", active, ips)
	}
}
