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
