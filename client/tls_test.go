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
	"math/big"
	"net"
	"testing"
	"time"
)

func captureRawClientHello(t *testing.T, fingerprint string) []byte {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()

	helloCh := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 4096)
		n, _ := conn.Read(buf)
		helloCh <- buf[:n]
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = DialTLSWithFingerprint(ctx, ln.Addr().String(), "www.cloudflare.com", fingerprint, true)

	select {
	case raw := <-helloCh:
		return raw
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for ClientHello (%s)", fingerprint)
		return nil
	}
}

func TestUTLSFingerprintDiffersFromGolang(t *testing.T) {
	chromeHello := captureRawClientHello(t, FingerprintChrome)
	golangHello := captureRawClientHello(t, FingerprintGolang)

	if len(chromeHello) < 100 || len(golangHello) < 100 {
		t.Fatalf("captured ClientHello too short: chrome=%d, golang=%d", len(chromeHello), len(golangHello))
	}
	if bytes.Equal(chromeHello, golangHello) {
		t.Fatal("chrome ClientHello should differ from standard golang ClientHello")
	}
	t.Logf("ClientHello captured: chrome=%d bytes, golang=%d bytes", len(chromeHello), len(golangHello))
}

func TestUTLSChromeHandshakeTLS13(t *testing.T) {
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
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if tc, ok := conn.(*tls.Conn); ok {
			_ = tc.Handshake()
		}
		time.Sleep(200 * time.Millisecond)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	uConn, err := DialTLSWithFingerprint(ctx, ln.Addr().String(), "localhost", FingerprintChrome, true)
	if err != nil {
		t.Fatalf("uTLS chrome handshake failed: %v", err)
	}
	defer uConn.Close()

	state := uConn.ConnectionState()
	if state.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3, got 0x%x", state.Version)
	}
	if state.NegotiatedProtocol != "http/1.1" {
		t.Fatalf("expected ALPN http/1.1, got %q", state.NegotiatedProtocol)
	}
	t.Logf("uTLS handshake ok: version=TLS1.3 alpn=%s cipher=0x%x", state.NegotiatedProtocol, state.CipherSuite)
}
