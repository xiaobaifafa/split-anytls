package client

import (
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
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
	"github.com/xiaobaifafa/split-anytls/session"
	"github.com/xiaobaifafa/split-anytls/transport"
)

func sessionResetTestCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestClientResetsSessionAfterServerRestartAndReopensStream(t *testing.T) {
	psk := []byte("session-reset-integration-test-psk")
	users := protocol.NewUserStore()
	users.ReplaceAll([]protocol.User{{ID: "integration", PSK: psk}})
	replay := protocol.NewReplayCache(2*time.Minute, 4096)
	defer replay.Close()

	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{sessionResetTestCertificate(t)},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	var current atomic.Pointer[session.Manager]
	firstManager := session.NewManager(session.ManagerConfig{})
	current.Store(firstManager)
	defer func() {
		if mgr := current.Load(); mgr != nil {
			mgr.Close()
		}
	}()
	authCh := make(chan *protocol.AuthHeader, 64)
	diagnosticCh := make(chan string, 8)

	secondManager := session.NewManager(session.ManagerConfig{
		OnInvalidDownlinkAck: func(_ [16]byte, _ [16]byte, _ uint32, reason string) {
			select {
			case diagnosticCh <- reason:
			default:
			}
		},
	})
	defer secondManager.Close()

	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				auth, authErr := transport.PeekAuthOrFallbackScoped(conn, "", users.LookupPSK, replay.CheckAndRecordForUser)
				if authErr != nil {
					_ = conn.Close()
					return
				}
				select {
				case authCh <- auth:
				default:
				}
				mgr := current.Load()
				if mgr == nil {
					_ = conn.Close()
					return
				}
				mgr.HandleClientConn(conn, auth)
			}(conn)
		}
	}()

	insecure := true
	client, err := NewSplitClient(ClientConfig{
		PSK:         psk,
		Fingerprint: FingerprintGolang,
		PeerA: PeerEndpoint{
			ID:          PeerA,
			Addr:        listener.Addr().String(),
			ServerName:  "localhost",
			TLSInsecure: &insecure,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	var initialAuth *protocol.AuthHeader
	select {
	case initialAuth = <-authCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for initial client session")
	}
	if initialAuth.LastAckSeq != 0 {
		t.Fatalf("initial LastAckSeq=%d, want 0", initialAuth.LastAckSeq)
	}

	// Queue one valid downlink frame so the client persists a non-zero sequence.
	firstManager.HandleMeshFrame(initialAuth.SessionID, initialAuth.UserHash, &protocol.Frame{
		Cmd:      protocol.CmdData,
		StreamID: 77,
		Payload:  []byte("stale-session-probe"),
	})
	deadline := time.Now().Add(5 * time.Second)
	for client.peers[PeerA].lastRecvSeq.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	lastSeq := client.peers[PeerA].lastRecvSeq.Load()
	if lastSeq == 0 {
		t.Fatal("client did not receive the initial downlink frame")
	}

	// Simulate a process restart: retain the listener but replace all in-memory
	// session/ring-buffer state with a fresh Manager instance.
	current.Store(secondManager)
	firstManager.Close()

	var recoveredAuth *protocol.AuthHeader
	deadline = time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case auth := <-authCh:
			if auth.SessionID != initialAuth.SessionID && auth.LastAckSeq == 0 {
				recoveredAuth = auth
			}
		case <-time.After(25 * time.Millisecond):
		}
		if recoveredAuth != nil {
			break
		}
	}
	if recoveredAuth == nil {
		t.Fatal("client did not rotate SessionID and reset LastAckSeq after repeated stale-ACK closes")
	}
	if recoveredAuth.LastAckSeq != 0 {
		t.Fatalf("recovered LastAckSeq=%d, want 0 (previous=%d)", recoveredAuth.LastAckSeq, lastSeq)
	}

	// The fresh manager must now accept a new OPEN_STREAM and carry data end-to-end.
	echoListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoListener.Close()
	go func() {
		for {
			conn, acceptErr := echoListener.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(conn)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	host, portText, err := net.SplitHostPort(echoListener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	stream, _, _, err := client.DialStream(ctx, protocol.NetTCP, host, uint16(port))
	if err != nil {
		t.Fatalf("OPEN_STREAM after session recovery: %v", err)
	}
	defer stream.Close()

	payload := []byte("session-recovered")
	if n, err := stream.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("write recovered stream: n=%d err=%v", n, err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(stream, got); err != nil {
		t.Fatalf("read recovered stream echo: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("echo=%q, want %q", got, payload)
	}

	select {
	case reason := <-diagnosticCh:
		if reason != "no_downlink_frames_assigned" {
			t.Fatalf("stale-ACK diagnostic reason=%q", reason)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not emit invalid-ACK diagnostic after restart")
	}
}
