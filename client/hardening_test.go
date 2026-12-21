package client

import (
	"bytes"
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
	"github.com/xiaobaifafa/split-anytls/transport"
)

func TestClientFirstPacketAuthPaddingRandomizedAndPeerBound(t *testing.T) {
	psk := []byte("client-first-packet-padding-psk")
	policy := protocol.DefaultSplitPolicy()
	policy.Padding.MinPad = 64
	policy.Padding.MaxPad = 512

	var mu sync.Mutex
	var firstPackets [][]byte

	dialer := PeerDialerFunc(func(ctx context.Context, ep PeerEndpoint, fp string, insecure bool) (net.Conn, error) {
		return newPolicyDialTestConn(func(writeNo int, p []byte) {
			if writeNo == 1 {
				mu.Lock()
				firstPackets = append(firstPackets, append([]byte(nil), p...))
				mu.Unlock()
			}
		}), nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	c := &SplitClient{
		cfg: ClientConfig{
			PSK:        psk,
			Policy:     policy,
			PeerDialer: dialer,
		},
		policy:    policy,
		userHash:  protocol.DeriveUserHash(psk),
		sessionID: [16]byte{1, 2, 3, 4, 5},
		ctx:       ctx,
		cancel:    cancel,
	}

	epA := PeerEndpoint{ID: PeerA, Addr: "127.0.0.1:443", SecurityMode: "reality"}
	users := protocol.NewUserStore()
	users.ReplaceAll([]protocol.User{{ID: "u1", PSK: psk}})

	lengths := make(map[int]struct{})
	for i := 0; i < 8; i++ {
		conn, err := c.dialTLS(ctx, epA, protocol.RoleDown, 0)
		if err != nil {
			t.Fatalf("dialTLS #%d failed: %v", i, err)
		}
		_ = conn.Close()
	}

	mu.Lock()
	captured := append([][]byte(nil), firstPackets...)
	mu.Unlock()

	if len(captured) != 8 {
		t.Fatalf("expected 8 captured auth packets, got %d", len(captured))
	}
	for i, pkt := range captured {
		if len(pkt) < protocol.AuthHeaderSize+64 || len(pkt) > protocol.AuthHeaderSize+512 {
			t.Fatalf("auth packet #%d len=%d outside [%d,%d]", i, len(pkt), protocol.AuthHeaderSize+64, protocol.AuthHeaderSize+512)
		}
		lengths[len(pkt)] = struct{}{}

		// Verify against PeerA succeeds and matches exact trailing padding length.
		auth, err := protocol.DecodeAndVerifyAuthForPeer(pkt[:protocol.AuthHeaderSize], protocol.PeerA, users.LookupPSK, nil)
		if err != nil {
			t.Fatalf("auth packet #%d failed PeerA verify: %v", i, err)
		}
		if auth.TargetPeer() != protocol.PeerA {
			t.Fatalf("auth packet #%d TargetPeer=%d, want PeerA", i, auth.TargetPeer())
		}
		if int(auth.AuthPadLen()) != len(pkt)-protocol.AuthHeaderSize {
			t.Fatalf("auth packet #%d AuthPadLen=%d, actual pad=%d", i, auth.AuthPadLen(), len(pkt)-protocol.AuthHeaderSize)
		}

		// Replaying the same packet against PeerB must fail.
		if _, err := protocol.DecodeAndVerifyAuthForPeer(pkt[:protocol.AuthHeaderSize], protocol.PeerB, users.LookupPSK, nil); err == nil {
			t.Fatalf("auth packet #%d unexpectedly accepted by PeerB", i)
		}
	}
	if len(lengths) < 2 {
		t.Fatalf("expected randomized first-packet lengths across 8 dials, got only %d distinct length(s)", len(lengths))
	}
}

func TestSupportedUTLSFingerprintsProduceValidClientHello(t *testing.T) {
	golangHello := captureRawClientHello(t, FingerprintGolang)
	for _, fp := range []string{FingerprintChrome, FingerprintSafari, FingerprintFirefox, FingerprintIOS, FingerprintEdge} {
		hello := captureRawClientHello(t, fp)
		if len(hello) < 100 || hello[0] != 0x16 || hello[1] != 0x03 {
			t.Fatalf("fingerprint %s did not emit valid TLS ClientHello (len=%d)", fp, len(hello))
		}
		if !bytes.Contains(hello, []byte("www.cloudflare.com")) {
			t.Fatalf("fingerprint %s ClientHello missing expected SNI", fp)
		}
		if bytes.Equal(hello, golangHello) {
			t.Fatalf("fingerprint %s unexpectedly identical to standard golang ClientHello", fp)
		}
	}
}

func TestClientAuthPaddingRoundTripWithFallbackPeek(t *testing.T) {
	psk := []byte("roundtrip-auth-pad-psk")
	users := protocol.NewUserStore()
	users.ReplaceAll([]protocol.User{{ID: "u1", PSK: psk}})
	replay := protocol.NewReplayCache(time.Minute, 100)
	defer replay.Close()

	var nonce, sid [16]byte
	nonce[0] = 7
	sid[0] = 9
	hdr := &protocol.AuthHeader{
		UserHash:  protocol.DeriveUserHash(psk),
		Timestamp: time.Now().Unix(),
		Nonce:     nonce,
		SessionID: sid,
		Role:      protocol.RoleUp,
		Version:   protocol.VersionV2,
	}
	hdr.SetTargetPeer(protocol.PeerA)
	pkt, err := hdr.EncodeWithPadding(psk, 192)
	if err != nil {
		t.Fatal(err)
	}

	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()
	go func() {
		_, _ = cConn.Write(pkt)
	}()
	auth, err := transport.PeekAuthOrFallbackForPeer(sConn, "", protocol.PeerA, users.LookupPSK, replay.CheckAndRecordForUser)
	if err != nil || auth.AuthPadLen() != 192 {
		t.Fatalf("PeekAuthOrFallbackForPeer = (%+v, %v), want pad=192", auth, err)
	}
}
