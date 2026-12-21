package protocol

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

func TestAuthHeaderPaddingAndPeerBinding(t *testing.T) {
	psk := []byte("hardening-auth-padding-peer-psk")
	users := NewUserStore()
	users.ReplaceAll([]User{{ID: "u1", PSK: psk}})
	replayA := NewReplayCache(120*time.Second, 1000)
	defer replayA.Close()
	replayB := NewReplayCache(120*time.Second, 1000)
	defer replayB.Close()

	var nonce, sid [16]byte
	_, _ = rand.Read(nonce[:])
	_, _ = rand.Read(sid[:])

	hdr := &AuthHeader{
		UserHash:   DeriveUserHash(psk),
		Timestamp:  time.Now().Unix(),
		Nonce:      nonce,
		SessionID:  sid,
		Role:       RoleDown,
		Version:    VersionV2,
		LastAckSeq: 12,
	}
	hdr.SetTargetPeer(PeerA)

	packet, err := hdr.EncodeWithPadding(psk, 333)
	if err != nil {
		t.Fatalf("EncodeWithPadding failed: %v", err)
	}
	if len(packet) != AuthHeaderSize+333 {
		t.Fatalf("packet len = %d, want %d", len(packet), AuthHeaderSize+333)
	}

	// Cross-peer replay against PeerB must be rejected BEFORE touching PeerB's replay cache.
	if _, err := DecodeAndVerifyAuthForPeer(packet[:AuthHeaderSize], PeerB, users.LookupPSK, replayB.CheckAndRecordForUser); !errors.Is(err, ErrPeerMismatch) {
		t.Fatalf("cross-peer verify error = %v, want ErrPeerMismatch", err)
	}
	if st := replayB.Stats(); st.Entries != 0 {
		t.Fatalf("cross-peer mismatch polluted replay cache: entries=%d", st.Entries)
	}

	// Tampering with TargetPeer bits or AuthPadLen bits in Flags must invalidate HMAC.
	tamperedPeer := append([]byte(nil), packet[:AuthHeaderSize]...)
	tamperedPeer[59] ^= 0x0C
	if _, err := DecodeAndVerifyAuthForPeer(tamperedPeer, PeerB, users.LookupPSK, replayB.CheckAndRecordForUser); err == nil {
		t.Fatal("tampered TargetPeer bits were accepted")
	}

	tamperedPad := append([]byte(nil), packet[:AuthHeaderSize]...)
	tamperedPad[58] ^= 0x01
	if _, err := DecodeAndVerifyAuthForPeer(tamperedPad, PeerA, users.LookupPSK, replayA.CheckAndRecordForUser); err == nil {
		t.Fatal("tampered AuthPadLen bits were accepted")
	}

	// Correct peer accepts and recovers both TargetPeer and AuthPadLen.
	got, err := DecodeAndVerifyAuthForPeer(packet[:AuthHeaderSize], PeerA, users.LookupPSK, replayA.CheckAndRecordForUser)
	if err != nil {
		t.Fatalf("valid peer-bound padded auth rejected: %v", err)
	}
	if got.TargetPeer() != PeerA || got.AuthPadLen() != 333 || got.LastAckSeq != 12 {
		t.Fatalf("decoded auth mismatch: peer=%d pad=%d ack=%d", got.TargetPeer(), got.AuthPadLen(), got.LastAckSeq)
	}

	// Oversized auth padding is rejected at encode time.
	if _, err := hdr.EncodeWithPadding(psk, MaxAuthPadSize+1); !errors.Is(err, ErrPadTooLarge) {
		t.Fatalf("oversized auth pad error = %v, want ErrPadTooLarge", err)
	}

	// Legacy v2 header (Flags == 0, unbound peer) remains accepted during rolling upgrades.
	var legacyNonce [16]byte
	_, _ = rand.Read(legacyNonce[:])
	legacy := &AuthHeader{
		UserHash:  DeriveUserHash(psk),
		Timestamp: time.Now().Unix(),
		Nonce:     legacyNonce,
		SessionID: sid,
		Role:      RoleUp,
		Version:   VersionV2,
	}
	legacyRaw := legacy.Encode(psk)
	if _, err := DecodeAndVerifyAuthForPeer(legacyRaw[:], PeerB, users.LookupPSK, replayB.CheckAndRecordForUser); err != nil {
		t.Fatalf("legacy unbound v2 auth rejected: %v", err)
	}
}

func TestSplitPayloadLimitedBoundsAndReassembly(t *testing.T) {
	p := PaddingProfile{
		WindowPackets:   4,
		MinSplit:        180,
		MaxSplit:        400,
		StopAfterWindow: true,
	}
	data := bytes.Repeat([]byte("0123456789abcdef"), 250) // 4000 bytes

	// Unlimited split: every fragment <= MaxSplit and total reassembles identically.
	all := SplitPayloadLimited(data, p, 0)
	if len(all) < 10 {
		t.Fatalf("expected >= 10 chunks for 4000B/400B, got %d", len(all))
	}
	var rebuilt []byte
	for i, c := range all {
		if len(c) == 0 || len(c) > p.MaxSplit {
			t.Fatalf("chunk #%d len=%d out of bounds (max %d)", i, len(c), p.MaxSplit)
		}
		rebuilt = append(rebuilt, c...)
	}
	if !bytes.Equal(rebuilt, data) {
		t.Fatal("unlimited split reassembly mismatch")
	}

	// Limited split: at most 3 leading split chunks + 1 trailing remainder.
	limited := SplitPayloadLimited(data, p, 3)
	if len(limited) != 4 {
		t.Fatalf("expected 4 slices (3 split + 1 tail), got %d", len(limited))
	}
	for i := 0; i < 3; i++ {
		if len(limited[i]) < p.MinSplit || len(limited[i]) > p.MaxSplit {
			t.Fatalf("leading chunk #%d len=%d outside [%d,%d]", i, len(limited[i]), p.MinSplit, p.MaxSplit)
		}
	}
	rebuilt = rebuilt[:0]
	for _, c := range limited {
		rebuilt = append(rebuilt, c...)
	}
	if !bytes.Equal(rebuilt, data) {
		t.Fatal("limited split reassembly mismatch")
	}
}

func TestRequestedPeerSecurityMode(t *testing.T) {
	raw := []byte(`{"scheduler":{"role_mode":"unsupported_future_mode"},"peers":{"peer_a":{"security_mode":"REALITY"},"peer_b":{"security_mode":"tls"}}}`)
	if got := RequestedPeerSecurityMode(raw, PeerA); got != "reality" {
		t.Fatalf("PeerA mode = %q, want reality", got)
	}
	if got := RequestedPeerSecurityMode(raw, PeerB); got != "tls" {
		t.Fatalf("PeerB mode = %q, want tls", got)
	}
	if got := RequestedPeerSecurityMode([]byte("not-json"), PeerA); got != "" {
		t.Fatalf("invalid json mode = %q, want empty", got)
	}
}

func TestStrictPeerBindingAndMinSplitValidation(t *testing.T) {
	psk := []byte("strict-peer-binding-psk")
	users := NewUserStore()
	users.ReplaceAll([]User{{ID: "u1", PSK: psk}})
	replay := NewReplayCache(120*time.Second, 1000)
	defer replay.Close()

	var nonce, sid [16]byte
	_, _ = rand.Read(nonce[:])
	_, _ = rand.Read(sid[:])
	legacy := &AuthHeader{
		UserHash:  DeriveUserHash(psk),
		Timestamp: time.Now().Unix(),
		Nonce:     nonce,
		SessionID: sid,
		Role:      RoleUp,
		Version:   VersionV2,
	}
	legacyRaw := legacy.Encode(psk)

	// Strict mode rejects legacy unbound (TargetPeer == 0) headers before touching ReplayCache.
	if _, err := DecodeAndVerifyAuthForPeerStrict(legacyRaw[:], PeerA, true, users.LookupPSK, replay.CheckAndRecordForUser); !errors.Is(err, ErrPeerMismatch) {
		t.Fatalf("strict mode legacy verify err = %v, want ErrPeerMismatch", err)
	}
	if st := replay.Stats(); st.Entries != 0 {
		t.Fatalf("strict peer rejection polluted replay cache: entries=%d", st.Entries)
	}

	// Bound PeerA header passes strict mode on PeerA.
	var boundNonce [16]byte
	_, _ = rand.Read(boundNonce[:])
	bound := &AuthHeader{
		UserHash:  DeriveUserHash(psk),
		Timestamp: time.Now().Unix(),
		Nonce:     boundNonce,
		SessionID: sid,
		Role:      RoleUp,
		Version:   VersionV2,
	}
	bound.SetTargetPeer(PeerA)
	boundRaw := bound.Encode(psk)
	if _, err := DecodeAndVerifyAuthForPeerStrict(boundRaw[:], PeerA, true, users.LookupPSK, replay.CheckAndRecordForUser); err != nil {
		t.Fatalf("strict mode bound PeerA auth failed: %v", err)
	}

	// MinSplit validation rejects pathological tiny split sizes while allowing disabled splitting (0/0).
	if err := (PaddingProfile{MinSplit: 1, MaxSplit: 1}).Validate(); !errors.Is(err, ErrInvalidPaddingProfile) {
		t.Fatalf("MinSplit=1,MaxSplit=1 validate err = %v, want ErrInvalidPaddingProfile", err)
	}
	if err := (PaddingProfile{MinSplit: 63, MaxSplit: 128}).Validate(); !errors.Is(err, ErrInvalidPaddingProfile) {
		t.Fatalf("MinSplit=63,MaxSplit=128 validate err = %v, want ErrInvalidPaddingProfile", err)
	}
	if err := (PaddingProfile{MinSplit: 0, MaxSplit: 0}).Validate(); err != nil {
		t.Fatalf("disabled splitting (0/0) unexpectedly rejected: %v", err)
	}
	if err := (PaddingProfile{MinSplit: 64, MaxSplit: 128}).Validate(); err != nil {
		t.Fatalf("valid MinSplit=64,MaxSplit=128 rejected: %v", err)
	}

	// Unvalidated tiny profile passed directly to SplitPayloadLimited must not amplify into 1B frames.
	data := bytes.Repeat([]byte("A"), 2048)
	if parts := SplitPayloadLimited(data, PaddingProfile{MinSplit: 1, MaxSplit: 1}, 0); len(parts) != 1 || len(parts[0]) != len(data) {
		t.Fatalf("unvalidated 1B split profile amplified into %d chunks", len(parts))
	}
}
