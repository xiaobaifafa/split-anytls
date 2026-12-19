package protocol

import (
	"bytes"
	"crypto/rand"
	"testing"
	"time"
)

func TestAuthAndReplayProtection(t *testing.T) {
	psk := []byte("unit-test-user-psk-2026")
	users := NewUserStore()
	users.ReplaceAll([]User{{ID: "u1", PSK: psk}})

	replay := NewReplayCache(120*time.Second, 1000)
	defer replay.Close()

	var nonce, sid [16]byte
	_, _ = rand.Read(nonce[:])
	_, _ = rand.Read(sid[:])

	hdr := &AuthHeader{
		UserHash:   DeriveUserHash(psk),
		Timestamp:  time.Now().Unix(),
		Nonce:      nonce,
		SessionID:  sid,
		Role:       RoleUp,
		Version:    VersionV1,
		LastAckSeq: 42,
	}
	raw := hdr.Encode(psk)

	// 1. 首次校验应通过
	got, err := DecodeAndVerifyAuth(raw[:], users.LookupPSK, replay.CheckAndRecord)
	if err != nil {
		t.Fatalf("valid auth rejected: %v", err)
	}
	if got.LastAckSeq != 42 || got.Role != RoleUp {
		t.Fatalf("unexpected decoded header: %+v", got)
	}

	// 2. 相同 Nonce 重放必须拦截
	if _, err := DecodeAndVerifyAuth(raw[:], users.LookupPSK, replay.CheckAndRecord); err == nil {
		t.Fatal("replayed nonce was accepted")
	}

	// 3. 篡改 AuthTag 必须拦截
	bad := raw
	bad[79] ^= 0xff
	if _, err := DecodeAndVerifyAuth(bad[:], users.LookupPSK, replay.CheckAndRecord); err == nil {
		t.Fatal("tampered auth tag was accepted")
	}

	// 4. 过期时间戳必须拦截
	expiredHdr := *hdr
	_, _ = rand.Read(expiredHdr.Nonce[:])
	expiredHdr.Timestamp = time.Now().Add(-180 * time.Second).Unix()
	expiredRaw := expiredHdr.Encode(psk)
	if _, err := DecodeAndVerifyAuth(expiredRaw[:], users.LookupPSK, replay.CheckAndRecord); err == nil {
		t.Fatal("expired timestamp was accepted")
	}
}

func TestTargetAddrRoundTrip(t *testing.T) {
	cases := []TargetAddr{
		{NetType: NetTCP, Host: "1.1.1.1", Port: 443},
		{NetType: NetUDP, Host: "2606:4700:4700::1111", Port: 53},
		{NetType: NetTCP, Host: "api.openai.com", Port: 443},
	}
	for _, tc := range cases {
		enc, err := tc.Encode()
		if err != nil {
			t.Fatalf("encode %+v failed: %v", tc, err)
		}
		dec, err := DecodeTargetAddr(enc)
		if err != nil {
			t.Fatalf("decode %+v failed: %v", tc, err)
		}
		if dec != tc {
			t.Fatalf("roundtrip mismatch: got %+v want %+v", dec, tc)
		}
	}
}

func TestShaperWindowAndHotProfile(t *testing.T) {
	p, err := ParsePaddingProfile([]byte(`{"name":"test","window_packets":2,"min_split":200,"max_split":400,"min_pad":50,"max_pad":100,"stop_after_window":true}`))
	if err != nil {
		t.Fatal(err)
	}
	shaper := NewShaper(p)

	var buf bytes.Buffer
	payload := bytes.Repeat([]byte("A"), 1000)

	// 第 1 包在首窗内，1000B 应被切分为多个带 Padding 的小帧
	if err := shaper.WriteShaped(&buf, &Frame{Cmd: CmdData, StreamID: 1, Payload: payload}); err != nil {
		t.Fatal(err)
	}
	var rebuilt []byte
	frames := 0
	for buf.Len() > 0 {
		f, err := ReadFrame(&buf)
		if err != nil {
			t.Fatal(err)
		}
		frames++
		if f.PadLen < 50 || f.PadLen > 100 {
			t.Fatalf("expected pad in [50,100], got %d", f.PadLen)
		}
		rebuilt = append(rebuilt, f.Payload...)
	}
	if frames < 3 || !bytes.Equal(rebuilt, payload) {
		t.Fatalf("unexpected split result: frames=%d len=%d", frames, len(rebuilt))
	}

	// 消费第 2 包后，第 3 包应退出首窗实现零填充直通
	buf.Reset()
	_ = shaper.WriteShaped(&buf, &Frame{Cmd: CmdData, StreamID: 1, Payload: []byte("second")})
	buf.Reset()
	_ = shaper.WriteShaped(&buf, &Frame{Cmd: CmdData, StreamID: 1, Payload: payload})
	f3, err := ReadFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if f3.PadLen != 0 || !bytes.Equal(f3.Payload, payload) {
		t.Fatalf("expected zero-pad passthrough after window, pad=%d len=%d", f3.PadLen, len(f3.Payload))
	}
}
