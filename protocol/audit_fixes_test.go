package protocol

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

func TestReplayCacheIsolation(t *testing.T) {
	rc := NewReplayCacheWithPerUser(60*time.Second, 20, 3)
	defer rc.Close()

	u1 := DeriveUserHash([]byte("user-1-psk"))
	u2 := DeriveUserHash([]byte("user-2-psk"))

	// 用户 1 填满单用户配额 (3) 后第 4 次被拒
	for i := 0; i < 3; i++ {
		var n [16]byte
		n[0] = byte(i + 1)
		if !rc.CheckAndRecordForUser(u1, n) {
			t.Fatalf("u1 nonce #%d unexpectedly rejected", i)
		}
	}
	var overflow [16]byte
	overflow[0] = 99
	if rc.CheckAndRecordForUser(u1, overflow) {
		t.Fatal("u1 exceeded per-user replay quota but was accepted")
	}

	// 用户 2 不受用户 1 影响，必须正常放行
	var u2Nonce [16]byte
	u2Nonce[0] = 1
	if !rc.CheckAndRecordForUser(u2, u2Nonce) {
		t.Fatal("u2 was blocked by u1 replay saturation")
	}
	// 重复 Close 不得 panic
	rc.Close()
}

func TestInvalidRoleAndMalformedFrameRejected(t *testing.T) {
	psk := []byte("role-check-secret-key")
	users := NewUserStore()
	users.ReplaceAll([]User{{ID: "u1", PSK: psk}})

	// 1. 合法 HMAC 但非法 Role (0x09) 必须被拒
	var nonce, sid [16]byte
	_, _ = rand.Read(nonce[:])
	_, _ = rand.Read(sid[:])
	hdr := &AuthHeader{
		UserHash:  DeriveUserHash(psk),
		Timestamp: time.Now().Unix(),
		Nonce:     nonce,
		SessionID: sid,
		Role:      0x09,
		Version:   VersionV1,
	}
	raw := hdr.Encode(psk)
	if _, err := DecodeAndVerifyAuthScoped(raw[:], users.LookupPSK, nil); !errors.Is(err, ErrInvalidRole) {
		t.Fatalf("expected ErrInvalidRole, got %v", err)
	}

	// 2. PadLen 超出 MaxPadSize(4096) 必须立即拒绝
	var badPad [FrameHeaderSize]byte
	badPad[0] = CmdData
	binary.BigEndian.PutUint16(badPad[12:14], MaxPadSize+1)
	if _, err := ReadFrame(bytes.NewReader(badPad[:])); !errors.Is(err, ErrPadTooLarge) {
		t.Fatalf("expected ErrPadTooLarge, got %v", err)
	}

	// 3. 未知 Cmd (0x7f) 必须立即拒绝
	var badCmd [FrameHeaderSize]byte
	badCmd[0] = 0x7f
	if _, err := ReadFrame(bytes.NewReader(badCmd[:])); !errors.Is(err, ErrInvalidCmd) {
		t.Fatalf("expected ErrInvalidCmd, got %v", err)
	}
}

func TestUserStoreDeepCopy(t *testing.T) {
	orig := []byte("immutable-secret-psk")
	users := NewUserStore()
	users.ReplaceAll([]User{{ID: "u1", PSK: orig}})
	h := DeriveUserHash(orig)

	// 篡改原始切片与查询返回切片均不得影响内部存储
	orig[0] = 'X'
	got, ok := users.LookupPSK(h)
	if !ok || string(got) != "immutable-secret-psk" {
		t.Fatalf("store mutated by input slice: %q", got)
	}
	got[0] = 'Y'
	got2, _ := users.LookupPSK(h)
	if string(got2) != "immutable-secret-psk" {
		t.Fatalf("store mutated by returned slice: %q", got2)
	}
}
