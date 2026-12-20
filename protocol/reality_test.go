package protocol

import (
	"encoding/base64"
	"testing"
)

func TestDecodeRealityKey(t *testing.T) {
	want := make([]byte, 32)
	for i := range want { want[i] = byte(i + 1) }
	encoded := base64.RawURLEncoding.EncodeToString(want)
	got, err := DecodeRealityKey(encoded)
	if err != nil { t.Fatalf("DecodeRealityKey() error = %v", err) }
	if string(got) != string(want) { t.Fatal("decoded REALITY key does not match input") }
	if _, err := DecodeRealityKey("not-a-valid-key"); err == nil {
		t.Fatal("expected invalid key encoding to be rejected")
	}
}

func TestParseShortIDHex(t *testing.T) {
	got, err := ParseShortIDHex("01020304")
	if err != nil { t.Fatalf("ParseShortIDHex() error = %v", err) }
	want := [8]byte{1, 2, 3, 4}
	if got != want { t.Fatalf("short ID = %x, want %x", got, want) }
	if _, err := ParseShortIDHex("123"); err == nil {
		t.Fatal("expected odd-length short ID to be rejected")
	}
	if _, err := ParseShortIDHex("001122334455667788"); err == nil {
		t.Fatal("expected short ID longer than 8 bytes to be rejected")
	}
}
