package protocol

import (
	"crypto/rand"
	"testing"
	"time"
)

// v2 binds SessionID, Role and LastAckSeq into the authenticated first 64
// bytes, while replay uniqueness deliberately remains scoped to the user.
func TestV2SessionBindingAndUserWideReplay(t *testing.T) {
	psk := []byte("unit-test-user-psk-v2")
	userHash := DeriveUserHash(psk)
	users := NewUserStore()
	users.ReplaceAll([]User{{ID: "u1", PSK: psk}})
	replay := NewReplayCache(2*time.Minute, 100)
	defer replay.Close()

	var sidA, sidB, nonce [16]byte
	if _, err := rand.Read(sidA[:]); err != nil { t.Fatal(err) }
	if _, err := rand.Read(sidB[:]); err != nil { t.Fatal(err) }
	if _, err := rand.Read(nonce[:]); err != nil { t.Fatal(err) }

	makeHeader := func(sid [16]byte) [AuthHeaderSize]byte {
		h := &AuthHeader{UserHash:userHash, Timestamp:time.Now().Unix(), Nonce:nonce, SessionID:sid, Role:RoleUp, Version:VersionV2}
		return h.Encode(psk)
	}
	verify := func(raw []byte) (*AuthHeader,error) {
		return DecodeAndVerifyAuthScoped(raw, users.LookupPSK, replay.CheckAndRecordForUser)
	}

	rawA := makeHeader(sidA)
	if _,err:=verify(rawA[:]); err!=nil { t.Fatalf("first v2 auth rejected: %v",err) }
	if _,err:=verify(rawA[:]); err!=ErrReplayDetected { t.Fatalf("same-session replay: got %v, want ErrReplayDetected",err) }

	// A new SessionID must not create a new nonce namespace for the same user.
	rawB := makeHeader(sidB)
	if _,err:=verify(rawB[:]); err!=ErrReplayDetected { t.Fatalf("cross-session nonce reuse accepted: %v",err) }

	// Re-authenticate with a fresh nonce so the following mutations isolate MAC binding.
	var fresh [16]byte
	if _,err:=rand.Read(fresh[:]); err!=nil { t.Fatal(err) }
	h := &AuthHeader{UserHash:userHash,Timestamp:time.Now().Unix(),Nonce:fresh,SessionID:sidA,Role:RoleUp,Version:VersionV2,LastAckSeq:17}
	valid:=h.Encode(psk)
	mutations:=[]struct{name string; offset int; value byte}{
		{"session_id",40,0}, {"role",56,byte(RoleDown)}, {"last_ack_seq",60,1},
	}
	for _,tc:=range mutations {
		t.Run(tc.name,func(t *testing.T){
			bad:=valid
			if tc.name == "role" { bad[tc.offset]=tc.value } else { bad[tc.offset]^=1 }
			if _,err:=DecodeAndVerifyAuthScoped(bad[:],users.LookupPSK,nil); err==nil {
				t.Fatalf("tampered %s accepted",tc.name)
			}
		})
	}
}
