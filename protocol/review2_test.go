package protocol

import (
	"testing"
	"time"
)

func TestReplayCacheSubSecondTTL(t *testing.T) {
	rc := NewReplayCacheWithPerUser(150*time.Millisecond, 100, 10)
	defer rc.Close()

	u := DeriveUserHash([]byte("subsecond-ttl-user"))
	nonce := [16]byte{1, 2, 3, 4}

	if !rc.CheckAndRecordForUser(u, nonce) {
		t.Fatal("first nonce should be accepted")
	}
	// 亚秒级 TTL 内立即重放必须拦截，证明未被截断为 0 秒
	if rc.CheckAndRecordForUser(u, nonce) {
		t.Fatal("immediate replay accepted under sub-second TTL")
	}
	if st := rc.Stats(); st.ReplayRejected != 1 {
		t.Fatalf("expected ReplayRejected=1, got %d", st.ReplayRejected)
	}

	// 超过 150ms 后条目过期，允许重新使用
	time.Sleep(200 * time.Millisecond)
	if !rc.CheckAndRecordForUser(u, nonce) {
		t.Fatal("nonce should be accepted again after sub-second TTL expires")
	}
}

func TestReplayCacheGlobalSaturation(t *testing.T) {
	rc := NewReplayCacheWithPerUser(120*time.Millisecond, 5, 3)
	defer rc.Close()

	u1 := DeriveUserHash([]byte("sat-user-1"))
	u2 := DeriveUserHash([]byte("sat-user-2"))
	u3 := DeriveUserHash([]byte("sat-user-3"))

	// u1 写 3 条 + u2 写 2 条 -> 占满全局上限 5 条
	for i := 0; i < 3; i++ {
		if !rc.CheckAndRecordForUser(u1, [16]byte{byte(i + 1)}) {
			t.Fatalf("u1 #%d unexpectedly rejected", i)
		}
	}
	for i := 0; i < 2; i++ {
		if !rc.CheckAndRecordForUser(u2, [16]byte{byte(i + 10)}) {
			t.Fatalf("u2 #%d unexpectedly rejected", i)
		}
	}

	// 全局满载时新用户 u3 必须 fail-closed 并累加 GlobalRejected 指标
	if rc.CheckAndRecordForUser(u3, [16]byte{99}) {
		t.Fatal("expected fail-closed rejection when global replay cache is saturated")
	}
	st := rc.Stats()
	if st.Entries != 5 || st.GlobalRejected != 1 {
		t.Fatalf("unexpected stats on global saturation: %+v", st)
	}

	// TTL 过期后自动驱逐并恢复正常写入
	time.Sleep(160 * time.Millisecond)
	if !rc.CheckAndRecordForUser(u3, [16]byte{99}) {
		t.Fatal("cache did not recover after expired entries cleared")
	}
	st = rc.Stats()
	if st.Entries != 1 {
		t.Fatalf("expected 1 active entry after recovery, got %d", st.Entries)
	}
}
