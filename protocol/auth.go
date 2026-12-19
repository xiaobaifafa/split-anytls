package protocol

import (
	"crypto/sha256"
	"sync"
	"time"
)

// DeriveUserHash 从用户 PSK 派生 16 字节路由哈希（用于 AuthHeader.UserHash）
func DeriveUserHash(psk []byte) [16]byte {
	sum := sha256.Sum256(psk)
	var out [16]byte
	copy(out[:], sum[:16])
	return out
}

type User struct {
	ID   string
	PSK  []byte
	Hash [16]byte
}

// UserStore 并发安全用户表，支持后续面板 Node-Agent 原子热更新
type UserStore struct {
	mu    sync.RWMutex
	users map[[16]byte]User
}

func NewUserStore() *UserStore {
	return &UserStore{
		users: make(map[[16]byte]User),
	}
}

// ReplaceAll 全量热替换用户列表
func (s *UserStore) ReplaceAll(list []User) {
	next := make(map[[16]byte]User, len(list))
	for _, u := range list {
		if u.Hash == ([16]byte{}) {
			u.Hash = DeriveUserHash(u.PSK)
		}
		next[u.Hash] = u
	}
	s.mu.Lock()
	s.users = next
	s.mu.Unlock()
}

// LookupPSK 直接作为 DecodeAndVerifyAuth 的 lookupPSK 回调传入
func (s *UserStore) LookupPSK(hash [16]byte) ([]byte, bool) {
	s.mu.RLock()
	u, ok := s.users[hash]
	s.mu.RUnlock()
	if !ok {
		return nil, false
	}
	return u.PSK, true
}

// LookupUser 按哈希查询完整用户信息（供落地节点记账使用）
func (s *UserStore) LookupUser(hash [16]byte) (User, bool) {
	s.mu.RLock()
	u, ok := s.users[hash]
	s.mu.RUnlock()
	return u, ok
}

// ReplayCache 滑动窗口 Nonce 防重放缓存（带内存上限保护）
type ReplayCache struct {
	mu         sync.Mutex
	entries    map[[16]byte]int64
	ttlSec     int64
	maxEntries int
	stopCh     chan struct{}
}

func NewReplayCache(ttl time.Duration, maxEntries int) *ReplayCache {
	if ttl <= 0 {
		ttl = 120 * time.Second
	}
	if maxEntries <= 0 {
		maxEntries = 200000
	}
	rc := &ReplayCache{
		entries:    make(map[[16]byte]int64),
		ttlSec:     int64(ttl.Seconds()),
		maxEntries: maxEntries,
		stopCh:     make(chan struct{}),
	}
	go rc.cleanupLoop()
	return rc
}

// CheckAndRecord 直接作为 DecodeAndVerifyAuth 的 checkReplay 回调传入；返回 true 表示首次合法，false 表示重放
func (rc *ReplayCache) CheckAndRecord(nonce [16]byte) bool {
	now := time.Now().Unix()

	rc.mu.Lock()
	defer rc.mu.Unlock()

	if exp, exists := rc.entries[nonce]; exists && exp > now {
		return false
	}
	if len(rc.entries) >= rc.maxEntries {
		rc.evictExpiredLocked(now)
		if len(rc.entries) >= rc.maxEntries {
			return false
		}
	}
	rc.entries[nonce] = now + rc.ttlSec
	return true
}

func (rc *ReplayCache) evictExpiredLocked(now int64) {
	for k, exp := range rc.entries {
		if exp <= now {
			delete(rc.entries, k)
		}
	}
}

func (rc *ReplayCache) cleanupLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			rc.mu.Lock()
			rc.evictExpiredLocked(time.Now().Unix())
			rc.mu.Unlock()
		case <-rc.stopCh:
			return
		}
	}
}

func (rc *ReplayCache) Close() {
	close(rc.stopCh)
}
