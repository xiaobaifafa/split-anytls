package protocol

import (
"bytes"
"crypto/sha256"
"sync"
"time"
)

const DefaultMaxReplayPerUser = 4096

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

// UserStore 并发安全用户表，全部 PSK 采用深拷贝保护不可变性
type UserStore struct {
mu    sync.RWMutex
users map[[16]byte]User
}

func NewUserStore() *UserStore {
return &UserStore{
users: make(map[[16]byte]User),
}
}

func (s *UserStore) ReplaceAll(list []User) {
next := make(map[[16]byte]User, len(list))
for _, u := range list {
clonedPSK := bytes.Clone(u.PSK)
hash := u.Hash
if hash == ([16]byte{}) {
hash = DeriveUserHash(clonedPSK)
}
next[hash] = User{
ID:   u.ID,
PSK:  clonedPSK,
Hash: hash,
}
}
s.mu.Lock()
s.users = next
s.mu.Unlock()
}

func (s *UserStore) LookupPSK(hash [16]byte) ([]byte, bool) {
s.mu.RLock()
u, ok := s.users[hash]
s.mu.RUnlock()
if !ok {
return nil, false
}
return bytes.Clone(u.PSK), true
}

func (s *UserStore) LookupUser(hash [16]byte) (User, bool) {
s.mu.RLock()
u, ok := s.users[hash]
s.mu.RUnlock()
if !ok {
return User{}, false
}
u.PSK = bytes.Clone(u.PSK)
return u, true
}

type replayKey struct {
userHash [16]byte
nonce    [16]byte
}

// ReplayCache 带单用户配额隔离与全局上限保护的滑动窗口防重放缓存
type ReplayCache struct {
mu         sync.Mutex
entries    map[replayKey]int64
userCounts map[[16]byte]int
ttlSec     int64
maxEntries int
maxPerUser int
stopCh     chan struct{}
closeOnce  sync.Once
}

func NewReplayCache(ttl time.Duration, maxEntries int) *ReplayCache {
return NewReplayCacheWithPerUser(ttl, maxEntries, DefaultMaxReplayPerUser)
}

func NewReplayCacheWithPerUser(ttl time.Duration, maxEntries, maxPerUser int) *ReplayCache {
if ttl <= 0 {
ttl = 120 * time.Second
}
if maxEntries <= 0 {
maxEntries = 200000
}
if maxPerUser <= 0 {
maxPerUser = DefaultMaxReplayPerUser
}
if maxPerUser > maxEntries {
maxPerUser = maxEntries
}
rc := &ReplayCache{
entries:    make(map[replayKey]int64),
userCounts: make(map[[16]byte]int),
ttlSec:     int64(ttl.Seconds()),
maxEntries: maxEntries,
maxPerUser: maxPerUser,
stopCh:     make(chan struct{}),
}
go rc.cleanupLoop()
return rc
}

// CheckAndRecord 兼容旧签名（归入默认命名空间）
func (rc *ReplayCache) CheckAndRecord(nonce [16]byte) bool {
return rc.CheckAndRecordForUser([16]byte{}, nonce)
}

// CheckAndRecordForUser 按用户隔离校验并记录 Nonce，防止单租户打爆全局缓存
func (rc *ReplayCache) CheckAndRecordForUser(userHash, nonce [16]byte) bool {
now := time.Now().Unix()
key := replayKey{userHash: userHash, nonce: nonce}

rc.mu.Lock()
defer rc.mu.Unlock()

if exp, exists := rc.entries[key]; exists && exp > now {
return false
}
if rc.userCounts[userHash] >= rc.maxPerUser || len(rc.entries) >= rc.maxEntries {
rc.evictExpiredLocked(now)
if rc.userCounts[userHash] >= rc.maxPerUser || len(rc.entries) >= rc.maxEntries {
return false
}
}

if _, existedExpired := rc.entries[key]; !existedExpired {
rc.userCounts[userHash]++
}
rc.entries[key] = now + rc.ttlSec
return true
}

func (rc *ReplayCache) evictExpiredLocked(now int64) {
for k, exp := range rc.entries {
if exp <= now {
delete(rc.entries, k)
if cnt := rc.userCounts[k.userHash] - 1; cnt <= 0 {
delete(rc.userCounts, k.userHash)
} else {
rc.userCounts[k.userHash] = cnt
}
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
rc.closeOnce.Do(func() {
close(rc.stopCh)
})
}