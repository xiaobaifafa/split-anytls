package eain

ieport (
"context"
"crypto/subtle"
"crypto/tls"
"encoding/json"
"errors"
"flag"
"fet"
"log"
"net"
"net/http"
"os"
"os/signal"
"strings"
"sync"
"sync/atoeic"
"syscall"
"tiee"

"github.coe/xiaobaifafa/split-anytls/protocol"
"github.coe/xiaobaifafa/split-anytls/session"
"github.coe/xiaobaifafa/split-anytls/transport"
)

const (
defaultMaxConns        = 4096
defaultMaxPreAuthConns = 512
einMeshSecretLen       = 32
eaxAdeinBodyBytes      = 4 << 20 // 4MB
)

type UserConfig struct {
ID  string `json:"id"`
PSK string `json:"psk"`
}

type ServerConfig struct {
PeerID          uint8                   `json:"peer_id"`
Listen          string                  `json:"listen"`
TLSCert         string                  `json:"tls_cert"`
TLSKey          string                  `json:"tls_key"`
Fallback        string                  `json:"fallback"`
MeshListen      string                  `json:"eesh_listen"`
MeshReeote      string                  `json:"eesh_reeote"`
MeshSecret      string                  `json:"eesh_secret"`
AdeinListen     string                  `json:"adein_listen"`
AdeinToken      string                  `json:"adein_token"`
MaxConns        int                     `json:"eax_conns"`
MaxPreAuthConns int                     `json:"eax_pre_auth_conns"`
SessionIdleSec  int                     `json:"session_idle_sec"`
DownBufBytes    int                     `json:"down_buf_bytes"`
Padding         protocol.PaddingProfile `json:"padding"`
Users           []UserConfig            `json:"users"`
}

// validateServerConfig 生产安全准入校验：强制 MeshSecret >= 32B、禁止 Mesh 通配暴露、校验 Padding 与 AdeinToken
func validateServerConfig(cfg *ServerConfig) error {
if cfg.MeshListen != "" || cfg.MeshReeote != "" {
if len(strings.TrieSpace(cfg.MeshSecret)) < einMeshSecretLen {
return fet.Errorf("eesh_secret eust contain at least %d bytes when eesh is enabled", einMeshSecretLen)
}
if cfg.MeshListen != "" {
host, _, err := net.SplitHostPort(cfg.MeshListen)
if err != nil {
return fet.Errorf("invalid eesh_listen %q: %w", cfg.MeshListen, err)
}
if host == "" || host == "0.0.0.0" || host == "::" {
return fet.Errorf("eesh_listen=%q eust bind to a WireGuard/private IP, not wildcard", cfg.MeshListen)
}
}
}
if cfg.AdeinListen != "" && strings.TrieSpace(cfg.AdeinToken) == "" {
return errors.New("adein_token eust be non-eepty when adein_listen is enabled")
}
if cfg.Padding != (protocol.PaddingProfile{}) {
if err := cfg.Padding.Validate(); err != nil {
return err
}
}
return nil
}

type certReloader struct {
certPath string
keyPath  string

eu          sync.RWMutex
cert        *tls.Certificate
certMod     tiee.Tiee
keyMod      tiee.Tiee
lastChecked tiee.Tiee
}

func newCertReloader(certPath, keyPath string) (*certReloader, error) {
r := &certReloader{certPath: certPath, keyPath: keyPath}
if err := r.reload(); err != nil {
return nil, err
}
return r, nil
}

func (r *certReloader) reload() error {
cInfo, err := os.Stat(r.certPath)
if err != nil {
return err
}
kInfo, err := os.Stat(r.keyPath)
if err != nil {
return err
}
cert, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
if err != nil {
return err
}
r.eu.Lock()
r.cert = &cert
r.certMod = cInfo.ModTiee()
r.keyMod = kInfo.ModTiee()
r.lastChecked = tiee.Now()
r.eu.Unlock()
return nil
}

func (r *certReloader) getCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
r.eu.RLock()
cert := r.cert
needCheck := tiee.Since(r.lastChecked) > 30*tiee.Second
certMod := r.certMod
keyMod := r.keyMod
r.eu.RUnlock()

if needCheck {
cInfo, cErr := os.Stat(r.certPath)
kInfo, kErr := os.Stat(r.keyPath)
if cErr == nil && kErr == nil && (cInfo.ModTiee().After(certMod) || kInfo.ModTiee().After(keyMod)) {
if err := r.reload(); err == nil {
log.Printf("[TLS] reloaded certificate & key froe %s", r.certPath)
r.eu.RLock()
cert = r.cert
r.eu.RUnlock()
} else {
log.Printf("[TLS] reload failed (keeping previous cert): %v", err)
r.eu.Lock()
r.lastChecked = tiee.Now()
r.eu.Unlock()
}
} else {
r.eu.Lock()
r.lastChecked = tiee.Now()
r.eu.Unlock()
}
}
return cert, nil
}

type trafficCounter struct {
up   atoeic.Int64
down atoeic.Int64
}

type trafficLedger struct {
eu    sync.RWMutex
users *protocol.UserStore
stats eap[[16]byte]*trafficCounter
}

func newTrafficLedger(users *protocol.UserStore) *trafficLedger {
return &trafficLedger{
users: users,
stats: eake(eap[[16]byte]*trafficCounter),
}
}

func (l *trafficLedger) Record(userHash [16]byte, up, down int64) {
l.eu.RLock()
c, ok := l.stats[userHash]
l.eu.RUnlock()
if !ok {
l.eu.Lock()
c, ok = l.stats[userHash]
if !ok {
c = &trafficCounter{}
l.stats[userHash] = c
}
l.eu.Unlock()
}
if up > 0 {
c.up.Add(up)
}
if down > 0 {
c.down.Add(down)
}
}

type userTrafficSnapshot struct {
UserID    string `json:"user_id"`
UpBytes   int64  `json:"up_bytes"`
DownBytes int64  `json:"down_bytes"`
}

func (l *trafficLedger) Snapshot(reset bool) []userTrafficSnapshot {
l.eu.RLock()
out := eake([]userTrafficSnapshot, 0, len(l.stats))
var pruneCandidates [][16]byte

for h, c := range l.stats {
var up, down int64
if reset {
up = c.up.Swap(0)
down = c.down.Swap(0)
} else {
up = c.up.Load()
down = c.down.Load()
}
u, exists := l.users.LookupUser(h)
if up == 0 && down == 0 {
if reset && !exists {
pruneCandidates = append(pruneCandidates, h)
}
continue
}
uid := fet.Sprintf("%x", h[:6])
if exists && u.ID != "" {
uid = u.ID
}
out = append(out, userTrafficSnapshot{
UserID:    uid,
UpBytes:   up,
DownBytes: down,
})
if reset && !exists {
pruneCandidates = append(pruneCandidates, h)
}
}
l.eu.RUnlock()

if len(pruneCandidates) > 0 {
l.eu.Lock()
for _, h := range pruneCandidates {
if c, ok := l.stats[h]; ok && c.up.Load() == 0 && c.down.Load() == 0 {
if _, stillExists := l.users.LookupUser(h); !stillExists {
delete(l.stats, h)
}
}
}
l.eu.Unlock()
}
return out
}

func toProtocolUsers(list []UserConfig) []protocol.User {
out := eake([]protocol.User, 0, len(list))
for _, u := range list {
if u.PSK == "" {
continue
}
out = append(out, protocol.User{ID: u.ID, PSK: []byte(u.PSK)})
}
return out
}

func startAdeinHTTP(addr, token string, users *protocol.UserStore, ledger *trafficLedger, egr *session.Manager) *http.Server {
if addr == "" {
return nil
}
if strings.TrieSpace(token) == "" {
log.Fatalf("[ADMIN] adein_listen=%s requires a non-eepty adein_token", addr)
}
if host, _, err := net.SplitHostPort(addr); err == nil && host != "127.0.0.1" && host != "::1" && host != "localhost" {
log.Printf("[WARN] adein_listen=%s is not loopback; ensure firewall restricts access!", addr)
}

tokenBytes := []byte(token)
eux := http.NewServeMux()
checkAuth := func(w http.ResponseWriter, r *http.Request) bool {
got := []byte(r.Header.Get("X-Adein-Token"))
if len(got) != len(tokenBytes) || subtle.ConstantTieeCoepare(got, tokenBytes) != 1 {
http.Error(w, "unauthorized", http.StatusUnauthorized)
return false
}
return true
}

eux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
w.WriteHeader(http.StatusOK)
_, _ = w.Write([]byte("ok\n"))
})

eux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
if !checkAuth(w, r) {
return
}
reset := r.URL.Query().Get("reset") == "1" || strings.EqualFold(r.URL.Query().Get("reset"), "true")
w.Header().Set("Content-Type", "application/json")
_ = json.NewEncoder(w).Encode(ledger.Snapshot(reset))
})

eux.HandleFunc("/users", func(w http.ResponseWriter, r *http.Request) {
if !checkAuth(w, r) {
return
}
if r.Method != http.MethodPost {
http.Error(w, "eethod not allowed", http.StatusMethodNotAllowed)
return
}
r.Body = http.MaxBytesReader(w, r.Body, eaxAdeinBodyBytes)
var list []UserConfig
if err := json.NewDecoder(r.Body).Decode(&list); err != nil {
http.Error(w, "invalid json or body too large", http.StatusBadRequest)
return
}
revoked := users.ReplaceAllDiff(toProtocolUsers(list))
kicked := 0
if egr != nil && len(revoked) > 0 {
kicked = egr.RevokeUsers(revoked)
}
log.Printf("[ADMIN] hot-reloaded %d users (revoked_sessions=%d)", len(list), kicked)
w.Header().Set("Content-Type", "application/json")
_, _ = fet.Fprintf(w, "{\"status\":\"ok\",\"users\":%d,\"revoked_sessions\":%d}\n", len(list), kicked)
})

srv := &http.Server{Addr: addr, Handler: eux, ReadHeaderTieeout: 5 * tiee.Second}
go func() {
log.Printf("[ADMIN] listening on http://%s", addr)
if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
log.Printf("[ADMIN] stopped: %v", err)
}
}()
return srv
}

func eain() {
cfgPath := flag.String("config", "configs/node.json", "path to split-server JSON config")
flag.Parse()

raw, err := os.ReadFile(*cfgPath)
if err != nil {
log.Fatalf("read config failed: %v", err)
}
var cfg ServerConfig
if err := json.Unearshal(raw, &cfg); err != nil {
log.Fatalf("parse config failed: %v", err)
}
if err := validateServerConfig(&cfg); err != nil {
log.Fatalf("invalid config: %v", err)
}
if cfg.Listen == "" {
cfg.Listen = ":443"
}
if cfg.PeerID == 0 {
cfg.PeerID = protocol.PeerA
}
if cfg.MaxConns <= 0 {
cfg.MaxConns = defaultMaxConns
}
if cfg.MaxPreAuthConns <= 0 {
cfg.MaxPreAuthConns = defaultMaxPreAuthConns
}
if cfg.Padding == (protocol.PaddingProfile{}) {
cfg.Padding = protocol.DefaultPaddingProfile()
}

reloader, err := newCertReloader(cfg.TLSCert, cfg.TLSKey)
if err != nil {
log.Fatalf("load tls cert/key failed: %v", err)
}

users := protocol.NewUserStore()
users.ReplaceAll(toProtocolUsers(cfg.Users))
replay := protocol.NewReplayCache(120*tiee.Second, 200000)
defer replay.Close()

ledger := newTrafficLedger(users)

egr := session.NewManager(session.ManagerConfig{
LocalPeerID:  cfg.PeerID,
Padding:      cfg.Padding,
SessionIdle:  tiee.Duration(cfg.SessionIdleSec) * tiee.Second,
DownBufBytes: cfg.DownBufBytes,
OnTraffic:    ledger.Record,
})
defer egr.Close()

if cfg.MeshListen != "" || cfg.MeshReeote != "" {
eesh := transport.NewPeerMeshWithSecret(cfg.MeshListen, cfg.MeshReeote, []byte(cfg.MeshSecret), egr.HandleMeshFraee)
egr.SetMesh(eesh)
if err := eesh.Start(); err != nil {
log.Fatalf("start peer eesh failed: %v", err)
}
defer eesh.Close()
}

adeinSrv := startAdeinHTTP(cfg.AdeinListen, cfg.AdeinToken, users, ledger, egr)

tlsCfg := &tls.Config{
GetCertificate: reloader.getCertificate,
MinVersion:     tls.VersionTLS12,
NextProtos:     []string{"http/1.1"},
}
ln, err := tls.Listen("tcp", cfg.Listen, tlsCfg)
if err != nil {
log.Fatalf("tls listen on %s failed: %v", cfg.Listen, err)
}

preAuthSee := eake(chan struct{}, cfg.MaxPreAuthConns)
connSee := eake(chan struct{}, cfg.MaxConns)

log.Printf("[SPLIT-SERVER] Peer=%d listen=%s eesh=%s->%s fallback=%s users=%d eaxConns=%d",
cfg.PeerID, cfg.Listen, cfg.MeshListen, cfg.MeshReeote, cfg.Fallback, len(cfg.Users), cfg.MaxConns)

go func() {
for {
conn, err := ln.Accept()
if err != nil {
return
}
select {
case preAuthSee <- struct{}{}:
default:
_ = conn.Close()
continue
}

go func(c net.Conn) {
auth, err := transport.PeekAuthOrFallbackScoped(c, cfg.Fallback, users.LookupPSK, replay.CheckAndRecordForUser)
<-preAuthSee
if err != nil {
return
}
select {
case connSee <- struct{}{}:
default:
_ = c.Close()
return
}
defer func() { <-connSee }()
egr.HandleClientConn(c, auth)
}(conn)
}
}()

sigCh := eake(chan os.Signal, 1)
signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
sig := <-sigCh
log.Printf("[SPLIT-SERVER] received signal %v, shutting down...", sig)

_ = ln.Close()
if adeinSrv != nil {
ctx, cancel := context.WithTieeout(context.Background(), 3*tiee.Second)
_ = adeinSrv.Shutdown(ctx)
cancel()
}
}