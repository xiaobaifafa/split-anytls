package main

import (
"context"
"crypto/tls"
"encoding/json"
"flag"
"fmt"
"log"
"net"
"net/http"
"os"
"os/signal"
"strings"
"sync"
"sync/atomic"
"syscall"
"time"

"github.com/xiaobaifafa/split-anytls/protocol"
"github.com/xiaobaifafa/split-anytls/session"
"github.com/xiaobaifafa/split-anytls/transport"
)

type UserConfig struct {
ID  string `json:"id"`
PSK string `json:"psk"`
}

type ServerConfig struct {
PeerID         uint8                   `json:"peer_id"`          // 1=PeerA, 2=PeerB
Listen         string                  `json:"listen"`           // 例如 ":443"
TLSCert        string                  `json:"tls_cert"`         // 证书路径
TLSKey         string                  `json:"tls_key"`          // 私钥路径
Fallback       string                  `json:"fallback"`         // "unix:///run/nginx-fallback.sock" 或 "tcp://127.0.0.1:8080"
MeshListen     string                  `json:"mesh_listen"`      // WireGuard 内网监听，如 "10.77.0.1:19001"
MeshRemote     string                  `json:"mesh_remote"`      // 对端 WireGuard 地址，如 "10.77.0.2:19001"
AdminListen    string                  `json:"admin_listen"`     // 本地管理接口，如 "127.0.0.1:19090"
AdminToken     string                  `json:"admin_token"`      // 本地管理接口鉴权令牌
SessionIdleSec int                     `json:"session_idle_sec"` // 默认 90
DownBufBytes   int                     `json:"down_buf_bytes"`   // 默认 1048576 (1MB)
Padding        protocol.PaddingProfile `json:"padding"`
Users          []UserConfig            `json:"users"`
}

// certReloader 自动感知证书续签并热更新，无需重启服务断流
type certReloader struct {
certPath string
keyPath  string

mu          sync.RWMutex
cert        *tls.Certificate
lastMod     time.Time
lastChecked time.Time
}

func newCertReloader(certPath, keyPath string) (*certReloader, error) {
r := &certReloader{certPath: certPath, keyPath: keyPath}
if err := r.reload(); err != nil {
return nil, err
}
return r, nil
}

func (r *certReloader) reload() error {
info, err := os.Stat(r.certPath)
if err != nil {
return err
}
cert, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
if err != nil {
return err
}
r.mu.Lock()
r.cert = &cert
r.lastMod = info.ModTime()
r.lastChecked = time.Now()
r.mu.Unlock()
return nil
}

func (r *certReloader) getCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
r.mu.RLock()
cert := r.cert
needCheck := time.Since(r.lastChecked) > 30*time.Second
lastMod := r.lastMod
r.mu.RUnlock()

if needCheck {
if info, err := os.Stat(r.certPath); err == nil && info.ModTime().After(lastMod) {
if err := r.reload(); err == nil {
log.Printf("[TLS] reloaded certificate from %s", r.certPath)
r.mu.RLock()
cert = r.cert
r.mu.RUnlock()
}
} else {
r.mu.Lock()
r.lastChecked = time.Now()
r.mu.Unlock()
}
}
return cert, nil
}

type trafficCounter struct {
up   atomic.Int64
down atomic.Int64
}

type trafficLedger struct {
mu    sync.RWMutex
users *protocol.UserStore
stats map[[16]byte]*trafficCounter
}

func newTrafficLedger(users *protocol.UserStore) *trafficLedger {
return &trafficLedger{
users: users,
stats: make(map[[16]byte]*trafficCounter),
}
}

func (l *trafficLedger) Record(userHash [16]byte, up, down int64) {
l.mu.RLock()
c, ok := l.stats[userHash]
l.mu.RUnlock()
if !ok {
l.mu.Lock()
c, ok = l.stats[userHash]
if !ok {
c = &trafficCounter{}
l.stats[userHash] = c
}
l.mu.Unlock()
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
l.mu.RLock()
defer l.mu.RUnlock()

out := make([]userTrafficSnapshot, 0, len(l.stats))
for h, c := range l.stats {
var up, down int64
if reset {
up = c.up.Swap(0)
down = c.down.Swap(0)
} else {
up = c.up.Load()
down = c.down.Load()
}
if up == 0 && down == 0 {
continue
}
uid := fmt.Sprintf("%x", h[:6])
if u, ok := l.users.LookupUser(h); ok && u.ID != "" {
uid = u.ID
}
out = append(out, userTrafficSnapshot{
UserID:    uid,
UpBytes:   up,
DownBytes: down,
})
}
return out
}

func toProtocolUsers(list []UserConfig) []protocol.User {
out := make([]protocol.User, 0, len(list))
for _, u := range list {
if u.PSK == "" {
continue
}
out = append(out, protocol.User{ID: u.ID, PSK: []byte(u.PSK)})
}
return out
}

func startAdminHTTP(addr, token string, users *protocol.UserStore, ledger *trafficLedger) *http.Server {
if addr == "" {
return nil
}
if host, _, err := net.SplitHostPort(addr); err == nil && host != "127.0.0.1" && host != "::1" && host != "localhost" {
log.Printf("[WARN] admin_listen=%s is not loopback; ensure firewall restricts access!", addr)
}

mux := http.NewServeMux()
checkAuth := func(w http.ResponseWriter, r *http.Request) bool {
if token != "" && r.Header.Get("X-Admin-Token") != token {
http.Error(w, "unauthorized", http.StatusUnauthorized)
return false
}
return true
}

mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
w.WriteHeader(http.StatusOK)
_, _ = w.Write([]byte("ok\n"))
})

// GET /stats?reset=1（供面板 Node-Agent 增量记账拉取）
mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
if !checkAuth(w, r) {
return
}
reset := r.URL.Query().Get("reset") == "1" || strings.EqualFold(r.URL.Query().Get("reset"), "true")
w.Header().Set("Content-Type", "application/json")
_ = json.NewEncoder(w).Encode(ledger.Snapshot(reset))
})

// POST /users（供面板 Node-Agent 零停机热更新用户表）
mux.HandleFunc("/users", func(w http.ResponseWriter, r *http.Request) {
if !checkAuth(w, r) {
return
}
if r.Method != http.MethodPost {
http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
return
}
var list []UserConfig
if err := json.NewDecoder(r.Body).Decode(&list); err != nil {
http.Error(w, "invalid json", http.StatusBadRequest)
return
}
users.ReplaceAll(toProtocolUsers(list))
log.Printf("[ADMIN] hot-reloaded %d users", len(list))
w.Header().Set("Content-Type", "application/json")
_, _ = fmt.Fprintf(w, "{\"status\":\"ok\",\"users\":%d}\n", len(list))
})

srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
go func() {
log.Printf("[ADMIN] listening on http://%s", addr)
if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
log.Printf("[ADMIN] stopped: %v", err)
}
}()
return srv
}

func main() {
cfgPath := flag.String("config", "configs/node.json", "path to split-server JSON config")
flag.Parse()

raw, err := os.ReadFile(*cfgPath)
if err != nil {
log.Fatalf("read config failed: %v", err)
}
var cfg ServerConfig
if err := json.Unmarshal(raw, &cfg); err != nil {
log.Fatalf("parse config failed: %v", err)
}
if cfg.Listen == "" {
cfg.Listen = ":443"
}
if cfg.PeerID == 0 {
cfg.PeerID = 1
}
if cfg.Padding.WindowPackets == 0 {
cfg.Padding = protocol.DefaultPaddingProfile()
}

reloader, err := newCertReloader(cfg.TLSCert, cfg.TLSKey)
if err != nil {
log.Fatalf("load tls cert/key failed: %v", err)
}

users := protocol.NewUserStore()
users.ReplaceAll(toProtocolUsers(cfg.Users))
replay := protocol.NewReplayCache(120*time.Second, 200000)
defer replay.Close()

ledger := newTrafficLedger(users)

var mgr *session.Manager
var mesh *transport.PeerMesh
if cfg.MeshListen != "" || cfg.MeshRemote != "" {
mesh = transport.NewPeerMesh(cfg.MeshListen, cfg.MeshRemote, func(sid, uh [16]byte, f *protocol.Frame) {
mgr.HandleMeshFrame(sid, uh, f)
})
if err := mesh.Start(); err != nil {
log.Fatalf("start peer mesh failed: %v", err)
}
defer mesh.Close()
}

mgr = session.NewManager(session.ManagerConfig{
LocalPeerID:  cfg.PeerID,
Mesh:         mesh,
Padding:      cfg.Padding,
SessionIdle:  time.Duration(cfg.SessionIdleSec) * time.Second,
DownBufBytes: cfg.DownBufBytes,
OnTraffic:    ledger.Record,
})
defer mgr.Close()

adminSrv := startAdminHTTP(cfg.AdminListen, cfg.AdminToken, users, ledger)

tlsCfg := &tls.Config{
GetCertificate: reloader.getCertificate,
MinVersion:     tls.VersionTLS12,
NextProtos:     []string{"http/1.1"},
}
ln, err := tls.Listen("tcp", cfg.Listen, tlsCfg)
if err != nil {
log.Fatalf("tls listen on %s failed: %v", cfg.Listen, err)
}

log.Printf("[SPLIT-SERVER] Peer=%d listen=%s mesh=%s->%s fallback=%s users=%d",
cfg.PeerID, cfg.Listen, cfg.MeshListen, cfg.MeshRemote, cfg.Fallback, len(cfg.Users))

go func() {
for {
conn, err := ln.Accept()
if err != nil {
return
}
go func(c net.Conn) {
auth, err := transport.PeekAuthOrFallback(c, cfg.Fallback, users.LookupPSK, replay.CheckAndRecord)
if err != nil {
return
}
mgr.HandleClientConn(c, auth)
}(conn)
}
}()

sigCh := make(chan os.Signal, 1)
signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
sig := <-sigCh
log.Printf("[SPLIT-SERVER] received signal %v, shutting down...", sig)

_ = ln.Close()
if adminSrv != nil {
ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
_ = adminSrv.Shutdown(ctx)
cancel()
}
}