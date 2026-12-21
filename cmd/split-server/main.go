package main

import (
"context"
"crypto/subtle"
"crypto/tls"
"encoding/json"
"errors"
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
"github.com/xtls/reality"
)

const (
defaultMaxConns        = 4096
defaultMaxPreAuthConns = 512
minMeshSecretLen       = 32
maxAdminBodyBytes      = 4 << 20
)

type UserConfig struct {
ID  string `json:"id"`
PSK string `json:"psk"`
}

type ServerConfig struct {
PeerID          uint8                   `json:"peer_id"`
Listen          string                  `json:"listen"`
SecurityMode    string                  `json:"security_mode"`
Reality         protocol.RealityModeConfig `json:"reality"`
TLSCert         string                  `json:"tls_cert"`
TLSKey          string                  `json:"tls_key"`
TLSALPN         []string                `json:"tls_alpn,omitempty"`
Fallback        string                  `json:"fallback"`
MeshListen      string                  `json:"mesh_listen"`
MeshRemote      string                  `json:"mesh_remote"`
MeshSecret      string                  `json:"mesh_secret"`
AdminListen     string                  `json:"admin_listen"`
AdminToken      string                  `json:"admin_token"`
MaxConns        int                     `json:"max_conns"`
MaxPreAuthConns int                     `json:"max_pre_auth_conns"`
MaxPreAuthPerIP   int                     `json:"max_pre_auth_per_ip"`
StrictPeerBinding bool                    `json:"strict_peer_binding,omitempty"`
SessionIdleSec  int                     `json:"session_idle_sec"`
DownBufBytes    int                     `json:"down_buf_bytes"`
Padding         protocol.PaddingProfile `json:"padding"`
Users           []UserConfig            `json:"users"`
}

func validateMeshAddress(name, addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid %s %q: %w", name, addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || (!ip.IsPrivate() && !ip.IsLoopback()) {
		return fmt.Errorf("%s=%q must use a private or loopback IP address", name, addr)
	}
	return nil
}

func validateServerConfig(cfg *ServerConfig) error {
mode := strings.ToLower(strings.TrimSpace(cfg.SecurityMode))
if mode == "" { mode = "tls" }
if mode != "tls" && mode != "reality" { return fmt.Errorf("security_mode must be tls or reality, got %q", cfg.SecurityMode) }
if mode == "reality" { if _, err := transport.BuildRealityServerConfig(cfg.Reality); err != nil { return err } }
if cfg.MeshListen != "" || cfg.MeshRemote != "" {
if len(strings.TrimSpace(cfg.MeshSecret)) < minMeshSecretLen {
return fmt.Errorf("mesh_secret must contain at least %d bytes when mesh is enabled", minMeshSecretLen)
}
if cfg.MeshListen != "" {
if err := validateMeshAddress("mesh_listen", cfg.MeshListen); err != nil {
return err
}
}
if cfg.MeshRemote != "" {
if err := validateMeshAddress("mesh_remote", cfg.MeshRemote); err != nil {
return err
}
}
}
if cfg.AdminListen != "" && strings.TrimSpace(cfg.AdminToken) == "" {
return errors.New("admin_token must be non-empty when admin_listen is enabled")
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

mu          sync.RWMutex
cert        *tls.Certificate
certMod     time.Time
keyMod      time.Time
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
r.mu.Lock()
r.cert = &cert
r.certMod = cInfo.ModTime()
r.keyMod = kInfo.ModTime()
r.lastChecked = time.Now()
r.mu.Unlock()
return nil
}

func (r *certReloader) getCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
r.mu.RLock()
cert := r.cert
needCheck := time.Since(r.lastChecked) > 30*time.Second
certMod := r.certMod
keyMod := r.keyMod
r.mu.RUnlock()

if needCheck {
cInfo, cErr := os.Stat(r.certPath)
kInfo, kErr := os.Stat(r.keyPath)
if cErr == nil && kErr == nil && (cInfo.ModTime().After(certMod) || kInfo.ModTime().After(keyMod)) {
if err := r.reload(); err == nil {
log.Printf("[TLS] reloaded certificate & key from %s", r.certPath)
r.mu.RLock()
cert = r.cert
r.mu.RUnlock()
} else {
log.Printf("[TLS] reload failed (keeping previous cert): %v", err)
r.mu.Lock()
r.lastChecked = time.Now()
r.mu.Unlock()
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
out := make([]userTrafficSnapshot, 0, len(l.stats))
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
uid := fmt.Sprintf("%x", h[:6])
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
l.mu.RUnlock()

if len(pruneCandidates) > 0 {
l.mu.Lock()
for _, h := range pruneCandidates {
if c, ok := l.stats[h]; ok && c.up.Load() == 0 && c.down.Load() == 0 {
if _, stillExists := l.users.LookupUser(h); !stillExists {
delete(l.stats, h)
}
}
}
l.mu.Unlock()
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

func startAdminHTTP(addr, token string, users *protocol.UserStore, ledger *trafficLedger, mgr *session.Manager) *http.Server {
if addr == "" {
return nil
}
if strings.TrimSpace(token) == "" {
log.Fatalf("[ADMIN] admin_listen=%s requires a non-empty admin_token", addr)
}
if host, _, err := net.SplitHostPort(addr); err == nil && host != "127.0.0.1" && host != "::1" && host != "localhost" {
log.Printf("[WARN] admin_listen=%s is not loopback; ensure firewall restricts access!", addr)
}

tokenBytes := []byte(token)
mux := http.NewServeMux()
checkAuth := func(w http.ResponseWriter, r *http.Request) bool {
got := []byte(r.Header.Get("X-Admin-Token"))
if len(got) != len(tokenBytes) || subtle.ConstantTimeCompare(got, tokenBytes) != 1 {
http.Error(w, "unauthorized", http.StatusUnauthorized)
return false
}
return true
}

mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
w.WriteHeader(http.StatusOK)
_, _ = w.Write([]byte("ok\n"))
})

mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
if !checkAuth(w, r) {
return
}
reset := r.URL.Query().Get("reset") == "1" || strings.EqualFold(r.URL.Query().Get("reset"), "true")
w.Header().Set("Content-Type", "application/json")
_ = json.NewEncoder(w).Encode(ledger.Snapshot(reset))
})

mux.HandleFunc("/users", func(w http.ResponseWriter, r *http.Request) {
if !checkAuth(w, r) {
return
}
if r.Method != http.MethodPost {
http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
return
}
r.Body = http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)
var list []UserConfig
if err := json.NewDecoder(r.Body).Decode(&list); err != nil {
http.Error(w, "invalid json or body too large", http.StatusBadRequest)
return
}
revoked := users.ReplaceAllDiff(toProtocolUsers(list))
kicked := 0
if mgr != nil && len(revoked) > 0 {
kicked = mgr.RevokeUsers(revoked)
}
log.Printf("[ADMIN] hot-reloaded %d users (revoked_sessions=%d)", len(list), kicked)
w.Header().Set("Content-Type", "application/json")
_, _ = fmt.Fprintf(w, "{\"status\":\"ok\",\"users\":%d,\"revoked_sessions\":%d}\n", len(list), kicked)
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
if cfg.MaxPreAuthPerIP <= 0 {
cfg.MaxPreAuthPerIP = transport.DefaultMaxPreAuthPerIP
}
if cfg.Padding == (protocol.PaddingProfile{}) {
cfg.Padding = protocol.DefaultPaddingProfile()
}

securityMode := strings.ToLower(strings.TrimSpace(cfg.SecurityMode))
if securityMode == "" { securityMode = "tls" }
var reloader *certReloader
if securityMode == "tls" {
	var err error
	reloader, err = newCertReloader(cfg.TLSCert, cfg.TLSKey)
	if err != nil { log.Fatalf("load tls cert/key failed: %v", err) }
}

users := protocol.NewUserStore()
users.ReplaceAll(toProtocolUsers(cfg.Users))
replay := protocol.NewReplayCache(120*time.Second, 200000)
defer replay.Close()

ledger := newTrafficLedger(users)

mgr := session.NewManager(session.ManagerConfig{
LocalPeerID:  cfg.PeerID,
Padding:      cfg.Padding,
SessionIdle:  time.Duration(cfg.SessionIdleSec) * time.Second,
DownBufBytes: cfg.DownBufBytes,
OnTraffic:    ledger.Record,
})
defer mgr.Close()

if cfg.MeshListen != "" || cfg.MeshRemote != "" {
mesh, err := transport.NewPeerMeshWithSecret(cfg.MeshListen, cfg.MeshRemote, []byte(cfg.MeshSecret), mgr.HandleMeshFrame)
if err != nil {
log.Fatalf("init peer mesh failed: %v", err)
}
mgr.SetMesh(mesh)
if err := mesh.Start(); err != nil {
log.Fatalf("start peer mesh failed: %v", err)
}
defer mesh.Close()
}

adminSrv := startAdminHTTP(cfg.AdminListen, cfg.AdminToken, users, ledger, mgr)

var ln net.Listener
var realityCfg *reality.Config
if securityMode == "reality" {
	realityCfg, err = transport.BuildRealityServerConfig(cfg.Reality)
	if err != nil { log.Fatalf("build REALITY server config failed: %v", err) }
	reality.DetectPostHandshakeRecordsLens(realityCfg)
	ln, err = net.Listen("tcp", cfg.Listen)
} else {
	alpn := cfg.TLSALPN
	if len(alpn) == 0 {
		alpn = []string{"http/1.1"}
	}
	tlsCfg := &tls.Config{GetCertificate: reloader.getCertificate, MinVersion: tls.VersionTLS12, NextProtos: alpn}
	ln, err = tls.Listen("tcp", cfg.Listen, tlsCfg)
}
if err != nil { log.Fatalf("%s listen on %s failed: %v", securityMode, cfg.Listen, err) }

serverCtx, serverCancel := context.WithCancel(context.Background())
defer serverCancel()

preAuthGuard := transport.NewPreAuthGuard(cfg.MaxPreAuthConns, cfg.MaxPreAuthPerIP)
connSem := make(chan struct{}, cfg.MaxConns)

log.Printf("[SPLIT-SERVER] Peer=%d security=%s listen=%s mesh=%s->%s fallback=%s users=%d maxConns=%d maxPreAuth=%d maxPreAuthPerIP=%d",
cfg.PeerID, securityMode, cfg.Listen, cfg.MeshListen, cfg.MeshRemote, cfg.Fallback, len(cfg.Users), cfg.MaxConns, cfg.MaxPreAuthConns, cfg.MaxPreAuthPerIP)

go func() {
for {
conn, err := ln.Accept()
if err != nil {
return
}
releasePreAuth, ok := preAuthGuard.Acquire(conn.RemoteAddr())
if !ok {
_ = conn.Close()
continue
}

go handleAcceptedConn(serverCtx, conn, releasePreAuth, realityCfg, cfg.Fallback, cfg.PeerID, cfg.StrictPeerBinding, users, replay, connSem, mgr)
}
}()

sigCh := make(chan os.Signal, 1)
signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
sig := <-sigCh
log.Printf("[SPLIT-SERVER] received signal %v, shutting down...", sig)

serverCancel()
_ = ln.Close()
if adminSrv != nil {
ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
_ = adminSrv.Shutdown(ctx)
cancel()
}
}

func handleAcceptedConn(
	serverCtx context.Context,
	c net.Conn,
	releasePreAuth func(),
	realityCfg *reality.Config,
	fallback string,
	peerID uint8,
	strictPeerBinding bool,
	users *protocol.UserStore,
	replay *protocol.ReplayCache,
	connSem chan struct{},
	mgr *session.Manager,
) {
	defer releasePreAuth()
	if realityCfg != nil {
		realityConn, realityErr := transport.AcceptRealityServer(serverCtx, c, realityCfg, 0, 0)
		if realityErr != nil {
			return
		}
		c = realityConn
	}
	auth, err := transport.PeekAuthOrFallbackForPeerStrict(c, fallback, peerID, strictPeerBinding, users.LookupPSK, replay.CheckAndRecordForUser)
	releasePreAuth()
	if err != nil {
		return
	}
	select {
	case connSem <- struct{}{}:
	default:
		_ = c.Close()
		return
	}
	defer func() { <-connSem }()
	mgr.HandleClientConn(c, auth)
}
