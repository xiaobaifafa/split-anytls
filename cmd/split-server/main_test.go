package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
	"github.com/xiaobaifafa/split-anytls/session"
	"github.com/xiaobaifafa/split-anytls/transport"
)

func TestMeshEmptySecretRejected(t *testing.T) {
	if err := validateServerConfig(&ServerConfig{
		MeshListen: "10.77.0.1:19001",
		MeshRemote: "10.77.0.2:19001",
		MeshSecret: "",
	}); err == nil {
		t.Fatal("expected error when mesh is enabled with empty mesh_secret")
	}
	if err := validateServerConfig(&ServerConfig{
		MeshListen: "10.77.0.1:19001",
		MeshSecret: strings.Repeat("k", 31),
	}); err == nil {
		t.Fatal("expected error when mesh_secret is shorter than 32 bytes")
	}
	if err := validateServerConfig(&ServerConfig{
		MeshListen:  "10.77.0.1:19001",
		MeshSecret:  strings.Repeat("k", 32),
		AdminListen: "127.0.0.1:19090",
		AdminToken:  "   ",
	}); err == nil {
		t.Fatal("expected error when admin_listen is enabled with empty admin_token")
	}
	if err := validateServerConfig(&ServerConfig{
		MeshListen:  "10.77.0.1:19001",
		MeshRemote:  "10.77.0.2:19001",
		MeshSecret:  strings.Repeat("k", 32),
		AdminListen: "127.0.0.1:19090",
		AdminToken:  "strong-admin-token",
	}); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
}

func TestInvalidPaddingAndWildcardMeshRejected(t *testing.T) {
	baseSecret := strings.Repeat("k", 32)
	for _, badListen := range []string{":19001", "0.0.0.0:19001", "[::]:19001"} {
		if err := validateServerConfig(&ServerConfig{
			MeshListen: badListen,
			MeshSecret: baseSecret,
		}); err == nil {
			t.Fatalf("expected wildcard mesh_listen %q to be rejected", badListen)
		}
	}

	badPaddings := []protocol.PaddingProfile{
		{WindowPackets: -1},
		{MinSplit: 500, MaxSplit: 200},
		{MinSplit: 1, MaxSplit: 1},
		{MinPad: 200, MaxPad: 100},
		{MaxPad: protocol.MaxPadSize + 1},
	}
	for i, p := range badPaddings {
		if err := validateServerConfig(&ServerConfig{Padding: p}); err == nil {
			t.Fatalf("expected invalid padding #%d (%+v) to be rejected", i, p)
		}
	}
}

func TestMeshEndpointsRequirePrivateOrLoopbackIPs(t *testing.T) {
	secret := strings.Repeat("k", 32)
	for _, tc := range []struct {
		name, listen, remote string
		wantErr bool
	}{
		{name: "public listen", listen: "8.8.8.8:19001", remote: "10.77.0.2:19001", wantErr: true},
		{name: "public remote", listen: "10.77.0.1:19001", remote: "1.1.1.1:19001", wantErr: true},
		{name: "hostname rejected", listen: "mesh.internal:19001", wantErr: true},
		{name: "private IPv4", listen: "10.77.0.1:19001", remote: "10.77.0.2:19001"},
		{name: "loopback IPv4", listen: "127.0.0.1:19001"},
		{name: "loopback IPv6", listen: "[::1]:19001"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateServerConfig(&ServerConfig{MeshListen: tc.listen, MeshRemote: tc.remote, MeshSecret: secret})
			if tc.wantErr && err == nil {
				t.Fatal("expected Mesh endpoint to be rejected")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("valid private/loopback Mesh endpoint rejected: %v", err)
			}
		})
	}
}

func TestSecurityModeValidation(t *testing.T) {
	if err := validateServerConfig(&ServerConfig{}); err != nil {
		t.Fatalf("empty security_mode should default to TLS: %v", err)
	}
	if err := validateServerConfig(&ServerConfig{SecurityMode:"invalid"}); err == nil {
		t.Fatal("unsupported security_mode was accepted")
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	cfg := &ServerConfig{
		SecurityMode:"reality",
		Reality:protocol.RealityModeConfig{
			Dest:"127.0.0.1:443",
			ServerNames:[]string{"reality.test"},
			PrivateKey:base64.RawURLEncoding.EncodeToString(key.Bytes()),
			ShortIDs:[]string{"01020304"},
		},
	}
	if err := validateServerConfig(cfg); err != nil {
		t.Fatalf("valid REALITY server config rejected: %v", err)
	}
	cfg.Reality.PrivateKey = "invalid"
	if err := validateServerConfig(cfg); err == nil {
		t.Fatal("invalid REALITY private key was accepted")
	}
}

func TestHandleAcceptedConnReleasesPreAuthBeforeSession(t *testing.T) {
	psk := []byte("split-server-preauth-release-psk")
	users := protocol.NewUserStore()
	users.ReplaceAll([]protocol.User{{ID: "u1", PSK: psk}})
	replay := protocol.NewReplayCache(2*time.Minute, 1000)
	defer replay.Close()

	mgr := session.NewManager(session.ManagerConfig{LocalPeerID: protocol.PeerA})
	defer mgr.Close()

	guard := transport.NewPreAuthGuard(1, 1) // Only 1 pre-auth slot total!
	connSem := make(chan struct{}, 4)        // Higher authenticated session cap.

	client1, server1 := net.Pipe()
	defer client1.Close()

	rel1, ok := guard.Acquire(&net.TCPAddr{IP: net.ParseIP("198.51.100.1"), Port: 50001})
	if !ok {
		t.Fatal("initial pre-auth acquire failed")
	}
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		handleAcceptedConn(context.Background(), server1, rel1, nil, "", protocol.PeerA, false, users, replay, connSem, mgr)
	}()

	var nonce1, sid1 [16]byte
	_, _ = rand.Read(nonce1[:])
	_, _ = rand.Read(sid1[:])
	hdr1 := &protocol.AuthHeader{
		UserHash:  protocol.DeriveUserHash(psk),
		Timestamp: time.Now().Unix(),
		Nonce:     nonce1,
		SessionID: sid1,
		Role:      protocol.RoleUp,
		Version:   protocol.VersionV2,
	}
	hdr1.SetTargetPeer(protocol.PeerA)
	pkt1, err := hdr1.EncodeWithPadding(psk, 128)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client1.Write(pkt1); err != nil {
		t.Fatal(err)
	}

	// While session 1 remains open and active, the single pre-auth slot MUST be released!
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if active, _ := guard.Stats(); active == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if active, _ := guard.Stats(); active != 0 {
		t.Fatalf("pre-auth slot leaked while authenticated session remained open: active=%d", active)
	}
	if len(connSem) != 1 {
		t.Fatalf("expected authenticated connSem=1, got %d", len(connSem))
	}

	_ = client1.Close()
	select {
	case <-done1:
	case <-time.After(2 * time.Second):
		t.Fatal("authenticated handler did not exit after client close")
	}
	if len(connSem) != 0 {
		t.Fatalf("connSem leaked after session exit: %d", len(connSem))
	}
}

func TestHandleAcceptedConnStrictPeerBindingRejectsLegacy(t *testing.T) {
	psk := []byte("split-server-strict-peer-psk")
	users := protocol.NewUserStore()
	users.ReplaceAll([]protocol.User{{ID: "u1", PSK: psk}})
	replay := protocol.NewReplayCache(2*time.Minute, 1000)
	defer replay.Close()

	mgr := session.NewManager(session.ManagerConfig{LocalPeerID: protocol.PeerA})
	defer mgr.Close()

	guard := transport.NewPreAuthGuard(2, 2)
	connSem := make(chan struct{}, 2)

	client1, server1 := net.Pipe()
	defer client1.Close()

	rel1, ok := guard.Acquire(&net.TCPAddr{IP: net.ParseIP("198.51.100.2"), Port: 50002})
	if !ok {
		t.Fatal("pre-auth acquire failed")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		handleAcceptedConn(context.Background(), server1, rel1, nil, "", protocol.PeerA, true, users, replay, connSem, mgr)
	}()

	var nonce, sid [16]byte
	_, _ = rand.Read(nonce[:])
	_, _ = rand.Read(sid[:])
	legacy := &protocol.AuthHeader{
		UserHash:  protocol.DeriveUserHash(psk),
		Timestamp: time.Now().Unix(),
		Nonce:     nonce,
		SessionID: sid,
		Role:      protocol.RoleUp,
		Version:   protocol.VersionV2,
	}
	raw := legacy.Encode(psk)
	if _, err := client1.Write(raw[:]); err != nil {
		t.Fatal(err)
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("strict peer handler did not reject legacy header promptly")
	}
	if active, _ := guard.Stats(); active != 0 {
		t.Fatalf("pre-auth slot leaked on strict reject: active=%d", active)
	}
	if len(connSem) != 0 {
		t.Fatalf("legacy header unexpectedly occupied connSem: %d", len(connSem))
	}
}
