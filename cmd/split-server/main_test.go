package main

import (
	"strings"
	"testing"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"

	"github.com/xiaobaifafa/split-anytls/protocol"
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
