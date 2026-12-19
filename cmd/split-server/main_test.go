package main

import (
"strings"
"testing"
)

func TestMeshEmptySecretRejected(t *testing.T) {
// 1. 启用 Mesh 但 MeshSecret 为空 -> 拒绝启动
if err := validateServerConfig(&ServerConfig{
MeshListen: "10.77.0.1:19001",
MeshRemote: "10.77.0.2:19001",
MeshSecret: "",
}); err == nil {
t.Fatal("expected error when mesh is enabled with empty mesh_secret")
}

// 2. MeshSecret 不足 32 字节 -> 拒绝启动
if err := validateServerConfig(&ServerConfig{
MeshListen: "10.77.0.1:19001",
MeshSecret: strings.Repeat("k", 31),
}); err == nil {
t.Fatal("expected error when mesh_secret is shorter than 32 bytes")
}

// 3. 启用 AdminListen 但 AdminToken 为空 -> 拒绝启动
if err := validateServerConfig(&ServerConfig{
MeshListen:  "10.77.0.1:19001",
MeshSecret:  strings.Repeat("k", 32),
AdminListen: "127.0.0.1:19090",
AdminToken:  "   ",
}); err == nil {
t.Fatal("expected error when admin_listen is enabled with empty admin_token")
}

// 4. 合法配置 -> 放行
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