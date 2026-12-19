package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/xiaobaifafa/split-anytls/client"
	"github.com/xiaobaifafa/split-anytls/protocol"
	"github.com/xiaobaifafa/split-anytls/session"
	"github.com/xiaobaifafa/split-anytls/transport"
)

func main() {
	psk := []byte("split-anytls-demo-secret-key-2026")
	tlsCert := mustGenerateSelfSignedCert()

	// 1. 启动本地模拟 Nginx/Caddy 回落站点（Unix Socket）
	fallbackSock := filepath.Join(os.TempDir(), "split-anytls-fallback.sock")
	_ = os.Remove(fallbackSock)
	startFallbackHTTP(fallbackSock)

	// 2. 启动对等双活节点 Peer A 与 Peer B（本机回环模拟 WireGuard 内网）
	startPeerNode("Peer-A", uint8(client.PeerA), "127.0.0.1:18443", "127.0.0.1:19001", "127.0.0.1:19002", fallbackSock, psk, tlsCert)
	startPeerNode("Peer-B", uint8(client.PeerB), "127.0.0.1:28443", "127.0.0.1:19002", "127.0.0.1:19001", fallbackSock, psk, tlsCert)

	time.Sleep(300 * time.Millisecond)

	// 3. 启动 SplitClient（故意将换链阈值调低至 2MB，方便本地 curl 下载大文件直接观察无缝换链）
	sc, err := client.NewSplitClient(client.ClientConfig{
		PSK: psk,
		PeerA: client.PeerEndpoint{
			ID:         client.PeerA,
			Addr:       "127.0.0.1:18443",
			ServerName: "localhost",
		},
		PeerB: client.PeerEndpoint{
			ID:         client.PeerB,
			Addr:       "127.0.0.1:28443",
			ServerName: "localhost",
		},
		TLSInsecure:     true,
		DownRotateBytes: 2 * 1024 * 1024,
	})
	if err != nil {
		log.Fatalf("init client failed: %v", err)
	}
	defer sc.Close()

	// 4. 启动本地 SOCKS5 入口
	log.Println("🚀 Split-AnyTLS 本地双活联调已就绪！")
	log.Println("👉 代理测试: curl -x socks5h://127.0.0.1:10808 https://www.cloudflare.com/cdn-cgi/trace")
	log.Println("👉 回落探针: curl -k https://127.0.0.1:18443/")
	serveSOCKS5("127.0.0.1:10808", sc)
}

func startPeerNode(name string, peerID uint8, tlsAddr, meshListen, meshRemote, fallbackSock string, psk []byte, cert tls.Certificate) {
	users := protocol.NewUserStore()
	users.ReplaceAll([]protocol.User{{ID: "demo-user", PSK: psk}})
	replay := protocol.NewReplayCache(120*time.Second, 100000)

	var mgr *session.Manager
	mesh := transport.NewPeerMesh(meshListen, meshRemote, func(sid, uh [16]byte, f *protocol.Frame) {
		mgr.HandleMeshFrame(sid, uh, f)
	})
	if err := mesh.Start(); err != nil {
		log.Fatalf("[%s] mesh listen failed: %v", name, err)
	}

	mgr = session.NewManager(session.ManagerConfig{
		LocalPeerID: peerID,
		Mesh:        mesh,
		OnTraffic: func(_ [16]byte, up, down int64) {
			if down > 0 || up > 0 {
				// 仅在调试阶段按需查看，避免大文件刷屏
			}
		},
	})

	ln, err := tls.Listen("tcp", tlsAddr, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		log.Fatalf("[%s] tls listen failed: %v", name, err)
	}
	log.Printf("[%s] listening TLS=%s Mesh=%s -> Remote=%s", name, tlsAddr, meshListen, meshRemote)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				auth, err := transport.PeekAuthOrFallback(c, fallbackSock, users.LookupPSK, replay.CheckAndRecord)
				if err != nil {
					return // 非法探针已无痕回落至真实 HTTP 服务
				}
				mgr.HandleClientConn(c, auth)
			}(conn)
		}
	}()
}

func startFallbackHTTP(sockPath string) {
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		log.Fatalf("fallback unix listen failed: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.26.2")
		_, _ = fmt.Fprintln(w, "<html><body><h1>Welcome to nginx!</h1></body></html>")
	})
	go func() { _ = http.Serve(ln, mux) }()
}

func serveSOCKS5(listenAddr string, sc *client.SplitClient) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		log.Fatalf("socks5 listen failed: %v", err)
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		go handleSOCKS5(conn, sc)
	}
}

func handleSOCKS5(conn net.Conn, sc *client.SplitClient) {
	defer conn.Close()

	// 1. SOCKS5 握手（无认证）
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	_, _ = conn.Write([]byte{0x05, 0x00})

	// 2. 解析 CONNECT 请求
	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil || req[1] != 0x01 {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return
		}
		dom := make([]byte, l[0])
		if _, err := io.ReadFull(conn, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	default:
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])

	stream, uplink, egress, err := sc.DialStream(conn.Context, protocol.NetTCP, host, port)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer stream.Close()

	log.Printf("[ROUTE] %s:%d | Uplink=Peer-%d -> WireGuard -> Egress/Downlink=Peer-%d", host, port, uplink, egress)
	_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(stream, conn); done <- struct{}{} }()
	go func() { _, _ = io.Copy(conn, stream); done <- struct{}{} }()
	<-done
}

func mustGenerateSelfSignedCert() tls.Certificate {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		log.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}
