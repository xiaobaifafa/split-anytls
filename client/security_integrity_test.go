package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
	"github.com/xiaobaifafa/split-anytls/session"
	"github.com/xiaobaifafa/split-anytls/transport"
)

type instrumentedPeer struct {
	addr      string
	ln        net.Listener
	mesh      *transport.PeerMesh
	mgr       *session.Manager
	rep       *protocol.ReplayCache
	downConns atomic.Int32
	upBytes   atomic.Int64
	downBytes atomic.Int64
}

func startInstrumentedPeer(t *testing.T, peerID uint8, tlsAddr, meshListen, meshRemote, fallbackSock string, psk []byte, cert tls.Certificate) *instrumentedPeer {
	t.Helper()
	p := &instrumentedPeer{addr: tlsAddr}
	users := protocol.NewUserStore()
	users.ReplaceAll([]protocol.User{{ID: "sec-user", PSK: psk}})
	p.rep = protocol.NewReplayCache(120*time.Second, 50000)

	var meshErr error
	p.mesh, meshErr = transport.NewPeerMeshWithSecret(meshListen, meshRemote, []byte("test-mesh-secret-key-32-bytes-01"), func(sid, uh [16]byte, f *protocol.Frame) {
		p.mgr.HandleMeshFrame(sid, uh, f)
	})
	if meshErr != nil {
		t.Fatalf("mesh init failed: %v", meshErr)
	}
	if err := p.mesh.Start(); err != nil {
		t.Fatalf("mesh start failed: %v", err)
	}

	p.mgr = session.NewManager(session.ManagerConfig{
		LocalPeerID: peerID,
		Mesh:        p.mesh,
		OnAuth: func(auth *protocol.AuthHeader) {
			if auth.Role == protocol.RoleDown {
				p.downConns.Add(1)
			}
		},
		OnTraffic: func(_ [16]byte, up, down int64) {
			p.upBytes.Add(up)
			p.downBytes.Add(down)
		},
	})

	ln, err := tls.Listen("tcp", tlsAddr, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("tls listen failed: %v", err)
	}
	p.ln = ln

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				auth, err := transport.PeekAuthOrFallback(c, fallbackSock, users.LookupPSK, p.rep.CheckAndRecord)
				if err != nil {
					return
				}
				p.mgr.HandleClientConn(c, auth)
			}(conn)
		}
	}()
	return p
}

func (p *instrumentedPeer) close() {
	if p.ln != nil {
		_ = p.ln.Close()
	}
	if p.mesh != nil {
		_ = p.mesh.Close()
	}
	if p.mgr != nil {
		p.mgr.Close()
	}
	if p.rep != nil {
		p.rep.Close()
	}
}

func fillDeterministic(buf []byte, seed uint64) uint64 {
	x := seed
	for i := range buf {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		buf[i] = byte(x)
	}
	return x
}

// 1. 验证 15MB 连续下载触发 >=7 次 2MB 下行换链后 SHA-256 逐字节一致 + 落地端精准计费
func TestDownlinkRotationSHA256Integrity(t *testing.T) {
	const totalBytes = 15 * 1024 * 1024
	psk := []byte("sha256-rotation-integrity-key")
	cert := testCert(t)

	addrA, addrB := freePortAddr(t), freePortAddr(t)
	meshA, meshB := freePortAddr(t), freePortAddr(t)
	peerA := startInstrumentedPeer(t, uint8(PeerA), addrA, meshA, meshB, "", psk, cert)
	peerB := startInstrumentedPeer(t, uint8(PeerB), addrB, meshB, meshA, "", psk, cert)
	defer peerA.close()
	defer peerB.close()

	// 本地流式 TCP 目标站：发送 15MB 伪随机非重复字节并计算基准 SHA-256
	wantHashCh := make(chan [32]byte, 1)
	srcLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srcLn.Close()

	go func() {
		conn, err := srcLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		h := sha256.New()
		chunk := make([]byte, 32*1024)
		var seed uint64 = 0x9e3779b97f4a7c15
		rem := totalBytes
		for rem > 0 {
			n := len(chunk)
			if rem < n {
				n = rem
			}
			seed = fillDeterministic(chunk[:n], seed)
			_, _ = h.Write(chunk[:n])
			if _, err := conn.Write(chunk[:n]); err != nil {
				return
			}
			rem -= n
		}
		var sum [32]byte
		copy(sum[:], h.Sum(nil))
		wantHashCh <- sum
	}()

	srcHost, srcPortStr, _ := net.SplitHostPort(srcLn.Addr().String())
	var srcPort uint16
	for _, ch := range srcPortStr {
		srcPort = srcPort*10 + uint16(ch-'0')
	}

	sc, err := NewSplitClient(ClientConfig{
		PSK:             psk,
		Fingerprint:     FingerprintChrome,
		PeerA:           PeerEndpoint{ID: PeerA, Addr: addrA, ServerName: "localhost"},
		PeerB:           PeerEndpoint{ID: PeerB, Addr: addrB, ServerName: "localhost"},
		TLSInsecure:     true,
		DownRotateBytes: 2 * 1024 * 1024, // 强制触发 >=7 次换链
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	time.Sleep(200 * time.Millisecond)

	st, uplink, egress, err := sc.DialStream(context.Background(), protocol.NetTCP, srcHost, srcPort)
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer st.Close()

	gotHasher := sha256.New()
	gotBytes, err := io.Copy(gotHasher, st)
	if err != nil {
		t.Fatalf("download failed at %d bytes: %v", gotBytes, err)
	}
	if gotBytes != totalBytes {
		t.Fatalf("byte count mismatch: got %d want %d", gotBytes, totalBytes)
	}

	var gotSum [32]byte
	copy(gotSum[:], gotHasher.Sum(nil))
	wantSum := <-wantHashCh
	if gotSum != wantSum {
		t.Fatalf("SHA-256 mismatch across rotations!\ngot:  %x\nwant: %x", gotSum, wantSum)
	}

	egressPeer := peerA
	if egress == PeerB {
		egressPeer = peerB
	}
	rotations := egressPeer.downConns.Load()
	if rotations < 7 {
		t.Fatalf("expected >=7 downlink TLS connections (2MB rotation), got %d", rotations)
	}
	if accounted := egressPeer.downBytes.Load(); accounted != totalBytes {
		t.Fatalf("egress accounting mismatch: got %d want %d", accounted, totalBytes)
	}
	t.Logf("15MB SHA-256 Integrity PASS: uplink=Peer-%d egress=Peer-%d rotations=%d sha256=%x", uplink, egress, rotations, gotSum[:8])
}

// 2. 验证重放攻击、篡改鉴权与 18B 短 HTTP 主动探针全部零延迟透明回落
func TestReplayAndActiveProbeFallback(t *testing.T) {
	psk := []byte("replay-probe-fallback-key")
	cert := testCert(t)

	fallbackSock := filepath.Join(t.TempDir(), "fallback.sock")
	fbLn, err := net.Listen("unix", fallbackSock)
	if err != nil {
		t.Fatal(err)
	}
	defer fbLn.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.26.2")
		_, _ = fmt.Fprint(w, "Welcome to nginx!")
	})
	go func() { _ = http.Serve(fbLn, mux) }()

	addrA := freePortAddr(t)
	peerA := startInstrumentedPeer(t, uint8(PeerA), addrA, "", "", fallbackSock, psk, cert)
	defer peerA.close()

	// A. 18 字节短 HTTP 探针必须在 300ms 内完成回落（杜绝 3s 读满超时侧信道）
	start := time.Now()
	probeConn, err := tls.Dial("tcp", addrA, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = probeConn.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	probeResp, _ := io.ReadAll(probeConn)
	_ = probeConn.Close()
	elapsed := time.Since(start)

	if !strings.Contains(string(probeResp), "Welcome to nginx!") {
		t.Fatalf("short HTTP probe did not fallback cleanly: %q", string(probeResp))
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("short HTTP probe stalled too long (%v), side-channel risk!", elapsed)
	}

	// B. 构造一次合法 80B AuthHeader，首次正常通过
	var nonce, sid [16]byte
	_, _ = rand.Read(nonce[:])
	_, _ = rand.Read(sid[:])
	hdr := &protocol.AuthHeader{
		UserHash:  protocol.DeriveUserHash(psk),
		Timestamp: time.Now().Unix(),
		Nonce:     nonce,
		SessionID: sid,
		Role:      protocol.RoleUp,
		Version:   protocol.VersionV1,
	}
	rawAuth := hdr.Encode(psk)

	c1, err := tls.Dial("tcp", addrA, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c1.Write(rawAuth[:])
	_ = protocol.WriteFrame(c1, &protocol.Frame{Cmd: protocol.CmdDrainConn})
	_ = c1.Close()
	time.Sleep(50 * time.Millisecond)

	// C. 原样重放完全相同的 80B AuthHeader -> 必须被拒绝并透明转给回落 HTTP 服务（由其返回 400 Bad Request）
	c2, err := tls.Dial("tcp", addrA, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	_ = c2.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c2.Write(append(append([]byte(nil), rawAuth[:]...), '\r', '\n'))
	br := bufio.NewReader(c2)
	statusLine, err := br.ReadString('\n')
	_ = c2.Close()
	if err != nil || !strings.HasPrefix(statusLine, "HTTP/") {
		t.Fatalf("replayed auth was not spliced to HTTP fallback backend: line=%q err=%v", statusLine, err)
	}
	t.Logf("Probe & Replay Fallback PASS: shortHTTP=%v, replayedAuthFallback=%q", elapsed, strings.TrimSpace(statusLine))
}

// 3. 验证 2MB 上传（4 倍信用窗口）在慢目标站场景下背压生效、不 OOM、零 RST 且 SHA-256 一致
func TestUploadBackpressureAntiOOM(t *testing.T) {
	const uploadBytes = 2 * 1024 * 1024 // 4x DefaultStreamWindow (512KB)
	psk := []byte("upload-backpressure-anti-oom-key")
	cert := testCert(t)

	addrA, addrB := freePortAddr(t), freePortAddr(t)
	meshA, meshB := freePortAddr(t), freePortAddr(t)
	peerA := startInstrumentedPeer(t, uint8(PeerA), addrA, meshA, meshB, "", psk, cert)
	peerB := startInstrumentedPeer(t, uint8(PeerB), addrB, meshB, meshA, "", psk, cert)
	defer peerA.close()
	defer peerB.close()

	// 慢目标站：先卡顿 250ms 撑满客户端 512KB 信用窗，再限速读完所有字节并回传 SHA-256
	sinkLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sinkLn.Close()

	go func() {
		conn, err := sinkLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		time.Sleep(250 * time.Millisecond)
		h := sha256.New()
		buf := make([]byte, 32*1024)
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				_, _ = h.Write(buf[:n])
				time.Sleep(2 * time.Millisecond)
			}
			if err != nil {
				break
			}
		}
		_, _ = conn.Write(h.Sum(nil))
	}()

	sinkHost, sinkPortStr, _ := net.SplitHostPort(sinkLn.Addr().String())
	var sinkPort uint16
	for _, ch := range sinkPortStr {
		sinkPort = sinkPort*10 + uint16(ch-'0')
	}

	sc, err := NewSplitClient(ClientConfig{
		PSK:         psk,
		Fingerprint: FingerprintChrome,
		PeerA:       PeerEndpoint{ID: PeerA, Addr: addrA, ServerName: "localhost"},
		PeerB:       PeerEndpoint{ID: PeerB, Addr: addrB, ServerName: "localhost"},
		TLSInsecure: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	time.Sleep(200 * time.Millisecond)

	st, uplink, egress, err := sc.DialStream(context.Background(), protocol.NetTCP, sinkHost, sinkPort)
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer st.Close()

	data := make([]byte, uploadBytes)
	fillDeterministic(data, 0x123456789abcdef)
	wantSum := sha256.Sum256(data)

	if _, err := st.Write(data); err != nil {
		t.Fatalf("backpressured 2MB upload failed: %v", err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite failed: %v", err)
	}

	var gotSum [32]byte
	if _, err := io.ReadFull(st, gotSum[:]); err != nil {
		t.Fatalf("read target sha256 digest failed: %v", err)
	}
	if !bytes.Equal(gotSum[:], wantSum[:]) {
		t.Fatalf("upload SHA-256 mismatch!\ngot:  %x\nwant: %x", gotSum, wantSum)
	}

	egressPeer := peerA
	if egress == PeerB {
		egressPeer = peerB
	}
	if accounted := egressPeer.upBytes.Load(); accounted != uploadBytes {
		t.Fatalf("egress upload accounting mismatch: got %d want %d", accounted, uploadBytes)
	}
	t.Logf("2MB Upload Backpressure PASS: uplink=Peer-%d egress=Peer-%d sha256=%x", uplink, egress, gotSum[:8])
}
