package transport

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
)

const (
	MinMeshSecretLen     = 32
	meshPrefixSize       = 32 // 16B SessionID + 16B UserHash
	meshHandshakeSize    = 48 // 8B Timestamp + 16B Nonce + 24B HMAC-SHA256
	meshShardCount       = 4
	meshMaxIncomingConns = 32
	meshIdleTimeout      = 90 * time.Second
	meshFrameReadTimeout = 5 * time.Second
)

var ErrMeshSecretTooShort = errors.New("transport: mesh secret must be at least 32 bytes")

type MeshFrameHandler func(sessionID [16]byte, userHash [16]byte, f *protocol.Frame)

type meshShard struct {
	mu     sync.Mutex
	closed bool
	conn   net.Conn
}

func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

// PeerMesh 负责节点 A/B 经 WireGuard 私网的分片透传、强制 32B 密钥握手鉴权与严格生命周期管理
type PeerMesh struct {
	listenAddr string
	remoteAddr string
	secret     []byte
	onFrame    MeshFrameHandler

	stateMu sync.Mutex
	closed  bool
	ln      net.Listener

	shards [meshShardCount]meshShard

	inSem   chan struct{}
	inMu    sync.Mutex
	inConns map[net.Conn]struct{}
	replay  *protocol.ReplayCache

	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
}

func NewPeerMeshWithSecret(listenAddr, remoteAddr string, secret []byte, onFrame MeshFrameHandler) (*PeerMesh, error) {
	if len(secret) < MinMeshSecretLen {
		return nil, ErrMeshSecretTooShort
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &PeerMesh{
		listenAddr: listenAddr,
		remoteAddr: remoteAddr,
		secret:     bytes.Clone(secret),
		onFrame:    onFrame,
		inSem:      make(chan struct{}, meshMaxIncomingConns),
		inConns:    make(map[net.Conn]struct{}),
		replay:     protocol.NewReplayCache(120*time.Second, 10000),
		ctx:        ctx,
		cancel:     cancel,
	}, nil
}

func (m *PeerMesh) Start() error {
	m.stateMu.Lock()
	if m.closed {
		m.stateMu.Unlock()
		return net.ErrClosed
	}
	if m.listenAddr == "" {
		m.stateMu.Unlock()
		return nil
	}
	ln, err := net.Listen("tcp", m.listenAddr)
	if err != nil {
		m.stateMu.Unlock()
		return err
	}
	m.ln = ln
	m.stateMu.Unlock()

	go m.acceptLoop(ln)
	return nil
}

func (m *PeerMesh) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-m.ctx.Done():
				return
			default:
				time.Sleep(50 * time.Millisecond)
				continue
			}
		}
		select {
		case m.inSem <- struct{}{}:
			go m.serveIncoming(conn)
		default:
			_ = conn.Close()
		}
	}
}

func (m *PeerMesh) verifyHandshake(conn net.Conn) error {
	if len(m.secret) < MinMeshSecretLen {
		return ErrMeshSecretTooShort
	}
	var raw [meshHandshakeSize]byte
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := io.ReadFull(conn, raw[:])
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		return err
	}

	ts := int64(binary.BigEndian.Uint64(raw[0:8]))
	now := time.Now().Unix()
	if now-ts > 60 || ts-now > 60 {
		return errors.New("transport: mesh handshake timestamp skew")
	}

	mac := hmac.New(sha256.New, m.secret)
	mac.Write(raw[0:24])
	if !hmac.Equal(raw[24:48], mac.Sum(nil)[:24]) {
		return errors.New("transport: mesh handshake auth failed")
	}

	var nonce [16]byte
	copy(nonce[:], raw[8:24])
	if m.replay != nil && !m.replay.CheckAndRecord(nonce) {
		return errors.New("transport: mesh handshake replay")
	}
	return nil
}

func (m *PeerMesh) writeHandshake(w io.Writer) error {
	if len(m.secret) < MinMeshSecretLen {
		return ErrMeshSecretTooShort
	}
	var raw [meshHandshakeSize]byte
	binary.BigEndian.PutUint64(raw[0:8], uint64(time.Now().Unix()))
	if _, err := rand.Read(raw[8:24]); err != nil {
		return err
	}
	mac := hmac.New(sha256.New, m.secret)
	mac.Write(raw[0:24])
	copy(raw[24:48], mac.Sum(nil)[:24])

	if conn, ok := w.(net.Conn); ok {
		_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		defer func() { _ = conn.SetWriteDeadline(time.Time{}) }()
	}
	return writeFull(w, raw[:])
}

func (m *PeerMesh) writePrefixedFrame(w io.Writer, sessionID, userHash [16]byte, f *protocol.Frame) error {
	var prefix [meshPrefixSize]byte
	copy(prefix[0:16], sessionID[:])
	copy(prefix[16:32], userHash[:])

	fwd := *f
	fwd.PadLen = 0

	if err := writeFull(w, prefix[:]); err != nil {
		return err
	}
	return protocol.WriteFrame(w, &fwd)
}

func (m *PeerMesh) serveIncoming(conn net.Conn) {
	defer func() {
		m.inMu.Lock()
		delete(m.inConns, conn)
		m.inMu.Unlock()
		_ = conn.Close()
		<-m.inSem
	}()

	m.inMu.Lock()
	if m.ctx.Err() != nil {
		m.inMu.Unlock()
		return
	}
	m.inConns[conn] = struct{}{}
	m.inMu.Unlock()

	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
	}

	if err := m.verifyHandshake(conn); err != nil {
		return
	}

	var prefix [meshPrefixSize]byte
	for {
		_ = conn.SetReadDeadline(time.Now().Add(meshIdleTimeout))
		if _, err := io.ReadFull(conn, prefix[:1]); err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(meshFrameReadTimeout))
		if _, err := io.ReadFull(conn, prefix[1:]); err != nil {
			return
		}
		f, err := protocol.ReadFrame(conn)
		if err != nil {
			return
		}

		var sessionID, userHash [16]byte
		copy(sessionID[:], prefix[0:16])
		copy(userHash[:], prefix[16:32])
		if m.onFrame != nil {
			m.onFrame(sessionID, userHash, f)
		}
	}
}

func (m *PeerMesh) forwardOpenStreamFresh(sessionID [16]byte, userHash [16]byte, f *protocol.Frame) error {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if m.ctx.Err() != nil {
			return net.ErrClosed
		}
		dialer := &net.Dialer{Timeout: 2 * time.Second}
		conn, err := dialer.DialContext(m.ctx, "tcp", m.remoteAddr)
		if err != nil {
			lastErr = err
			continue
		}

		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(15 * time.Second)
		}
		err = m.writeHandshake(conn)
		if err == nil {
			_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
			err = m.writePrefixedFrame(conn, sessionID, userHash, f)
		}
		_ = conn.Close()
		if err == nil {
			return nil
		}
		lastErr = err
	}
	if m.ctx.Err() != nil {
		return net.ErrClosed
	}
	if lastErr == nil {
		lastErr = errors.New("transport: failed to forward OPEN_STREAM to mesh peer")
	}
	return lastErr
}

func (m *PeerMesh) Forward(sessionID [16]byte, userHash [16]byte, f *protocol.Frame) error {
	if m.ctx.Err() != nil {
		return net.ErrClosed
	}
	if m.remoteAddr == "" {
		return errors.New("transport: remote mesh peer not configured")
	}
	// OPEN_STREAM must not depend on a potentially half-open persistent shard.
	// A fresh authenticated connection plus the end-to-end stream ACK makes
	// delivery observable without changing the mesh or protocol wire format.
	if f != nil && f.Cmd == protocol.CmdOpenStream {
		return m.forwardOpenStreamFresh(sessionID, userHash, f)
	}

	shard := &m.shards[int(sessionID[0])%meshShardCount]
	shard.mu.Lock()
	defer shard.mu.Unlock()

	for attempt := 0; attempt < 2; attempt++ {
		if shard.closed || m.ctx.Err() != nil {
			return net.ErrClosed
		}
		if shard.conn == nil {
			dialer := &net.Dialer{Timeout: 2 * time.Second}
			conn, err := dialer.DialContext(m.ctx, "tcp", m.remoteAddr)
			if err != nil {
				if m.ctx.Err() != nil {
					return net.ErrClosed
				}
				return err
			}
			if shard.closed || m.ctx.Err() != nil {
				_ = conn.Close()
				return net.ErrClosed
			}
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
				_ = tc.SetKeepAlive(true)
				_ = tc.SetKeepAlivePeriod(15 * time.Second)
			}
			if err := m.writeHandshake(conn); err != nil {
				_ = conn.Close()
				return err
			}
			shard.conn = conn
		}

		_ = shard.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		if err := m.writePrefixedFrame(shard.conn, sessionID, userHash, f); err != nil {
			_ = shard.conn.Close()
			shard.conn = nil
			if shard.closed || m.ctx.Err() != nil {
				return net.ErrClosed
			}
			continue
		}
		return nil
	}
	return errors.New("transport: failed to forward frame to mesh peer")
}

func (m *PeerMesh) Close() error {
	var retErr error
	m.closeOnce.Do(func() {
		m.cancel()

		m.stateMu.Lock()
		m.closed = true
		ln := m.ln
		m.ln = nil
		m.stateMu.Unlock()
		if ln != nil {
			retErr = ln.Close()
		}

		m.inMu.Lock()
		for c := range m.inConns {
			_ = c.Close()
		}
		m.inConns = make(map[net.Conn]struct{})
		m.inMu.Unlock()

		for i := range m.shards {
			m.shards[i].mu.Lock()
			m.shards[i].closed = true
			if m.shards[i].conn != nil {
				_ = m.shards[i].conn.Close()
				m.shards[i].conn = nil
			}
			m.shards[i].mu.Unlock()
		}
		if m.replay != nil {
			m.replay.Close()
		}
	})
	return retErr
}
