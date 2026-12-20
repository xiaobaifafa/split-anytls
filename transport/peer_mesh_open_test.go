package transport

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
)

func TestForwardOpenStreamUsesFreshMeshConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	secret := []byte("0123456789abcdef0123456789abcdef")
	mesh, err := NewPeerMeshWithSecret("", ln.Addr().String(), secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer mesh.Close()

	// Seed the shard selected by the first SessionID with a half-open socket.
	// OPEN_STREAM must bypass it and use a fresh authenticated connection.
	staleConn, stalePeer := net.Pipe()
	mesh.shards[1].conn = staleConn
	defer stalePeer.Close()

	for i := 0; i < 2; i++ {
		accepted := make(chan error, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				accepted <- err
				return
			}
			defer conn.Close()

			var handshake [meshHandshakeSize]byte
			if _, err := io.ReadFull(conn, handshake[:]); err != nil {
				accepted <- err
				return
			}
			var prefix [meshPrefixSize]byte
			if _, err := io.ReadFull(conn, prefix[:]); err != nil {
				accepted <- err
				return
			}
			frame, err := protocol.ReadFrame(conn)
			if err != nil {
				accepted <- err
				return
			}
			if frame.Cmd != protocol.CmdOpenStream {
				accepted <- io.ErrUnexpectedEOF
				return
			}

			_ = conn.SetReadDeadline(time.Now().Add(time.Second))
			var extra [1]byte
			_, err = conn.Read(extra[:])
			if err == nil {
				accepted <- io.ErrNoProgress
				return
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				accepted <- errors.New("OPEN_STREAM mesh connection was not closed after frame delivery")
				return
			}
			if err != io.EOF && !errors.Is(err, net.ErrClosed) {
				accepted <- err
				return
			}
			accepted <- nil
		}()

		frame := &protocol.Frame{
			Cmd:      protocol.CmdOpenStream,
			StreamID: uint32(i + 1),
			Payload:  []byte{1, 2, 3},
		}
		if err := mesh.Forward([16]byte{byte(i + 1)}, [16]byte{9}, frame); err != nil {
			t.Fatalf("Forward attempt %d: %v", i, err)
		}
		if i == 0 {
			_ = stalePeer.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
			if _, err := stalePeer.Read(make([]byte, 1)); err == nil {
				t.Fatal("OPEN_STREAM unexpectedly wrote to the seeded half-open shard")
			} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
				t.Fatalf("seeded half-open shard was closed or used: %v", err)
			}
			_ = stalePeer.SetReadDeadline(time.Time{})
		}
		select {
		case err := <-accepted:
			if err != nil {
				t.Fatalf("accepted connection %d: %v", i, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for fresh mesh connection %d", i)
		}
	}
}
