package session

import (
	"net"
	"testing"
	"time"
)

func waitFor(t *testing.T, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if fn() { return }
		time.Sleep(time.Millisecond)
	}
	t.Fatal("condition not reached before deadline")
}

func TestConcurrentUplinkReplacementKeepsNewestGeneration(t *testing.T) {
	mgr, s := newOpenAckTestSession(t)
	defer mgr.Close()
	client1, server1 := net.Pipe()
	client2, server2 := net.Pipe()
	done1, done2 := make(chan struct{}), make(chan struct{})
	go func() { defer close(done1); s.attachUplink(server1) }()
	waitFor(t, func() bool { s.upMu.Lock(); defer s.upMu.Unlock(); return s.upConn == server1 })
	s.upMu.Lock(); firstGen := s.upGen; s.upMu.Unlock()
	go func() { defer close(done2); s.attachUplink(server2) }()
	waitFor(t, func() bool { s.upMu.Lock(); defer s.upMu.Unlock(); return s.upConn == server2 })
	select { case <-done1: case <-time.After(time.Second): t.Fatal("replaced uplink did not exit") }
	s.upMu.Lock()
	if s.upConn != server2 || s.upGen <= firstGen { t.Fatal("stale uplink cleanup cleared replacement slot or generation did not advance") }
	s.upMu.Unlock()
	_ = client1.Close()
	_ = client2.Close()
	s.closeAll()
	select { case <-done2: case <-time.After(time.Second): t.Fatal("current uplink did not exit") }
}

func TestConcurrentDownlinkReplacementKeepsNewestGeneration(t *testing.T) {
	mgr, s := newOpenAckTestSession(t)
	defer mgr.Close()
	client1, server1 := net.Pipe()
	client2, server2 := net.Pipe()
	done1, done2 := make(chan struct{}), make(chan struct{})
	go func() { defer close(done1); s.attachDownlink(server1, 0) }()
	waitFor(t, func() bool { s.downMu.Lock(); defer s.downMu.Unlock(); return s.downConn == server1 })
	s.downMu.Lock(); firstGen := s.downGen; s.downMu.Unlock()
	go func() { defer close(done2); s.attachDownlink(server2, 0) }()
	waitFor(t, func() bool { s.downMu.Lock(); defer s.downMu.Unlock(); return s.downConn == server2 })
	select { case <-done1: case <-time.After(time.Second): t.Fatal("replaced downlink did not exit") }
	s.downMu.Lock()
	if s.downConn != server2 || s.downGen <= firstGen { t.Fatal("stale downlink cleanup cleared replacement slot or generation did not advance") }
	s.downMu.Unlock()
	_ = client1.Close()
	_ = client2.Close()
	s.closeAll()
	select { case <-done2: case <-time.After(time.Second): t.Fatal("current downlink did not exit") }
}
