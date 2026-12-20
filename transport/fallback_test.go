package transport

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
)

func fallbackTestHeader() ([protocol.AuthHeaderSize]byte, []byte) {
	psk := []byte("fallback-test-psk")
	var sid [16]byte
	sid[0] = 9
	var nonce [16]byte
	nonce[0] = 7
	userHash := protocol.DeriveUserHash(psk)
	h := &protocol.AuthHeader{UserHash:userHash, Timestamp:time.Now().Unix(), Nonce:nonce, SessionID:sid, Role:protocol.RoleUp, Version:protocol.VersionV2}
	return h.Encode(psk), psk
}

func TestFallbackInvalidFixedFieldsAreImmediateAndPreservePrefix(t *testing.T) {
	for _, tc := range []struct{name string; offset int; value byte}{
		{name:"invalid version", offset:57, value:0x01},
		{name:"invalid role", offset:56, value:0x7f},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil { t.Fatal(err) }
			defer backend.Close()
			client, server := net.Pipe()
			defer client.Close()
			raw, _ := fallbackTestHeader()
			raw[tc.offset] = tc.value
			result := make(chan error, 1)
			start := time.Now()
			go func() {
				_, err := PeekAuthOrFallbackScoped(server, "tcp://"+backend.Addr().String(), nil, nil)
				result <- err
			}()
			go func() { _, _ = client.Write(raw[:58]) }()
			select {
			case err := <-result:
				if !errors.Is(err, io.EOF) { t.Fatalf("fallback result = %v, want EOF", err) }
				if elapsed:=time.Since(start); elapsed >= 100*time.Millisecond { t.Fatalf("invalid prefix took %v, want immediate fallback", elapsed) }
			case <-time.After(150*time.Millisecond): t.Fatal("invalid prefix blocked waiting for 250ms timeout")
			}
			_ = backend.(*net.TCPListener).SetDeadline(time.Now().Add(time.Second))
			fallbackConn, err := backend.Accept()
			if err != nil { t.Fatalf("fallback accept: %v", err) }
			defer fallbackConn.Close()
			got:=make([]byte,58)
			if _,err:=io.ReadFull(fallbackConn,got); err!=nil { t.Fatal(err) }
			if !bytes.Equal(got,raw[:58]) { t.Fatal("PrefixConn did not preserve the complete initial prefix") }
			_ = server.Close()
		})
	}
}

func TestFallbackAcceptsV2HeaderSplitAfterSixtyMilliseconds(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	raw, psk := fallbackTestHeader()
	type result struct { auth *protocol.AuthHeader; err error }
	done:=make(chan result,1)
	go func(){
		auth,err:=PeekAuthOrFallbackScoped(server,"",func(h [16]byte)([]byte,bool){return psk,true},nil)
		done<-result{auth,err}
	}()
	writeDone:=make(chan error,1)
	go func(){
		if _,err:=client.Write(raw[:60]); err!=nil { writeDone<-err; return }
		time.Sleep(60*time.Millisecond)
		_,err:=client.Write(raw[60:])
		writeDone<-err
	}()
	select { case err:=<-writeDone: if err!=nil {t.Fatal(err)}; case <-time.After(time.Second):t.Fatal("segmented writer stalled") }
	select {
	case got:=<-done:
		if got.err!=nil || got.auth==nil { t.Fatalf("valid v2 header rejected: auth=%v err=%v",got.auth,got.err) }
	case <-time.After(time.Second): t.Fatal("valid segmented v2 header was not accepted")
	}
}

func TestFallbackSlowIncompleteHeaderTimesOutAt250ms(t *testing.T) {
	backend,err:=net.Listen("tcp","127.0.0.1:0")
	if err!=nil {t.Fatal(err)}
	defer backend.Close()
	client,server:=net.Pipe()
	defer client.Close()
	raw,_:=fallbackTestHeader()
	result:=make(chan error,1)
	go func(){_,err:=PeekAuthOrFallbackScoped(server,"tcp://"+backend.Addr().String(),nil,nil);result<-err}()
	go func(){_,_=client.Write(raw[:60])}()
	start:=time.Now()
	select {
	case err:=<-result:
		if !errors.Is(err,io.EOF) {t.Fatalf("result=%v, want fallback EOF",err)}
		if elapsed:=time.Since(start); elapsed<200*time.Millisecond || elapsed>600*time.Millisecond {t.Fatalf("fallback timeout elapsed=%v, want about 250ms",elapsed)}
	case <-time.After(time.Second):t.Fatal("incomplete header did not trigger fallback")
	}
	_ = server.Close()
	_ = client.Close()
}

func TestFallbackUnavailableTargetClosesCleanly(t *testing.T) {
	semBefore := len(fallbackSem)
	probe,err:=net.Listen("tcp","127.0.0.1:0")
	if err!=nil {t.Fatal(err)}
	target:=probe.Addr().String()
	_ = probe.Close()
	client,server:=net.Pipe()
	raw,_:=fallbackTestHeader()
	result:=make(chan error,1)
	go func(){_,err:=PeekAuthOrFallbackScoped(server,"tcp://"+target,nil,nil);result<-err}()
	go func(){_,_=client.Write(raw[:60])}()
	select {case err:=<-result: if !errors.Is(err,io.EOF){t.Fatalf("result=%v",err)};case <-time.After(time.Second):t.Fatal("fallback did not time out")}
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _,err:=client.Read(b[:]); err==nil {t.Fatal("client connection remained open after fallback dial failure")}
	_ = client.Close()
	_ = server.Close()
	deadline := time.Now().Add(time.Second)
	for len(fallbackSem) != semBefore && time.Now().Before(deadline) { time.Sleep(time.Millisecond) }
	if len(fallbackSem) != semBefore { t.Fatal("fallback worker did not release its concurrency slot after dial failure") }
}
