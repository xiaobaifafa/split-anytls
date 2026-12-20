package transport

import (
	"bytes"
	"crypto/tls"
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
	go func(){_,err:=PeekAuthOrFallbackScopedWithTimeout(server,"tcp://"+backend.Addr().String(),nil,nil,250*time.Millisecond);result<-err}()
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
	probe,err:=net.Listen("tcp","127.0.0.1:0")
	if err!=nil {t.Fatal(err)}
	target:=probe.Addr().String()
	_ = probe.Close()
	client,server:=net.Pipe()
	raw,_:=fallbackTestHeader()
	result:=make(chan error,1)
	go func(){_,err:=PeekAuthOrFallbackScopedWithTimeout(server,"tcp://"+target,nil,nil,250*time.Millisecond);result<-err}()
	go func(){_,_=client.Write(raw[:60])}()
	select {case err:=<-result: if !errors.Is(err,io.EOF){t.Fatalf("result=%v",err)};case <-time.After(time.Second):t.Fatal("fallback did not time out")}
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _,err:=client.Read(b[:]); err==nil {t.Fatal("client connection remained open after fallback dial failure")}
	_ = client.Close()
	_ = server.Close()
}

func TestFallbackCompletesSlowTLSHandshakeBeforeAuthHeaderDeadline(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()

	cert := realityTestCertificate(t)
	header, psk := fallbackTestHeader()
	serverDone := make(chan error, 1)
	go func() {
		raw, acceptErr := backend.Accept()
		if acceptErr != nil {
			serverDone <- acceptErr
			return
		}
		tlsConn := tls.Server(raw, &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion: tls.VersionTLS13,
			GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				time.Sleep(350 * time.Millisecond)
				return nil, nil
			},
		})
		auth, authErr := PeekAuthOrFallbackScoped(tlsConn, "", func([16]byte) ([]byte, bool) {
			return psk, true
		}, nil)
		if authErr == nil && auth == nil {
			serverDone <- errors.New("TLS connection returned neither auth nor error")
			return
		}
		serverDone <- authErr
	}()

	client, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", backend.Addr().String(), &tls.Config{
		ServerName: "reality.test",
		InsecureSkipVerify: true,
		MinVersion: tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("TLS handshake: %v", err)
	}
	defer client.Close()
	if _, err := client.Write(header[:]); err != nil {
		t.Fatalf("write v2 AuthHeader after slow handshake: %v", err)
	}
	select {
	case err := <-serverDone:
		if err != nil {
			t.Fatalf("slow TLS handshake/auth failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("slow TLS handshake and AuthHeader read did not complete")
	}
}
