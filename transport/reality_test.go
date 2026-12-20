package transport

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/xtls/reality"
	"github.com/xiaobaifafa/split-anytls/protocol"
	"golang.org/x/crypto/hkdf"
)

func realityTestCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil { t.Fatal(err) }
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{CommonName:"reality.test"},
		DNSNames: []string{"reality.test"},
		NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil { t.Fatal(err) }
	return tls.Certificate{Certificate:[][]byte{der}, PrivateKey:key}
}

// realityTestDial is a deliberately small REALITY client for tests only. It
// constructs the encrypted 32-byte ClientHello SessionID and verifies the
// ephemeral REALITY certificate without importing Xray-core.
func realityTestDial(ctx context.Context, addr, serverName string, publicKey []byte, shortID [8]byte) (net.Conn, error) {
	raw, err := (&net.Dialer{Timeout:3*time.Second}).DialContext(ctx,"tcp",addr)
	if err != nil { return nil, err }
	fail := func(err error)(net.Conn,error){ _=raw.Close(); return nil,err }
	var authKey []byte
	cfg:=&utls.Config{
		ServerName:serverName,
		InsecureSkipVerify:true,
		MinVersion:tls.VersionTLS13,
		MaxVersion:tls.VersionTLS13,
		SessionTicketsDisabled:true,
		VerifyPeerCertificate:func(rawCerts [][]byte,_ [][]*x509.Certificate) error {
			if len(rawCerts)==0 { return io.ErrUnexpectedEOF }
			cert,err:=x509.ParseCertificate(rawCerts[0]); if err!=nil{return err}
			pub,ok:=cert.PublicKey.(ed25519.PublicKey); if !ok{return io.ErrUnexpectedEOF}
			mac:=hmac.New(sha512.New,authKey); _,_=mac.Write(pub)
			if !hmac.Equal(cert.Signature,mac.Sum(nil)){return io.ErrUnexpectedEOF}
			return nil
		},
	}
	u:=utls.UClient(raw,cfg,utls.HelloChrome_Auto)
	if err:=u.BuildHandshakeState();err!=nil{return fail(err)}
	hello:=u.HandshakeState.Hello
	if hello==nil || len(hello.Raw)<71 || len(hello.Random)!=32 {return fail(io.ErrUnexpectedEOF)}
	hello.SessionId=make([]byte,32)
	copy(hello.Raw[39:],hello.SessionId)
	hello.SessionId[0],hello.SessionId[1],hello.SessionId[2]=1,0,0
	binary.BigEndian.PutUint32(hello.SessionId[4:8],uint32(time.Now().Unix()))
	copy(hello.SessionId[8:16],shortID[:])
	serverPub,err:=ecdh.X25519().NewPublicKey(publicKey);if err!=nil{return fail(err)}
	share:=u.HandshakeState.State13.KeyShareKeys.Ecdhe
	if share==nil{return fail(io.ErrUnexpectedEOF)}
	shared,err:=share.ECDH(serverPub);if err!=nil{return fail(err)}
	authKey=make([]byte,32)
	reader:=hkdf.New(sha256.New,shared,hello.Random[:20],[]byte("REALITY"))
	if _,err=io.ReadFull(reader,authKey);err!=nil{return fail(err)}
	block,err:=aes.NewCipher(authKey);if err!=nil{return fail(err)}
	gcm,err:=cipher.NewGCM(block);if err!=nil{return fail(err)}
	hello.SessionId=gcm.Seal(hello.SessionId[:0],hello.Random[20:],hello.SessionId[:16],hello.Raw)
	copy(hello.Raw[39:],hello.SessionId)
	if err:=u.HandshakeContext(ctx);err!=nil{return fail(err)}
	return u,nil
}

func TestRealityServerHandshakeAgainstLoopbackTLS13Dest(t *testing.T) {
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	shortID := [8]byte{1,2,3,4}
	shortHex := "01020304"
	targetCert := realityTestCertificate(t)
	target, err := tls.Listen("tcp","127.0.0.1:0",&tls.Config{
		Certificates:[]tls.Certificate{targetCert},
		MinVersion:tls.VersionTLS13,
		MaxVersion:tls.VersionTLS13,
	})
	if err != nil { t.Fatal(err) }
	defer target.Close()
	go func(){
		for {
			conn,err:=target.Accept()
			if err!=nil{return}
			go func(c net.Conn){
				defer c.Close()
				tc,ok:=c.(*tls.Conn);if !ok{return}
				if tc.Handshake()!=nil{return}
				_,_=io.Copy(tc,tc)
			}(conn)
		}
	}()

	cfg,err:=BuildRealityServerConfig(protocol.RealityModeConfig{
		Dest:target.Addr().String(),
		ServerNames:[]string{"reality.test"},
		PrivateKey:base64.RawURLEncoding.EncodeToString(serverKey.Bytes()),
		ShortIDs:[]string{shortHex},
	})
	if err!=nil {t.Fatalf("BuildRealityServerConfig: %v",err)}
	reality.DetectPostHandshakeRecordsLens(cfg)
	listener,err:=net.Listen("tcp","127.0.0.1:0")
	if err!=nil {t.Fatal(err)}
	defer listener.Close()
	serverDone:=make(chan error,1)
	go func(){
		raw,err:=listener.Accept()
		if err!=nil {serverDone<-err;return}
		defer raw.Close()
		conn,err:=reality.Server(context.Background(),raw,cfg)
		if err!=nil {serverDone<-err;return}
		defer conn.Close()
		buf:=make([]byte,len("offline-reality-tls13-loopback"))
		_,err=io.ReadFull(conn,buf)
		if err==nil {_,err=conn.Write(buf)}
		serverDone<-err
	}()

	ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second)
	defer cancel()
	client,err:=realityTestDial(ctx,listener.Addr().String(),"reality.test",serverKey.PublicKey().Bytes(),shortID)
	if err!=nil {t.Fatalf("REALITY client handshake: %v",err)}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(15*time.Second))
	payload:=[]byte("offline-reality-tls13-loopback")
	if _,err:=client.Write(payload);err!=nil {t.Fatalf("write through REALITY: %v",err)}
	got:=make([]byte,len(payload))
	if _,err:=io.ReadFull(client,got);err!=nil {t.Fatalf("read through REALITY: %v",err)}
	if string(got)!=string(payload) {t.Fatalf("REALITY echo = %q, want %q",got,payload)}
	select {case err:=<-serverDone: if err!=nil {t.Fatalf("REALITY server: %v",err)};case <-time.After(time.Second):t.Fatal("REALITY server did not finish echo")}
}
