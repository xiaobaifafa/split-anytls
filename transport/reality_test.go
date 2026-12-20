package transport

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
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
	"golang.org/x/crypto/hkdf"
)

func realityTestCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdh.P256().GenerateKey(rand.Reader)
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
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.PublicKey(), key)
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
	reader:=hkdf.New(sha512.New,shared,hello.Random[:20],[]byte("REALITY"))
	if _,err=io.ReadFull(reader,authKey);err!=nil{return fail(err)}
	block,err:=tlsCipherAES(authKey);if err!=nil{return fail(err)}
	gcm,err:=newGCM(block);if err!=nil{return fail(err)}
	hello.SessionId=gcm.Seal(hello.SessionId[:0],hello.Random[20:],hello.SessionId[:16],hello.Raw)
	copy(hello.Raw[39:],hello.SessionId)
	if err:=u.HandshakeContext(ctx);err!=nil{return fail(err)}
	return u,nil
}
