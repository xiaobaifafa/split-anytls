package transport_test

import (
	"context"
	"crypto/rand"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"crypto/ecdh"
	"crypto/tls"
	"encoding/binary"
	"encoding/base64"
	"math/big"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/xiaobaifafa/split-anytls/protocol"
	"github.com/xiaobaifafa/split-anytls/session"
	"github.com/xtls/reality"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/crypto/hkdf"
	transport "github.com/xiaobaifafa/split-anytls/transport"
)


func mixedTLSCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key,err:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if err!=nil{t.Fatal(err)}
	serial,err:=rand.Int(rand.Reader,new(big.Int).Lsh(big.NewInt(1),120));if err!=nil{t.Fatal(err)}
	tmpl:=&x509.Certificate{SerialNumber:serial,Subject:pkix.Name{CommonName:"reality.test"},DNSNames:[]string{"reality.test"},NotBefore:time.Now().Add(-time.Minute),NotAfter:time.Now().Add(time.Hour),KeyUsage:x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment,ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der,err:=x509.CreateCertificate(rand.Reader,tmpl,tmpl,&key.PublicKey,key);if err!=nil{t.Fatal(err)}
	return tls.Certificate{Certificate:[][]byte{der},PrivateKey:key}
}

func mixedRealityDial(ctx context.Context,addr,serverName string,publicKey []byte,shortID [8]byte)(net.Conn,error){
	raw,err:=(&net.Dialer{Timeout:3*time.Second}).DialContext(ctx,"tcp",addr);if err!=nil{return nil,err}
	fail:=func(err error)(net.Conn,error){_=raw.Close();return nil,err}
	var authKey []byte
	cfg:=&utls.Config{ServerName:serverName,InsecureSkipVerify:true,MinVersion:tls.VersionTLS13,MaxVersion:tls.VersionTLS13,SessionTicketsDisabled:true,
		VerifyPeerCertificate:func(rawCerts [][]byte,_ [][]*x509.Certificate)error{
			if len(rawCerts)==0{return io.ErrUnexpectedEOF}
			cert,err:=x509.ParseCertificate(rawCerts[0]);if err!=nil{return err}
			pub,ok:=cert.PublicKey.(ed25519.PublicKey);if !ok{return io.ErrUnexpectedEOF}
			mac:=hmac.New(sha512.New,authKey);_,_=mac.Write(pub)
			if !hmac.Equal(cert.Signature,mac.Sum(nil)){return io.ErrUnexpectedEOF}
			return nil
		},
	}
	u:=utls.UClient(raw,cfg,utls.HelloChrome_Auto)
	if err:=u.BuildHandshakeState();err!=nil{return fail(err)}
	hello:=u.HandshakeState.Hello
	if hello==nil||len(hello.Raw)<71||len(hello.Random)!=32{return fail(io.ErrUnexpectedEOF)}
	hello.SessionId=make([]byte,32);copy(hello.Raw[39:],hello.SessionId)
	hello.SessionId[0],hello.SessionId[1],hello.SessionId[2]=1,0,0
	binary.BigEndian.PutUint32(hello.SessionId[4:8],uint32(time.Now().Unix()))
	copy(hello.SessionId[8:16],shortID[:])
	pub,err:=ecdh.X25519().NewPublicKey(publicKey);if err!=nil{return fail(err)}
	share:=u.HandshakeState.State13.KeyShareKeys.Ecdhe;if share==nil{return fail(io.ErrUnexpectedEOF)}
	shared,err:=share.ECDH(pub);if err!=nil{return fail(err)}
	authKey=make([]byte,32);reader:=hkdf.New(sha256.New,shared,hello.Random[:20],[]byte("REALITY"))
	if _,err:=io.ReadFull(reader,authKey);err!=nil{return fail(err)}
	block,err:=aes.NewCipher(authKey);if err!=nil{return fail(err)}
	gcm,err:=cipher.NewGCM(block);if err!=nil{return fail(err)}
	hello.SessionId=gcm.Seal(hello.SessionId[:0],hello.Random[20:],hello.SessionId[:16],hello.Raw)
	copy(hello.Raw[39:],hello.SessionId)
	if err:=u.HandshakeContext(ctx);err!=nil{return fail(err)}
	return u,nil
}

func reserveTCPAddr(t *testing.T) string {
	t.Helper()
	ln,err:=net.Listen("tcp","127.0.0.1:0")
	if err!=nil {t.Fatal(err)}
	addr:=ln.Addr().String()
	_ = ln.Close()
	return addr
}

func writeTestAuth(t *testing.T, conn net.Conn, psk []byte, sid [16]byte, role uint8) {
	t.Helper()
	var nonce [16]byte
	if _,err:=rand.Read(nonce[:]);err!=nil {t.Fatal(err)}
	h:=&protocol.AuthHeader{
		UserHash:protocol.DeriveUserHash(psk),
		Timestamp:time.Now().Unix(),
		Nonce:nonce,
		SessionID:sid,
		Role:role,
		Version:protocol.VersionV2,
	}
	raw:=h.Encode(psk)
	for off:=0;off<len(raw); {
		n,err:=conn.Write(raw[off:])
		if err!=nil {t.Fatalf("write auth header: %v",err)}
		if n==0 {t.Fatal("short auth header write")}
		off+=n
	}
}

func readFrameWithTimeout(t *testing.T, conn net.Conn) *protocol.Frame {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(12*time.Second))
	f,err:=protocol.ReadFrame(conn)
	if err!=nil {t.Fatalf("read protocol frame: %v",err)}
	return f
}

func openStreamPayload(t *testing.T, addr string) []byte {
	t.Helper()
	host,portText,err:=net.SplitHostPort(addr)
	if err!=nil {t.Fatal(err)}
	port,err:=strconv.Atoi(portText)
	if err!=nil {t.Fatal(err)}
	payload,err:=(protocol.TargetAddr{NetType:protocol.NetTCP,Host:host,Port:uint16(port)}).Encode()
	if err!=nil {t.Fatal(err)}
	return payload
}

func sendFrame(t *testing.T, conn net.Conn, f *protocol.Frame) {
	t.Helper()
	_ = conn.SetWriteDeadline(time.Now().Add(3*time.Second))
	if err:=protocol.WriteFrame(conn,f);err!=nil {t.Fatalf("write protocol frame: %v",err)}
}

func TestMixedRealityPeerAAndTLSPeerBStreamE2EOffline(t *testing.T) {
	psk:=[]byte("mixed-peer-offline-e2e-user-psk")
	userHash:=protocol.DeriveUserHash(psk)
	var sessionID [16]byte
	if _,err:=rand.Read(sessionID[:]);err!=nil {t.Fatal(err)}

	// REALITY camouflage destination: a local, self-signed TLS 1.3 server only.
	fakeCert:=mixedTLSCertificate(t)
	fakeDest,err:=tls.Listen("tcp","127.0.0.1:0",&tls.Config{
		Certificates:[]tls.Certificate{fakeCert},
		MinVersion:tls.VersionTLS13,
		MaxVersion:tls.VersionTLS13,
	})
	if err!=nil {t.Fatal(err)}
	defer fakeDest.Close()
	go func(){
		for {
			c,err:=fakeDest.Accept()
			if err!=nil{return}
			go func(raw net.Conn){
				defer raw.Close()
				tc,ok:=raw.(*tls.Conn);if !ok{return}
				if tc.Handshake()!=nil{return}
				_,_=io.Copy(tc,tc)
			}(c)
		}
	}()

	// One local echo target is used to verify both PeerB egress and PeerA degradation.
	echoLn,err:=net.Listen("tcp","127.0.0.1:0")
	if err!=nil {t.Fatal(err)}
	defer echoLn.Close()
	go func(){
		for {
			c,err:=echoLn.Accept()
			if err!=nil{return}
			go func(conn net.Conn){defer conn.Close();_,_=io.Copy(conn,conn)}(c)
		}
	}()

	serverKey,err:=ecdh.X25519().GenerateKey(rand.Reader)
	if err!=nil {t.Fatal(err)}
	shortID:=[8]byte{1,2,3,4}
	realityCfg,err:=transport.BuildRealityServerConfig(protocol.RealityModeConfig{
		Dest:fakeDest.Addr().String(),
		ServerNames:[]string{"reality.test"},
		PrivateKey:base64.RawURLEncoding.EncodeToString(serverKey.Bytes()),
		ShortIDs:[]string{"01020304"},
	})
	if err!=nil {t.Fatal(err)}
	reality.DetectPostHandshakeRecordsLens(realityCfg)

	peerBCert:=realityTestCertificate(t)
	peerBListener,err:=tls.Listen("tcp","127.0.0.1:0",&tls.Config{
		Certificates:[]tls.Certificate{peerBCert},
		MinVersion:tls.VersionTLS13,
		MaxVersion:tls.VersionTLS13,
	})
	if err!=nil {t.Fatal(err)}
	defer peerBListener.Close()
	peerAListener,err:=net.Listen("tcp","127.0.0.1:0")
	if err!=nil {t.Fatal(err)}
	defer peerAListener.Close()

	aAuth:=make(chan uint8,8)
	bAuth:=make(chan uint8,8)
	usersA:=protocol.NewUserStore()
	usersA.ReplaceAll([]protocol.User{{ID:"mixed",PSK:psk}})
	usersB:=protocol.NewUserStore()
	usersB.ReplaceAll([]protocol.User{{ID:"mixed",PSK:psk}})
	replayA:=protocol.NewReplayCache(2*time.Minute,1000)
	replayB:=protocol.NewReplayCache(2*time.Minute,1000)
	defer replayA.Close()
	defer replayB.Close()

	mgrA:=session.NewManager(session.ManagerConfig{LocalPeerID:protocol.PeerA,OnAuth:func(h *protocol.AuthHeader){aAuth<-h.Role}})
	mgrB:=session.NewManager(session.ManagerConfig{LocalPeerID:protocol.PeerB,OnAuth:func(h *protocol.AuthHeader){bAuth<-h.Role}})
	defer mgrA.Close()
	defer mgrB.Close()

	secret:=[]byte("0123456789abcdef0123456789abcdef")
	meshAddrA,meshAddrB:=reserveTCPAddr(t),reserveTCPAddr(t)
	meshA,err:=transport.NewPeerMeshWithSecret(meshAddrA,meshAddrB,secret,mgrA.HandleMeshFrame)
	if err!=nil {t.Fatal(err)}
	meshB,err:=NewPeerMeshWithSecret(meshAddrB,meshAddrA,secret,mgrB.HandleMeshFrame)
	if err!=nil {t.Fatal(err)}
	mgrA.SetMesh(meshA)
	mgrB.SetMesh(meshB)
	if err:=meshA.Start();err!=nil {t.Fatal(err)}
	if err:=meshB.Start();err!=nil {t.Fatal(err)}
	defer meshA.Close()
	defer meshB.Close()

	go func(){
		for {
			raw,err:=peerAListener.Accept()
			if err!=nil{return}
			go func(c net.Conn){
				rconn,err:=reality.Server(context.Background(),c,realityCfg)
				if err!=nil{return}
				auth,err:=transport.PeekAuthOrFallbackScoped(rconn,"",usersA.LookupPSK,replayA.CheckAndRecordForUser)
				if err!=nil{return}
				mgrA.HandleClientConn(rconn,auth)
			}(raw)
		}
	}()
	go func(){
		for {
			c,err:=peerBListener.Accept()
			if err!=nil{return}
			go func(conn net.Conn){
				auth,err:=PeekAuthOrFallbackScoped(conn,"",usersB.LookupPSK,replayB.CheckAndRecordForUser)
				if err!=nil {_=conn.Close();return}
				mgrB.HandleClientConn(conn,auth)
			}(c)
		}
	}()

	ctx,cancel:=context.WithTimeout(context.Background(),60*time.Second)
	defer cancel()
	peerBClient,err:=tls.DialWithDialer(&net.Dialer{Timeout:3*time.Second},"tcp",peerBListener.Addr().String(),&tls.Config{
		ServerName:"peer-b.test",InsecureSkipVerify:true,MinVersion:tls.VersionTLS13,MaxVersion:tls.VersionTLS13,
	})
	if err!=nil {t.Fatalf("PeerB TLS dial: %v",err)}
	defer peerBClient.Close()
	writeTestAuth(t,peerBClient,psk,sessionID,protocol.RoleDown)
	select {case role:=<-bAuth: if role!=protocol.RoleDown {t.Fatalf("PeerB role=%d",role)};case <-ctx.Done():t.Fatal("PeerB auth timeout")}
	time.Sleep(20*time.Millisecond)

	peerAClient,err:=mixedRealityDial(ctx,peerAListener.Addr().String(),"reality.test",serverKey.PublicKey().Bytes(),shortID)
	if err!=nil {t.Fatalf("PeerA REALITY dial: %v",err)}
	defer peerAClient.Close()
	writeTestAuth(t,peerAClient,psk,sessionID,protocol.RoleUp)
	select {case role:=<-aAuth: if role!=protocol.RoleUp {t.Fatalf("PeerA role=%d",role)};case <-ctx.Done():t.Fatal("PeerA auth timeout")}

	// OPEN_STREAM crosses PeerA's REALITY uplink and the authenticated mesh to PeerB.
	sendFrame(t,peerAClient,&protocol.Frame{
		Cmd:protocol.CmdOpenStream,TargetPeer:protocol.PeerB,StreamID:101,Payload:openStreamPayload(t,echoLn.Addr().String()),
	})
	ack:=readFrameWithTimeout(t,peerBClient)
	if ack.Cmd!=protocol.CmdWindowUpdate||ack.StreamID!=101||binary.BigEndian.Uint32(ack.Payload)!=0 {
		t.Fatalf("PeerB OPEN_STREAM ACK = %+v",ack)
	}
	payload:=[]byte("mixed-reality-peer-a-tls-peer-b")
	sendFrame(t,peerAClient,&protocol.Frame{Cmd:protocol.CmdData,TargetPeer:protocol.PeerB,StreamID:101,Payload:payload})
	reply:=readFrameWithTimeout(t,peerBClient)
	if reply.Cmd!=protocol.CmdData||reply.StreamID!=101||string(reply.Payload)!=string(payload) {
		t.Fatalf("PeerB downlink reply = %+v, want echoed payload %q",reply,payload)
	}

	// Simulate PeerB disappearing. The surviving PeerA listener/session still
	// accepts a local route and carries a complete OPEN_STREAM ACK + data flow.
	if err:=meshB.Close();err!=nil {t.Fatalf("close PeerB mesh: %v",err)}
	peerADown,err:=realityTestDial(ctx,peerAListener.Addr().String(),"reality.test",serverKey.PublicKey().Bytes(),shortID)
	if err!=nil {t.Fatalf("PeerA REALITY downlink after PeerB loss: %v",err)}
	defer peerADown.Close()
	writeTestAuth(t,peerADown,psk,sessionID,protocol.RoleDown)
	select {case role:=<-aAuth: if role!=protocol.RoleDown {t.Fatalf("PeerA downlink role=%d",role)};case <-ctx.Done():t.Fatal("PeerA downlink auth timeout")}
	time.Sleep(20*time.Millisecond)
	sendFrame(t,peerAClient,&protocol.Frame{
		Cmd:protocol.CmdOpenStream,TargetPeer:protocol.PeerA,StreamID:102,Payload:openStreamPayload(t,echoLn.Addr().String()),
	})
	localAck:=readFrameWithTimeout(t,peerADown)
	if localAck.Cmd!=protocol.CmdWindowUpdate||localAck.StreamID!=102||binary.BigEndian.Uint32(localAck.Payload)!=0 {
		t.Fatalf("PeerA fallback OPEN_STREAM ACK = %+v",localAck)
	}
	fallbackPayload:=[]byte("peer-a-survives-peer-b-disconnect")
	sendFrame(t,peerAClient,&protocol.Frame{Cmd:protocol.CmdData,TargetPeer:protocol.PeerA,StreamID:102,Payload:fallbackPayload})
	localReply:=readFrameWithTimeout(t,peerADown)
	if localReply.Cmd!=protocol.CmdData||localReply.StreamID!=102||string(localReply.Payload)!=string(fallbackPayload) {
		t.Fatalf("PeerA fallback reply = %+v, want %q",localReply,fallbackPayload)
	}
}
