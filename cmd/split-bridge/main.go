package main

import (
"context"
"encoding/binary"
"flag"
"io"
"log"
"net"
"strconv"
"sync"

"github.com/xiaobaifafa/split-anytls/client"
)

func main() {
listenAddr := flag.String("listen", "127.0.0.1:10808", "local SOCKS5 listen")
peerA := flag.String("peer-a", "187.53.87.37:443", "Peer A TLS addr")
peerB := flag.String("peer-b", "187.53.85.238:443", "Peer B TLS addr")
sni := flag.String("sni", "localhost", "TLS SNI")
pskHex := flag.String("psk", "", "user PSK (hex or raw)")
insecure := flag.Bool("insecure", true, "skip TLS cert verification")
flag.Parse()

pskBytes := []byte(*pskHex)

sc, err := client.NewSplitClient(client.ClientConfig{
PSK:         pskBytes,
Fingerprint: client.FingerprintChrome,
PeerA:       client.PeerEndpoint{ID: client.PeerA, Addr: *peerA, ServerName: *sni},
PeerB:       client.PeerEndpoint{ID: client.PeerB, Addr: *peerB, ServerName: *sni},
TLSInsecure: *insecure,
})
if err != nil {
log.Fatalf("NewSplitClient failed: %v", err)
}
defer sc.Close()

ln, err := net.Listen("tcp", *listenAddr)
if err != nil {
log.Fatalf("listen failed: %v", err)
}
log.Printf("SOCKS5 bridge listening on %s -> A=%s B=%s", *listenAddr, *peerA, *peerB)

for {
c, err := ln.Accept()
if err != nil {
continue
}
go handleSOCKS5(c, sc)
}
}

func handleSOCKS5(c net.Conn, sc *client.SplitClient) {
defer c.Close()
buf := make([]byte, 262)
if _, err := io.ReadFull(c, buf[:2]); err != nil {
return
}
if _, err := io.ReadFull(c, buf[:buf[1]]); err != nil {
return
}
_, _ = c.Write([]byte{0x05, 0x00})
if _, err := io.ReadFull(c, buf[:4]); err != nil || buf[1] != 0x01 {
return
}
var host string
switch buf[3] {
case 0x01:
if _, err := io.ReadFull(c, buf[:4]); err != nil {
return
}
host = net.IP(buf[:4]).String()
case 0x03:
if _, err := io.ReadFull(c, buf[:1]); err != nil {
return
}
n := int(buf[0])
if _, err := io.ReadFull(c, buf[:n]); err != nil {
return
}
host = string(buf[:n])
default:
return
}
var portBuf [2]byte
if _, err := io.ReadFull(c, portBuf[:]); err != nil {
return
}
portNum := binary.BigEndian.Uint16(portBuf[:])
stream, downID, upID, err := sc.DialStream(context.Background(), 1, host, portNum)
if err != nil {
log.Printf("DialStream(%s) err: %v", net.JoinHostPort(host, strconv.Itoa(int(portNum))), err)
_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
return
}
defer stream.Close()
log.Printf("stream %s via down=%v up=%v", net.JoinHostPort(host, strconv.Itoa(int(portNum))), downID, upID)
_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
var wg sync.WaitGroup
wg.Add(2)
go func() { defer wg.Done(); _, _ = io.Copy(stream, c) }()
go func() { defer wg.Done(); _, _ = io.Copy(c, stream) }()
wg.Wait()
}
