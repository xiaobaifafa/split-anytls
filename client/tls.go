package client

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
)

const (
	FingerprintChrome     = "chrome"
	FingerprintSafari     = "safari"
	FingerprintFirefox    = "firefox"
	FingerprintIOS        = "ios"
	FingerprintEdge       = "edge"
	FingerprintRandomized = "randomized"
	FingerprintGolang     = "golang"
)

func ResolveClientHelloID(fingerprint string) (utls.ClientHelloID, error) {
	switch strings.ToLower(strings.TrimSpace(fingerprint)) {
	case "", FingerprintChrome:
		return utls.HelloChrome_Auto, nil
	case FingerprintSafari:
		return utls.HelloSafari_Auto, nil
	case FingerprintFirefox:
		return utls.HelloFirefox_Auto, nil
	case FingerprintIOS:
		return utls.HelloIOS_Auto, nil
	case FingerprintEdge:
		return utls.HelloEdge_Auto, nil
	case FingerprintRandomized:
		return utls.HelloRandomizedALPN, nil
	case FingerprintGolang:
		return utls.HelloGolang, nil
	default:
		return utls.ClientHelloID{}, fmt.Errorf("client: unsupported tls fingerprint %q", fingerprint)
	}
}

func DialTLSWithFingerprint(ctx context.Context, addr, serverName, fingerprint string, insecure bool) (*utls.UConn, error) {
	helloID, err := ResolveClientHelloID(fingerprint)
	if err != nil {
		return nil, err
	}

	if serverName == "" {
		if host, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
			serverName = host
		}
	}

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
	}

	uCfg := &utls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: insecure,
	}
	uConn := utls.UClient(rawConn, uCfg, helloID)

	handshakeDeadline := time.Now().Add(6 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(handshakeDeadline) {
		handshakeDeadline = dl
	}
	_ = rawConn.SetDeadline(handshakeDeadline)

	stopCancel := context.AfterFunc(ctx, func() {
		_ = rawConn.Close()
	})
	err = uConn.Handshake()
	if !stopCancel() {
		_ = rawConn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	_ = rawConn.SetDeadline(time.Time{})

	return uConn, nil
}
