package client

import (
	"context"
	"errors"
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

type PeerDialerFunc func(ctx context.Context, ep PeerEndpoint, fingerprint string, insecure bool) (net.Conn, error)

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

func DialPeerConn(ctx context.Context, ep PeerEndpoint, defaultFP string, defaultInsecure bool, customDialer PeerDialerFunc) (net.Conn, error) {
	fp := strings.TrimSpace(ep.Fingerprint)
	if fp == "" {
		fp = defaultFP
	}
	if fp == "" {
		fp = FingerprintChrome
	}
	if _, err := ResolveClientHelloID(fp); err != nil {
		return nil, err
	}

	insecure := defaultInsecure
	if ep.TLSInsecure != nil {
		insecure = *ep.TLSInsecure
	}

	resolved := ep
	if resolved.ServerName == "" && len(resolved.ServerNames) > 0 {
		resolved.ServerName = resolved.ServerNames[randIntN(len(resolved.ServerNames))]
	}
	if resolved.ShortID == "" && len(resolved.ShortIDs) > 0 {
		resolved.ShortID = resolved.ShortIDs[randIntN(len(resolved.ShortIDs))]
	}

	mode := strings.ToLower(strings.TrimSpace(resolved.SecurityMode))
	if mode == "" {
		mode = "tls"
	}
	switch mode {
	case "reality":
		if customDialer == nil {
			return nil, errors.New("client: reality mode requires PeerDialer (inject Xray-core reality dialer)")
		}
		return customDialer(ctx, resolved, fp, insecure)
	case "tls":
		return DialTLSWithFingerprint(ctx, resolved.Addr, resolved.ServerName, fp, insecure)
	default:
		return nil, fmt.Errorf("client: unsupported security_mode %q", mode)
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
