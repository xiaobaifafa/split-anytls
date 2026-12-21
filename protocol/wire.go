package protocol

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/hkdf"
)

const (
	VersionV2       uint8 = 0x02
	VersionV1       uint8 = VersionV2
	AuthHeaderSize        = 80
	FrameHeaderSize       = 14
	MaxPayloadSize        = 32768
	MaxPadSize            = 4096
	MaxAuthPadSize        = 1024

	RoleUp     uint8 = 0x01
	RoleDown   uint8 = 0x02
	RoleDuplex uint8 = 0x03

	PeerLocal uint8 = 0x00
	PeerA     uint8 = 0x01
	PeerB     uint8 = 0x02

	CmdOpenStream   uint8 = 0x01
	CmdData         uint8 = 0x02
	CmdFin          uint8 = 0x03
	CmdRst          uint8 = 0x04
	CmdWindowUpdate uint8 = 0x05
	CmdAckSeq       uint8 = 0x06
	CmdPaddingSync  uint8 = 0x07
	CmdDrainConn    uint8 = 0x08

	FlagEnablePadding  uint16 = 1 << 0
	FlagRequestPadSync uint16 = 1 << 1
	FlagPeerMask       uint16 = 0x000C
	FlagPeerShift             = 2
	FlagAuthPadMask    uint16 = 0xFFF0
	FlagAuthPadShift          = 4
)

var (
	ErrInvalidAuthLen    = errors.New("protocol: invalid auth header length")
	ErrUnsupportedVer    = errors.New("protocol: unsupported protocol version")
	ErrInvalidRole       = errors.New("protocol: invalid connection role")
	ErrTimestampSkew     = errors.New("protocol: timestamp skew exceeds 60s")
	ErrInvalidAuth       = errors.New("protocol: authentication failed")
	ErrReplayDetected    = errors.New("protocol: replayed nonce detected")
	ErrPayloadTooLarge   = errors.New("protocol: payload exceeds limit")
	ErrPadTooLarge       = errors.New("protocol: padding exceeds limit")
	ErrInvalidCmd        = errors.New("protocol: unknown frame command")
	ErrInvalidTargetPeer = errors.New("protocol: invalid target peer")
	ErrPeerMismatch      = errors.New("protocol: auth target peer mismatch")
)

var discardPadPool = sync.Pool{
	New: func() any {
		b := make([]byte, MaxPadSize)
		return &b
	},
}

type AuthHeader struct {
	UserHash   [16]byte
	Timestamp  int64
	Nonce      [16]byte
	SessionID  [16]byte
	Role       uint8
	Version    uint8
	Flags      uint16
	LastAckSeq uint32
	AuthTag    [16]byte
}

func deriveSessionKey(psk []byte, sessionID [16]byte) ([]byte, error) {
	if len(psk) == 0 || sessionID == ([16]byte{}) { return nil, ErrInvalidAuth }
	key := make([]byte, 32)
	r := hkdf.New(sha256.New, psk, sessionID[:], []byte("split-anytls/protocol-v2/session-key"))
	if _, err := io.ReadFull(r, key); err != nil { return nil, err }
	return key, nil
}

func (h *AuthHeader) Encode(psk []byte) [AuthHeaderSize]byte {
	var buf [AuthHeaderSize]byte
	copy(buf[0:16], h.UserHash[:])
	binary.BigEndian.PutUint64(buf[16:24], uint64(h.Timestamp))
	copy(buf[24:40], h.Nonce[:])
	copy(buf[40:56], h.SessionID[:])
	buf[56] = h.Role
	buf[57] = h.Version
	binary.BigEndian.PutUint16(buf[58:60], h.Flags)
	binary.BigEndian.PutUint32(buf[60:64], h.LastAckSeq)

	key, err := deriveSessionKey(psk, h.SessionID)
	if err != nil { return buf }
	mac := hmac.New(sha256.New, key)
	mac.Write(buf[0:64])
	copy(buf[64:80], mac.Sum(nil)[:16])
	copy(h.AuthTag[:], buf[64:80])
	return buf
}

// TargetPeer returns the HMAC-authenticated peer binding stored in Flags (0=unbound, 1=PeerA, 2=PeerB).
func (h *AuthHeader) TargetPeer() uint8 {
	return uint8((h.Flags & FlagPeerMask) >> FlagPeerShift)
}

// SetTargetPeer binds the AuthHeader to a specific peer (PeerLocal/PeerA/PeerB) in Flags.
func (h *AuthHeader) SetTargetPeer(peerID uint8) {
	if peerID > PeerB {
		peerID = PeerLocal
	}
	h.Flags = (h.Flags &^ FlagPeerMask) | (uint16(peerID) << FlagPeerShift)
}

// AuthPadLen returns the HMAC-authenticated trailing auth padding length encoded in Flags.
func (h *AuthHeader) AuthPadLen() uint16 {
	return (h.Flags & FlagAuthPadMask) >> FlagAuthPadShift
}

// SetAuthPadLen stores the trailing auth padding length (0..MaxAuthPadSize) in Flags.
func (h *AuthHeader) SetAuthPadLen(padLen uint16) {
	if int(padLen) > MaxAuthPadSize {
		padLen = MaxAuthPadSize
	}
	h.Flags = (h.Flags &^ FlagAuthPadMask) | (padLen << FlagAuthPadShift)
}

// EncodeWithPadding encodes the 80-byte AuthHeader together with padLen random
// trailing bytes into a single slice so the first TLS Application Data record
// has randomized length rather than a fixed 80-byte fingerprint.
func (h *AuthHeader) EncodeWithPadding(psk []byte, padLen uint16) ([]byte, error) {
	if int(padLen) > MaxAuthPadSize {
		return nil, ErrPadTooLarge
	}
	h.SetAuthPadLen(padLen)
	raw := h.Encode(psk)
	out := make([]byte, AuthHeaderSize+int(padLen))
	copy(out[:AuthHeaderSize], raw[:])
	if padLen > 0 {
		if _, err := rand.Read(out[AuthHeaderSize:]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// DecodeAndVerifyAuth 兼容旧签名的鉴权入口
func DecodeAndVerifyAuth(
	raw []byte,
	lookupPSK func([16]byte) ([]byte, bool),
	checkReplay func([16]byte) bool,
) (*AuthHeader, error) {
	var scoped func([16]byte, [16]byte) bool
	if checkReplay != nil {
		scoped = func(_ [16]byte, nonce [16]byte) bool {
			return checkReplay(nonce)
		}
	}
	return DecodeAndVerifyAuthScoped(raw, lookupPSK, scoped)
}

// DecodeAndVerifyAuthScoped 完整校验版本、角色、时间窗、HMAC 与按用户隔离的防重放表
func DecodeAndVerifyAuthScoped(
	raw []byte,
	lookupPSK func([16]byte) ([]byte, bool),
	checkReplay func(userHash, nonce [16]byte) bool,
) (*AuthHeader, error) {
	return DecodeAndVerifyAuthForPeer(raw, PeerLocal, lookupPSK, checkReplay)
}

// DecodeAndVerifyAuthForPeer 除完整鉴权外，还校验 Flags 中受 HMAC 保护的 TargetPeer 与
// AuthPadLen 合法性；当服务端传入非零 expectedPeerID 且客户端绑定了不同 peer 时拒绝跨节点重放。
// 默认兼容未绑定节点的旧版 v2 客户端（TargetPeer == 0），如需严格模式请调用 DecodeAndVerifyAuthForPeerStrict。
func DecodeAndVerifyAuthForPeer(
	raw []byte,
	expectedPeerID uint8,
	lookupPSK func([16]byte) ([]byte, bool),
	checkReplay func(userHash, nonce [16]byte) bool,
) (*AuthHeader, error) {
	return DecodeAndVerifyAuthForPeerStrict(raw, expectedPeerID, false, lookupPSK, checkReplay)
}

// DecodeAndVerifyAuthForPeerStrict 在 DecodeAndVerifyAuthForPeer 基础上支持 strictPeerBinding：
// 开启后当 expectedPeerID 非零时同时拒绝未绑定节点（TargetPeer == 0）的旧版客户端。
func DecodeAndVerifyAuthForPeerStrict(
	raw []byte,
	expectedPeerID uint8,
	strictPeerBinding bool,
	lookupPSK func([16]byte) ([]byte, bool),
	checkReplay func(userHash, nonce [16]byte) bool,
) (*AuthHeader, error) {
	if len(raw) != AuthHeaderSize {
		return nil, ErrInvalidAuthLen
	}
	if raw[57] != VersionV2 {
		return nil, ErrUnsupportedVer
	}
	role := raw[56]
	if role != RoleUp && role != RoleDown && role != RoleDuplex {
		return nil, ErrInvalidRole
	}
	flags := binary.BigEndian.Uint16(raw[58:60])
	targetPeer := uint8((flags & FlagPeerMask) >> FlagPeerShift)
	if targetPeer > PeerB {
		return nil, ErrInvalidTargetPeer
	}
	authPadLen := (flags & FlagAuthPadMask) >> FlagAuthPadShift
	if int(authPadLen) > MaxAuthPadSize {
		return nil, ErrPadTooLarge
	}

	ts := int64(binary.BigEndian.Uint64(raw[16:24]))
	now := time.Now().Unix()
	if now-ts > 60 || ts-now > 60 {
		return nil, ErrTimestampSkew
	}

	var userHash, nonce, sessionID, authTag [16]byte
	copy(userHash[:], raw[0:16])
	copy(nonce[:], raw[24:40])
	copy(sessionID[:], raw[40:56])
	copy(authTag[:], raw[64:80])

	if lookupPSK == nil {
		return nil, ErrInvalidAuth
	}
	psk, ok := lookupPSK(userHash)
	if !ok || len(psk) == 0 {
		return nil, ErrInvalidAuth
	}

	key, err := deriveSessionKey(psk, sessionID)
	if err != nil {
		return nil, ErrInvalidAuth
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(raw[0:64])
	expected := mac.Sum(nil)[:16]
	if !hmac.Equal(authTag[:], expected) {
		return nil, ErrInvalidAuth
	}

	// 校验跨节点重放：客户端在 HMAC 内绑定了目标节点且与当前节点不符时立即拒绝；
	// 开启 strictPeerBinding 后同时拒绝未绑定节点的旧版客户端。
	if expectedPeerID != PeerLocal {
		if targetPeer == PeerLocal {
			if strictPeerBinding {
				return nil, ErrPeerMismatch
			}
		} else if targetPeer != expectedPeerID {
			return nil, ErrPeerMismatch
		}
	}

	// 严格在 HMAC 与节点绑定验证通过后再记录 Nonce，防止未鉴权攻击者或错节点重放污染防重放表
	if checkReplay != nil && !checkReplay(userHash, nonce) {
		return nil, ErrReplayDetected
	}

	return &AuthHeader{
		UserHash:   userHash,
		Timestamp:  ts,
		Nonce:      nonce,
		SessionID:  sessionID,
		Role:       role,
		Version:    raw[57],
		Flags:      flags,
		LastAckSeq: binary.BigEndian.Uint32(raw[60:64]),
		AuthTag:    authTag,
	}, nil
}

type Frame struct {
	Cmd        uint8
	TargetPeer uint8
	StreamID   uint32
	Seq        uint32
	Payload    []byte
	PadLen     uint16
}

// ReadFrame 解析并严格校验指令、目标节点、PayloadLen 与 PadLen 边界
func ReadFrame(r io.Reader) (*Frame, error) {
	var hdr [FrameHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}

	cmd := hdr[0]
	if cmd < CmdOpenStream || cmd > CmdDrainConn {
		return nil, ErrInvalidCmd
	}
	targetPeer := hdr[1]
	if targetPeer > PeerB {
		return nil, ErrInvalidTargetPeer
	}

	streamID := binary.BigEndian.Uint32(hdr[2:6])
	seq := binary.BigEndian.Uint32(hdr[6:10])
	payloadLen := int(binary.BigEndian.Uint16(hdr[10:12]))
	padLen := int(binary.BigEndian.Uint16(hdr[12:14]))

	if payloadLen > MaxPayloadSize {
		return nil, ErrPayloadTooLarge
	}
	if padLen > MaxPadSize {
		return nil, ErrPadTooLarge
	}

	var payload []byte
	if payloadLen > 0 {
		payload = make([]byte, payloadLen)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, err
		}
	}

	if padLen > 0 {
		padBufPtr := discardPadPool.Get().(*[]byte)
		_, err := io.ReadFull(r, (*padBufPtr)[:padLen])
		discardPadPool.Put(padBufPtr)
		if err != nil {
			return nil, err
		}
	}

	return &Frame{
		Cmd:        cmd,
		TargetPeer: targetPeer,
		StreamID:   streamID,
		Seq:        seq,
		Payload:    payload,
		PadLen:     uint16(padLen),
	}, nil
}
