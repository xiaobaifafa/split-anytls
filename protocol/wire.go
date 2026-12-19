package protocol

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"time"
)

const (
	VersionV1       = 0x01
	AuthHeaderSize  = 80
	FrameHeaderSize = 14
	MaxPayloadSize  = 32768
	MaxTimeSkewSec  = 60

	RoleUp     uint8 = 0x01
	RoleDown   uint8 = 0x02
	RoleDuplex uint8 = 0x03

	CmdOpenStream   uint8 = 0x01
	CmdData         uint8 = 0x02
	CmdFin          uint8 = 0x03
	CmdRst          uint8 = 0x04
	CmdWindowUpdate uint8 = 0x05
	CmdAckSeq       uint8 = 0x06
	CmdPaddingSync  uint8 = 0x07
	CmdDrainConn    uint8 = 0x08
)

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

	mac := hmac.New(sha256.New, psk)
	mac.Write(buf[0:64])
	copy(buf[64:80], mac.Sum(nil)[:16])
	return buf
}

func DecodeAndVerifyAuth(raw []byte, lookupPSK func([16]byte) ([]byte, bool), checkReplay func([16]byte) bool) (*AuthHeader, error) {
	if len(raw) != AuthHeaderSize {
		return nil, errors.New("invalid auth length")
	}
	if raw[57] != VersionV1 {
		return nil, errors.New("unsupported version")
	}
	ts := int64(binary.BigEndian.Uint64(raw[16:24]))
	now := time.Now().Unix()
	if ts < now-MaxTimeSkewSec || ts > now+MaxTimeSkewSec {
		return nil, errors.New("timestamp out of window")
	}

	var userHash [16]byte
	copy(userHash[:], raw[0:16])
	psk, ok := lookupPSK(userHash)
	if !ok {
		return nil, errors.New("unknown user")
	}

	mac := hmac.New(sha256.New, psk)
	mac.Write(raw[0:64])
	expected := mac.Sum(nil)[:16]
	if !hmac.Equal(expected, raw[64:80]) {
		return nil, errors.New("invalid auth tag")
	}

	var nonce [16]byte
	copy(nonce[:], raw[24:40])
	if !checkReplay(nonce) {
		return nil, errors.New("replayed nonce")
	}

	h := &AuthHeader{
		UserHash:   userHash,
		Timestamp:  ts,
		Nonce:      nonce,
		Role:       raw[56],
		Version:    raw[57],
		Flags:      binary.BigEndian.Uint16(raw[58:60]),
		LastAckSeq: binary.BigEndian.Uint32(raw[60:64]),
	}
	copy(h.SessionID[:], raw[40:56])
	copy(h.AuthTag[:], raw[64:80])
	return h, nil
}

type Frame struct {
	Cmd        uint8
	TargetPeer uint8
	StreamID   uint32
	Seq        uint32
	Payload    []byte
	PadLen     uint16
}

func ReadFrame(r io.Reader) (*Frame, error) {
	var hdr [FrameHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	payloadLen := binary.BigEndian.Uint16(hdr[10:12])
	padLen := binary.BigEndian.Uint16(hdr[12:14])
	if payloadLen > MaxPayloadSize {
		return nil, errors.New("payload exceeds limit")
	}

	f := &Frame{
		Cmd:        hdr[0],
		TargetPeer: hdr[1],
		StreamID:   binary.BigEndian.Uint32(hdr[2:6]),
		Seq:        binary.BigEndian.Uint32(hdr[6:10]),
		PadLen:     padLen,
	}
	if payloadLen > 0 {
		f.Payload = make([]byte, payloadLen)
		if _, err := io.ReadFull(r, f.Payload); err != nil {
			return nil, err
		}
	}
	if padLen > 0 {
		if _, err := io.CopyN(io.Discard, r, int64(padLen)); err != nil {
			return nil, err
		}
	}
	return f, nil
}
