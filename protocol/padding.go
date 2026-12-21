package protocol

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

const (
	NetTCP uint8 = 0x01
	NetUDP uint8 = 0x02

	AddrIPv4   uint8 = 0x01
	AddrDomain uint8 = 0x03
	AddrIPv6   uint8 = 0x04

	MaxPaddingWindowPackets = 256
	MinValidSplitSize       = 64
)

var (
	ErrInvalidAddr           = errors.New("protocol: invalid open-stream target payload")
	ErrInvalidPaddingProfile = errors.New("protocol: invalid padding profile")
)

var writeBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, FrameHeaderSize+MaxPayloadSize+MaxPadSize)
		return &b
	},
}

func writeFull(w io.Writer, buf []byte) error {
	for len(buf) > 0 {
		n, err := w.Write(buf)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		buf = buf[n:]
	}
	return nil
}

func WriteFrame(w io.Writer, f *Frame) error {
	payloadLen := len(f.Payload)
	if payloadLen > MaxPayloadSize {
		return ErrPayloadTooLarge
	}
	if int(f.PadLen) > MaxPadSize {
		return ErrPadTooLarge
	}

	total := FrameHeaderSize + payloadLen + int(f.PadLen)
	bufPtr := writeBufPool.Get().(*[]byte)
	defer writeBufPool.Put(bufPtr)
	buf := (*bufPtr)[:total]

	buf[0] = f.Cmd
	buf[1] = f.TargetPeer
	binary.BigEndian.PutUint32(buf[2:6], f.StreamID)
	binary.BigEndian.PutUint32(buf[6:10], f.Seq)
	binary.BigEndian.PutUint16(buf[10:12], uint16(payloadLen))
	binary.BigEndian.PutUint16(buf[12:14], f.PadLen)

	if payloadLen > 0 {
		copy(buf[FrameHeaderSize:FrameHeaderSize+payloadLen], f.Payload)
	}
	if f.PadLen > 0 {
		clear(buf[FrameHeaderSize+payloadLen : total])
	}

	return writeFull(w, buf)
}

type PaddingProfile struct {
	Name            string `json:"name"`
	WindowPackets   int    `json:"window_packets"`
	MinSplit        int    `json:"min_split"`
	MaxSplit        int    `json:"max_split"`
	MinPad          int    `json:"min_pad"`
	MaxPad          int    `json:"max_pad"`
	StopAfterWindow bool   `json:"stop_after_window"`
}

func DefaultPaddingProfile() PaddingProfile {
	return PaddingProfile{
		Name:            "web-default-v1",
		WindowPackets:   16,
		MinSplit:        180,
		MaxSplit:        920,
		MinPad:          64,
		MaxPad:          768,
		StopAfterWindow: true,
	}
}

// Validate 统一校验所有填充与分片配置边界，拒绝负数、倒挂区间与协议超限值
func (p PaddingProfile) Validate() error {
	if p.WindowPackets < 0 || p.WindowPackets > MaxPaddingWindowPackets {
		return ErrInvalidPaddingProfile
	}
	if p.MinSplit < 0 || p.MaxSplit < 0 || p.MaxSplit > MaxPayloadSize || p.MinSplit > p.MaxSplit {
		return ErrInvalidPaddingProfile
	}
	if p.MaxSplit > 0 && p.MinSplit < MinValidSplitSize {
		return ErrInvalidPaddingProfile
	}
	if p.MinPad < 0 || p.MaxPad < 0 || p.MaxPad > MaxPadSize || p.MinPad > p.MaxPad {
		return ErrInvalidPaddingProfile
	}
	return nil
}

func ParsePaddingProfile(raw []byte) (PaddingProfile, error) {
	var p PaddingProfile
	if err := json.Unmarshal(raw, &p); err != nil {
		return PaddingProfile{}, err
	}
	if err := p.Validate(); err != nil {
		return PaddingProfile{}, err
	}
	return p, nil
}

type Shaper struct {
	profile atomic.Value // PaddingProfile
	pktSeq  atomic.Uint64
}

func NewShaper(p PaddingProfile) *Shaper {
	s := &Shaper{}
	s.profile.Store(p)
	return s
}

func (s *Shaper) UpdateProfile(p PaddingProfile) {
	if p.Validate() != nil {
		return
	}
	s.profile.Store(p)
}

func (s *Shaper) WriteShapedPacket(w io.Writer, f *Frame) error {
	p := s.profile.Load().(PaddingProfile)
	idx := int(s.pktSeq.Add(1))

	out := *f
	if idx > p.WindowPackets && p.StopAfterWindow {
		out.PadLen = 0
	} else {
		out.PadLen = uint16(randRange(p.MinPad, p.MaxPad))
	}
	return WriteFrame(w, &out)
}

// SplitPayloadLimited splits a TCP payload into random [MinSplit, MaxSplit]
// fragments. When maxChunks > 0, at most maxChunks leading fragments are split
// and any remaining bytes are returned as a single trailing slice so callers
// can bound shaping to a per-connection window. When maxChunks <= 0, the entire
// slice is split.
func SplitPayloadLimited(data []byte, p PaddingProfile, maxChunks int) [][]byte {
	if len(data) == 0 {
		return nil
	}
	if p.MaxSplit < MinValidSplitSize || len(data) <= p.MaxSplit {
		return [][]byte{data}
	}
	minSplit := p.MinSplit
	if minSplit < MinValidSplitSize {
		minSplit = MinValidSplitSize
	}
	if minSplit > p.MaxSplit {
		minSplit = p.MaxSplit
	}
	var out [][]byte
	for len(data) > 0 {
		if maxChunks > 0 && len(out) >= maxChunks {
			out = append(out, data)
			break
		}
		if len(data) <= p.MaxSplit {
			out = append(out, data)
			break
		}
		chunkSize := randRange(minSplit, p.MaxSplit)
		if chunkSize <= 0 || chunkSize > len(data) {
			chunkSize = len(data)
		}
		out = append(out, data[:chunkSize])
		data = data[chunkSize:]
	}
	return out
}

func (s *Shaper) WriteShaped(w io.Writer, f *Frame) error {
	p := s.profile.Load().(PaddingProfile)
	idx := int(s.pktSeq.Add(1))

	out := *f
	if idx > p.WindowPackets && p.StopAfterWindow {
		out.PadLen = 0
		return WriteFrame(w, &out)
	}

	// Sequenced downlink frames (Seq != 0) must be split prior to RingBuffer
	// sequence assignment so every fragment carries a unique monotonic Seq and
	// remains compatible with deduplication, ACK, and rotation replay.
	if out.Cmd != CmdData || out.Seq != 0 || len(out.Payload) <= p.MaxSplit || p.MaxSplit <= 0 {
		out.PadLen = uint16(randRange(p.MinPad, p.MaxPad))
		return WriteFrame(w, &out)
	}

	for _, chunk := range SplitPayloadLimited(out.Payload, p, 0) {
		part := &Frame{
			Cmd:        out.Cmd,
			TargetPeer: out.TargetPeer,
			StreamID:   out.StreamID,
			Seq:        out.Seq,
			Payload:    chunk,
			PadLen:     uint16(randRange(p.MinPad, p.MaxPad)),
		}
		if err := WriteFrame(w, part); err != nil {
			return err
		}
	}
	return nil
}

func randRange(minVal, maxVal int) int {
	if maxVal <= minVal {
		return minVal
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	span := uint32(maxVal - minVal + 1)
	return minVal + int(binary.BigEndian.Uint32(b[:])%span)
}

type TargetAddr struct {
	NetType uint8
	Host    string
	Port    uint16
}

func (t TargetAddr) Encode() ([]byte, error) {
	if t.NetType != NetTCP && t.NetType != NetUDP {
		return nil, ErrInvalidAddr
	}
	if ip := net.ParseIP(t.Host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			out := make([]byte, 8)
			out[0], out[1] = t.NetType, AddrIPv4
			copy(out[2:6], ip4)
			binary.BigEndian.PutUint16(out[6:8], t.Port)
			return out, nil
		}
		out := make([]byte, 20)
		out[0], out[1] = t.NetType, AddrIPv6
		copy(out[2:18], ip.To16())
		binary.BigEndian.PutUint16(out[18:20], t.Port)
		return out, nil
	}
	if len(t.Host) == 0 || len(t.Host) > 255 {
		return nil, ErrInvalidAddr
	}
	out := make([]byte, 5+len(t.Host))
	out[0], out[1], out[2] = t.NetType, AddrDomain, byte(len(t.Host))
	copy(out[3:3+len(t.Host)], t.Host)
	binary.BigEndian.PutUint16(out[3+len(t.Host):], t.Port)
	return out, nil
}

func DecodeTargetAddr(raw []byte) (TargetAddr, error) {
	if len(raw) < 5 {
		return TargetAddr{}, ErrInvalidAddr
	}
	netType, addrType := raw[0], raw[1]
	if netType != NetTCP && netType != NetUDP {
		return TargetAddr{}, ErrInvalidAddr
	}
	switch addrType {
	case AddrIPv4:
		if len(raw) != 8 {
			return TargetAddr{}, ErrInvalidAddr
		}
		return TargetAddr{NetType: netType, Host: net.IP(raw[2:6]).String(), Port: binary.BigEndian.Uint16(raw[6:8])}, nil
	case AddrIPv6:
		if len(raw) != 20 {
			return TargetAddr{}, ErrInvalidAddr
		}
		return TargetAddr{NetType: netType, Host: net.IP(raw[2:18]).String(), Port: binary.BigEndian.Uint16(raw[18:20])}, nil
	case AddrDomain:
		dLen := int(raw[2])
		if len(raw) != 5+dLen || dLen == 0 {
			return TargetAddr{}, ErrInvalidAddr
		}
		return TargetAddr{NetType: netType, Host: string(raw[3 : 3+dLen]), Port: binary.BigEndian.Uint16(raw[3+dLen:])}, nil
	default:
		return TargetAddr{}, ErrInvalidAddr
	}
}
