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
	MaxPadSize = 4096

	NetTCP uint8 = 0x01
	NetUDP uint8 = 0x02

	AddrIPv4   uint8 = 0x01
	AddrDomain uint8 = 0x03
	AddrIPv6   uint8 = 0x04
)

var (
	ErrPadTooLarge = errors.New("protocol: padding exceeds limit")
	ErrInvalidAddr = errors.New("protocol: invalid open-stream target payload")
)

var writeBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, FrameHeaderSize+MaxPayloadSize+MaxPadSize)
		return &b
	},
}

// WriteFrame 将帧头 + 载荷 + 清零填充拼装后单次写入，确保贴合 TLS 记录边界
func WriteFrame(w io.Writer, f *Frame) error {
	payloadLen := len(f.Payload)
	if payloadLen > MaxPayloadSize {
		return errors.New("protocol: payload exceeds limit")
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

	_, err := w.Write(buf)
	return err
}

// PaddingProfile 动态流量整形策略（支持通过 CmdPaddingSync 热下发 JSON）
type PaddingProfile struct {
	Name            string `json:"name"`
	WindowPackets   int    `json:"window_packets"`    // 每连接前 N 个包启用整形（覆盖内层 TLS 握手窗口）
	MinSplit        int    `json:"min_split"`         // 窗口内大包随机切分下限
	MaxSplit        int    `json:"max_split"`         // 窗口内大包随机切分上限
	MinPad          int    `json:"min_pad"`           // 窗口内单帧随机填充下限
	MaxPad          int    `json:"max_pad"`           // 窗口内单帧随机填充上限
	StopAfterWindow bool   `json:"stop_after_window"` // 过窗口后关闭填充，保大文件下载吞吐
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

func ParsePaddingProfile(raw []byte) (PaddingProfile, error) {
	var p PaddingProfile
	if err := json.Unmarshal(raw, &p); err != nil {
		return PaddingProfile{}, err
	}
	if p.MaxPad > MaxPadSize {
		p.MaxPad = MaxPadSize
	}
	if p.MinPad < 0 || p.MinPad > p.MaxPad {
		p.MinPad = 0
	}
	return p, nil
}

// Shaper 基于策略对数据帧执行首窗随机分片与动态填充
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
	s.profile.Store(p)
}

// WriteShaped 对 CmdData 在首窗内随机拆片并附带动态 Padding，窗口过后直通零开销
func (s *Shaper) WriteShaped(w io.Writer, f *Frame) error {
	p := s.profile.Load().(PaddingProfile)
	idx := int(s.pktSeq.Add(1))

	if idx > p.WindowPackets && p.StopAfterWindow {
		f.PadLen = 0
		return WriteFrame(w, f)
	}

	// 非数据帧或载荷较小时直接加随机填充写出
	if f.Cmd != CmdData || len(f.Payload) <= p.MaxSplit || p.MaxSplit <= 0 {
		f.PadLen = uint16(randRange(p.MinPad, p.MaxPad))
		return WriteFrame(w, f)
	}

	// 握手窗口内对大包执行随机分片，打散内层 ClientHello/Certificate 包长指纹
	data := f.Payload
	for len(data) > 0 {
		chunkSize := randRange(p.MinSplit, p.MaxSplit)
		if chunkSize <= 0 || chunkSize > len(data) {
			chunkSize = len(data)
		}
		part := &Frame{
			Cmd:        f.Cmd,
			TargetPeer: f.TargetPeer,
			StreamID:   f.StreamID,
			Seq:        f.Seq,
			Payload:    data[:chunkSize],
			PadLen:     uint16(randRange(p.MinPad, p.MaxPad)),
		}
		if err := WriteFrame(w, part); err != nil {
			return err
		}
		data = data[chunkSize:]
	}
	return nil
}

func randRange(minVal, maxVal int) int {
	if maxVal <= minVal {
		return minVal
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	n := int(binary.BigEndian.Uint32(b[:]))
	if n < 0 {
		n = -n
	}
	return minVal + n%(maxVal-minVal+1)
}

// TargetAddr CmdOpenStream 载荷的目标地址结构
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
