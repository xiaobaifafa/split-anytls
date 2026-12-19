package client

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sync/atomic"
	"time"
)

type PeerID uint8

const (
	PeerA PeerID = 0x01
	PeerB PeerID = 0x02
)

type PeerScheduler struct {
	daySalt    [16]byte
	peerAAlive atomic.Bool
	peerBAlive atomic.Bool
}

// SetPeerAlive 更新节点存活状态，返回状态是否发生变化
func (s *PeerScheduler) SetPeerAlive(id PeerID, alive bool) bool {
	if id == PeerA {
		return s.peerAAlive.Swap(alive) != alive
	}
	if id == PeerB {
		return s.peerBAlive.Swap(alive) != alive
	}
	return false
}

func (s *PeerScheduler) IsAlive(id PeerID) bool {
	if id == PeerA {
		return s.peerAAlive.Load()
	}
	if id == PeerB {
		return s.peerBAlive.Load()
	}
	return false
}

// IsSinglePeer 返回当前是否仅剩指定节点存活（应切换为 RoleDuplex 单机双工兜底）
func (s *PeerScheduler) IsSinglePeer(id PeerID) bool {
	aOK := s.peerAAlive.Load()
	bOK := s.peerBAlive.Load()
	if id == PeerA {
		return aOK && !bOK
	}
	if id == PeerB {
		return bOK && !aOK
	}
	return false
}

// SelectPath TCP 主域粘性调度：返回 (上行入口, 实际落地发下行节点, 是否双工降级)
func (s *PeerScheduler) SelectPath(rootDomain string) (uplink PeerID, egress PeerID, duplex bool) {
	aOK := s.peerAAlive.Load()
	bOK := s.peerBAlive.Load()

	if aOK && !bOK {
		return PeerA, PeerA, true
	}
	if !aOK && bOK {
		return PeerB, PeerB, true
	}

	dayBucket := time.Now().UTC().Format("2006-01-02")
	return s.hashSplit(dayBucket + ":" + rootDomain)
}

// SelectUDPPath UDP 强粘性调度：按目标 Host:Port 固定落地出口，防止语音/游戏/QUIC NAT 映射失效
func (s *PeerScheduler) SelectUDPPath(host string, port uint16) (uplink PeerID, egress PeerID, duplex bool) {
	aOK := s.peerAAlive.Load()
	bOK := s.peerBAlive.Load()

	if aOK && !bOK {
		return PeerA, PeerA, true
	}
	if !aOK && bOK {
		return PeerB, PeerB, true
	}

	return s.hashSplit(fmt.Sprintf("udp:%s:%d", host, port))
}

func (s *PeerScheduler) hashSplit(key string) (PeerID, PeerID, bool) {
	h := sha256.New()
	h.Write(s.daySalt[:])
	h.Write([]byte(key))
	sum := binary.BigEndian.Uint32(h.Sum(nil)[:4])

	if sum%2 == 0 {
		return PeerA, PeerB, false
	}
	return PeerB, PeerA, false
}
