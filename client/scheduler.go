package client

import (
	"crypto/sha256"
	"encoding/binary"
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

// SelectPath 返回 (上行接入节点, 实际落地发下行节点, 是否退化为双工模式)
func (s *PeerScheduler) SelectPath(rootDomain string) (uplink PeerID, egress PeerID, duplex bool) {
	aOK := s.peerAAlive.Load()
	bOK := s.peerBAlive.Load()

	// 单机故障自动降级 DUPLEX，保证业务不断网
	if aOK && !bOK {
		return PeerA, PeerA, true
	}
	if !aOK && bOK {
		return PeerB, PeerB, true
	}

	// 按 主域 + 当日日期 + 盐值 哈希，确保同一网站出口 IP 稳定零风控，不同网站在 A/B 间交错平衡流量
	dayBucket := time.Now().UTC().Format("2006-01-02")
	h := sha256.New()
	h.Write(s.daySalt[:])
	h.Write([]byte(dayBucket))
	h.Write([]byte(rootDomain))
	sum := binary.BigEndian.Uint32(h.Sum(nil)[:4])

	if sum%2 == 0 {
		return PeerA, PeerB, false // A 收上行，B 落地发下行
	}
	return PeerB, PeerA, false // B 收上行，A 落地发下行
}
