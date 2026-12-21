package client

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type PeerID uint8

const (
	PeerA PeerID = 0x01
	PeerB PeerID = 0x02

	RoleModeRandomAlternate = "random_alternate"
	RoleModeStickyDaily     = "sticky_daily"
	RoleModeRandom          = "random"
	RoleModeFixedAUpBDown   = "fixed_a_up_b_down"
	RoleModeFixedBUpADown   = "fixed_b_up_a_down"
)

type PeerScheduler struct {
	daySalt    [16]byte
	roleMode   string
	udpSticky  bool
	peerAAlive atomic.Bool
	peerBAlive atomic.Bool

	altMu        sync.Mutex
	altInit      bool
	altPair      uint8
	altRemaining int
}

func NewPeerScheduler(daySalt [16]byte, roleMode string, udpSticky bool) *PeerScheduler {
	roleMode = strings.ToLower(strings.TrimSpace(roleMode))
	if roleMode == "" {
		roleMode = RoleModeRandomAlternate
	}
	return &PeerScheduler{
		daySalt:   daySalt,
		roleMode:  roleMode,
		udpSticky: udpSticky,
	}
}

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

func (s *PeerScheduler) SelectPath(rootDomain string) (uplink PeerID, egress PeerID, duplex bool) {
	aOK := s.peerAAlive.Load()
	bOK := s.peerBAlive.Load()
	if aOK && !bOK {
		return PeerA, PeerA, true
	}
	if !aOK && bOK {
		return PeerB, PeerB, true
	}

	switch s.roleMode {
	case RoleModeFixedAUpBDown:
		return PeerA, PeerB, false
	case RoleModeFixedBUpADown:
		return PeerB, PeerA, false
	case RoleModeRandomAlternate:
		return s.nextRandomAlternate()
	case RoleModeRandom:
		if randIntN(2) == 0 {
			return PeerA, PeerB, false
		}
		return PeerB, PeerA, false
	default:
		dayBucket := time.Now().UTC().Format("2006-01-02")
		return s.hashSplit(dayBucket + ":" + rootDomain)
	}
}

func (s *PeerScheduler) SelectUDPPath(host string, port uint16) (uplink PeerID, egress PeerID, duplex bool) {
	aOK := s.peerAAlive.Load()
	bOK := s.peerBAlive.Load()
	if aOK && !bOK {
		return PeerA, PeerA, true
	}
	if !aOK && bOK {
		return PeerB, PeerB, true
	}
	if s.roleMode == RoleModeFixedAUpBDown {
		return PeerA, PeerB, false
	}
	if s.roleMode == RoleModeFixedBUpADown {
		return PeerB, PeerA, false
	}
	if s.roleMode == "" || s.udpSticky {
		return s.hashSplit(fmt.Sprintf("udp:%s:%d", host, port))
	}
	return s.SelectPath(host)
}

func (s *PeerScheduler) nextRandomAlternate() (PeerID, PeerID, bool) {
	s.altMu.Lock()
	defer s.altMu.Unlock()
	if s.altRemaining <= 0 {
		if !s.altInit {
			s.altPair = uint8(randIntN(2))
			s.altInit = true
		} else {
			s.altPair ^= 1
		}
		s.altRemaining = 1 + randIntN(3)
	}
	s.altRemaining--
	if s.altPair == 0 {
		return PeerA, PeerB, false
	}
	return PeerB, PeerA, false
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

func randIntN(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}
