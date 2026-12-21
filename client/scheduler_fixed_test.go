package client

import "testing"

func TestPeerSchedulerFixedModesAndFailover(t *testing.T) {
	sAB := NewPeerScheduler([16]byte{1}, " FIXED_A_UP_B_DOWN ", true)
	sAB.SetPeerAlive(PeerA, true)
	sAB.SetPeerAlive(PeerB, true)

	for _, domain := range []string{"example.com", "google.com", "github.com", "1.1.1.1"} {
		up, eg, dup := sAB.SelectPath(domain)
		if up != PeerA || eg != PeerB || dup {
			t.Fatalf("fixed_a_up_b_down SelectPath(%q) = (%d,%d,%v), want (PeerA,PeerB,false)", domain, up, eg, dup)
		}
		uUp, uEg, uDup := sAB.SelectUDPPath(domain, 443)
		if uUp != PeerA || uEg != PeerB || uDup {
			t.Fatalf("fixed_a_up_b_down SelectUDPPath(%q) = (%d,%d,%v), want (PeerA,PeerB,false)", domain, uUp, uEg, uDup)
		}
	}

	// Single-peer failover still degrades cleanly to duplex and recovers back to fixed split.
	sAB.SetPeerAlive(PeerA, false)
	if up, eg, dup := sAB.SelectPath("example.com"); up != PeerB || eg != PeerB || !dup {
		t.Fatalf("failover to PeerB = (%d,%d,%v), want (PeerB,PeerB,true)", up, eg, dup)
	}
	sAB.SetPeerAlive(PeerA, true)
	if up, eg, dup := sAB.SelectPath("example.com"); up != PeerA || eg != PeerB || dup {
		t.Fatalf("recovery to fixed_a_up_b_down = (%d,%d,%v), want (PeerA,PeerB,false)", up, eg, dup)
	}

	sBA := NewPeerScheduler([16]byte{2}, RoleModeFixedBUpADown, true)
	sBA.SetPeerAlive(PeerA, true)
	sBA.SetPeerAlive(PeerB, true)
	for _, domain := range []string{"example.com", "cloudflare.com", "apple.com"} {
		up, eg, dup := sBA.SelectPath(domain)
		if up != PeerB || eg != PeerA || dup {
			t.Fatalf("fixed_b_up_a_down SelectPath(%q) = (%d,%d,%v), want (PeerB,PeerA,false)", domain, up, eg, dup)
		}
		uUp, uEg, uDup := sBA.SelectUDPPath(domain, 53)
		if uUp != PeerB || uEg != PeerA || uDup {
			t.Fatalf("fixed_b_up_a_down SelectUDPPath(%q) = (%d,%d,%v), want (PeerB,PeerA,false)", domain, uUp, uEg, uDup)
		}
	}
}
