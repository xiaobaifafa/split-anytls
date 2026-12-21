package protocol

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSplitPolicyMergeAndValidation(t *testing.T) {
	def := DefaultSplitPolicy()
	if err := def.Validate(); err != nil {
		t.Fatalf("default policy invalid: %v", err)
	}

	cache := []byte(`{"rotation":{"down_rotate_bytes_range":[10485760,20971520]},"peers":{"peer_a":{"addr":"1.1.1.1:443"}}}`)
	panel := []byte(`{"keepalive_pad":{"enabled":false},"rotation":{"idle_rotate_sec_range":[30,90]},"peers":{"peer_a":{"tls":{"fallback":"unix:///run/fb.sock"}}}}`)

	merged, err := MergeSplitPolicyJSON(panel, cache)
	if err != nil {
		t.Fatalf("merge failed: %v", err)
	}
	if merged.Rotation.DownRotateBytesRange != (Int64Range{10485760, 20971520}) {
		t.Fatalf("cache range lost: %v", merged.Rotation.DownRotateBytesRange)
	}
	if merged.Rotation.IdleRotateSecRange != (IntRange{30, 90}) {
		t.Fatalf("panel range not applied: %v", merged.Rotation.IdleRotateSecRange)
	}
	if merged.KeepalivePad.IsEnabled() {
		t.Fatalf("expected panel enabled=false to override default")
	}
	if merged.ClientView().Peers.PeerA.TLS.Fallback != "" {
		t.Fatalf("ClientView must strip server-only fallback")
	}

	bad := []byte(`{"rotation":{"down_rotate_bytes_range":[20,10]}}`)
	if _, err := MergeSplitPolicyJSON(bad, nil); err == nil {
		t.Fatalf("expected max < min to fail validation")
	}
	zero := []byte(`{"rotation":{"idle_rotate_sec_range":[0,60]}}`)
	if _, err := MergeSplitPolicyJSON(zero, nil); err == nil {
		t.Fatalf("expected min <= 0 to fail validation")
	}

	tmpCache := filepath.Join(t.TempDir(), "split_policy.cache.json")
	if _, src, err := LoadSplitPolicyWithFallback(panel, "", tmpCache); err != nil || src != "panel" {
		t.Fatalf("unexpected load result: src=%s err=%v", src, err)
	}
	if _, err := os.Stat(tmpCache); err != nil {
		t.Fatalf("expected cache file to be persisted: %v", err)
	}
}

func TestSplitPolicyFixedRoleModes(t *testing.T) {
	for _, mode := range []string{"fixed_a_up_b_down", "fixed_b_up_a_down", "FIXED_A_UP_B_DOWN"} {
		raw := []byte(`{"scheduler":{"role_mode":"` + mode + `"}}`)
		pol, err := MergeSplitPolicyJSON(raw, nil)
		if err != nil {
			t.Fatalf("expected role_mode %q to pass validation, got: %v", mode, err)
		}
		if pol.Scheduler.RoleMode != mode {
			t.Fatalf("role_mode = %q, want %q", pol.Scheduler.RoleMode, mode)
		}
	}
	bad := []byte(`{"scheduler":{"role_mode":"fixed_invalid_mode"}}`)
	if _, err := MergeSplitPolicyJSON(bad, nil); err == nil {
		t.Fatal("expected unsupported role_mode to fail validation")
	}
}
