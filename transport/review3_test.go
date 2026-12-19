package transport

import (
	"errors"
	"strings"
	"testing"
)

func TestPeerMeshRejectsShortSecret(t *testing.T) {
	if _, err := NewPeerMeshWithSecret("127.0.0.1:0", "", nil, nil); !errors.Is(err, ErrMeshSecretTooShort) {
		t.Fatalf("expected ErrMeshSecretTooShort for nil secret, got %v", err)
	}
	if _, err := NewPeerMeshWithSecret("127.0.0.1:0", "", []byte(strings.Repeat("a", 31)), nil); !errors.Is(err, ErrMeshSecretTooShort) {
		t.Fatalf("expected ErrMeshSecretTooShort for 31B secret, got %v", err)
	}
}
