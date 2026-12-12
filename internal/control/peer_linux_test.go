package control

import (
	"testing"

	"golang.org/x/sys/unix"
)

// TestACredentialThatCouldNotBeReadIsRefused: a peer whose credentials the kernel would not give
// is refused, though GetsockoptUcred hands back a zeroed Ucred, uid 0, beside its error; a kernel
// without SO_PEERGROUPS leaves the primary group, and any other groups error refuses.
func TestACredentialThatCouldNotBeReadIsRefused(t *testing.T) {
	want := func() (uint32, error) { return 990, nil }

	if ok, err := decide(&unix.Ucred{}, unix.EBADF, nil, nil, want); ok || err == nil {
		t.Errorf("a credential that could not be read was answered %v, %v; want refused", ok, err)
	}

	if ok, err := decide(&unix.Ucred{Uid: 1000, Gid: 990}, nil, nil, unix.ENOPROTOOPT, want); !ok || err != nil {
		t.Errorf("a member by its primary group, with no SO_PEERGROUPS, was answered %v, %v", ok, err)
	}

	if ok, err := decide(&unix.Ucred{Uid: 1000, Gid: 990}, nil, nil, unix.EBADF, want); ok || err == nil {
		t.Errorf("groups that could not be read were answered %v, %v; want refused", ok, err)
	}
}
