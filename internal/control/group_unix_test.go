//go:build linux || darwin

package control

import "testing"

// TestRootAndAPrimaryGroupAreServed: root is let in by its uid whatever its groups, and anybody
// else by the control group being its primary group alone, or one of its supplementary groups;
// nobody by anything else.
func TestRootAndAPrimaryGroupAreServed(t *testing.T) {
	const control = 990

	for _, c := range []struct {
		name     string
		uid, gid uint32
		groups   []uint32
		want     bool
	}{
		{"root, in no group of the channel's", 0, 0, nil, true},
		{"a member by its primary group alone", 1000, control, nil, true},
		{"a member by a supplementary group", 1000, 1000, []uint32{4, control}, true},
		{"a stranger", 1000, 1000, []uint32{4, 27}, false},
		{"a stranger in group 0", 1000, 0, []uint32{0}, false},
	} {
		if got := admits(c.uid, c.gid, c.groups, control); got != c.want {
			t.Errorf("%s: let in %v, want %v", c.name, got, c.want)
		}
	}
}
