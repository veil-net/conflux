package control

import (
	"crypto/rand"
	"encoding/hex"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TestTheControlPipeGrantsTheGroupAlone: the channel is a named pipe whose protected DACL grants
// SYSTEM and Administrators, and the control group read and write, and nobody else anything; and
// a pipe of its name that somebody made first is refused, never shared. Users stands in for the
// control group, which a test does not make.
func TestTheControlPipeGrantsTheGroupAlone(t *testing.T) {
	path := testPipe(t)

	ln, err := Listen(path, "Users")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	sd, err := windows.GetSecurityInfo(ln.(*pipeListener).next, windows.SE_KERNEL_OBJECT,
		windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}

	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}

	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Error("the pipe's DACL is not protected")
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}

	users, _, _, err := windows.LookupSID("", "Users")
	if err != nil {
		t.Fatal(err)
	}

	want := map[string]bool{"S-1-5-18": false, "S-1-5-32-544": false, users.String(): false}

	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatal(err)
		}

		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()

		seen, ok := want[sid]
		if !ok || seen || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Errorf("the pipe grants %s (type %d, mask %#x), which it should not", sid, ace.Header.AceType, ace.Mask)
		}

		want[sid] = true
	}

	for sid, seen := range want {
		if !seen {
			t.Errorf("the pipe does not grant %s", sid)
		}
	}

	if second, err := Listen(path, "Users"); err == nil {
		second.Close()
		t.Error("a pipe of a name already served was made again")
	}
}

// testPipe is a pipe name of the test's own.
func testPipe(t *testing.T) string {
	t.Helper()

	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}

	return `\\.\pipe\conflux-test-` + hex.EncodeToString(b)
}
